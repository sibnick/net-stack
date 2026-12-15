/// Out-of-order receive reassembly buffer (RFC 793, Section 3.3).
///
/// The Netsem tcpcb field `t_segq : list tcpReassSegment` is the model's
/// reassembly queue. This module is its fixed-capacity runtime form: a
/// sorted, non-overlapping interval set over the receive sequence space
/// plus a byte pool, following the BSD `tcp_reass` algorithm the model
/// encodes: trim old data against `rcv_nxt`, drop segments entirely old
/// or already covered, trim overlap against buffered segments, insert in
/// sequence order, and coalesce when delivery advances `rcv_nxt`. Data
/// reaching past the next buffered interval is truncated there (the
/// peer retransmits the remainder).
///
/// In-order bytes (and buffered bytes coalesced behind them) stream to
/// the caller's sink; the buffer never stores data past its capacity, so
/// the advertised window is `capacity - buffered`. All arithmetic uses
/// the modulo-2^32 relations in netkraft.net.tcp.seq, so behaviour is
/// correct across the 2^32 wrap.
module netkraft.net.tcp.reassembly;

import netkraft.net.tcp.seq;
import netkraft.util.checked : addExact, subExact;

@safe @nogc nothrow:

/// Buffered segments the buffer can hold at once (t_segq length bound).
enum uint REASM_MAX_SEGMENTS = 16;

/// Total reassembly capacity in bytes (the receive buffer).
enum uint REASM_CAPACITY = 8192;

/// Outcome of an insert. Only `delivered` and `buffered` keep data.
enum ReasmResult : ubyte
{
    delivered, // rcv_nxt advanced (data streamed to the sink)
    buffered, // out of order; stored for later coalescing
    duplicate, // entirely old or already covered: dropped
    window, // fails the acceptance test against the receive window
    capacity // no free slot or pool room: dropped (window must shrink)
}

private struct ReassSlot
{
    bool used;
    SeqForeign seq; // first byte of the stored interval
    uint len; // stored bytes
    uint offset; // start in the pool

    SeqForeign end() const pure @nogc nothrow
    {
        return seq.add(len);
    }
}

/// A stored segment view for diagnostics (one t_segq entry).
struct BufferedSeg
{
    SeqForeign seq;
    uint len;
}

struct ReassemblyBuf
{
    ReassSlot[REASM_MAX_SEGMENTS] slots; // kept sorted by seq
    ubyte[REASM_CAPACITY] pool;
    uint poolUsed;
    uint poolHoles; // bytes freed by delivered slots
    SeqForeign rcvNxt; // oldest byte still missing

    /// Start a buffer at the initial receive sequence number (irs).
    void reset(SeqForeign start) pure @nogc nothrow
    {
        foreach (ref s; slots)
            s.used = false;
        poolUsed = 0;
        poolHoles = 0;
        rcvNxt = start;
    }

    /// Bytes buffered but not yet delivered (t_segq payload total). Live
    /// slot bytes only: delivered runs leave reclaimable holes in the pool
    /// until `compact` moves the queue to the front.
    uint buffered() const pure @nogc nothrow
    {
        uint n = 0;
        foreach (ref s; slots)
            if (s.used)
                n = addExact(n, s.len);
        return n;
    }

    /// Window to advertise: capacity minus buffered bytes (RFC 793
    /// right edge shrinks as the queue grows).
    uint advertise() const pure @nogc nothrow
    {
        return subExact(REASM_CAPACITY, buffered());
    }

    /// True when the queue holds gaps: the receiver owes duplicate ACKs
    /// (RFC 5681 fast-retransmit trigger).
    bool hasOutOfOrder() const pure @nogc nothrow
    {
        foreach (ref s; slots)
            if (s.used)
                return true;
        return false;
    }

    /// Buffered segments in sequence order (t_segq listing).
    uint list(out BufferedSeg[REASM_MAX_SEGMENTS] outSegs) const pure @nogc nothrow
    {
        uint n = 0;
        foreach (ref s; slots)
            if (s.used)
                outSegs[n++] = BufferedSeg(s.seq, s.len);
        return n;
    }

    /// Insert a received data segment with first sequence number `seq`.
    /// In-order and newly coalesced bytes go to `sink`, in delivery
    /// order. See the module header for the algorithm.
    ReasmResult insert(SeqForeign seq, const(ubyte)[] data, uint rcvWnd,
            scope void delegate(const(ubyte)[]) @safe @nogc nothrow sink) @nogc nothrow
    {
        if (data.length == 0)
            return ReasmResult.duplicate; // pure ACK: nothing to place

        // Trim data older than rcv_nxt; drop if entirely old.
        if (seq.lt(rcvNxt))
        {
            if (!seq.add(cast(uint) data.length).gt(rcvNxt))
                return ReasmResult.duplicate;
            immutable uint drop = rcvNxt.raw - seq.raw;
            seq = rcvNxt;
            data = data[drop .. $];
        }

        // Acceptance against the receive window (SEG_OK), then cap the
        // tail at the window edge (BSD tcp_input drops past it).
        if (!recvAcceptable(rcvNxt, rcvWnd, seq, cast(uint) data.length))
            return ReasmResult.window;
        {
            immutable SeqForeign winEnd = rcvNxt.add(rcvWnd);
            if (seq.add(cast(uint) data.length).gt(winEnd))
            {
                data = data[0 .. seq.forward(winEnd)];
                if (data.length == 0)
                    return ReasmResult.window;
            }
        }

        // In-order: deliver directly, then coalesce buffered successors.
        if (seq == rcvNxt)
        {
            sink(data);
            rcvNxt = rcvNxt.add(cast(uint) data.length);
            coalesce(sink);
            return ReasmResult.delivered;
        }

        // Out of order: trim data already covered by buffered intervals
        // (front), truncate the tail reaching into the next one, then
        // drop anything fully covered. Slots are sorted and disjoint.
        foreach (ref s; slots)
        {
            if (!s.used)
                continue;
            if (s.seq.leq(seq) && seq.lt(s.end()))
            {
                immutable uint drop = seq.forward(s.end());
                if (drop >= cast(uint) data.length)
                    return ReasmResult.duplicate;
                data = data[drop .. $];
                seq = s.end();
            }
            else if (seq.lt(s.seq) && s.seq.lt(seq.add(cast(uint) data.length)))
            {
                data = data[0 .. seq.forward(s.seq)];
                break; // truncated at the next interval
            }
        }
        if (data.length == 0)
            return ReasmResult.duplicate;

        // Reclaim pool holes freed by delivered slots before the
        // capacity test: the room is the live bytes
        // (poolUsed - poolHoles), not the high-water mark. compact()
        // is a no-op when no slot has been delivered (ticket
        // 0e4adcce1a).
        compact();
        if (data.length > REASM_CAPACITY - poolUsed)
            return ReasmResult.capacity;
        uint used = 0;
        foreach (ref s; slots)
            if (s.used)
                used++;
        if (used == REASM_MAX_SEGMENTS)
            return ReasmResult.capacity;
        insertSorted(seq, cast(uint) data.length, poolUsed);
        pool[poolUsed .. poolUsed + data.length] = data[];
        poolUsed = addExact(poolUsed, cast(uint) data.length);
        return ReasmResult.buffered;
    }

    /// Deliver buffered runs that start exactly at rcv_nxt, repeatedly,
    /// until a gap remains. Queue data entirely below rcv_nxt is freed
    /// uncounted (BSD tcp_reass drops covered queued segments), and a
    /// run straddling rcv_nxt is trimmed to start there.
    private void coalesce(scope void delegate(const(ubyte)[]) @safe @nogc nothrow sink) @nogc nothrow
    {
        bool progressed = true;
        while (progressed)
        {
            progressed = false;
            foreach (ref s; slots)
            {
                if (!s.used)
                    continue;
                if (s.end().leq(rcvNxt))
                {
                    s.used = false;
                    poolHoles = addExact(poolHoles, s.len);
                    progressed = true;
                    continue;
                }
                if (s.seq.lt(rcvNxt))
                {
                    immutable uint drop = s.seq.forward(rcvNxt);
                    s.offset = addExact(s.offset, drop);
                    s.len = subExact(s.len, drop);
                    s.seq = rcvNxt;
                    poolHoles = addExact(poolHoles, drop);
                    progressed = true;
                }
                if (s.seq == rcvNxt)
                {
                    sink(pool[s.offset .. s.offset + s.len]);
                    rcvNxt = rcvNxt.add(s.len);
                    s.used = false;
                    poolHoles = addExact(poolHoles, s.len);
                    progressed = true;
                }
            }
        }
    }

    /// Move live pool bytes to the front so one free run sits above
    /// poolUsed. Slots keep their sequence order: only their pool
    /// offsets move. Runs move in ascending old-offset order, which
    /// keeps every destination at or below its source, so one forward
    /// copy in place is safe and needs no scratch buffer (ticket
    /// 0e4adcce1a removed the 8 KB stack temp).
    private void compact() pure @nogc nothrow
    {
        if (poolHoles == 0)
            return;
        uint at = 0;
        uint done = 0; // bit k marks slot k already moved
        foreach (round; 0 .. REASM_MAX_SEGMENTS)
        {
            int best = -1;
            foreach (k, ref s; slots)
            {
                if (!s.used || (done & (1u << k)) != 0)
                    continue;
                if (best < 0 || s.offset < slots[best].offset)
                    best = cast(int) k;
            }
            if (best < 0)
                break;
            // at <= slots[best].offset: earlier rounds already moved
            // every live byte below this source, so the forward copy
            // never overwrites unread data.
            immutable uint from = slots[best].offset;
            foreach (j; 0 .. slots[best].len)
                pool[at + j] = pool[from + j];
            slots[best].offset = at;
            at = addExact(at, slots[best].len);
            done |= 1u << best;
        }
        poolUsed = at;
        poolHoles = 0;
    }

    /// Place a new used slot so the array stays sorted by seq. A hole
    /// must exist (the caller checked).
    private void insertSorted(SeqForeign seq, uint len, uint offset) pure @nogc nothrow
    {
        ReassSlot[REASM_MAX_SEGMENTS] tmp;
        uint n = 0;
        uint k = 0;
        foreach (ref s; slots)
            if (s.used)
            {
                if (s.seq.lt(seq))
                {
                    tmp[n++] = s;
                    k++;
                }
                else
                    tmp[n++] = s; // shifted right below
            }
        // Rebuild in order: take k smaller ones, the new slot, the rest.
        ReassSlot[REASM_MAX_SEGMENTS] moved;
        uint m = 0;
        foreach (i; 0 .. k)
            moved[m++] = tmp[i];
        moved[m] = ReassSlot(true, seq, len, offset);
        m++;
        foreach (i; k .. n)
            moved[m++] = tmp[i];
        slots = moved;
    }
}

/// Delivery sink for unit tests: counts bytes and copies the delivered
/// stream into a fixed buffer. A struct-method delegate avoids closures:
/// nested capturing sinks GC-allocate when built without -betterC.
private struct TestSink
{
    uint n;
    ubyte[4096] buf;

    void put(const(ubyte)[] b) pure @nogc nothrow
    {
        buf[n .. n + b.length] = b[];
        n += cast(uint) b.length;
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

@("in-order delivery streams bytes and leaves the queue empty")
unittest
{
    ReassemblyBuf r;
    r.reset(SeqForeign(1000));
    TestSink snk;
    assert(r.insert(SeqForeign(1000), cast(const(ubyte)[]) "abcd", 64,
            &snk.put) == ReasmResult.delivered);
    assert(snk.n == 4);
    assert(r.rcvNxt == SeqForeign(1004));
    assert(!r.hasOutOfOrder());
    assert(r.advertise() == REASM_CAPACITY);
}

@("out-of-order segments coalesce when the gap fills")
unittest
{
    ReassemblyBuf r;
    r.reset(SeqForeign(0));
    TestSink snk;

    assert(r.insert(SeqForeign(4), cast(const(ubyte)[]) "efgh", 64,
            &snk.put) == ReasmResult.buffered);
    assert(r.hasOutOfOrder());
    assert(r.advertise() == REASM_CAPACITY - 4);
    assert(r.insert(SeqForeign(8), cast(const(ubyte)[]) "ij", 64, &snk.put) == ReasmResult.buffered);
    assert(r.insert(SeqForeign(0), cast(const(ubyte)[]) "abcd", 64,
            &snk.put) == ReasmResult.delivered);
    // Direct bytes plus both buffered successors, in order.
    assert(cast(const(ubyte)[]) snk.buf[0 .. snk.n] == cast(const(ubyte)[]) "abcdefghij");
    assert(r.rcvNxt == SeqForeign(10));
    assert(!r.hasOutOfOrder());
    assert(r.advertise() == REASM_CAPACITY);
}

@("old data and covered data are dropped")
unittest
{
    ReassemblyBuf r;
    r.reset(SeqForeign(100));
    TestSink snk;
    // Entirely old: last byte 96 < rcv_nxt 100.
    assert(r.insert(SeqForeign(90), cast(const(ubyte)[]) "0123456", 64,
            &snk.put) == ReasmResult.duplicate);
    // Ends exactly at rcv_nxt: still entirely old (last byte 99).
    assert(r.insert(SeqForeign(92), cast(const(ubyte)[]) "01234567", 64,
            &snk.put) == ReasmResult.duplicate);
    // Tail crosses rcv_nxt: the head trims, the rest is in order.
    assert(r.insert(SeqForeign(98), cast(const(ubyte)[]) "012345", 64,
            &snk.put) == ReasmResult.delivered);
    assert(r.rcvNxt == SeqForeign(104));
    // Buffer a later segment, then re-send it: fully covered.
    assert(r.insert(SeqForeign(110), cast(const(ubyte)[]) "CD", 64,
            &snk.put) == ReasmResult.buffered);
    assert(r.insert(SeqForeign(110), cast(const(ubyte)[]) "CD", 64,
            &snk.put) == ReasmResult.duplicate);
    // Front overlap trims: "xyzCD" keeps only "xyz" at 107.
    assert(r.insert(SeqForeign(107), cast(const(ubyte)[]) "xyzCD", 64,
            &snk.put) == ReasmResult.buffered);
    BufferedSeg[REASM_MAX_SEGMENTS] segs;
    assert(r.list(segs) == 2);
    assert(segs[0].seq == SeqForeign(107) && segs[0].len == 3);
    assert(segs[1].seq == SeqForeign(110) && segs[1].len == 2);
    // Filling the gap (104..106) delivers both runs at once.
    TestSink fill;

    assert(r.insert(SeqForeign(104), cast(const(ubyte)[]) "ABC", 64,
            &fill.put) == ReasmResult.delivered);
    assert(fill.n == 3 + 3 + 2); // ABC + xyz + CD
    assert(r.rcvNxt == SeqForeign(112));
    assert(!r.hasOutOfOrder());
}

@("out-of-window inserts are rejected")
unittest
{
    ReassemblyBuf r;
    r.reset(SeqForeign(0));
    TestSink snk;
    // Beyond rcv_nxt + rcv_wnd: rejected, nothing stored.
    assert(r.insert(SeqForeign(200), cast(const(ubyte)[]) "x", 64, &snk.put) == ReasmResult.window);
    assert(!r.hasOutOfOrder());
    // A tail reaching past the window edge is truncated, not stored
    // past the edge: [60, 70) with 6 free octets keeps [60, 66).
    assert(r.insert(SeqForeign(60), cast(const(ubyte)[]) "0123456789", 66,
            &snk.put) == ReasmResult.buffered);
    BufferedSeg[REASM_MAX_SEGMENTS] segs;
    assert(r.list(segs) == 1);
    assert(segs[0].seq == SeqForeign(60) && segs[0].len == 6);
}

@("capacity bounds are enforced")
unittest
{
    ReassemblyBuf r;
    r.reset(SeqForeign(0));
    TestSink snk;

    ubyte[REASM_CAPACITY] big;
    big[] = 7;
    // Slot bound: one-byte segments at odd positions.
    foreach (i; 0 .. REASM_MAX_SEGMENTS)
        assert(r.insert(SeqForeign(1 + 2 * i), big[0 .. 1], REASM_CAPACITY,
                &snk.put) == ReasmResult.buffered);
    assert(r.insert(SeqForeign(1 + 2 * REASM_MAX_SEGMENTS), big[0 .. 1],
            REASM_CAPACITY, &snk.put) == ReasmResult.capacity);
    // Pool bound: one full-buffer segment, then no room for more.
    ReassemblyBuf r2;
    r2.reset(SeqForeign(0));
    assert(r2.insert(SeqForeign(1), big[], REASM_CAPACITY + 1, &snk.put) == ReasmResult.buffered);
    assert(r2.buffered() == REASM_CAPACITY);
    assert(r2.advertise() == 0);
    // Next octet past the covered range, in window: pool is full.
    assert(r2.insert(SeqForeign(1 + REASM_CAPACITY), big[0 .. 1],
            REASM_CAPACITY + 2, &snk.put) == ReasmResult.capacity);
}

@("delivered pool bytes are reclaimed by compaction")
unittest
{
    ReassemblyBuf r;
    r.reset(SeqForeign(0));
    TestSink snk;

    ubyte[512] blk;
    blk[] = 3;
    // Three buffered segments forming a chain behind octet 0.
    assert(r.insert(SeqForeign(512), blk[], 4096, &snk.put) == ReasmResult.buffered);
    assert(r.insert(SeqForeign(1024), blk[], 4096, &snk.put) == ReasmResult.buffered);
    assert(r.insert(SeqForeign(1), blk[0 .. 511], 4096, &snk.put) == ReasmResult.buffered);
    assert(r.buffered() == 512 + 512 + 511);
    // Delivery at 0 coalesces the whole chain: 0..1536.
    assert(r.insert(SeqForeign(0), blk[], 4096, &snk.put) == ReasmResult.delivered);
    assert(r.buffered() == 0);
    assert(r.rcvNxt == SeqForeign(1536));
    // After compaction the whole pool is free again.
    assert(r.insert(SeqForeign(1536), blk[], 4096 + 1536, &snk.put) == ReasmResult.delivered);
    assert(r.buffered() == 0);
}

@("reassembly survives the 2^32 wrap")
unittest
{
    ReassemblyBuf r;
    immutable SeqForeign start = SeqForeign(0xFFFF_FFF0u);
    r.reset(start);
    TestSink snk;

    assert(r.insert(start.add(8), cast(const(ubyte)[]) "abcdefgh", 64,
            &snk.put) == ReasmResult.buffered);
    assert(r.insert(start, cast(const(ubyte)[]) "01234567", 64, &snk.put) == ReasmResult.delivered);
    assert(snk.n == 16);
    assert(r.rcvNxt == SeqForeign(0)); // wrapped past zero
    assert(!r.hasOutOfOrder());
}

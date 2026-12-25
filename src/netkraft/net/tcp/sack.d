/// RFC 2018 selective acknowledgment state (ticket af835536c0).
///
/// The scoreboard records the discontiguous blocks the peer has
/// acknowledged out of order. Capacity is fixed at the four blocks one
/// RFC 2018 SACK option can carry; when a fifth block arrives the
/// leftmost (oldest) block is dropped, as RFC 6675 requires the
/// rightmost block never to be discarded.
///
/// All sequence comparisons use the modulo 2^32 order from
/// netkraft.net.tcp.seq, so the scoreboard survives the 2^32 wrap.
module netkraft.net.tcp.sack;

import netkraft.net.tcp.options : SackBlock, MAX_SACK_BLOCKS;
import netkraft.net.tcp.seq : SeqForeign;
import netkraft.util.checked : addSat;

@safe @nogc nothrow pure:

private SeqForeign seqf(uint x) pure @nogc nothrow
{
    return SeqForeign(x);
}

/// The receive-side SACK scoreboard: sorted, non-overlapping blocks.
struct SackScoreboard
{
    SackBlock[MAX_SACK_BLOCKS] blocks;
    ubyte n;

    /// Record one received SACK block. Overlapping and touching
    /// blocks merge (RFC 2018 edge semantics). Returns false when the
    /// block is empty (left == right), ordered backwards, or at the
    /// half-space ambiguity (right - left == 2^31).
    bool insert(uint left, uint right) pure @nogc nothrow
    {
        immutable SeqForeign l = seqf(left);
        immutable SeqForeign r = seqf(right);
        if (!l.lt(r))
            return false;
        // pos: the first block whose left edge is not older than l.
        uint pos = 0;
        while (pos < n && seqf(blocks[pos].left).lt(l))
            pos += 1;
        // Merge backwards when the predecessor reaches into (or
        // touches) the new block.
        if (pos > 0 && seqf(blocks[pos - 1].right).geq(l))
        {
            pos -= 1;
            if (r.gt(seqf(blocks[pos].right)))
                blocks[pos].right = right;
            absorb(pos);
            return true;
        }
        bool isNew = true;
        if (pos < n)
        {
            if (l == seqf(blocks[pos].left))
            {
                // Same left edge: extend the existing block.
                if (r.gt(seqf(blocks[pos].right)))
                    blocks[pos].right = right;
                absorb(pos);
                return true;
            }
            if (r.lt(seqf(blocks[pos].left)))
                isNew = true; // disjoint gap before blocks[pos]
            else if (l.lt(seqf(blocks[pos].left)))
            {
                // Left overlap: the new block starts inside
                // blocks[pos]. Lower that left edge, raise the right
                // edge when the new block reaches past it, and merge
                // onward (RFC 2018 3: the receiver records union
                // coverage).
                blocks[pos].left = left;
                if (r.gt(seqf(blocks[pos].right)))
                    blocks[pos].right = right;
                absorb(pos);
                return true;
            }
            else if (r.leq(seqf(blocks[pos].right)))
                return true; // fully covered by blocks[pos]
            else
            {
                // Touches or overlaps blocks[pos]: extend it.
                blocks[pos].right = right;
                absorb(pos);
                return true;
            }
        }
        if (isNew)
        {
            if (n == MAX_SACK_BLOCKS)
            {
                // Ignore blocks older than the leftmost block when full.
                if (pos == 0)
                    return true;
                // No room: drop the leftmost (oldest) block, then
                // recompute pos (RFC 6675: the rightmost block is
                // never discarded).
                shiftDown(0);
                pos = 0;
                while (pos < n && seqf(blocks[pos].left).lt(l))
                    pos += 1;
                if (pos > 0 && seqf(blocks[pos - 1].right).geq(l))
                {
                    pos -= 1;
                    if (r.gt(seqf(blocks[pos].right)))
                        blocks[pos].right = right;
                    absorb(pos);
                    return true;
                }
            }
            foreach_reverse (k; pos .. n)
                blocks[k + 1] = blocks[k];
            blocks[pos] = SackBlock(left, right);
            n += 1;
        }
        return true;
    }

    /// Remove all blocks (and block fronts) the cumulative ACK now
    /// covers: everything strictly below `ack` (RFC 2018 3: the ACK
    /// acknowledges all bytes before it).
    void discardThrough(uint ack) pure @nogc nothrow
    {
        immutable SeqForeign a = seqf(ack);
        uint w = 0;
        foreach (k; 0 .. n)
        {
            if (a.geq(seqf(blocks[k].right)))
                continue; // whole block acknowledged
            if (a.gt(seqf(blocks[k].left)))
                blocks[w] = SackBlock(ack, blocks[k].right); // trim front
            else
                blocks[w] = blocks[k];
            w += 1;
        }
        n = cast(ubyte) w;
    }

    /// True when the foreign sequence number sits inside a SACKed
    /// block (RFC 6675 Step 3: skip SACKed data on retransmit).
    bool sacked(SeqForeign s) const pure @nogc nothrow
    {
        foreach (k; 0 .. n)
            if (seqf(blocks[k].left).leq(s) && s.lt(seqf(blocks[k].right)))
                return true;
        return false;
    }

    /// Total bytes SACKed beyond the cumulative ACK (RFC 6675
    /// PipeLoose accounting input).
    uint sackedBytes() const pure @nogc nothrow
    {
        uint t = 0;
        foreach (k; 0 .. n)
            t = addSat(t, seqf(blocks[k].left).forward(seqf(blocks[k].right)));
        return t;
    }

    /// Absorb blocks following `pos` that it now covers.
    private void absorb(uint pos) pure @nogc nothrow
    {
        while (pos + 1 < n && seqf(blocks[pos].right).geq(seqf(blocks[pos + 1].left)))
        {
            if (seqf(blocks[pos + 1].right).gt(seqf(blocks[pos].right)))
                blocks[pos].right = blocks[pos + 1].right;
            shiftDown(pos + 1);
        }
    }

    private void shiftDown(uint from) pure @nogc nothrow
    {
        foreach (k; from .. n - 1)
            blocks[k] = blocks[k + 1];
        n -= 1;
    }
}

/// Validate one received SACK option: no block edge may lie below
/// the cumulative acknowledgment, and no block may be empty or
/// ordered backwards (RFC 2018 3: the receiver "simply discards" the
/// whole option otherwise). RFC 2018 section 4 sends the most
/// recently transmitted block first, so the option may arrive
/// unsorted and overlapping; the scoreboard insert merges either
/// shape. Ticket deffa899f5 dropped the sorted-order requirement.
bool sackBlocksAcceptable(const SackBlock[] blocks, uint rcvNxt,
        bool hasSndMax = false, uint sndMax = 0) pure @nogc nothrow
{
    immutable SeqForeign n = seqf(rcvNxt);
    immutable SeqForeign hi = seqf(sndMax);
    foreach (b; blocks)
    {
        immutable SeqForeign l = seqf(b.left);
        immutable SeqForeign r = seqf(b.right);
        if (l.lt(n) || !l.lt(r))
            return false; // edge below the ACK, reversed, or half-space ambiguous
        if (hasSndMax && r.gt(hi))
            return false; // right edge past snd_max
    }
    return true;
}

/// The highest SACKed sequence number (right edge of the rightmost
/// block): the sender's retransmit watermark hint.
SeqForeign highestSack(const SackScoreboard s) pure @nogc nothrow
{
    return s.n == 0 ? seqf(0) : seqf(s.blocks[s.n - 1].right);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

@("insert keeps sorted, merged, non-overlapping blocks")
unittest
{
    SackScoreboard s;
    assert(s.insert(2000, 3000));
    assert(s.insert(5000, 6000));
    assert(s.n == 2);
    // A gap-filling block merges three into one.
    assert(s.insert(3000, 5000));
    assert(s.n == 1 && s.blocks[0].left == 2000 && s.blocks[0].right == 6000);
    // Overlap merges too.
    assert(s.insert(5500, 7000));
    assert(s.n == 1 && s.blocks[0].right == 7000);
    // Contained block is absorbed unchanged.
    assert(s.insert(2500, 2600));
    assert(s.n == 1 && s.blocks[0].left == 2000);
    assert(s.sackedBytes() == 5000);
}

@("insert keeps sorted order with disjoint gaps")
unittest
{
    SackScoreboard s;
    assert(s.insert(4000, 5000));
    assert(s.insert(1000, 2000)); // inserted at the head
    assert(s.insert(7000, 8000)); // appended
    assert(s.insert(2500, 3000)); // inserted in the middle
    assert(s.n == 4);
    assert(s.blocks[0].left == 1000 && s.blocks[1].left == 2500
            && s.blocks[2].left == 4000 && s.blocks[3].left == 7000);
    assert(s.sacked(SeqForeign(2600)) && !s.sacked(SeqForeign(3500)));
    assert(highestSack(s) == SeqForeign(8000));
}

@("empty and reversed blocks are refused")
unittest
{
    SackScoreboard s;
    assert(!s.insert(1000, 1000));
    assert(!s.insert(2000, 1000));
    assert(s.n == 0);
}

@("capacity overflow drops the leftmost block only")
unittest
{
    SackScoreboard s;
    foreach (k; 0 .. MAX_SACK_BLOCKS)
        assert(s.insert(1000 + 1000 * k, 1500 + 1000 * k));
    assert(s.n == MAX_SACK_BLOCKS);
    // A fifth block drops the oldest and keeps the newest (RFC 6675:
    // the rightmost block is never discarded).
    assert(s.insert(5000, 5500));
    assert(s.n == MAX_SACK_BLOCKS);
    assert(s.blocks[MAX_SACK_BLOCKS - 1].left == 5000);
    assert(s.blocks[0].left == 2000); // the 1000 block is gone
}

@("discardThrough trims and removes acknowledged fronts")
unittest
{
    SackScoreboard s;
    s.insert(1000, 2000);
    s.insert(3000, 4000);
    s.discardThrough(1500);
    assert(s.n == 2 && s.blocks[0].left == 1500);
    s.discardThrough(2500); // ACK past the first block (trimmed to 1500..2000)
    assert(s.n == 1 && s.blocks[0].left == 3000);
    s.discardThrough(9999);
    assert(s.n == 0);
}

@("the scoreboard survives the 2^32 sequence wrap")
unittest
{
    SackScoreboard s;
    immutable uint near = 0xFFFF_F000u;
    assert(s.insert(near, near + 0x1200)); // right edge wraps to 0x200
    assert(s.insert(0x200, 900)); // touches the wrapped right edge
    assert(s.n == 1);
    assert(s.sacked(SeqForeign(700)));
    assert(!s.sacked(SeqForeign(950)));
    assert(s.sacked(SeqForeign(0xFFFF_F800u)));
}

@("sackBlocksAcceptable follows RFC 2018 nonsense rules")
unittest
{
    SackBlock[2] good = [SackBlock(2000, 3000), SackBlock(4000, 5000)];
    assert(sackBlocksAcceptable(good[], 1000));
    // RFC 2018 4: the first block reports the most recent segment,
    // so unsorted and overlapping sets are legitimate. The
    // scoreboard merges them on insert (ticket deffa899f5).
    SackBlock[2] unsorted = [SackBlock(4000, 5000), SackBlock(2000, 3000)];
    assert(sackBlocksAcceptable(unsorted[], 1000));
    SackBlock[2] overlap = [SackBlock(2000, 4500), SackBlock(4000, 5000)];
    assert(sackBlocksAcceptable(overlap[], 1000));
    SackBlock[1] stale = [SackBlock(500, 1500)];
    assert(!sackBlocksAcceptable(stale[], 1000)); // left below rcv_nxt
    SackBlock[1] rev = [SackBlock(3000, 2000)];
    assert(!sackBlocksAcceptable(rev[], 1000));
    SackBlock[1] half = [SackBlock(0, 0x8000_0000u)];
    assert(!sackBlocksAcceptable(half[], 0));
    assert(sackBlocksAcceptable(good[], 1000, true, 5000));
    assert(!sackBlocksAcceptable(good[], 1000, true, 4999));
}

@("SackScoreboard rejects half-space blocks, ignores older on full, and saturates")
unittest
{
    SackScoreboard s;
    assert(!s.insert(0, 0x8000_0000u));
    assert(s.n == 0);
    // Fill scoreboard with [2000,2500] .. [5000,5500].
    foreach (k; 0 .. MAX_SACK_BLOCKS)
        assert(s.insert(2000 + 1000 * k, 2500 + 1000 * k));
    // Older block at pos == 0 must not evict an existing block.
    assert(s.insert(500, 800));
    assert(s.n == MAX_SACK_BLOCKS && s.blocks[0].left == 2000);
    // sackedBytes saturates instead of wrapping uint.
    SackScoreboard big;
    assert(big.insert(0, 0x7FFF_FFFFu));
    assert(big.insert(0x8000_0000u, 0xFFFF_FFFFu));
    assert(big.sackedBytes() == 0xFFFF_FFFEu);
}

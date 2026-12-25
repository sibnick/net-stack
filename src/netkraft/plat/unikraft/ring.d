/// Fixed-capacity ring buffer for zero-allocation packet staging.
module netkraft.plat.unikraft.ring;

@safe @nogc nothrow pure:

/// Default number of slots in a staging ring.
enum size_t DEFAULT_RING_CAPACITY = 64;

/// Maximum byte capacity of a single staged packet slot.
enum size_t MAX_PACKET_LEN = 2048;

/// Single preallocated packet staging slot with optional headroom.
/// The flags field mirrors the uk_netbuf offload bits: bit 0 records
/// a hardware-validated RX frame, bit 1 a TX frame whose transport
/// checksum field carries a partial seed. [Ticket f68a61f8b4]
struct PacketSlot
{
@safe @nogc nothrow pure:
    ubyte[MAX_PACKET_LEN] storage;
    ushort len;
    ushort headroom;
    ulong timestampNs;
    ushort flags;

    /// Returns a mutable slice over the active packet payload.
    ubyte[] slice() return
    {
        size_t start = headroom;
        size_t end = start + len;
        if (end > MAX_PACKET_LEN)
            return storage[0 .. 0];
        return storage[start .. end];
    }

    /// Returns a read-only slice over the active packet payload.
    const(ubyte)[] constSlice() const return
    {
        size_t start = headroom;
        size_t end = start + len;
        if (end > MAX_PACKET_LEN)
            return storage[0 .. 0];
        return storage[start .. end];
    }

    /// Copies src into the slot at the given headroom offset.
    bool setPayload(const(ubyte)[] src, ulong tsNs = 0, ushort head = 0, ushort pktFlags = 0)
    {
        size_t total = cast(size_t) head + src.length;
        if (total > MAX_PACKET_LEN || src.length > ushort.max)
            return false;
        headroom = head;
        len = cast(ushort) src.length;
        timestampNs = tsNs;
        flags = pktFlags;
        foreach (i; 0 .. src.length)
            storage[head + i] = src[i];
        return true;
    }

    /// Resets the slot metadata.
    void clear()
    {
        len = 0;
        headroom = 0;
        timestampNs = 0;
        flags = 0;
    }
}

/// Power-of-two ring buffer for staging packets between driver and stack.
/// Single-producer / single-consumer with external synchronization: callers
/// must serialize concurrent push/pop/reset calls across threads.
struct PacketRing(size_t Capacity = DEFAULT_RING_CAPACITY)
{
    static assert(Capacity > 0 && (Capacity & (Capacity - 1)) == 0,
            "PacketRing Capacity must be a non-zero power of two.");

@safe @nogc nothrow pure:
    private enum size_t MASK = Capacity - 1;
    private PacketSlot[Capacity] slots;
    private size_t head;
    private size_t tail;

    /// Returns the total slot capacity.
    size_t capacity() const
    {
        return Capacity;
    }

    /// Returns the number of staged packets.
    size_t count() const
    {
        return tail - head;
    }

    /// Returns the number of free slots.
    size_t available() const
    {
        return Capacity - count();
    }

    /// Returns true when no packets are staged.
    bool empty() const
    {
        return head == tail;
    }

    /// Returns true when all slots are occupied.
    bool full() const
    {
        return count() == Capacity;
    }

    /// Clears all staged packets without zeroing slot storage.
    void reset()
    {
        head = 0;
        tail = 0;
    }

    /// Pushes a packet copy into the ring. Returns false if full or oversized.
    bool push(const(ubyte)[] pkt, ulong tsNs = 0, ushort headroom = 0, ushort flags = 0)
    {
        if (full())
            return false;
        size_t idx = tail & MASK;
        if (!slots[idx].setPayload(pkt, tsNs, headroom, flags))
            return false;
        tail++;
        return true;
    }

    /// Pops the oldest packet into dst. Returns false if empty or dst is too small.
    bool popCopy(ubyte[] dst, out size_t outLen, out ulong tsNs)
    {
        ushort ignored;
        return popCopyChecked(dst, outLen, tsNs, ignored);
    }

    /// Pops the oldest packet into dst and reports its offload flags.
    /// Returns false if empty or dst is too small.
    bool popCopyChecked(ubyte[] dst, out size_t outLen, out ulong tsNs, out ushort slotFlags)
    {
        if (empty())
            return false;
        size_t idx = head & MASK;
        const pkt = slots[idx].constSlice();
        if (pkt.length > dst.length)
            return false;
        foreach (i; 0 .. pkt.length)
            dst[i] = pkt[i];
        outLen = pkt.length;
        tsNs = slots[idx].timestampNs;
        slotFlags = slots[idx].flags;
        slots[idx].clear();
        head++;
        return true;
    }

    /// Acquires the next writable slot index for zero-copy staging.
    bool acquireWrite(out size_t slotIdx)
    {
        if (full())
            return false;
        slotIdx = tail & MASK;
        slots[slotIdx].clear();
        return true;
    }

    /// Commits a previously acquired write slot.
    void commitWrite()
    {
        if (!full())
            tail++;
    }

    /// Acquires the oldest readable slot index without advancing head.
    bool acquireRead(out size_t slotIdx) const
    {
        if (empty())
            return false;
        slotIdx = head & MASK;
        return true;
    }

    /// Releases the oldest readable slot after processing.
    void releaseRead()
    {
        if (!empty())
        {
            slots[head & MASK].clear();
            head++;
        }
    }

    /// Returns a mutable reference to slot at slotIdx.
    ref PacketSlot slotAt(size_t slotIdx) return
    {
        return slots[slotIdx & MASK];
    }

    /// Returns a read-only reference to slot at slotIdx.
    ref const(PacketSlot) constSlotAt(size_t slotIdx) const return
    {
        return slots[slotIdx & MASK];
    }
}

/// Receive priority tier matching ClassifyVerdict non-drop classes.
enum RxTier : ubyte
{
    control = 0,
    high = 1,
    normal = 2,
    low = 3,
}

/// Number of priority RX tiers in TieredRxRings.
enum size_t NUM_RX_TIERS = 4;

/// Fixed-capacity tiered RX ring set with priority and weighted fairness drain.
struct TieredRxRings(size_t Capacity = DEFAULT_RING_CAPACITY)
{
@safe @nogc nothrow pure:
    enum ubyte DEFAULT_HIGH_WEIGHT = 8;
    enum ubyte DEFAULT_NORMAL_WEIGHT = 2;

    private PacketRing!Capacity[NUM_RX_TIERS] rings;
    private ubyte highRun;
    private ubyte normalRun;
    private ubyte highWeight = DEFAULT_HIGH_WEIGHT;
    private ubyte normalWeight = DEFAULT_NORMAL_WEIGHT;

    /// Sets consecutive high and normal drain limits before yielding one round.
    void setWeights(ubyte highW, ubyte normalW)
    {
        highWeight = highW == 0 ? 1 : highW;
        normalWeight = normalW == 0 ? 1 : normalW;
        highRun = 0;
        normalRun = 0;
    }

    /// Returns the slot capacity per tier ring.
    size_t tierCapacity() const
    {
        return Capacity;
    }

    /// Returns queued packet count in one tier.
    size_t count(RxTier tier) const
    {
        return rings[tier].count();
    }

    /// Returns total queued packets across all tiers.
    size_t totalCount() const
    {
        size_t total = 0;
        foreach (i; 0 .. NUM_RX_TIERS)
            total += rings[i].count();
        return total;
    }

    /// Returns free slots in one tier.
    size_t available(RxTier tier) const
    {
        return rings[tier].available();
    }

    /// Returns true when all tier rings are empty.
    bool empty() const
    {
        foreach (i; 0 .. NUM_RX_TIERS)
            if (!rings[i].empty())
                return false;
        return true;
    }

    /// Returns true when the given tier ring is full.
    bool tierFull(RxTier tier) const
    {
        return rings[tier].full();
    }

    /// Returns true when every tier ring is full.
    bool allFull() const
    {
        foreach (i; 0 .. NUM_RX_TIERS)
            if (!rings[i].full())
                return false;
        return true;
    }

    /// Resets all tier rings and scheduler counters.
    void reset()
    {
        foreach (i; 0 .. NUM_RX_TIERS)
            rings[i].reset();
        highRun = 0;
        normalRun = 0;
    }

    /// Pushes a packet copy into the selected tier ring.
    bool push(RxTier tier, const(ubyte)[] pkt, ulong tsNs = 0, ushort headroom = 0, ushort flags = 0)
    {
        return rings[tier].push(pkt, tsNs, headroom, flags);
    }

    private bool selectPopTier(out RxTier chosen) const
    {
        if (!rings[RxTier.control].empty())
        {
            chosen = RxTier.control;
            return true;
        }

        immutable bool hasNormal = !rings[RxTier.normal].empty();
        immutable bool hasLow = !rings[RxTier.low].empty();
        immutable bool hasLower = hasNormal || hasLow;

        if (!rings[RxTier.high].empty() && (!hasLower || highRun < highWeight))
        {
            chosen = RxTier.high;
            return true;
        }
        if (hasNormal && (!hasLow || normalRun < normalWeight))
        {
            chosen = RxTier.normal;
            return true;
        }
        if (hasLow)
        {
            chosen = RxTier.low;
            return true;
        }
        if (!rings[RxTier.high].empty())
        {
            chosen = RxTier.high;
            return true;
        }
        if (hasNormal)
        {
            chosen = RxTier.normal;
            return true;
        }
        return false;
    }

    /// Pops the next scheduled packet into dst and reports its tier.
    bool popCopy(ubyte[] dst, out size_t outLen, out ulong tsNs, out RxTier outTier)
    {
        ushort ignored;
        return popCopyChecked(dst, outLen, tsNs, outTier, ignored);
    }

    /// Pops the next scheduled packet into dst, reports its tier, and
    /// reports the driver offload flags recorded at RX time.
    bool popCopyChecked(ubyte[] dst, out size_t outLen, out ulong tsNs,
            out RxTier outTier, out ushort slotFlags)
    {
        RxTier tier;
        if (!selectPopTier(tier))
            return false;
        if (!rings[tier].popCopyChecked(dst, outLen, tsNs, slotFlags))
            return false;

        final switch (tier)
        {
        case RxTier.control:
            break;
        case RxTier.high:
            if (!rings[RxTier.normal].empty() || !rings[RxTier.low].empty())
                highRun++;
            else
                highRun = 0;
            break;
        case RxTier.normal:
            if (rings[RxTier.low].empty())
            {
                highRun = 0;
                normalRun = 0;
            }
            else
                normalRun++;
            break;
        case RxTier.low:
            highRun = 0;
            normalRun = 0;
            break;
        }
        outTier = tier;
        return true;
    }

    /// Pops the next scheduled packet into dst.
    bool popCopy(ubyte[] dst, out size_t outLen, out ulong tsNs)
    {
        RxTier ignored;
        return popCopy(dst, outLen, tsNs, ignored);
    }
}

unittest
{
    PacketRing!4 ring;
    assert(ring.capacity() == 4);
    assert(ring.empty());
    assert(!ring.full());
    assert(ring.available() == 4);

    static immutable ubyte[4] p1 = [0x01, 0x02, 0x03, 0x04];
    static immutable ubyte[3] p2 = [0xAA, 0xBB, 0xCC];
    static immutable ubyte[2] p3 = [0x10, 0x20];
    static immutable ubyte[1] p4 = [0xFF];
    static immutable ubyte[1] p5 = [0xEE];

    assert(ring.push(p1[], 100, 14));
    assert(ring.push(p2[], 200, 0));
    assert(ring.push(p3[], 300, 0));
    assert(ring.push(p4[], 400, 0));
    assert(ring.full());
    assert(ring.count() == 4);
    assert(!ring.push(p5[], 500, 0));

    ubyte[16] outBuf;
    size_t outLen;
    ulong ts;

    // Destination too small must fail without consuming the packet.
    assert(!ring.popCopy(outBuf[0 .. 2], outLen, ts));
    assert(ring.count() == 4);

    assert(ring.popCopy(outBuf[], outLen, ts));
    assert(outLen == 4 && ts == 100);
    assert(outBuf[0 .. 4] == p1[]);

    // Zero-copy acquireWrite / commitWrite and acquireRead / releaseRead.
    size_t wIdx;
    assert(ring.acquireWrite(wIdx));
    assert(ring.slotAt(wIdx).setPayload(p5[], 555, 4));
    ring.commitWrite();
    assert(ring.count() == 4);

    size_t rIdx;
    assert(ring.acquireRead(rIdx));
    assert(ring.constSlotAt(rIdx).constSlice() == p2[]);
    assert(ring.constSlotAt(rIdx).timestampNs == 200);
    ring.releaseRead();
    assert(ring.count() == 3);

    ring.reset();
    assert(ring.empty());
}

@("TieredRxRings schedules control first, prioritizes high, and prevents starvation")
unittest
{
    TieredRxRings!8 tiered;
    ubyte[64] outBuf;
    size_t len;
    ulong ts;
    RxTier tier;

    // Low arrives first, then high, then control. Drain order must be control, high, low.
    ubyte[4] pLow = [3, 0, 0, 1];
    ubyte[4] pHigh = [1, 0, 0, 2];
    ubyte[4] pCtrl = [0, 0, 0, 3];
    assert(tiered.push(RxTier.low, pLow[], 10));
    assert(tiered.push(RxTier.high, pHigh[], 20));
    assert(tiered.push(RxTier.control, pCtrl[], 30));
    assert(tiered.totalCount() == 3);

    assert(tiered.popCopy(outBuf[], len, ts, tier));
    assert(tier == RxTier.control && outBuf[0 .. len] == pCtrl[]);
    assert(tiered.popCopy(outBuf[], len, ts, tier));
    assert(tier == RxTier.high && outBuf[0 .. len] == pHigh[]);
    assert(tiered.popCopy(outBuf[], len, ts, tier));
    assert(tier == RxTier.low && outBuf[0 .. len] == pLow[]);
    assert(tiered.empty());

    // Fill low completely; high and control must still push freely.
    foreach (i; 0 .. 8)
    {
        ubyte[2] fill = [0xAA, cast(ubyte) i];
        assert(tiered.push(RxTier.low, fill[], i));
    }
    assert(tiered.tierFull(RxTier.low));
    assert(!tiered.allFull());
    assert(!tiered.push(RxTier.low, pLow[], 99));
    assert(tiered.push(RxTier.high, pHigh[], 100));
    assert(tiered.popCopy(outBuf[], len, ts, tier));
    assert(tier == RxTier.high && outBuf[0 .. len] == pHigh[]);
    tiered.reset();
    assert(tiered.empty());

    // Weighted round avoids starvation under sustained high load (weights 2 high, 1 normal, 1 low).
    tiered.setWeights(2, 1);
    foreach (i; 0 .. 5)
    {
        ubyte[2] h = [1, cast(ubyte) i];
        ubyte[2] n = [2, cast(ubyte) i];
        ubyte[2] l = [3, cast(ubyte) i];
        assert(tiered.push(RxTier.high, h[], i));
        assert(tiered.push(RxTier.normal, n[], i));
        assert(tiered.push(RxTier.low, l[], i));
    }
    RxTier[4] expected = [RxTier.high, RxTier.high, RxTier.normal, RxTier.low];
    foreach (k, expTier; expected)
    {
        assert(tiered.popCopy(outBuf[], len, ts, tier));
        assert(tier == expTier);
    }
}

@("ring slot flags carry driver offload metadata through push and pop")
unittest
{
    PacketRing!4 ring;
    static immutable ubyte[2] plain = [0x0A, 0x0B];
    static immutable ubyte[2] valid = [0x0C, 0x0D];

    assert(ring.push(plain[], 10));
    assert(ring.push(valid[], 20, 0, 1));

    ubyte[8] dst;
    size_t n;
    ulong ts;
    ushort flags;
    assert(ring.popCopyChecked(dst[], n, ts, flags));
    assert(n == 2 && ts == 10 && flags == 0);
    assert(ring.popCopyChecked(dst[], n, ts, flags));
    assert(n == 2 && ts == 20 && flags == 1);

    TieredRxRings!8 tiered;
    assert(tiered.push(RxTier.normal, valid[], 30, 0, 1));
    RxTier popTier;
    assert(tiered.popCopyChecked(dst[], n, ts, popTier, flags));
    assert(popTier == RxTier.normal && flags == 1);
    assert(tiered.push(RxTier.normal, plain[], 40));
    assert(tiered.popCopyChecked(dst[], n, ts, popTier, flags));
    assert(flags == 0);
}

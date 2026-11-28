/// Fixed-capacity ring buffer for zero-allocation packet staging.
module netkraft.plat.unikraft.ring;

@safe @nogc nothrow pure:

/// Default number of slots in a staging ring.
enum size_t DEFAULT_RING_CAPACITY = 64;

/// Maximum byte capacity of a single staged packet slot.
enum size_t MAX_PACKET_LEN = 2048;

/// Single preallocated packet staging slot with optional headroom.
struct PacketSlot
{
@safe @nogc nothrow pure:
    ubyte[MAX_PACKET_LEN] storage;
    ushort len;
    ushort headroom;
    ulong timestampNs;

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
    bool setPayload(const(ubyte)[] src, ulong tsNs = 0, ushort head = 0)
    {
        size_t total = cast(size_t) head + src.length;
        if (total > MAX_PACKET_LEN || src.length > ushort.max)
            return false;
        headroom = head;
        len = cast(ushort) src.length;
        timestampNs = tsNs;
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
    }
}

/// Power-of-two ring buffer for staging packets between driver and stack.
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
    bool push(const(ubyte)[] pkt, ulong tsNs = 0, ushort headroom = 0)
    {
        if (full())
            return false;
        size_t idx = tail & MASK;
        if (!slots[idx].setPayload(pkt, tsNs, headroom))
            return false;
        tail++;
        return true;
    }

    /// Pops the oldest packet into dst. Returns false if empty or dst is too small.
    bool popCopy(ubyte[] dst, out size_t outLen, out ulong tsNs)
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

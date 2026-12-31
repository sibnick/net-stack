/// Fixed-capacity 4-tuple open-addressed hash map and slot freelist.
///
/// Both netkraft.posix.socket and netkraft.net.classify share this module.
/// Deletion uses backward-shift compaction so churn leaves zero tombstones.
module netkraft.net.flow_table;

import netkraft.net.wire.addr : IpAddr, IpFamily;
import netkraft.net.wire.endian : readU32BE;

@safe @nogc nothrow pure:

/// Returns the smallest power of two >= max(n, 4).
size_t nextPow2AtLeast(size_t n)
{
    size_t cap = 4;
    while (cap < n)
        cap <<= 1;
    return cap;
}

/// Canonical 5-tuple key for socket lookup and flow classification.
/// Supports both IPv4 (default, zero overhead) and IPv6 (`Ticket d21d4dbca4`).
struct FlowTuple
{
@safe @nogc nothrow pure:
    uint localIp;
    uint peerIp;
    ushort localPort;
    ushort peerPort;
    ubyte proto;
    bool isIpv6;
    ubyte[16] localIp6;
    ubyte[16] peerIp6;

    /// Builds a FlowTuple from big-endian IPv4 byte arrays and host-order ports.
    static FlowTuple fromBytes(const ref ubyte[4] localIp, ushort localPort,
            const ref ubyte[4] peerIp, ushort peerPort, ubyte proto = 0)
    {
        return FlowTuple(readU32BE(localIp), readU32BE(peerIp), localPort, peerPort, proto);
    }

    /// Builds a FlowTuple from big-endian IPv6 byte arrays and host-order ports.
    static FlowTuple fromV6Bytes(const ref ubyte[16] localIp, ushort localPort,
            const ref ubyte[16] peerIp, ushort peerPort, ubyte proto = 0)
    {
        FlowTuple t;
        t.localPort = localPort;
        t.peerPort = peerPort;
        t.proto = proto;
        t.isIpv6 = true;
        t.localIp6[] = localIp[];
        t.peerIp6[] = peerIp[];
        return t;
    }

    /// Builds a dual-stack FlowTuple from IpAddr values.
    static FlowTuple fromIpAddr(const ref IpAddr localAddr, ushort localPort,
            const ref IpAddr peerAddr, ushort peerPort, ubyte proto = 0)
    {
        if (localAddr.family == IpFamily.ipv6 || peerAddr.family == IpFamily.ipv6)
        {
            immutable IpAddr l6 = localAddr.toIpv4Mapped();
            immutable IpAddr p6 = peerAddr.toIpv4Mapped();
            return fromV6Bytes(l6.bytes, localPort, p6.bytes, peerPort, proto);
        }
        return FlowTuple(localAddr.asV4U32(), peerAddr.asV4U32(), localPort, peerPort, proto);
    }

    /// Compares all five tuple fields for exact equality.
    bool opEquals(const FlowTuple rhs) const
    {
        if (isIpv6 != rhs.isIpv6 || localPort != rhs.localPort
                || peerPort != rhs.peerPort || proto != rhs.proto)
            return false;
        if (isIpv6)
            return localIp6[] == rhs.localIp6[] && peerIp6[] == rhs.peerIp6[];
        return localIp == rhs.localIp && peerIp == rhs.peerIp;
    }
}

private ulong readU64BEInline(const(ubyte)[] b)
{
    ulong v = 0;
    foreach (i; 0 .. 8)
        v = (v << 8) | b[i];
    return v;
}

private ulong splitMix64(ulong x)
{
    x ^= x >> 30;
    x *= 0xBF58_476D_1CE4_E5B9UL;
    x ^= x >> 27;
    x *= 0x94D0_49BB_1331_11EBUL;
    x ^= x >> 31;
    return x;
}

/// Mixes a FlowTuple and seed into a 64-bit hash value.
ulong mixFlowHash(const FlowTuple k, ulong seed = 0x9E37_79B9_7F4A_7C15UL)
{
    immutable ulong b = cast(ulong) k.localPort
        | (cast(ulong) k.peerPort << 16)
        | (cast(ulong) k.proto << 32);
    if (!k.isIpv6)
    {
        immutable ulong a = cast(ulong) k.localIp | (cast(ulong) k.peerIp << 32);
        immutable ulong h1 = splitMix64(a ^ seed);
        return splitMix64(h1 ^ b ^ (seed * 0x9E37_79B9_7F4A_7C15UL));
    }
    ulong h = splitMix64(readU64BEInline(k.localIp6[0 .. 8]) ^ seed ^ 0x6A09_E667_F3BC_C908UL);
    h = splitMix64(h ^ readU64BEInline(k.localIp6[8 .. 16]));
    h = splitMix64(h ^ readU64BEInline(k.peerIp6[0 .. 8]));
    h = splitMix64(h ^ readU64BEInline(k.peerIp6[8 .. 16]));
    return splitMix64(h ^ b ^ (seed * 0x9E37_79B9_7F4A_7C15UL));
}

/// Fixed-capacity open-addressed hash map keyed by FlowTuple.
/// Uses linear probing with backward-shift deletion and zero tombstones.
struct FlowHashMap(Val, size_t TableCapacity)
{
    static assert(TableCapacity >= 4 && (TableCapacity & (TableCapacity - 1)) == 0,
            "FlowHashMap TableCapacity must be a power of two >= 4.");

@safe @nogc nothrow pure:
    private enum size_t MASK = TableCapacity - 1;

    private struct Bucket
    {
        bool occupied;
        FlowTuple key;
        Val val;
    }

    private Bucket[TableCapacity] buckets;
    private size_t count_;
    /// Default deterministic seed for pure/CTFE tests. Call setSeed() at boot with CSPRNG entropy.
    private ulong seed_ = 0x9E37_79B9_7F4A_7C15UL;

    /// Returns total bucket count.
    size_t capacity() const
    {
        return TableCapacity;
    }

    /// Returns number of stored entries.
    size_t length() const
    {
        return count_;
    }

    /// Returns true when no entries are stored.
    bool empty() const
    {
        return count_ == 0;
    }

    /// Clears all entries without changing the hash seed.
    void clear()
    {
        foreach (ref b; buckets)
            b = Bucket.init;
        count_ = 0;
    }

    /// Sets the hash seed while the map is empty.
    bool setSeed(ulong seed)
    {
        if (count_ != 0)
            return false;
        seed_ = seed;
        return true;
    }

    /// Looks up key and writes val on hit.
    bool lookup(const FlowTuple key, out Val val) const
    {
        size_t probes;
        return lookupWithProbes(key, val, probes);
    }

    /// Looks up key, writes val on hit, and reports probe steps taken.
    bool lookupWithProbes(const FlowTuple key, out Val val, out size_t probes) const
    {
        val = Val.init;
        probes = 0;
        if (count_ == 0)
            return false;
        size_t idx = cast(size_t) mixFlowHash(key, seed_) & MASK;
        foreach (_; 0 .. TableCapacity)
        {
            probes += 1;
            const Bucket* b = &buckets[idx];
            if (!b.occupied)
                return false;
            if (b.key == key)
            {
                val = b.val;
                return true;
            }
            idx = (idx + 1) & MASK;
        }
        return false;
    }

    /// Inserts or updates key with val. Returns false when the table is full.
    bool insert(const FlowTuple key, Val val)
    {
        size_t idx = cast(size_t) mixFlowHash(key, seed_) & MASK;
        foreach (_; 0 .. TableCapacity)
        {
            Bucket* b = &buckets[idx];
            if (!b.occupied)
            {
                if (count_ >= TableCapacity)
                    return false;
                b.occupied = true;
                b.key = key;
                b.val = val;
                count_ += 1;
                return true;
            }
            if (b.key == key)
            {
                b.val = val;
                return true;
            }
            idx = (idx + 1) & MASK;
        }
        return false;
    }

    /// Removes key using backward-shift compaction. Returns false on miss.
    bool remove(const FlowTuple key)
    {
        if (count_ == 0)
            return false;
        size_t hole = cast(size_t) mixFlowHash(key, seed_) & MASK;
        bool found = false;
        foreach (_; 0 .. TableCapacity)
        {
            if (!buckets[hole].occupied)
                return false;
            if (buckets[hole].key == key)
            {
                found = true;
                break;
            }
            hole = (hole + 1) & MASK;
        }
        if (!found)
            return false;

        buckets[hole] = Bucket.init;
        count_ -= 1;
        size_t curr = (hole + 1) & MASK;
        foreach (_; 0 .. TableCapacity)
        {
            if (!buckets[curr].occupied)
                break;
            immutable size_t home = cast(size_t) mixFlowHash(buckets[curr].key, seed_) & MASK;
            if (((hole - home) & MASK) < ((curr - home) & MASK))
            {
                buckets[hole] = buckets[curr];
                buckets[curr] = Bucket.init;
                hole = curr;
            }
            curr = (curr + 1) & MASK;
        }
        return true;
    }
}

/// Zero-initialized O(1) slot index allocator with LIFO freelist reuse.
struct SlotFreeList(size_t Capacity)
{
@safe @nogc nothrow pure:
    private int[Capacity] freeStack;
    private bool[Capacity] inUse;
    private size_t freeTop;
    private size_t highWater;

    /// Allocates one slot index in [0, Capacity), or returns -1 when full.
    int alloc()
    {
        if (freeTop > 0)
        {
            immutable int idx = freeStack[--freeTop];
            inUse[idx] = true;
            return idx;
        }
        if (highWater < Capacity)
        {
            immutable int idx = cast(int) highWater++;
            inUse[idx] = true;
            return idx;
        }
        return -1;
    }

    /// Returns a slot index to the free stack (ignores double-release).
    void release(int idx)
    {
        if (idx < 0 || idx >= cast(int) Capacity)
            return;
        if (!inUse[idx])
            return;
        inUse[idx] = false;
        if (freeTop < Capacity)
            freeStack[freeTop++] = idx;
    }

    /// Returns the number of currently allocated slots.
    size_t activeCount() const pure
    {
        return highWater >= freeTop ? highWater - freeTop : 0;
    }
}

unittest
{
    static assert(nextPow2AtLeast(0) == 4);
    static assert(nextPow2AtLeast(4) == 4);
    static assert(nextPow2AtLeast(5) == 8);
    static assert(nextPow2AtLeast(1024) == 1024);
    static assert(nextPow2AtLeast(1025) == 2048);

    FlowHashMap!(int, 16) m;
    assert(m.empty() && m.length() == 0 && m.capacity() == 16);

    static immutable ubyte[4] lip = [10, 0, 2, 15];
    static immutable ubyte[4] pip = [10, 0, 2, 2];
    auto k1 = FlowTuple.fromBytes(lip, 80, pip, 40000, 6);
    auto k2 = FlowTuple.fromBytes(lip, 80, pip, 40001, 6);
    assert(m.insert(k1, 10));
    assert(m.insert(k2, 20));
    assert(m.length() == 2);

    int v;
    assert(m.lookup(k1, v) && v == 10);
    assert(m.lookup(k2, v) && v == 20);
    assert(m.insert(k1, 99));
    assert(m.lookup(k1, v) && v == 99);
    assert(m.length() == 2);

    // Churn 1200 insert/remove cycles on a 16-bucket table to verify zero tombstone decay.
    foreach (round; 0 .. 1200)
    {
        FlowTuple ka = FlowTuple(0x0A00_020Fu, 0x0A00_0202u, 80, cast(ushort)(1000 + round), 6);
        FlowTuple kb = FlowTuple(0x0A00_020Fu, 0x0A00_0202u, 80, cast(ushort)(3000 + round), 6);
        assert(m.insert(ka, round));
        assert(m.insert(kb, round + 1));
        int outV;
        assert(m.lookup(ka, outV) && outV == round);
        assert(m.remove(ka));
        assert(!m.lookup(ka, outV));
        assert(m.lookup(kb, outV) && outV == round + 1);
        assert(m.remove(kb));
    }
    assert(m.length() == 2);
    assert(m.lookup(k1, v) && v == 99);
    assert(m.lookup(k2, v) && v == 20);

    // Fill to capacity and verify full rejection, wraparound delete, and clear.
    FlowHashMap!(int, 8) small;
    assert(small.setSeed(0x1234_5678_9ABC_DEF0UL));
    foreach (i; 0 .. 8)
    {
        auto ki = FlowTuple(1, 2, 80, cast(ushort)(100 + i), 6);
        assert(small.insert(ki, i));
    }
    auto overflow = FlowTuple(1, 2, 80, 999, 6);
    assert(!small.insert(overflow, 99));
    assert(!small.setSeed(1)); // refused when non-empty
    foreach (i; 0 .. 8)
    {
        auto ki = FlowTuple(1, 2, 80, cast(ushort)(100 + i), 6);
        size_t probes;
        assert(small.lookupWithProbes(ki, v, probes) && v == i && probes >= 1);
        assert(small.remove(ki));
    }
    assert(small.empty());
    assert(!small.remove(overflow));
    small.clear();
    assert(small.setSeed(42));

    // SlotFreeList ascending init allocation and LIFO reuse.
    SlotFreeList!4 fl;
    assert(fl.alloc() == 0);
    assert(fl.alloc() == 1);
    assert(fl.alloc() == 2);
    assert(fl.alloc() == 3);
    assert(fl.alloc() == -1);
    fl.release(1);
    fl.release(3);
    assert(fl.alloc() == 3);
    assert(fl.alloc() == 1);
    assert(fl.alloc() == -1);
}

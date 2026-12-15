/// Ticket 580396e83e: the eight-byte-block checksumAdd body must fold
/// to the same one's-complement value as the legacy per-word scalar
/// definition, for every length and every start alignment.
module netkraft.checksum_simd;

import netkraft.net.wire.checksum;

@safe @nogc nothrow pure:

/// Legacy definition: one big-endian 16-bit word per iteration.
/// This is the oracle. It mirrors the pre-ticket checksumAdd exactly.
private uint checksumAddScalarRef(uint sum, const(ubyte)[] data)
{
    size_t i = 0;
    while (i + 1 < data.length)
    {
        sum += (cast(uint) data[i] << 8) | cast(uint) data[i + 1];
        i += 2;
    }
    if (i < data.length)
    {
        sum += cast(uint) data[i] << 8;
    }
    while (sum >> 16)
    {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return sum;
}

/// Deterministic byte value. Length and index decide every byte, so
/// failures reproduce exactly.
private ubyte filler(size_t i)
{
    immutable uint x = cast(uint)(i * 2654435761U + 12345U);
    return cast(ubyte)(x ^ (x >> 13) ^ (x >> 29));
}

/// CTFE fixture builders over a seed xor.
private ubyte[512] fixture512()
{
    ubyte[512] a;
    foreach (size_t j; 0 .. 512)
        a[j] = filler(j);
    return a;
}

private ubyte[9010] fixture9010()
{
    ubyte[9010] a;
    foreach (size_t j; 0 .. 9010)
        a[j] = filler(j ^ 0x5A5A);
    return a;
}

private ubyte[1464] fixture1464()
{
    ubyte[1464] a;
    foreach (size_t j; 0 .. 1464)
        a[j] = filler(j ^ 0x1357);
    return a;
}

@("checksumAdd folds identically to the scalar reference for every length and alignment")
unittest
{
    // 512 bytes cover every residue mod 8, block boundaries, and
    // multi-iteration runs at each alignment.
    static immutable ubyte[512] fixture = fixture512();

    foreach (off; 0 .. 8)
    {
        foreach (len; 0 .. 301)
        {
            const(ubyte)[] d = cast(const(ubyte)[]) fixture[off .. off + len];
            assert(checksumAdd(0, d) == checksumAddScalarRef(0, d));
            // Seeded entry (pseudo-header sums enter pre-folded or raw).
            assert(checksumAdd(0x8233, d) == checksumAddScalarRef(0x8233, d));
            assert(checksumFold(checksumAdd(0xFFFF,
                    d)) == checksumFold(checksumAddScalarRef(0xFFFF, d)));
        }
    }
}

@("internetChecksum keeps RFC 1071 vectors on the block body")
unittest
{
    // RFC 1071 Section 3 vector.
    static immutable ubyte[8] rfc1071Vec = [
        0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7
    ];
    assert(internetChecksum(rfc1071Vec[]) == 0x220D);

    // All-ones buffer: complement of the sum is zero.
    static immutable ubyte[64] allOnes = allOnesFixture();
    assert(internetChecksum(allOnes[]) == 0);

    // Odd length crossing the 8-byte boundary (9 bytes: one full block
    // plus a one-byte tail).
    static immutable ubyte[9] oddVec = [
        0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7, 0xAA
    ];
    assert(internetChecksum(oddVec[]) == checksumFold(checksumAddScalarRef(0, oddVec[])));
}

private ubyte[64] allOnesFixture()
{
    ubyte[64] a;
    foreach (ref b; a)
        b = 0xFF;
    return a;
}

@("transport checksums match at MTU, jumbo, and odd payload sizes")
unittest
{
    static immutable ubyte[4] srcIp = [192, 168, 0, 1];
    static immutable ubyte[4] dstIp = [192, 168, 0, 199];

    static immutable ubyte[9010] payload = fixture9010();

    // Sizes chosen to end 0/1/2 bytes past an 8-byte boundary and at
    // typical MTU, MSS, and jumbo payload lengths.
    static immutable size_t[8] sizes = [
        20, 1460, 1461, 1462, 1448, 4096, 9000, 9001
    ];
    foreach (n; sizes)
    {
        const(ubyte)[] seg = cast(const(ubyte)[]) payload[0 .. n];
        immutable ushort c = transportChecksum(srcIp, dstIp, 6, seg);
        // Oracle: pseudo-header raw scalar sum plus segment bytes.
        uint want = pseudoHeaderSum(srcIp, dstIp, 6, cast(ushort) n);
        want = checksumAddScalarRef(want, seg);
        assert(c == cast(ushort)(~want & 0xFFFFU));
    }
}

@("verifyChecksum and partialChecksumSeed keep their contract on the new body")
unittest
{
    static immutable ubyte[4] srcIp = [192, 168, 0, 1];
    static immutable ubyte[4] dstIp = [192, 168, 0, 199];

    // A segment stamped with udpChecksum must verify to zero through
    // the block body, at a size that enters the 8-byte loop.
    static immutable ubyte[1464] segBuf = fixture1464();
    ubyte[1464] seg = segBuf;
    seg[6] = 0;
    seg[7] = 0; // RFC 768 checksum field placeholder for the stamp step
    immutable ushort csum = udpChecksum(srcIp, dstIp, seg[]);
    seg[6] = cast(ubyte)(csum >> 8);
    seg[7] = cast(ubyte)(csum & 0xFF);
    assert(transportChecksum(srcIp, dstIp, 17, seg[]) == 0);

    // Seed value decided under ticket f68a61f8b4 stays exact.
    assert(partialChecksumSeed(srcIp, dstIp, 6, 20) == 0x8233);
    assert(partialChecksumSeed(srcIp, dstIp, 17, 11) == 0x8235);
}

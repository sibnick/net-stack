/// RFC 1071 Internet checksum and IPv4 transport pseudo-header checksums.
module netkraft.net.wire.checksum;

import core.stdc.string : memcpy;
import netkraft.util.checked : toExact;

@safe @nogc nothrow pure:

/// Accumulates big-endian 16-bit words from a byte slice into a 32-bit sum.
/// Pads a trailing odd byte with a zero byte on the right.
/// The body processes sixteen bytes per iteration over an eight-byte
/// fallback (ticket 580396e83e). Each load extracts the big-endian
/// words with shifts and byte masks, two words in parallel per 32-bit
/// half, and adds them into two 64-bit accumulators. The accumulators
/// cannot overflow for buffers below 2^32 bytes: the per-iteration
/// bound is 8 * 0xFFFF. The final fold stays exact because a 64-bit
/// value folds mod 65535 by base-2^16 digit sums (2^16 = 1 mod 65535).
/// The folded result matches the per-word scalar definition bit for bit.
uint checksumAdd(uint sum, const(ubyte)[] data) @trusted
{
    ulong acc = 0;
    ulong acc2 = 0;
    size_t i = 0;
    while (i + 16 <= data.length)
    {
        ulong w;
        ulong x;
        memcpy(&w, data.ptr + i, 8);
        memcpy(&x, data.ptr + i + 8, 8);
        version (LittleEndian)
        {
            immutable uint lo = cast(uint) w;
            immutable uint hi = cast(uint)(w >> 32);
            immutable uint lo2 = cast(uint) x;
            immutable uint hi2 = cast(uint)(x >> 32);
            acc += cast(ulong)(((lo << 8) & 0xFF00U) + ((lo >> 8) & 0xFFFFU) + (lo >> 24));
            acc2 += cast(ulong)(((hi << 8) & 0xFF00U) + ((hi >> 8) & 0xFFFFU) + (hi >> 24));
            acc += cast(ulong)(((lo2 << 8) & 0xFF00U) + ((lo2 >> 8) & 0xFFFFU) + (lo2 >> 24));
            acc2 += cast(ulong)(((hi2 << 8) & 0xFF00U) + ((hi2 >> 8) & 0xFFFFU) + (hi2 >> 24));
        }
        else version (BigEndian)
        {
            acc += cast(ulong)((w >> 48) + ((w >> 32) & 0xFFFFUL) + (
                    (w >> 16) & 0xFFFFUL) + (w & 0xFFFFUL));
            acc2 += cast(ulong)((x >> 48) + ((x >> 32) & 0xFFFFUL) + (
                    (x >> 16) & 0xFFFFUL) + (x & 0xFFFFUL));
        }
        else
        {
            static assert(false, "checksumAdd supports little-endian and big-endian targets");
        }
        i += 16;
    }
    while (i + 8 <= data.length)
    {
        ulong w;
        memcpy(&w, data.ptr + i, 8);
        version (LittleEndian)
        {
            // LE load reverses each 4-byte group. For one group d,
            // the two big-endian words sum to ((d << 8) & 0xFF00)
            // (high bytes) + ((d >> 8) & 0xFFFF) (low0, high1)
            // + (d >> 24) (low1). The same terms cover both groups.
            immutable uint lo = cast(uint) w;
            immutable uint hi = cast(uint)(w >> 32);
            acc += cast(ulong)(((lo << 8) & 0xFF00U) + ((lo >> 8) & 0xFFFFU) + (
                    lo >> 24) + ((hi << 8) & 0xFF00U) + ((hi >> 8) & 0xFFFFU) + (hi >> 24));
        }
        else version (BigEndian)
        {
            // BE load keeps word order: four 16-bit lanes hold words.
            acc += cast(ulong)((w >> 48) + ((w >> 32) & 0xFFFFUL) + (
                    (w >> 16) & 0xFFFFUL) + (w & 0xFFFFUL));
        }
        else
        {
            static assert(false, "checksumAdd supports little-endian and big-endian targets");
        }
        i += 8;
    }
    while (i + 1 < data.length)
    {
        acc += (cast(ulong) data[i] << 8) | cast(ulong) data[i + 1];
        i += 2;
    }
    if (i < data.length)
    {
        acc += cast(ulong) data[i] << 8;
    }
    acc += acc2;
    acc += sum;
    // Fold base-2^16 digits. Each step shrinks any 64-bit value, so
    // at most five steps run.
    while (acc >> 16)
    {
        acc = (acc & 0xFFFFUL) + (acc >> 16);
    }
    return cast(uint) acc;
}

/// Folds 32-bit carries into the low 16 bits. Returns the folded sum
/// without the one's complement.
uint foldCarries(uint sum)
{
    while (sum >> 16)
    {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return sum;
}

/// Folds 32-bit carries and returns the 16-bit one's-complement checksum.
ushort checksumFold(uint sum)
{
    return cast(ushort)(~foldCarries(sum) & 0xFFFFU);
}

/// Computes the RFC 1071 Internet checksum over a byte slice.
ushort internetChecksum(const(ubyte)[] data)
{
    return checksumFold(checksumAdd(0, data));
}

/// Returns true when the Internet checksum over a slice equals zero.
bool verifyChecksum(const(ubyte)[] data)
{
    return internetChecksum(data) == 0;
}

/// Computes the 32-bit partial sum for an IPv4 pseudo-header using 4-byte addresses.
uint pseudoHeaderSum(const ref ubyte[4] srcIp, const ref ubyte[4] dstIp,
        ubyte protocol, ushort length)
{
    uint sum = 0;
    sum += (cast(uint) srcIp[0] << 8) | cast(uint) srcIp[1];
    sum += (cast(uint) srcIp[2] << 8) | cast(uint) srcIp[3];
    sum += (cast(uint) dstIp[0] << 8) | cast(uint) dstIp[1];
    sum += (cast(uint) dstIp[2] << 8) | cast(uint) dstIp[3];
    sum += cast(uint) protocol;
    sum += cast(uint) length;
    return sum;
}

/// Computes the 32-bit partial sum for an IPv4 pseudo-header using host-order addresses.
uint pseudoHeaderSum(uint srcIpHost, uint dstIpHost, ubyte protocol, ushort length)
{
    uint sum = 0;
    sum += (srcIpHost >> 16) & 0xFFFFU;
    sum += srcIpHost & 0xFFFFU;
    sum += (dstIpHost >> 16) & 0xFFFFU;
    sum += dstIpHost & 0xFFFFU;
    sum += cast(uint) protocol;
    sum += cast(uint) length;
    return sum;
}

/// Returns the TX partial-checksum seed for an IPv4 transport frame:
/// the folded pseudo-header sum including the transport length term.
/// EC2 wire capture proved the device rule: the device starts the L4
/// checksum from the field value, adds the header and payload bytes,
/// and complements once. It never adds the length word, so the seed
/// written into the TCP/UDP checksum field must carry it. Frames
/// observed without it failed on the wire by exactly the missing
/// length. Software verify and compute paths never use this value.
/// [Ticket f68a61f8b4]
ushort partialChecksumSeed(const ref ubyte[4] srcIp, const ref ubyte[4] dstIp,
        ubyte protocol, ushort l4Length)
{
    return cast(ushort) foldCarries(pseudoHeaderSum(srcIp, dstIp, protocol, l4Length));
}

/// Computes an IPv4 transport checksum over a pseudo-header and segment bytes.
/// toExact guards the length term: a segment past 65535 bytes would
/// silently fold a truncated length into the checksum (ticket
/// 512f86486d). Every caller today passes MTU-bound segments, so the
/// check is a net, not a new limit.
ushort transportChecksum(const ref ubyte[4] srcIp, const ref ubyte[4] dstIp,
        ubyte protocol, const(ubyte)[] segment)
{
    uint sum = pseudoHeaderSum(srcIp, dstIp, protocol, toExact!ushort(segment.length));
    sum = checksumAdd(sum, segment);
    return checksumFold(sum);
}

/// Computes a TCP checksum over an IPv4 pseudo-header and TCP segment bytes.
ushort tcpChecksum(const ref ubyte[4] srcIp, const ref ubyte[4] dstIp, const(ubyte)[] segment)
{
    return transportChecksum(srcIp, dstIp, 6, segment);
}

/// Computes a UDP checksum over an IPv4 pseudo-header and UDP datagram bytes.
/// Maps a zero result to 0xFFFF as required by RFC 768.
ushort udpChecksum(const ref ubyte[4] srcIp, const ref ubyte[4] dstIp, const(ubyte)[] segment)
{
    ushort csum = transportChecksum(srcIp, dstIp, 17, segment);
    return csum == 0 ? 0xFFFF : csum;
}

/// Computes the 32-bit partial sum for an IPv6 pseudo-header (RFC 8200 §8.1).
/// Covers 16-byte source, 16-byte destination, 32-bit upper-layer length, and Next Header.
uint ipv6PseudoHeaderSum(const ref ubyte[16] srcIp, const ref ubyte[16] dstIp,
        ubyte nextHeader, uint length)
{
    uint sum = checksumAdd(0, srcIp[]);
    sum = checksumAdd(sum, dstIp[]);
    sum += (length >> 16) & 0xFFFFU;
    sum += length & 0xFFFFU;
    sum += cast(uint) nextHeader;
    return foldCarries(sum);
}

/// Returns the TX partial-checksum seed for an IPv6 transport frame (folded
/// pseudo-header sum including the upper-layer length term).
ushort ipv6PartialChecksumSeed(const ref ubyte[16] srcIp, const ref ubyte[16] dstIp,
        ubyte nextHeader, uint l4Length)
{
    return cast(ushort) ipv6PseudoHeaderSum(srcIp, dstIp, nextHeader, l4Length);
}

/// Computes an IPv6 upper-layer checksum over the IPv6 pseudo-header and payload.
ushort ipv6TransportChecksum(const ref ubyte[16] srcIp, const ref ubyte[16] dstIp,
        ubyte nextHeader, const(ubyte)[] segment)
{
    uint sum = ipv6PseudoHeaderSum(srcIp, dstIp, nextHeader, toExact!uint(segment.length));
    sum = checksumAdd(sum, segment);
    return checksumFold(sum);
}

/// Computes an ICMPv6 checksum over the IPv6 pseudo-header (Next Header 58) and message.
ushort icmpv6Checksum(const ref ubyte[16] srcIp, const ref ubyte[16] dstIp, const(ubyte)[] msg)
{
    return ipv6TransportChecksum(srcIp, dstIp, 58, msg);
}

/// Computes a TCP checksum over an IPv6 pseudo-header (Next Header 6) and TCP segment.
ushort tcpv6Checksum(const ref ubyte[16] srcIp, const ref ubyte[16] dstIp, const(ubyte)[] segment)
{
    return ipv6TransportChecksum(srcIp, dstIp, 6, segment);
}

/// Computes a UDP checksum over an IPv6 pseudo-header (Next Header 17) and UDP datagram.
/// Maps a zero result to 0xFFFF as required by RFC 8200 §8.1.
ushort udpv6Checksum(const ref ubyte[16] srcIp, const ref ubyte[16] dstIp, const(ubyte)[] segment)
{
    ushort csum = ipv6TransportChecksum(srcIp, dstIp, 17, segment);
    return csum == 0 ? 0xFFFF : csum;
}

unittest
{
    // RFC 1071 Section 3 test vector: sum = 0xddf2, complement = 0x220d.
    static immutable ubyte[8] rfc1071Vec = [
        0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7
    ];
    assert(internetChecksum(rfc1071Vec[]) == 0x220D);

    // Valid IPv4 header with checksum 0xb861.
    static immutable ubyte[20] ipv4Valid = [
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61,
        0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7
    ];
    assert(verifyChecksum(ipv4Valid[]));

    // Same IPv4 header with checksum zeroed must compute 0xb861.
    ubyte[20] ipv4Zeroed = ipv4Valid;
    ipv4Zeroed[10] = 0;
    ipv4Zeroed[11] = 0;
    assert(internetChecksum(ipv4Zeroed[]) == 0xB861);

    // Odd-length buffer test.
    static immutable ubyte[3] oddVec = [0x12, 0x34, 0x56];
    // Words: 0x1234 + 0x5600 = 0x6834, ~0x6834 = 0x97cb.
    assert(internetChecksum(oddVec[]) == 0x97CB);

    // UDP pseudo-header checksum test.
    static immutable ubyte[4] srcIp = [192, 168, 0, 1];
    static immutable ubyte[4] dstIp = [192, 168, 0, 199];
    ubyte[10] udpSeg = [
        0x04, 0x00, // src port 1024
        0x00, 0x35, // dst port 53
        0x00, 0x0A, // length 10
        0x00, 0x00, // checksum placeholder
        0xAA,
        0xBB // payload
    ];
    ushort ucsum = udpChecksum(srcIp, dstIp, udpSeg[]);
    assert(ucsum != 0);
    udpSeg[6] = cast(ubyte)(ucsum >> 8);
    udpSeg[7] = cast(ubyte)(ucsum & 0xFF);
    assert(transportChecksum(srcIp, dstIp, 17, udpSeg[]) == 0);

    // Host-order pseudoHeaderSum matches byte-array pseudoHeaderSum.
    assert(pseudoHeaderSum(srcIp, dstIp, 6, 20) == pseudoHeaderSum(0xC0A80001U, 0xC0A800C7U, 6, 20));

    // TCP pseudo-header checksum test (20-byte SYN header).
    ubyte[20] tcpSeg = [
        0x30, 0x39, // src port 12345
        0x00, 0x50, // dst port 80
        0x00, 0x00, 0x00, 0x01, // seq = 1
        0x00, 0x00, 0x00, 0x00, // ack = 0
        0x50, 0x02, // data offset 5, SYN
        0x40, 0x00, // window 16384
        0x00, 0x00, // checksum placeholder
        0x00,
        0x00 // urgent pointer
    ];
    ushort tcsum = tcpChecksum(srcIp, dstIp, tcpSeg[]);
    tcpSeg[16] = cast(ubyte)(tcsum >> 8);
    tcpSeg[17] = cast(ubyte)(tcsum & 0xFF);
    assert(tcpChecksum(srcIp, dstIp, tcpSeg[]) == 0);
}

@("partial checksum seed carries the length and completes to the transport checksum")
unittest
{
    static immutable ubyte[4] srcIp = [192, 168, 0, 1];
    static immutable ubyte[4] dstIp = [192, 168, 0, 199];

    // Folded address words plus protocol 6 fold to 0x821F. The seed
    // adds the length term: 0x821F + 20 = 0x8233. [Ticket f68a61f8b4]
    assert(partialChecksumSeed(srcIp, dstIp, 6, 20) == 0x8233);
    // Protocol 17 replaces the protocol term only: 0x822A + 11 = 0x8235.
    assert(partialChecksumSeed(srcIp, dstIp, 17, 11) == 0x8235);

    ubyte[20] tcpSeg = [
        0x30, 0x39, // src port 12345
        0x00, 0x50, // dst port 80
        0x00, 0x00, 0x00, 0x01, // seq = 1
        0x00, 0x00, 0x00, 0x00, // ack = 0
        0x50, 0x02, // data offset 5, SYN
        0x40, 0x00, // window 16384
        0x00, 0x00, // checksum placeholder
        0x00,
        0x00 // urgent pointer
    ];
    // The device adds the segment bytes on top of the seed, then
    // complements once. It does not add the length: the seed carries
    // it. That must equal the software transport checksum.
    // [Ticket f68a61f8b4]
    ushort seed = partialChecksumSeed(srcIp, dstIp, 6, cast(ushort) tcpSeg.length);
    assert(checksumFold(checksumAdd(seed, tcpSeg[])) == tcpChecksum(srcIp, dstIp, tcpSeg[]));
}


@("IPv6 pseudo-header, ICMPv6, TCPv6, UDPv6, and partial seed checksums")
unittest
{
    static immutable ubyte[16] src6 = [
        0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
    ];
    static immutable ubyte[16] dst6 = [
        0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
    ];

    // ICMPv6 Echo Request round-trip verification.
    ubyte[12] icmp6 = [
        128, 0, // Echo Request, code 0
        0, 0, // checksum placeholder
        0x12, 0x34, // id
        0x00, 0x01, // seq
        0xDE, 0xAD, 0xBE, 0xEF
    ];
    ushort icsum = icmpv6Checksum(src6, dst6, icmp6[]);
    assert(icsum != 0);
    icmp6[2] = cast(ubyte)(icsum >> 8);
    icmp6[3] = cast(ubyte)(icsum & 0xFF);
    assert(icmpv6Checksum(src6, dst6, icmp6[]) == 0);

    // UDPv6 round-trip verification (must be non-zero).
    ubyte[10] udp6 = [
        0x04, 0x00, 0x00, 0x35, 0x00, 0x0A, 0x00, 0x00, 0xAA, 0xBB
    ];
    ushort ucsum = udpv6Checksum(src6, dst6, udp6[]);
    assert(ucsum != 0);
    udp6[6] = cast(ubyte)(ucsum >> 8);
    udp6[7] = cast(ubyte)(ucsum & 0xFF);
    assert(ipv6TransportChecksum(src6, dst6, 17, udp6[]) == 0);

    // TCPv6 partial checksum seed matches full software TCPv6 checksum.
    ubyte[20] tcp6 = [
        0x30, 0x39, 0x00, 0x50,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        0x50, 0x02, 0x40, 0x00,
        0x00, 0x00, 0x00, 0x00
    ];
    ushort seed = ipv6PartialChecksumSeed(src6, dst6, 6, cast(uint) tcp6.length);
    assert(checksumFold(checksumAdd(seed, tcp6[])) == tcpv6Checksum(src6, dst6, tcp6[]));
}

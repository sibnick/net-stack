/// Dual-stack IPv4 and IPv6 address representation and RFC 4291 helpers (`Ticket d21d4dbca4`).
module netkraft.net.wire.addr;

import netkraft.net.wire.endian : readU32BE, writeU32BE;

@safe @nogc nothrow pure:

/// Network address family tag.
enum IpFamily : ubyte
{
    none = 0,
    ipv4 = 4,
    ipv6 = 6,
}

/// Fixed-size, zero-allocation dual-stack IP address.
/// For IPv4, bytes[0 .. 4] hold the network-order address and bytes[4 .. 16] are zero.
/// For IPv6, bytes[0 .. 16] hold the network-order 128-bit address.
struct IpAddr
{
@safe @nogc nothrow pure:
    IpFamily family = IpFamily.none;
    ubyte[16] bytes;

    /// Constructs an IPv4 address from 4 big-endian bytes.
    static IpAddr v4(const ref ubyte[4] addr)
    {
        IpAddr a;
        a.family = IpFamily.ipv4;
        a.bytes[0 .. 4] = addr[];
        return a;
    }

    /// Constructs an IPv4 address from a host-order 32-bit integer.
    static IpAddr v4FromU32(uint ip)
    {
        IpAddr a;
        a.family = IpFamily.ipv4;
        writeU32BE(a.bytes[0 .. 4], ip);
        return a;
    }

    /// Constructs an IPv6 address from 16 big-endian bytes.
    static IpAddr v6(const ref ubyte[16] addr)
    {
        IpAddr a;
        a.family = IpFamily.ipv6;
        a.bytes[] = addr[];
        return a;
    }

    /// Returns the unspecified IPv4 address (0.0.0.0).
    static IpAddr anyV4()
    {
        IpAddr a;
        a.family = IpFamily.ipv4;
        return a;
    }

    /// Returns the unspecified IPv6 address (::).
    static IpAddr anyV6()
    {
        IpAddr a;
        a.family = IpFamily.ipv6;
        return a;
    }

    /// Returns the IPv6 loopback address (::1).
    static IpAddr loopbackV6()
    {
        IpAddr a;
        a.family = IpFamily.ipv6;
        a.bytes[15] = 1;
        return a;
    }

    bool isV4() const { return family == IpFamily.ipv4; }
    bool isV6() const { return family == IpFamily.ipv6; }

    /// Returns the 4-byte IPv4 view (caller ensures isV4).
    ubyte[4] asV4() const
    {
        ubyte[4] out4 = bytes[0 .. 4];
        return out4;
    }

    /// Returns the host-order 32-bit IPv4 value (caller ensures isV4).
    uint asV4U32() const
    {
        return readU32BE(bytes[0 .. 4]);
    }

    /// Returns the 16-byte IPv6 view.
    ubyte[16] asV6() const
    {
        return bytes;
    }

    /// True when all address bits are zero (0.0.0.0 or ::).
    bool isUnspecified() const
    {
        if (family == IpFamily.none)
            return true;
        immutable size_t n = (family == IpFamily.ipv4) ? 4 : 16;
        foreach (i; 0 .. n)
            if (bytes[i] != 0)
                return false;
        return true;
    }

    /// True for 127.0.0.0/8 (IPv4) or ::1 (IPv6).
    bool isLoopback() const
    {
        if (family == IpFamily.ipv4)
            return bytes[0] == 127;
        if (family == IpFamily.ipv6)
        {
            foreach (i; 0 .. 15)
                if (bytes[i] != 0)
                    return false;
            return bytes[15] == 1;
        }
        return false;
    }

    /// True for 169.254.0.0/16 (IPv4) or fe80::/10 (IPv6, RFC 4291 §2.5.6).
    bool isLinkLocal() const
    {
        if (family == IpFamily.ipv4)
            return bytes[0] == 169 && bytes[1] == 254;
        if (family == IpFamily.ipv6)
            return bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80;
        return false;
    }

    /// True for 224.0.0.0/4 (IPv4) or ff00::/8 (IPv6, RFC 4291 §2.7).
    bool isMulticast() const
    {
        if (family == IpFamily.ipv4)
            return (bytes[0] & 0xF0) == 0xE0;
        if (family == IpFamily.ipv6)
            return bytes[0] == 0xFF;
        return false;
    }

    /// True for ::ffff:0:0/96 IPv4-mapped IPv6 addresses (RFC 4291 §2.5.5.2).
    bool isIpv4Mapped() const
    {
        if (family != IpFamily.ipv6)
            return false;
        foreach (i; 0 .. 10)
            if (bytes[i] != 0)
                return false;
        return bytes[10] == 0xFF && bytes[11] == 0xFF;
    }

    /// Converts an IPv4 address into ::ffff:a.b.c.d.
    IpAddr toIpv4Mapped() const
    {
        if (family == IpFamily.ipv6)
            return this;
        IpAddr m;
        m.family = IpFamily.ipv6;
        m.bytes[10] = 0xFF;
        m.bytes[11] = 0xFF;
        m.bytes[12 .. 16] = bytes[0 .. 4];
        return m;
    }

    /// Extracts the embedded IPv4 address from ::ffff:a.b.c.d.
    bool extractIpv4Mapped(out ubyte[4] outV4) const
    {
        if (!isIpv4Mapped())
            return false;
        outV4[] = bytes[12 .. 16];
        return true;
    }

    /// Computes the solicited-node multicast address ff02::1:ffXX:XXXX (RFC 4291 §2.7.1).
    IpAddr solicitedNodeMulticast() const
    {
        IpAddr m;
        m.family = IpFamily.ipv6;
        m.bytes[0] = 0xFF;
        m.bytes[1] = 0x02;
        m.bytes[11] = 0x01;
        m.bytes[12] = 0xFF;
        m.bytes[13] = bytes[13];
        m.bytes[14] = bytes[14];
        m.bytes[15] = bytes[15];
        return m;
    }

    /// Computes the RFC 2464 §7 Ethernet multicast MAC 33:33:xx:xx:xx:xx.
    ubyte[6] multicastEthernetMac() const
    {
        ubyte[6] mac = [0x33, 0x33, bytes[12], bytes[13], bytes[14], bytes[15]];
        return mac;
    }

    /// Checks whether this address matches `prefix/prefixLen`.
    bool prefixMatches(const ref IpAddr prefix, ubyte prefixLen) const
    {
        if (family != prefix.family || family == IpFamily.none)
            return false;
        immutable ubyte maxBits = (family == IpFamily.ipv4) ? 32 : 128;
        if (prefixLen > maxBits)
            return false;
        immutable size_t fullBytes = prefixLen / 8;
        immutable ubyte remBits = cast(ubyte)(prefixLen % 8);
        foreach (i; 0 .. fullBytes)
            if (bytes[i] != prefix.bytes[i])
                return false;
        if (remBits != 0)
        {
            immutable ubyte mask = cast(ubyte)(0xFFU << (8 - remBits));
            if ((bytes[fullBytes] & mask) != (prefix.bytes[fullBytes] & mask))
                return false;
        }
        return true;
    }

    bool opEquals(const IpAddr rhs) const
    {
        if (family != rhs.family)
            return false;
        if (family == IpFamily.ipv4)
            return bytes[0 .. 4] == rhs.bytes[0 .. 4];
        if (family == IpFamily.ipv6)
            return bytes[] == rhs.bytes[];
        return true;
    }
}

/// Computes an EUI-64 link-local IPv6 address fe80::... from a 48-bit MAC (RFC 4291 App A).
IpAddr linkLocalFromMac(const ref ubyte[6] mac)
{
    ubyte[16] b;
    b[0] = 0xFE;
    b[1] = 0x80;
    b[8] = cast(ubyte)(mac[0] ^ 0x02);
    b[9] = mac[1];
    b[10] = mac[2];
    b[11] = 0xFF;
    b[12] = 0xFE;
    b[13] = mac[3];
    b[14] = mac[4];
    b[15] = mac[5];
    return IpAddr.v6(b);
}

unittest
{
    immutable ubyte[4] v4Bytes = [10, 88, 0, 2];
    immutable IpAddr a4 = IpAddr.v4(v4Bytes);
    assert(a4.isV4() && !a4.isV6());
    assert(!a4.isUnspecified() && !a4.isLoopback() && !a4.isMulticast());

    immutable IpAddr mapped = a4.toIpv4Mapped();
    assert(mapped.isV6() && mapped.isIpv4Mapped());
    ubyte[4] extracted;
    assert(mapped.extractIpv4Mapped(extracted));
    assert(extracted == v4Bytes);

    immutable ubyte[6] mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    immutable IpAddr ll = linkLocalFromMac(mac);
    assert(ll.isLinkLocal());
    assert(ll.bytes[8] == 0x50 && ll.bytes[11] == 0xFF && ll.bytes[12] == 0xFE);

    immutable IpAddr snm = ll.solicitedNodeMulticast();
    assert(snm.isMulticast());
    assert(snm.bytes[0] == 0xFF && snm.bytes[1] == 0x02 && snm.bytes[12] == 0xFF);
    assert(snm.bytes[13] == 0x12 && snm.bytes[14] == 0x34 && snm.bytes[15] == 0x56);
    immutable ubyte[6] mmac = snm.multicastEthernetMac();
    assert(mmac == [0x33, 0x33, 0xFF, 0x12, 0x34, 0x56]);

    // Prefix matching
    ubyte[16] pfxBytes;
    pfxBytes[0] = 0x20;
    pfxBytes[1] = 0x01;
    pfxBytes[2] = 0x0D;
    pfxBytes[3] = 0xB8;
    immutable IpAddr pfx = IpAddr.v6(pfxBytes);
    ubyte[16] hostBytes = pfxBytes;
    hostBytes[15] = 0x42;
    immutable IpAddr host = IpAddr.v6(hostBytes);
    assert(host.prefixMatches(pfx, 32));
    assert(host.prefixMatches(pfx, 64));
    assert(!host.prefixMatches(pfx, 128));
    assert(IpAddr.loopbackV6().isLoopback());
    assert(IpAddr.anyV6().isUnspecified());
}

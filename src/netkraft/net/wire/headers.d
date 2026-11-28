/// Wire-level protocol header structs, bitfield accessors, and zero-copy parsers.
module netkraft.net.wire.headers;

import netkraft.net.wire.endian : readU16BE, readU32BE, writeU16BE, writeU32BE;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;

@safe @nogc nothrow pure:

// Ethernet constants
enum size_t ETH_HLEN = 14;
enum ushort ETH_P_IP = 0x0800;
enum ushort ETH_P_ARP = 0x0806;
enum ushort ETH_P_IPV6 = 0x86DD;

// ARP constants
enum size_t ARP_HLEN = 28;
enum ushort ARP_HTYPE_ETHER = 1;
enum ushort ARP_OP_REQUEST = 1;
enum ushort ARP_OP_REPLY = 2;

// IPv4 constants
enum size_t IPV4_HLEN_MIN = 20;
enum ubyte IPPROTO_ICMP = 1;
enum ubyte IPPROTO_TCP = 6;
enum ubyte IPPROTO_UDP = 17;
enum ubyte IPV4_FLAG_DF = 0x02;
enum ubyte IPV4_FLAG_MF = 0x01;

// ICMP constants
enum size_t ICMP_HLEN = 8;
enum ubyte ICMP_ECHO_REPLY = 0;
enum ubyte ICMP_DEST_UNREACH = 3;
enum ubyte ICMP_ECHO_REQUEST = 8;
enum ubyte ICMP_TIME_EXCEEDED = 11;

// TCP constants
enum size_t TCP_HLEN_MIN = 20;
enum ubyte TCP_FIN = 0x01;
enum ubyte TCP_SYN = 0x02;
enum ubyte TCP_RST = 0x04;
enum ubyte TCP_PSH = 0x08;
enum ubyte TCP_ACK = 0x10;
enum ubyte TCP_URG = 0x20;
enum ubyte TCP_ECE = 0x40;
enum ubyte TCP_CWR = 0x80;

// UDP constants
enum size_t UDP_HLEN = 8;

/// Ethernet II frame header (14 bytes).
align(1) struct EthHeader
{
align(1):
@safe @nogc nothrow pure:
    ubyte[6] dstMac;
    ubyte[6] srcMac;
    ubyte[2] etherTypeBytes;

    /// Returns the EtherType in host byte order.
    ushort etherType() const
    {
        return readU16BE(etherTypeBytes);
    }

    /// Sets the EtherType from host byte order.
    void etherType(ushort v)
    {
        writeU16BE(etherTypeBytes, v);
    }
}

static assert(EthHeader.sizeof == ETH_HLEN);

/// ARP header for IPv4 over Ethernet (28 bytes).
align(1) struct ArpHeader
{
align(1):
@safe @nogc nothrow pure:
    ubyte[2] htypeBytes;
    ubyte[2] ptypeBytes;
    ubyte hlen;
    ubyte plen;
    ubyte[2] operBytes;
    ubyte[6] sha;
    ubyte[4] spa;
    ubyte[6] tha;
    ubyte[4] tpa;

    ushort htype() const { return readU16BE(htypeBytes); }
    void htype(ushort v) { writeU16BE(htypeBytes, v); }

    ushort ptype() const { return readU16BE(ptypeBytes); }
    void ptype(ushort v) { writeU16BE(ptypeBytes, v); }

    ushort oper() const { return readU16BE(operBytes); }
    void oper(ushort v) { writeU16BE(operBytes, v); }
}

static assert(ArpHeader.sizeof == ARP_HLEN);

/// IPv4 fixed header (20 bytes without options).
align(1) struct Ipv4Header
{
align(1):
@safe @nogc nothrow pure:
    ubyte versionIhl;
    ubyte dscpEcn;
    ubyte[2] totalLengthBytes;
    ubyte[2] identificationBytes;
    ubyte[2] flagsFragOffsetBytes;
    ubyte ttl;
    ubyte protocol;
    ubyte[2] checksumBytes;
    ubyte[4] srcAddr;
    ubyte[4] dstAddr;

    /// Returns the 4-bit IP version field.
    ubyte ipVersion() const { return cast(ubyte)((versionIhl >> 4) & 0x0F); }

    /// Returns the 4-bit Internet Header Length in 32-bit words.
    ubyte ihl() const { return cast(ubyte)(versionIhl & 0x0F); }

    /// Returns the header length in bytes.
    size_t headerLength() const { return cast(size_t)ihl() * 4; }

    /// Sets the IP version and IHL fields.
    void setVersionIhl(ubyte ver, ubyte ihlWords)
    {
        versionIhl = cast(ubyte)(((ver & 0x0F) << 4) | (ihlWords & 0x0F));
    }

    /// Returns the 6-bit DSCP field.
    ubyte dscp() const { return cast(ubyte)((dscpEcn >> 2) & 0x3F); }

    /// Returns the 2-bit ECN field.
    ubyte ecn() const { return cast(ubyte)(dscpEcn & 0x03); }

    ushort totalLength() const { return readU16BE(totalLengthBytes); }
    void totalLength(ushort v) { writeU16BE(totalLengthBytes, v); }

    ushort identification() const { return readU16BE(identificationBytes); }
    void identification(ushort v) { writeU16BE(identificationBytes, v); }

    /// Returns the 3-bit IPv4 flags field.
    ubyte flags() const { return cast(ubyte)((readU16BE(flagsFragOffsetBytes) >> 13) & 0x07); }

    /// Returns true if the Don't Fragment bit is set.
    bool dontFragment() const { return (flags() & IPV4_FLAG_DF) != 0; }

    /// Returns true if the More Fragments bit is set.
    bool moreFragments() const { return (flags() & IPV4_FLAG_MF) != 0; }

    /// Returns the 13-bit fragment offset in 8-byte units.
    ushort fragOffset() const { return cast(ushort)(readU16BE(flagsFragOffsetBytes) & 0x1FFF); }

    /// Sets the 3-bit flags and 13-bit fragment offset.
    void setFlagsFragOffset(ubyte f, ushort offset)
    {
        ushort combined = cast(ushort)(((cast(ushort)(f & 0x07)) << 13) | (offset & 0x1FFF));
        writeU16BE(flagsFragOffsetBytes, combined);
    }

    ushort checksum() const { return readU16BE(checksumBytes); }
    void checksum(ushort v) { writeU16BE(checksumBytes, v); }

    /// Returns true if version is 4, IHL >= 5, and totalLength >= headerLength.
    bool isValid() const
    {
        return ipVersion() == 4 && ihl() >= 5 && totalLength() >= headerLength();
    }
}

static assert(Ipv4Header.sizeof == IPV4_HLEN_MIN);

/// ICMP header (8 bytes).
align(1) struct IcmpHeader
{
align(1):
@safe @nogc nothrow pure:
    ubyte type;
    ubyte code;
    ubyte[2] checksumBytes;
    ubyte[4] restBytes;

    ushort checksum() const { return readU16BE(checksumBytes); }
    void checksum(ushort v) { writeU16BE(checksumBytes, v); }

    /// Returns the echo identifier from bytes 4..5.
    ushort echoId() const
    {
        return cast(ushort)((cast(ushort)restBytes[0] << 8) | cast(ushort)restBytes[1]);
    }

    /// Returns the echo sequence number from bytes 6..7.
    ushort echoSeq() const
    {
        return cast(ushort)((cast(ushort)restBytes[2] << 8) | cast(ushort)restBytes[3]);
    }

    /// Sets the echo identifier and sequence number.
    void setEcho(ushort id, ushort seq)
    {
        restBytes[0] = cast(ubyte)(id >> 8);
        restBytes[1] = cast(ubyte)(id & 0xFF);
        restBytes[2] = cast(ubyte)(seq >> 8);
        restBytes[3] = cast(ubyte)(seq & 0xFF);
    }
}

static assert(IcmpHeader.sizeof == ICMP_HLEN);

/// TCP fixed header (20 bytes without options).
align(1) struct TcpHeader
{
align(1):
@safe @nogc nothrow pure:
    ubyte[2] srcPortBytes;
    ubyte[2] dstPortBytes;
    ubyte[4] seqNumBytes;
    ubyte[4] ackNumBytes;
    ubyte dataOffsetReserved;
    ubyte flags;
    ubyte[2] windowBytes;
    ubyte[2] checksumBytes;
    ubyte[2] urgentPtrBytes;

    ushort srcPort() const { return readU16BE(srcPortBytes); }
    void srcPort(ushort v) { writeU16BE(srcPortBytes, v); }

    ushort dstPort() const { return readU16BE(dstPortBytes); }
    void dstPort(ushort v) { writeU16BE(dstPortBytes, v); }

    uint seqNum() const { return readU32BE(seqNumBytes); }
    void seqNum(uint v) { writeU32BE(seqNumBytes, v); }

    uint ackNum() const { return readU32BE(ackNumBytes); }
    void ackNum(uint v) { writeU32BE(ackNumBytes, v); }

    /// Returns the 4-bit data offset in 32-bit words.
    ubyte dataOffset() const { return cast(ubyte)((dataOffsetReserved >> 4) & 0x0F); }

    /// Returns the TCP header length in bytes.
    size_t headerLength() const { return cast(size_t)dataOffset() * 4; }

    /// Sets the 4-bit data offset in 32-bit words and clears reserved bits.
    void setDataOffset(ubyte words)
    {
        dataOffsetReserved = cast(ubyte)((words & 0x0F) << 4);
    }

    bool isFin() const { return (flags & TCP_FIN) != 0; }
    bool isSyn() const { return (flags & TCP_SYN) != 0; }
    bool isRst() const { return (flags & TCP_RST) != 0; }
    bool isPsh() const { return (flags & TCP_PSH) != 0; }
    bool isAck() const { return (flags & TCP_ACK) != 0; }
    bool isUrg() const { return (flags & TCP_URG) != 0; }

    ushort window() const { return readU16BE(windowBytes); }
    void window(ushort v) { writeU16BE(windowBytes, v); }

    ushort checksum() const { return readU16BE(checksumBytes); }
    void checksum(ushort v) { writeU16BE(checksumBytes, v); }

    ushort urgentPtr() const { return readU16BE(urgentPtrBytes); }
    void urgentPtr(ushort v) { writeU16BE(urgentPtrBytes, v); }

    /// Returns true when dataOffset is at least 5 words (20 bytes).
    bool isValid() const { return dataOffset() >= 5; }
}

static assert(TcpHeader.sizeof == TCP_HLEN_MIN);

/// UDP header (8 bytes).
align(1) struct UdpHeader
{
align(1):
@safe @nogc nothrow pure:
    ubyte[2] srcPortBytes;
    ubyte[2] dstPortBytes;
    ubyte[2] lengthBytes;
    ubyte[2] checksumBytes;

    ushort srcPort() const { return readU16BE(srcPortBytes); }
    void srcPort(ushort v) { writeU16BE(srcPortBytes, v); }

    ushort dstPort() const { return readU16BE(dstPortBytes); }
    void dstPort(ushort v) { writeU16BE(dstPortBytes, v); }

    ushort length() const { return readU16BE(lengthBytes); }
    void length(ushort v) { writeU16BE(lengthBytes, v); }

    ushort checksum() const { return readU16BE(checksumBytes); }
    void checksum(ushort v) { writeU16BE(checksumBytes, v); }

    /// Returns true when length covers at least the 8-byte UDP header.
    bool isValid() const { return length() >= UDP_HLEN; }
}

static assert(UdpHeader.sizeof == UDP_HLEN);

/// Parses an Ethernet header from a PacketSlice. Returns false if too short.
bool parseEthHeader(ref PacketSlice s, out EthHeader hdr)
{
    const(ubyte)[] raw;
    if (!s.take(ETH_HLEN, raw))
        return false;
    hdr.dstMac[] = raw[0 .. 6];
    hdr.srcMac[] = raw[6 .. 12];
    hdr.etherTypeBytes[] = raw[12 .. 14];
    return true;
}

/// Writes an Ethernet header into a MutPacketSlice. Returns false if space is insufficient.
bool writeEthHeader(ref MutPacketSlice s, const ref EthHeader hdr)
{
    ubyte[] dst;
    if (!s.take(ETH_HLEN, dst))
        return false;
    dst[0 .. 6] = hdr.dstMac[];
    dst[6 .. 12] = hdr.srcMac[];
    dst[12 .. 14] = hdr.etherTypeBytes[];
    return true;
}

/// Parses an ARP header from a PacketSlice. Returns false if too short.
bool parseArpHeader(ref PacketSlice s, out ArpHeader hdr)
{
    const(ubyte)[] raw;
    if (!s.take(ARP_HLEN, raw))
        return false;
    hdr.htypeBytes[] = raw[0 .. 2];
    hdr.ptypeBytes[] = raw[2 .. 4];
    hdr.hlen = raw[4];
    hdr.plen = raw[5];
    hdr.operBytes[] = raw[6 .. 8];
    hdr.sha[] = raw[8 .. 14];
    hdr.spa[] = raw[14 .. 18];
    hdr.tha[] = raw[18 .. 24];
    hdr.tpa[] = raw[24 .. 28];
    return true;
}

/// Writes an ARP header into a MutPacketSlice. Returns false if space is insufficient.
bool writeArpHeader(ref MutPacketSlice s, const ref ArpHeader hdr)
{
    ubyte[] dst;
    if (!s.take(ARP_HLEN, dst))
        return false;
    dst[0 .. 2] = hdr.htypeBytes[];
    dst[2 .. 4] = hdr.ptypeBytes[];
    dst[4] = hdr.hlen;
    dst[5] = hdr.plen;
    dst[6 .. 8] = hdr.operBytes[];
    dst[8 .. 14] = hdr.sha[];
    dst[14 .. 18] = hdr.spa[];
    dst[18 .. 24] = hdr.tha[];
    dst[24 .. 28] = hdr.tpa[];
    return true;
}

/// Parses the 20-byte fixed IPv4 header from a PacketSlice.
bool parseIpv4Header(ref PacketSlice s, out Ipv4Header hdr)
{
    const(ubyte)[] raw;
    if (!s.take(IPV4_HLEN_MIN, raw))
        return false;
    hdr.versionIhl = raw[0];
    hdr.dscpEcn = raw[1];
    hdr.totalLengthBytes[] = raw[2 .. 4];
    hdr.identificationBytes[] = raw[4 .. 6];
    hdr.flagsFragOffsetBytes[] = raw[6 .. 8];
    hdr.ttl = raw[8];
    hdr.protocol = raw[9];
    hdr.checksumBytes[] = raw[10 .. 12];
    hdr.srcAddr[] = raw[12 .. 16];
    hdr.dstAddr[] = raw[16 .. 20];
    return true;
}

/// Writes a 20-byte IPv4 header into a MutPacketSlice.
bool writeIpv4Header(ref MutPacketSlice s, const ref Ipv4Header hdr)
{
    ubyte[] dst;
    if (!s.take(IPV4_HLEN_MIN, dst))
        return false;
    dst[0] = hdr.versionIhl;
    dst[1] = hdr.dscpEcn;
    dst[2 .. 4] = hdr.totalLengthBytes[];
    dst[4 .. 6] = hdr.identificationBytes[];
    dst[6 .. 8] = hdr.flagsFragOffsetBytes[];
    dst[8] = hdr.ttl;
    dst[9] = hdr.protocol;
    dst[10 .. 12] = hdr.checksumBytes[];
    dst[12 .. 16] = hdr.srcAddr[];
    dst[16 .. 20] = hdr.dstAddr[];
    return true;
}

/// Parses an 8-byte ICMP header from a PacketSlice.
bool parseIcmpHeader(ref PacketSlice s, out IcmpHeader hdr)
{
    const(ubyte)[] raw;
    if (!s.take(ICMP_HLEN, raw))
        return false;
    hdr.type = raw[0];
    hdr.code = raw[1];
    hdr.checksumBytes[] = raw[2 .. 4];
    hdr.restBytes[] = raw[4 .. 8];
    return true;
}

/// Writes an 8-byte ICMP header into a MutPacketSlice.
bool writeIcmpHeader(ref MutPacketSlice s, const ref IcmpHeader hdr)
{
    ubyte[] dst;
    if (!s.take(ICMP_HLEN, dst))
        return false;
    dst[0] = hdr.type;
    dst[1] = hdr.code;
    dst[2 .. 4] = hdr.checksumBytes[];
    dst[4 .. 8] = hdr.restBytes[];
    return true;
}

/// Parses the 20-byte fixed TCP header from a PacketSlice.
bool parseTcpHeader(ref PacketSlice s, out TcpHeader hdr)
{
    const(ubyte)[] raw;
    if (!s.take(TCP_HLEN_MIN, raw))
        return false;
    hdr.srcPortBytes[] = raw[0 .. 2];
    hdr.dstPortBytes[] = raw[2 .. 4];
    hdr.seqNumBytes[] = raw[4 .. 8];
    hdr.ackNumBytes[] = raw[8 .. 12];
    hdr.dataOffsetReserved = raw[12];
    hdr.flags = raw[13];
    hdr.windowBytes[] = raw[14 .. 16];
    hdr.checksumBytes[] = raw[16 .. 18];
    hdr.urgentPtrBytes[] = raw[18 .. 20];
    return true;
}

/// Writes a 20-byte TCP header into a MutPacketSlice.
bool writeTcpHeader(ref MutPacketSlice s, const ref TcpHeader hdr)
{
    ubyte[] dst;
    if (!s.take(TCP_HLEN_MIN, dst))
        return false;
    dst[0 .. 2] = hdr.srcPortBytes[];
    dst[2 .. 4] = hdr.dstPortBytes[];
    dst[4 .. 8] = hdr.seqNumBytes[];
    dst[8 .. 12] = hdr.ackNumBytes[];
    dst[12] = hdr.dataOffsetReserved;
    dst[13] = hdr.flags;
    dst[14 .. 16] = hdr.windowBytes[];
    dst[16 .. 18] = hdr.checksumBytes[];
    dst[18 .. 20] = hdr.urgentPtrBytes[];
    return true;
}

/// Parses an 8-byte UDP header from a PacketSlice.
bool parseUdpHeader(ref PacketSlice s, out UdpHeader hdr)
{
    const(ubyte)[] raw;
    if (!s.take(UDP_HLEN, raw))
        return false;
    hdr.srcPortBytes[] = raw[0 .. 2];
    hdr.dstPortBytes[] = raw[2 .. 4];
    hdr.lengthBytes[] = raw[4 .. 6];
    hdr.checksumBytes[] = raw[6 .. 8];
    return true;
}

/// Writes an 8-byte UDP header into a MutPacketSlice.
bool writeUdpHeader(ref MutPacketSlice s, const ref UdpHeader hdr)
{
    ubyte[] dst;
    if (!s.take(UDP_HLEN, dst))
        return false;
    dst[0 .. 2] = hdr.srcPortBytes[];
    dst[2 .. 4] = hdr.dstPortBytes[];
    dst[4 .. 6] = hdr.lengthBytes[];
    dst[6 .. 8] = hdr.checksumBytes[];
    return true;
}

unittest
{
    // Ethernet round-trip
    EthHeader eth;
    eth.dstMac = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    eth.srcMac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    eth.etherType = ETH_P_IP;

    ubyte[ETH_HLEN] ethBuf;
    auto mEth = MutPacketSlice(ethBuf[]);
    assert(writeEthHeader(mEth, eth));
    assert(mEth.empty());

    auto pEth = PacketSlice(ethBuf[]);
    EthHeader ethOut;
    assert(parseEthHeader(pEth, ethOut));
    assert(pEth.empty());
    assert(ethOut.etherType() == ETH_P_IP);
    assert(ethOut.srcMac[5] == 0x01);

    // ARP round-trip
    ArpHeader arp;
    arp.htype = ARP_HTYPE_ETHER;
    arp.ptype = ETH_P_IP;
    arp.hlen = 6;
    arp.plen = 4;
    arp.oper = ARP_OP_REQUEST;
    arp.sha = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    arp.spa = [10, 0, 0, 1];
    arp.tha = [0, 0, 0, 0, 0, 0];
    arp.tpa = [10, 0, 0, 2];

    ubyte[ARP_HLEN] arpBuf;
    auto mArp = MutPacketSlice(arpBuf[]);
    assert(writeArpHeader(mArp, arp));
    auto pArp = PacketSlice(arpBuf[]);
    ArpHeader arpOut;
    assert(parseArpHeader(pArp, arpOut));
    assert(arpOut.oper() == ARP_OP_REQUEST);
    assert(arpOut.tpa == [10, 0, 0, 2]);

    // IPv4 round-trip and bitfields
    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.dscpEcn = 0x28;
    ip.totalLength = 40;
    ip.identification = 0x1234;
    ip.setFlagsFragOffset(IPV4_FLAG_DF, 0);
    ip.ttl = 64;
    ip.protocol = IPPROTO_TCP;
    ip.checksum = 0xABCD;
    ip.srcAddr = [192, 168, 1, 10];
    ip.dstAddr = [192, 168, 1, 20];

    ubyte[IPV4_HLEN_MIN] ipBuf;
    auto mIp = MutPacketSlice(ipBuf[]);
    assert(writeIpv4Header(mIp, ip));
    auto pIp = PacketSlice(ipBuf[]);
    Ipv4Header ipOut;
    assert(parseIpv4Header(pIp, ipOut));
    assert(ipOut.isValid());
    assert(ipOut.ipVersion() == 4 && ipOut.ihl() == 5 && ipOut.headerLength() == 20);
    assert(ipOut.dscp() == 10 && ipOut.ecn() == 0);
    assert(ipOut.dontFragment() && !ipOut.moreFragments() && ipOut.fragOffset() == 0);
    assert(ipOut.totalLength() == 40 && ipOut.protocol == IPPROTO_TCP);

    // ICMP round-trip
    IcmpHeader icmp;
    icmp.type = ICMP_ECHO_REQUEST;
    icmp.code = 0;
    icmp.checksum = 0x1122;
    icmp.setEcho(0x0042, 0x0007);

    ubyte[ICMP_HLEN] icmpBuf;
    auto mIcmp = MutPacketSlice(icmpBuf[]);
    assert(writeIcmpHeader(mIcmp, icmp));
    auto pIcmp = PacketSlice(icmpBuf[]);
    IcmpHeader icmpOut;
    assert(parseIcmpHeader(pIcmp, icmpOut));
    assert(icmpOut.type == ICMP_ECHO_REQUEST);
    assert(icmpOut.echoId() == 0x0042 && icmpOut.echoSeq() == 0x0007);

    // TCP round-trip and flags
    TcpHeader tcp;
    tcp.srcPort = 12345;
    tcp.dstPort = 80;
    tcp.seqNum = 0x01020304U;
    tcp.ackNum = 0x05060708U;
    tcp.setDataOffset(5);
    tcp.flags = TCP_SYN | TCP_ACK;
    tcp.window = 65535;
    tcp.checksum = 0x55AA;
    tcp.urgentPtr = 0;

    ubyte[TCP_HLEN_MIN] tcpBuf;
    auto mTcp = MutPacketSlice(tcpBuf[]);
    assert(writeTcpHeader(mTcp, tcp));
    auto pTcp = PacketSlice(tcpBuf[]);
    TcpHeader tcpOut;
    assert(parseTcpHeader(pTcp, tcpOut));
    assert(tcpOut.isValid());
    assert(tcpOut.srcPort() == 12345 && tcpOut.dstPort() == 80);
    assert(tcpOut.seqNum() == 0x01020304U && tcpOut.ackNum() == 0x05060708U);
    assert(tcpOut.dataOffset() == 5 && tcpOut.headerLength() == 20);
    assert(tcpOut.isSyn() && tcpOut.isAck() && !tcpOut.isFin() && !tcpOut.isRst());

    // UDP round-trip
    UdpHeader udp;
    udp.srcPort = 5353;
    udp.dstPort = 5353;
    udp.length = 16;
    udp.checksum = 0xBEEF;

    ubyte[UDP_HLEN] udpBuf;
    auto mUdp = MutPacketSlice(udpBuf[]);
    assert(writeUdpHeader(mUdp, udp));
    auto pUdp = PacketSlice(udpBuf[]);
    UdpHeader udpOut;
    assert(parseUdpHeader(pUdp, udpOut));
    assert(udpOut.isValid());
    assert(udpOut.srcPort() == 5353 && udpOut.length() == 16 && udpOut.checksum() == 0xBEEF);

    // Truncated buffer must fail cleanly.
    auto shortSlice = PacketSlice(udpBuf[0 .. 4]);
    assert(!parseUdpHeader(shortSlice, udpOut));
    assert(shortSlice.remaining() == 4);
}

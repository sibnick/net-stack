/// IPv6, ICMPv6, and NDP wire headers plus Lem-synthesized RFC 8200 extension-header walker
/// (`Ticket 2d7c2c6ea4`).
module netkraft.net.wire.ipv6;

import netkraft.net.wire.endian : readU16BE, readU32BE, writeU16BE, writeU32BE;
import netkraft.net.wire.headers : IPPROTO_TCP, IPPROTO_UDP;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;

@safe @nogc nothrow pure:

/// Generated IPv6 Lem tables (ABI 1). Emitted by `spec/parser/ipv6.d`.
mixin(import("ipv6_synth_data.d"));

static assert(IPV6_SYNTH_ABI == 1, "ipv6_synth_data.d ABI mismatch; rerun `make spec-ast`");
static assert(EXTHDR_NUM_KINDS == 10);
static assert(EXTHDR_NUM_VERDICTS == 8);
static assert(OPT_ACTION_NUM == 4);

// IPv6 wire constants (RFC 8200)
enum size_t IPV6_HLEN = 40;
enum ushort IPV6_MIN_MTU = 1280;
enum size_t IPV6_MAX_EXT_HEADERS = 8;

// IPv6 Next Header values
enum ubyte IPPROTO_HOPOPTS = 0;
enum ubyte IPPROTO_ROUTING = 43;
enum ubyte IPPROTO_FRAGMENT = 44;
enum ubyte IPPROTO_ICMPV6 = 58;
enum ubyte IPPROTO_NONE = 59;
enum ubyte IPPROTO_DSTOPTS = 60;

// ICMPv6 constants (RFC 4443 / RFC 4861)
enum size_t ICMPV6_HLEN = 8;
enum ubyte ICMPV6_DEST_UNREACH = 1;
enum ubyte ICMPV6_PACKET_TOO_BIG = 2;
enum ubyte ICMPV6_TIME_EXCEEDED = 3;
enum ubyte ICMPV6_PARAM_PROBLEM = 4;
enum ubyte ICMPV6_ECHO_REQUEST = 128;
enum ubyte ICMPV6_ECHO_REPLY = 129;
enum ubyte ICMPV6_ROUTER_SOLICIT = 133;
enum ubyte ICMPV6_ROUTER_ADVERT = 134;
enum ubyte ICMPV6_NEIGHBOR_SOLICIT = 135;
enum ubyte ICMPV6_NEIGHBOR_ADVERT = 136;
enum ubyte ICMPV6_REDIRECT = 137;

// ICMPv6 Parameter Problem codes (RFC 4443 §3.4)
enum ubyte ICMPV6_PP_ERRONEOUS_HDR = 0;
enum ubyte ICMPV6_PP_UNKNOWN_NEXT_HDR = 1;
enum ubyte ICMPV6_PP_UNKNOWN_OPT = 2;

// NDP message and option constants (RFC 4861)
enum size_t NDP_NEIGHBOR_MSG_LEN = 24;
enum size_t NDP_RA_MSG_LEN = 16;
enum ubyte NDP_OPT_SRC_LLADDR = 1;
enum ubyte NDP_OPT_TGT_LLADDR = 2;
enum ubyte NDP_OPT_PREFIX_INFO = 3;
enum ubyte NDP_OPT_MTU = 5;

enum ubyte NDP_NA_FLAG_ROUTER = 0x80;
enum ubyte NDP_NA_FLAG_SOLICITED = 0x40;
enum ubyte NDP_NA_FLAG_OVERRIDE = 0x20;

/// Extension header kinds mirroring `exthdr_kind` in `spec/ipv6/IPv6_baseTypes.lem`.
enum ExtHdrKind : ubyte
{
    hopByHop = 0,
    routing0 = 1,
    routingOther = 2,
    fragment = 3,
    destOpts = 4,
    noNext = 5,
    upperTcp = 6,
    upperUdp = 7,
    upperIcmpv6 = 8,
    unknown = 9,
}

static assert(ExtHdrKind.max + 1 == EXTHDR_NUM_KINDS);

/// Extension header verdicts mirroring `exthdr_verdict` in `spec/ipv6/IPv6_baseTypes.lem`.
enum ExtHdrVerdict : ubyte
{
    advance = 0,
    deliverTcp = 1,
    deliverUdp = 2,
    deliverIcmpv6 = 3,
    dropSilent = 4,
    dropParamProb0 = 5,
    dropParamProb1 = 6,
    dropParamProb2 = 7,
}

static assert(ExtHdrVerdict.max + 1 == EXTHDR_NUM_VERDICTS);

/// IPv6 fixed header (40 bytes, RFC 8200 §3).
align(1) struct Ipv6Header
{
align(1):
@safe @nogc nothrow pure:
    ubyte[4] verTcFlowBytes;
    ubyte[2] payloadLengthBytes;
    ubyte nextHeader;
    ubyte hopLimit;
    ubyte[16] srcAddr;
    ubyte[16] dstAddr;

    /// Returns the 4-bit IP version field.
    ubyte ipVersion() const
    {
        return cast(ubyte)((verTcFlowBytes[0] >> 4) & 0x0F);
    }

    /// Returns the 8-bit Traffic Class field (DSCP + ECN).
    ubyte trafficClass() const
    {
        return cast(ubyte)(((verTcFlowBytes[0] & 0x0F) << 4) | ((verTcFlowBytes[1] >> 4) & 0x0F));
    }

    /// Returns the 20-bit Flow Label field.
    uint flowLabel() const
    {
        return (cast(uint)(verTcFlowBytes[1] & 0x0F) << 16)
            | (cast(uint) verTcFlowBytes[2] << 8)
            | cast(uint) verTcFlowBytes[3];
    }

    /// Sets Version (4b), Traffic Class (8b), and Flow Label (20b).
    void setVerTcFlow(ubyte ver, ubyte tc, uint flow)
    {
        verTcFlowBytes[0] = cast(ubyte)(((ver & 0x0F) << 4) | ((tc >> 4) & 0x0F));
        verTcFlowBytes[1] = cast(ubyte)(((tc & 0x0F) << 4) | ((flow >> 16) & 0x0F));
        verTcFlowBytes[2] = cast(ubyte)((flow >> 8) & 0xFF);
        verTcFlowBytes[3] = cast(ubyte)(flow & 0xFF);
    }

    ushort payloadLength() const { return readU16BE(payloadLengthBytes); }
    void payloadLength(ushort v) { writeU16BE(payloadLengthBytes, v); }

    /// Returns true when the IP version equals 6.
    bool isValid() const { return ipVersion() == 6; }
}

static assert(Ipv6Header.sizeof == IPV6_HLEN);

/// ICMPv6 common 8-byte header (RFC 4443 §2.1).
align(1) struct Icmpv6Header
{
align(1):
@safe @nogc nothrow pure:
    ubyte type;
    ubyte code;
    ubyte[2] checksumBytes;
    ubyte[4] restBytes;

    ushort checksum() const { return readU16BE(checksumBytes); }
    void checksum(ushort v) { writeU16BE(checksumBytes, v); }

    ushort echoId() const { return readU16BE(restBytes[0 .. 2]); }
    ushort echoSeq() const { return readU16BE(restBytes[2 .. 4]); }

    void setEcho(ushort id, ushort seq)
    {
        writeU16BE(restBytes[0 .. 2], id);
        writeU16BE(restBytes[2 .. 4], seq);
    }

    /// Returns the 32-bit big-endian MTU (PTB) or Pointer (Parameter Problem).
    uint restU32() const { return readU32BE(restBytes); }
    void restU32(uint v) { writeU32BE(restBytes, v); }
}

static assert(Icmpv6Header.sizeof == ICMPV6_HLEN);

/// NDP Neighbor Solicitation / Neighbor Advertisement fixed header (24 bytes, RFC 4861 §4.3/§4.4).
align(1) struct NdpNeighborMsg
{
align(1):
@safe @nogc nothrow pure:
    Icmpv6Header icmp;
    ubyte[16] targetAddr;

    /// Returns NA flags byte (R, S, O in top 3 bits of restBytes[0]).
    ubyte naFlags() const { return icmp.restBytes[0]; }
    void naFlags(ubyte f) { icmp.restBytes[0] = f; }

    bool isRouter() const { return (naFlags() & NDP_NA_FLAG_ROUTER) != 0; }
    bool isSolicited() const { return (naFlags() & NDP_NA_FLAG_SOLICITED) != 0; }
    bool isOverride() const { return (naFlags() & NDP_NA_FLAG_OVERRIDE) != 0; }
}

static assert(NdpNeighborMsg.sizeof == NDP_NEIGHBOR_MSG_LEN);

/// NDP Router Advertisement fixed header (16 bytes, RFC 4861 §4.2).
align(1) struct NdpRouterAdvert
{
align(1):
@safe @nogc nothrow pure:
    ubyte type;
    ubyte code;
    ubyte[2] checksumBytes;
    ubyte curHopLimit;
    ubyte flags;
    ubyte[2] routerLifetimeBytes;
    ubyte[4] reachableTimeBytes;
    ubyte[4] retransTimerBytes;

    ushort checksum() const { return readU16BE(checksumBytes); }
    void checksum(ushort v) { writeU16BE(checksumBytes, v); }

    ushort routerLifetime() const { return readU16BE(routerLifetimeBytes); }
    void routerLifetime(ushort v) { writeU16BE(routerLifetimeBytes, v); }

    uint reachableTime() const { return readU32BE(reachableTimeBytes); }
    void reachableTime(uint v) { writeU32BE(reachableTimeBytes, v); }

    uint retransTimer() const { return readU32BE(retransTimerBytes); }
    void retransTimer(uint v) { writeU32BE(retransTimerBytes, v); }
}

static assert(NdpRouterAdvert.sizeof == NDP_RA_MSG_LEN);

/// Zero-copy view of one NDP TLV option (RFC 4861 §4.6).
struct NdpOptionView
{
    ubyte type;
    ubyte lengthUnits; // in 8-byte units (must be >= 1)
    const(ubyte)[] value; // bytes after the 2-byte (type, length) header
}

/// Parses a 40-byte IPv6 header from a PacketSlice.
bool parseIpv6Header(ref PacketSlice s, out Ipv6Header hdr)
{
    const(ubyte)[] raw;
    if (!s.take(IPV6_HLEN, raw))
        return false;
    hdr.verTcFlowBytes[] = raw[0 .. 4];
    hdr.payloadLengthBytes[] = raw[4 .. 6];
    hdr.nextHeader = raw[6];
    hdr.hopLimit = raw[7];
    hdr.srcAddr[] = raw[8 .. 24];
    hdr.dstAddr[] = raw[24 .. 40];
    return true;
}

/// Writes a 40-byte IPv6 header into a MutPacketSlice.
bool writeIpv6Header(ref MutPacketSlice s, const ref Ipv6Header hdr)
{
    ubyte[] dst;
    if (!s.take(IPV6_HLEN, dst))
        return false;
    dst[0 .. 4] = hdr.verTcFlowBytes[];
    dst[4 .. 6] = hdr.payloadLengthBytes[];
    dst[6] = hdr.nextHeader;
    dst[7] = hdr.hopLimit;
    dst[8 .. 24] = hdr.srcAddr[];
    dst[24 .. 40] = hdr.dstAddr[];
    return true;
}

/// Parses an 8-byte ICMPv6 header from a PacketSlice.
bool parseIcmpv6Header(ref PacketSlice s, out Icmpv6Header hdr)
{
    const(ubyte)[] raw;
    if (!s.take(ICMPV6_HLEN, raw))
        return false;
    hdr.type = raw[0];
    hdr.code = raw[1];
    hdr.checksumBytes[] = raw[2 .. 4];
    hdr.restBytes[] = raw[4 .. 8];
    return true;
}

/// Writes an 8-byte ICMPv6 header into a MutPacketSlice.
bool writeIcmpv6Header(ref MutPacketSlice s, const ref Icmpv6Header hdr)
{
    ubyte[] dst;
    if (!s.take(ICMPV6_HLEN, dst))
        return false;
    dst[0] = hdr.type;
    dst[1] = hdr.code;
    dst[2 .. 4] = hdr.checksumBytes[];
    dst[4 .. 8] = hdr.restBytes[];
    return true;
}

/// Parses a 24-byte NDP Neighbor Solicitation or Neighbor Advertisement header.
bool parseNdpNeighborMsg(ref PacketSlice s, out NdpNeighborMsg msg)
{
    if (s.remaining() < NDP_NEIGHBOR_MSG_LEN)
        return false;
    if (!parseIcmpv6Header(s, msg.icmp))
        return false;
    const(ubyte)[] tgt;
    if (!s.take(16, tgt))
        return false;
    msg.targetAddr[] = tgt[];
    return true;
}

/// Writes a 24-byte NDP Neighbor Solicitation or Neighbor Advertisement header.
bool writeNdpNeighborMsg(ref MutPacketSlice s, const ref NdpNeighborMsg msg)
{
    if (s.remaining() < NDP_NEIGHBOR_MSG_LEN)
        return false;
    if (!writeIcmpv6Header(s, msg.icmp))
        return false;
    ubyte[] tgt;
    if (!s.take(16, tgt))
        return false;
    tgt[] = msg.targetAddr[];
    return true;
}

/// Parses the next NDP TLV option. Rejects zero-length or truncated options (RFC 4861 §4.6).
bool parseNextNdpOption(ref PacketSlice s, out NdpOptionView opt)
{
    if (s.remaining() < 2)
        return false;
    const(ubyte)[] hdr = s.data();
    immutable ubyte optType = hdr[0];
    immutable ubyte lenUnits = hdr[1];
    if (lenUnits == 0)
        return false;
    immutable size_t totalBytes = cast(size_t) lenUnits * 8;
    const(ubyte)[] raw;
    if (!s.take(totalBytes, raw))
        return false;
    opt.type = optType;
    opt.lengthUnits = lenUnits;
    opt.value = raw[2 .. totalBytes];
    return true;
}

/// Result of walking IPv6 extension headers via the Lem-synthesized RFC 8200 tables.
struct ExtHdrWalkResult
{
    ExtHdrVerdict verdict;
    ubyte upperProtocol;
    const(ubyte)[] upperPayload;
    /// Byte offset from the start of the IPv6 header for ICMPv6 Parameter Problem.
    uint paramProblemOffset;
    ubyte paramProblemCode;
}

private ExtHdrKind classifyNextHeader(ubyte nextHdr, const(ubyte)[] rem)
{
    switch (nextHdr)
    {
    case IPPROTO_HOPOPTS:
        return ExtHdrKind.hopByHop;
    case IPPROTO_ROUTING:
        if (rem.length >= 3 && rem[2] == 0)
            return ExtHdrKind.routing0;
        return ExtHdrKind.routingOther;
    case IPPROTO_FRAGMENT:
        return ExtHdrKind.fragment;
    case IPPROTO_DSTOPTS:
        return ExtHdrKind.destOpts;
    case IPPROTO_NONE:
        return ExtHdrKind.noNext;
    case IPPROTO_TCP:
        return ExtHdrKind.upperTcp;
    case IPPROTO_UDP:
        return ExtHdrKind.upperUdp;
    case IPPROTO_ICMPV6:
        return ExtHdrKind.upperIcmpv6;
    default:
        return ExtHdrKind.unknown;
    }
}

/// Validates TLV options inside a Hop-by-Hop or Destination Options extension header
/// using the Lem-synthesized `OPT_ACTION_VERDICT` table (RFC 8200 §4.2).
private ExtHdrVerdict validateOptionsHeader(const(ubyte)[] optBytes,
        size_t optBaseOffset, bool dstIsMulticast, out uint errOffset)
{
    errOffset = 0;
    size_t i = 0;
    while (i < optBytes.length)
    {
        immutable ubyte optType = optBytes[i];
        if (optType == 0)
        {
            // Pad1 (RFC 8200 §4.2): single zero byte.
            i += 1;
            continue;
        }
        if (i + 2 > optBytes.length)
            return ExtHdrVerdict.dropSilent;
        immutable ubyte optLen = optBytes[i + 1];
        if (i + 2 + optLen > optBytes.length)
            return ExtHdrVerdict.dropSilent;
        if (optType == 1)
        {
            // PadN (RFC 8200 §4.2)
            i += 2 + optLen;
            continue;
        }
        immutable ubyte actIdx = cast(ubyte)((optType >> 6) & 0x03);
        immutable auto v = cast(ExtHdrVerdict) OPT_ACTION_VERDICT[actIdx * 2 + (dstIsMulticast ? 1 : 0)];
        if (v != ExtHdrVerdict.advance)
        {
            errOffset = cast(uint)(optBaseOffset + i);
            return v;
        }
        i += 2 + optLen;
    }
    return ExtHdrVerdict.advance;
}

/// Walks IPv6 extension headers starting at `payload` (immediately following the 40-byte
/// fixed IPv6 header) using the Lem-synthesized `EXTHDR_VERDICT` and `OPT_ACTION_VERDICT`
/// tables. Bounded to `IPV6_MAX_EXT_HEADERS` headers.
ExtHdrWalkResult walkIpv6ExtHeaders(const ref Ipv6Header ipHdr, const(ubyte)[] payload)
{
    ExtHdrWalkResult res;
    immutable bool dstIsMulticast = ipHdr.dstAddr[0] == 0xFF;

    ubyte nextHdr = ipHdr.nextHeader;
    size_t nextHdrFieldOffset = 6; // byte 6 in IPv6 fixed header
    size_t curOffset = IPV6_HLEN;
    const(ubyte)[] rem = payload;

    foreach (step; 0 .. IPV6_MAX_EXT_HEADERS + 1)
    {
        immutable ExtHdrKind kind = classifyNextHeader(nextHdr, rem);
        immutable bool isFirst = (step == 0);
        immutable auto verdict = cast(ExtHdrVerdict) EXTHDR_VERDICT[kind * 2 + (isFirst ? 1 : 0)];

        if (verdict == ExtHdrVerdict.deliverTcp
                || verdict == ExtHdrVerdict.deliverUdp
                || verdict == ExtHdrVerdict.deliverIcmpv6)
        {
            res.verdict = verdict;
            res.upperProtocol = nextHdr;
            res.upperPayload = rem;
            return res;
        }

        if (verdict == ExtHdrVerdict.dropSilent)
        {
            res.verdict = ExtHdrVerdict.dropSilent;
            return res;
        }

        if (verdict == ExtHdrVerdict.dropParamProb0)
        {
            // RFC 5095 §3 / RFC 8200 §4.4: ignore Routing Headers with Segments Left == 0.
            if ((kind == ExtHdrKind.routing0 || kind == ExtHdrKind.routingOther)
                    && rem.length >= 8 && rem[3] == 0)
            {
                if (step == IPV6_MAX_EXT_HEADERS)
                {
                    res.verdict = ExtHdrVerdict.dropSilent;
                    return res;
                }
                immutable size_t rhLen = (cast(size_t) rem[1] + 1) * 8;
                if (rhLen > rem.length)
                {
                    res.verdict = ExtHdrVerdict.dropSilent;
                    return res;
                }
                nextHdr = rem[0];
                nextHdrFieldOffset = curOffset;
                curOffset += rhLen;
                rem = rem[rhLen .. $];
                continue;
            }
            res.verdict = verdict;
            res.paramProblemCode = ICMPV6_PP_ERRONEOUS_HDR;
            // Point to Routing Type byte (offset +2) when present.
            res.paramProblemOffset = cast(uint)(curOffset + (rem.length >= 3 ? 2 : 0));
            return res;
        }

        if (verdict == ExtHdrVerdict.dropParamProb1)
        {
            res.verdict = verdict;
            res.paramProblemCode = ICMPV6_PP_UNKNOWN_NEXT_HDR;
            res.paramProblemOffset = cast(uint) nextHdrFieldOffset;
            return res;
        }

        if (verdict != ExtHdrVerdict.advance || step == IPV6_MAX_EXT_HEADERS)
        {
            res.verdict = ExtHdrVerdict.dropSilent;
            return res;
        }

        // Hop-by-Hop or Destination Options: [NextHdr:1][HdrExtLen:1][Options:(HdrExtLen+1)*8 - 2]
        if (rem.length < 8)
        {
            res.verdict = ExtHdrVerdict.dropSilent;
            return res;
        }
        immutable size_t hdrLen = (cast(size_t) rem[1] + 1) * 8;
        if (hdrLen > rem.length)
        {
            res.verdict = ExtHdrVerdict.dropSilent;
            return res;
        }

        uint optErrOffset;
        immutable auto optVerdict = validateOptionsHeader(
            rem[2 .. hdrLen], curOffset + 2, dstIsMulticast, optErrOffset
        );
        if (optVerdict != ExtHdrVerdict.advance)
        {
            res.verdict = optVerdict;
            if (optVerdict == ExtHdrVerdict.dropParamProb2)
            {
                res.paramProblemCode = ICMPV6_PP_UNKNOWN_OPT;
                res.paramProblemOffset = optErrOffset;
            }
            return res;
        }

        nextHdrFieldOffset = curOffset;
        nextHdr = rem[0];
        curOffset += hdrLen;
        rem = rem[hdrLen .. $];
    }

    res.verdict = ExtHdrVerdict.dropSilent;
    return res;
}

unittest
{
    // IPv6 header round-trip and bitfields
    Ipv6Header ip;
    ip.setVerTcFlow(6, 0xAB, 0x12345U);
    ip.payloadLength = 20;
    ip.nextHeader = IPPROTO_TCP;
    ip.hopLimit = 64;
    ip.srcAddr[0] = 0x20;
    ip.srcAddr[1] = 0x01;
    ip.dstAddr[15] = 1;

    ubyte[IPV6_HLEN] buf;
    auto m = MutPacketSlice(buf[]);
    assert(writeIpv6Header(m, ip));
    assert(m.empty());

    auto p = PacketSlice(buf[]);
    Ipv6Header ipOut;
    assert(parseIpv6Header(p, ipOut));
    assert(ipOut.isValid());
    assert(ipOut.ipVersion() == 6);
    assert(ipOut.trafficClass() == 0xAB);
    assert(ipOut.flowLabel() == 0x12345U);
    assert(ipOut.payloadLength() == 20);
    assert(ipOut.nextHeader == IPPROTO_TCP && ipOut.hopLimit == 64);

    // Direct TCP delivery (no extension headers)
    ubyte[4] tcpPayload = [1, 2, 3, 4];
    auto w0 = walkIpv6ExtHeaders(ipOut, tcpPayload[]);
    assert(w0.verdict == ExtHdrVerdict.deliverTcp);
    assert(w0.upperPayload.length == 4);

    // Hop-by-Hop first with PadN -> TCP delivery
    ipOut.nextHeader = IPPROTO_HOPOPTS;
    ubyte[12] hbhTcp = [
        IPPROTO_TCP, 0, // next=TCP, len=(0+1)*8=8
        1, 4, 0, 0, 0, 0, // PadN (6 bytes)
        0xDE, 0xAD, 0xBE, 0xEF // TCP payload
    ];
    auto w1 = walkIpv6ExtHeaders(ipOut, hbhTcp[]);
    assert(w1.verdict == ExtHdrVerdict.deliverTcp);
    assert(w1.upperPayload == hbhTcp[8 .. 12]);

    // Hop-by-Hop NOT first (after DestOpts) -> Parameter Problem code 1
    ipOut.nextHeader = IPPROTO_DSTOPTS;
    ubyte[16] dstThenHbh = [
        IPPROTO_HOPOPTS, 0, 1, 4, 0, 0, 0, 0,
        IPPROTO_TCP, 0, 1, 4, 0, 0, 0, 0,
    ];
    auto w2 = walkIpv6ExtHeaders(ipOut, dstThenHbh[]);
    assert(w2.verdict == ExtHdrVerdict.dropParamProb1);
    assert(w2.paramProblemCode == ICMPV6_PP_UNKNOWN_NEXT_HDR);
    assert(w2.paramProblemOffset == IPV6_HLEN);

    // Routing Header Type 0 with Segments Left > 0 -> Parameter Problem code 0 (RFC 5095)
    ipOut.nextHeader = IPPROTO_ROUTING;
    ubyte[8] rh0 = [IPPROTO_TCP, 0, 0, 1, 0, 0, 0, 0];
    auto w3 = walkIpv6ExtHeaders(ipOut, rh0[]);
    assert(w3.verdict == ExtHdrVerdict.dropParamProb0);
    assert(w3.paramProblemCode == ICMPV6_PP_ERRONEOUS_HDR);
    assert(w3.paramProblemOffset == IPV6_HLEN + 2);

    // Routing Header Type 0 with Segments Left == 0 -> ignore and advance
    rh0[3] = 0;
    assert(walkIpv6ExtHeaders(ipOut, rh0[]).verdict == ExtHdrVerdict.deliverTcp);

    // Unknown option action bits 11 (0xC0): unicast -> ParamProb2, multicast -> dropSilent
    ipOut.nextHeader = IPPROTO_DSTOPTS;
    ubyte[8] unkOpt11 = [IPPROTO_TCP, 0, 0xC5, 2, 0, 0, 0, 0];
    auto w4 = walkIpv6ExtHeaders(ipOut, unkOpt11[]);
    assert(w4.verdict == ExtHdrVerdict.dropParamProb2);
    assert(w4.paramProblemOffset == IPV6_HLEN + 2);

    ipOut.dstAddr[0] = 0xFF; // multicast
    auto w5 = walkIpv6ExtHeaders(ipOut, unkOpt11[]);
    assert(w5.verdict == ExtHdrVerdict.dropSilent);

    // No Next Header (59) -> dropSilent
    ipOut.nextHeader = IPPROTO_NONE;
    auto w6 = walkIpv6ExtHeaders(ipOut, tcpPayload[]);
    assert(w6.verdict == ExtHdrVerdict.dropSilent);

    // NDP NeighborMsg round-trip and zero-length option rejection
    NdpNeighborMsg na;
    na.icmp.type = ICMPV6_NEIGHBOR_ADVERT;
    na.naFlags = NDP_NA_FLAG_SOLICITED | NDP_NA_FLAG_OVERRIDE;
    na.targetAddr[0] = 0xFE;
    na.targetAddr[1] = 0x80;
    ubyte[NDP_NEIGHBOR_MSG_LEN] naBuf;
    auto mNa = MutPacketSlice(naBuf[]);
    assert(writeNdpNeighborMsg(mNa, na));
    auto pNa = PacketSlice(naBuf[]);
    NdpNeighborMsg naOut;
    assert(parseNdpNeighborMsg(pNa, naOut));
    assert(naOut.isSolicited() && naOut.isOverride() && !naOut.isRouter());

    ubyte[8] badOpt = [NDP_OPT_TGT_LLADDR, 0, 0, 0, 0, 0, 0, 0];
    auto pOpt = PacketSlice(badOpt[]);
    NdpOptionView optView;
    assert(!parseNextNdpOption(pOpt, optView));
}

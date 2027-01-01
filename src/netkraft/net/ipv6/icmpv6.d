/// ICMPv6 echo, error, and NDP message validation (RFC 4443 / RFC 4861 / `Ticket d206f61bbb`).
module netkraft.net.ipv6.icmpv6;

import netkraft.net.ipv6.route : isMulticastIp6;
import netkraft.net.wire.checksum : icmpv6Checksum;
import netkraft.net.wire.endian : readU16BE, readU32BE;
import netkraft.net.wire.headers : IPPROTO_TCP, IPPROTO_UDP;
import netkraft.net.wire.ipv6 : ICMPV6_DEST_UNREACH, ICMPV6_ECHO_REPLY,
    ICMPV6_ECHO_REQUEST, ICMPV6_HLEN, ICMPV6_NEIGHBOR_ADVERT, ICMPV6_NEIGHBOR_SOLICIT,
    ICMPV6_PACKET_TOO_BIG, ICMPV6_PARAM_PROBLEM, ICMPV6_PP_UNKNOWN_OPT,
    ICMPV6_ROUTER_ADVERT, ICMPV6_TIME_EXCEEDED, IPV6_HLEN, IPV6_MIN_MTU,
    Icmpv6Header, Ipv6Header, parseIcmpv6Header, parseIpv6Header, writeIcmpv6Header;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;

@safe @nogc nothrow pure:

/// ICMPv6 Destination Unreachable codes (RFC 4443 §3.1).
enum ubyte ICMPV6_CODE_NO_ROUTE = 0;
enum ubyte ICMPV6_CODE_ADMIN_PROHIB = 1;
enum ubyte ICMPV6_CODE_ADDR_UNREACH = 3;
enum ubyte ICMPV6_CODE_PORT_UNREACH = 4;

/// Action returned after processing an incoming ICMPv6 message.
enum Icmpv6Action : ubyte
{
    none = 0,
    sendReply = 1,
    pmtuUpdate = 2,
    errorReceived = 3,
    ndpNs = 4,
    ndpNa = 5,
    ndpRa = 6,
    invalid = 7,
}

/// Parsed outcome of an incoming ICMPv6 message.
struct Icmpv6ProcessResult
{
    Icmpv6Action action;
    ubyte errorType;
    ubyte errorCode;
    uint nextHopMtu;
    ubyte[16] origSrcIp;
    ubyte[16] origDstIp;
    ubyte origProtocol;
    ushort origSrcPort;
    ushort origDstPort;
    /// Quoted TCP sequence number. Valid only when origSeqValid holds
    /// (quoted next header is TCP and the quote carries the full
    /// 8-byte TCP prefix). [Ticket 3610db37d5]
    uint origSeq;
    bool origSeqValid;
    size_t txLen;
}

/// Returns true when `icmpType` is an ICMPv6 error message (types 0..127, RFC 4443 §2.1).
bool isIcmpv6ErrorType(ubyte icmpType)
{
    return icmpType < 128;
}

/// Processes an incoming ICMPv6 packet. Builds an Echo Reply payload in `txIcmpBuf` when needed.
Icmpv6ProcessResult processIcmpv6Packet(const ref Ipv6Header ipHdr,
        const(ubyte)[] icmpPayload, ubyte[] txIcmpBuf,
        const ref ubyte[16] replySrcIp, bool hwCsumValid = false)
{
    Icmpv6ProcessResult res;
    if (icmpPayload.length < ICMPV6_HLEN)
    {
        res.action = Icmpv6Action.invalid;
        return res;
    }

    if (!hwCsumValid && icmpv6Checksum(ipHdr.srcAddr, ipHdr.dstAddr, icmpPayload) != 0)
    {
        res.action = Icmpv6Action.invalid;
        return res;
    }

    auto slice = PacketSlice(icmpPayload);
    Icmpv6Header hdr;
    if (!parseIcmpv6Header(slice, hdr))
    {
        res.action = Icmpv6Action.invalid;
        return res;
    }

    if (hdr.type == ICMPV6_ECHO_REQUEST && hdr.code == 0)
    {
        if (txIcmpBuf.length < icmpPayload.length)
        {
            res.action = Icmpv6Action.invalid;
            return res;
        }
        Icmpv6Header reply = hdr;
        reply.type = ICMPV6_ECHO_REPLY;
        reply.checksum = 0;

        auto outSlice = MutPacketSlice(txIcmpBuf[0 .. icmpPayload.length]);
        if (!writeIcmpv6Header(outSlice, reply))
        {
            res.action = Icmpv6Action.invalid;
            return res;
        }
        const(ubyte)[] echoData = icmpPayload[ICMPV6_HLEN .. $];
        if (echoData.length > 0 && !outSlice.writeBytes(echoData))
        {
            res.action = Icmpv6Action.invalid;
            return res;
        }
        ushort csum = icmpv6Checksum(replySrcIp, ipHdr.srcAddr, txIcmpBuf[0 .. icmpPayload.length]);
        txIcmpBuf[2] = cast(ubyte)(csum >> 8);
        txIcmpBuf[3] = cast(ubyte)(csum & 0xFF);
        res.action = Icmpv6Action.sendReply;
        res.txLen = icmpPayload.length;
        return res;
    }

    // NDP messages require Hop Limit == 255 and Code == 0 (RFC 4861 §7.1).
    if (hdr.type == ICMPV6_NEIGHBOR_SOLICIT)
    {
        if (ipHdr.hopLimit != 255 || hdr.code != 0)
        {
            res.action = Icmpv6Action.invalid;
            return res;
        }
        res.action = Icmpv6Action.ndpNs;
        return res;
    }
    if (hdr.type == ICMPV6_NEIGHBOR_ADVERT)
    {
        if (ipHdr.hopLimit != 255 || hdr.code != 0)
        {
            res.action = Icmpv6Action.invalid;
            return res;
        }
        res.action = Icmpv6Action.ndpNa;
        return res;
    }
    if (hdr.type == ICMPV6_ROUTER_ADVERT)
    {
        if (ipHdr.hopLimit != 255 || hdr.code != 0)
        {
            res.action = Icmpv6Action.invalid;
            return res;
        }
        res.action = Icmpv6Action.ndpRa;
        return res;
    }

    if (hdr.type == ICMPV6_PACKET_TOO_BIG || hdr.type == ICMPV6_DEST_UNREACH
            || hdr.type == ICMPV6_TIME_EXCEEDED || hdr.type == ICMPV6_PARAM_PROBLEM)
    {
        if (icmpPayload.length < ICMPV6_HLEN + IPV6_HLEN)
        {
            res.action = Icmpv6Action.invalid;
            return res;
        }
        auto innerSlice = PacketSlice(icmpPayload[ICMPV6_HLEN .. $]);
        Ipv6Header innerIp;
        if (!parseIpv6Header(innerSlice, innerIp) || !innerIp.isValid())
        {
            res.action = Icmpv6Action.invalid;
            return res;
        }
        res.errorType = hdr.type;
        res.errorCode = hdr.code;
        res.origSrcIp = innerIp.srcAddr;
        res.origDstIp = innerIp.dstAddr;
        res.origProtocol = innerIp.nextHeader;
        if ((innerIp.nextHeader == IPPROTO_TCP || innerIp.nextHeader == IPPROTO_UDP)
                && innerSlice.remaining() >= 4)
        {
            const(ubyte)[] ports = innerSlice.data();
            res.origSrcPort = readU16BE(ports[0 .. 2]);
            res.origDstPort = readU16BE(ports[2 .. 4]);
            // RFC 5927 section 4.1 needs the quoted sequence number too.
            // A TCP quote carries it right after the port pair. [Ticket 3610db37d5]
            if (innerIp.nextHeader == IPPROTO_TCP && innerSlice.remaining() >= 8)
            {
                res.origSeq = readU32BE(ports[4 .. 8]);
                res.origSeqValid = true;
            }
        }
        if (hdr.type == ICMPV6_PACKET_TOO_BIG)
        {
            // RFC 4443 §3.2: Packet Too Big code must be 0.
            if (hdr.code != 0)
            {
                res.action = Icmpv6Action.invalid;
                return res;
            }
            res.nextHopMtu = hdr.restU32();
            res.action = Icmpv6Action.pmtuUpdate;
        }
        else
        {
            res.action = Icmpv6Action.errorReceived;
        }
        return res;
    }

    res.action = Icmpv6Action.none;
    return res;
}

/// Builds an ICMPv6 error payload in `txIcmpBuf`, enforcing RFC 4443 §2.4 suppression rules
/// and the 1280-byte IPv6 minimum-MTU packet cap. Returns 0 when suppressed or buffer too small.
size_t buildIcmpv6Error(ubyte type, ubyte code, uint restU32,
        const ref Ipv6Header origHdr, const(ubyte)[] origPacket,
        const ref ubyte[16] srcIp, const ref ubyte[16] dstIp, ubyte[] txIcmpBuf)
{
    // RFC 4443 §2.4(e.3): never send ICMPv6 error in response to multicast destination
    // except Packet Too Big or Parameter Problem Code 2.
    if (isMulticastIp6(origHdr.dstAddr))
    {
        immutable bool allowed = (type == ICMPV6_PACKET_TOO_BIG)
            || (type == ICMPV6_PARAM_PROBLEM && code == ICMPV6_PP_UNKNOWN_OPT);
        if (!allowed)
            return 0;
    }

    // Cap total IPv6 packet at IPV6_MIN_MTU (1280 bytes) per RFC 4443 §2.4(c).
    immutable size_t maxIcmpLen = IPV6_MIN_MTU - IPV6_HLEN;
    size_t copyLen = origPacket.length;
    if (ICMPV6_HLEN + copyLen > maxIcmpLen)
        copyLen = maxIcmpLen - ICMPV6_HLEN;
    immutable size_t totalIcmp = ICMPV6_HLEN + copyLen;
    if (txIcmpBuf.length < totalIcmp)
        return 0;

    Icmpv6Header hdr;
    hdr.type = type;
    hdr.code = code;
    hdr.restU32 = restU32;
    hdr.checksum = 0;

    auto m = MutPacketSlice(txIcmpBuf[0 .. totalIcmp]);
    if (!writeIcmpv6Header(m, hdr))
        return 0;
    if (copyLen > 0 && !m.writeBytes(origPacket[0 .. copyLen]))
        return 0;

    ushort csum = icmpv6Checksum(srcIp, dstIp, txIcmpBuf[0 .. totalIcmp]);
    txIcmpBuf[2] = cast(ubyte)(csum >> 8);
    txIcmpBuf[3] = cast(ubyte)(csum & 0xFF);
    return totalIcmp;
}

unittest
{
    static immutable ubyte[16] src = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    static immutable ubyte[16] dst = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    Ipv6Header ip;
    ip.setVerTcFlow(6, 0, 0);
    ip.payloadLength = 12;
    ip.nextHeader = 58;
    ip.hopLimit = 64;
    ip.srcAddr = src;
    ip.dstAddr = dst;

    ubyte[12] echoReq = [ICMPV6_ECHO_REQUEST, 0, 0, 0, 0x00, 0x42, 0x00, 0x01, 1, 2, 3, 4];
    ushort c = icmpv6Checksum(src, dst, echoReq[]);
    echoReq[2] = cast(ubyte)(c >> 8);
    echoReq[3] = cast(ubyte)(c & 0xFF);

    ubyte[64] txBuf;
    auto r = processIcmpv6Packet(ip, echoReq[], txBuf[], dst);
    assert(r.action == Icmpv6Action.sendReply && r.txLen == 12);
    assert(txBuf[0] == ICMPV6_ECHO_REPLY);
    assert(icmpv6Checksum(dst, src, txBuf[0 .. 12]) == 0);

    // NDP with Hop Limit != 255 must be rejected as invalid
    ubyte[24] fakeNs;
    fakeNs[0] = ICMPV6_NEIGHBOR_SOLICIT;
    ushort nc = icmpv6Checksum(src, dst, fakeNs[]);
    fakeNs[2] = cast(ubyte)(nc >> 8);
    fakeNs[3] = cast(ubyte)(nc & 0xFF);
    auto r2 = processIcmpv6Packet(ip, fakeNs[], txBuf[], dst);
    assert(r2.action == Icmpv6Action.invalid);
}

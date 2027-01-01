/// ICMP echo and error packet processing (RFC 792 / RFC 1191).
module netkraft.net.ipv4.icmp;

import netkraft.net.wire.checksum : internetChecksum, verifyChecksum;
import netkraft.net.wire.endian : readU16BE, writeU16BE;
import netkraft.net.wire.headers : ICMP_DEST_UNREACH, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ICMP_HLEN, ICMP_TIME_EXCEEDED,
    IPPROTO_TCP, IPV4_HLEN_MIN, IcmpHeader, Ipv4Header, parseIcmpHeader, parseIpv4Header, writeIcmpHeader;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;

@safe @nogc nothrow pure:

/// ICMP Destination Unreachable codes.
enum ubyte ICMP_CODE_NET_UNREACH = 0;
enum ubyte ICMP_CODE_HOST_UNREACH = 1;
enum ubyte ICMP_CODE_PROTO_UNREACH = 2;
enum ubyte ICMP_CODE_PORT_UNREACH = 3;
enum ubyte ICMP_CODE_FRAG_NEEDED = 4;

/// ICMP Time Exceeded codes.
enum ubyte ICMP_CODE_TTL_EXCEEDED = 0;
enum ubyte ICMP_CODE_FRAG_REASSEMBLY = 1;

/// Action returned after processing an incoming ICMP packet.
enum IcmpAction : ubyte
{
    none = 0,
    sendReply = 1,
    pmtuUpdate = 2,
    errorReceived = 3,
    invalid = 4,
}

/// Parsed outcome of an incoming ICMP message.
struct IcmpProcessResult
{
    IcmpAction action;
    ubyte errorType;
    ubyte errorCode;
    ushort nextHopMtu;
    ubyte[4] origSrcIp;
    ubyte[4] origDstIp;
    ubyte origProtocol;
    ushort origSrcPort;
    ushort origDstPort;
    /// Quoted TCP sequence number. Valid only when origSeqValid holds
    /// (quoted protocol is TCP and the quote carries the full 8-byte
    /// TCP prefix). [Ticket 3610db37d5]
    uint origSeq;
    bool origSeqValid;
    size_t txLen;
}

/// Processes an incoming ICMP message and builds an Echo Reply in txIcmpBuf if needed.
IcmpProcessResult processIcmpPacket(const(ubyte)[] icmpPayload, ubyte[] txIcmpBuf)
{
    IcmpProcessResult res;
    if (icmpPayload.length < ICMP_HLEN)
    {
        res.action = IcmpAction.invalid;
        return res;
    }

    if (!verifyChecksum(icmpPayload))
    {
        res.action = IcmpAction.invalid;
        return res;
    }

    auto slice = PacketSlice(icmpPayload);
    IcmpHeader hdr;
    if (!parseIcmpHeader(slice, hdr))
    {
        res.action = IcmpAction.invalid;
        return res;
    }

    if (hdr.type == ICMP_ECHO_REQUEST && hdr.code == 0)
    {
        if (txIcmpBuf.length < icmpPayload.length)
        {
            res.action = IcmpAction.invalid;
            return res;
        }

        IcmpHeader reply = hdr;
        reply.type = ICMP_ECHO_REPLY;
        reply.code = 0;
        reply.checksum(0);

        auto outSlice = MutPacketSlice(txIcmpBuf[0 .. icmpPayload.length]);
        if (!writeIcmpHeader(outSlice, reply))
        {
            res.action = IcmpAction.invalid;
            return res;
        }
        if (!outSlice.writeBytes(slice.data()))
        {
            res.action = IcmpAction.invalid;
            return res;
        }

        ushort csum = internetChecksum(txIcmpBuf[0 .. icmpPayload.length]);
        writeU16BE(txIcmpBuf[2 .. 4], csum);

        res.action = IcmpAction.sendReply;
        res.txLen = icmpPayload.length;
        return res;
    }

    if (hdr.type == ICMP_DEST_UNREACH || hdr.type == ICMP_TIME_EXCEEDED)
    {
        res.errorType = hdr.type;
        res.errorCode = hdr.code;
        if (hdr.type == ICMP_DEST_UNREACH && hdr.code == ICMP_CODE_FRAG_NEEDED)
        {
            res.nextHopMtu = readU16BE(hdr.restBytes[2 .. 4]);
            res.action = IcmpAction.pmtuUpdate;
        }
        else
        {
            res.action = IcmpAction.errorReceived;
        }

        parseQuotedIpv4(slice.data(), res);
        return res;
    }

    res.action = IcmpAction.none;
    return res;
}

/// Builds an ICMP error message quoting the original IPv4 header and up to 8 payload bytes.
bool buildIcmpError(ubyte type, ubyte code, ushort nextHopMtu,
        const(ubyte)[] origIpPacket, ubyte[] txIcmpBuf, out size_t txLen)
{
    txLen = 0;
    if (origIpPacket.length < IPV4_HLEN_MIN)
        return false;

    auto ipSlice = PacketSlice(origIpPacket);
    Ipv4Header origHdr;
    if (!parseIpv4Header(ipSlice, origHdr) || !origHdr.isValid())
        return false;

    size_t origIhl = origHdr.headerLength();
    if (origIhl > origIpPacket.length)
        return false;

    size_t maxQuote = origIhl + 8;
    size_t quoteLen = origIpPacket.length < maxQuote ? origIpPacket.length : maxQuote;
    size_t totalLen = ICMP_HLEN + quoteLen;

    if (txIcmpBuf.length < totalLen)
        return false;

    IcmpHeader icmp;
    icmp.type = type;
    icmp.code = code;
    icmp.checksum(0);
    icmp.restBytes[0] = 0;
    icmp.restBytes[1] = 0;
    icmp.restBytes[2] = cast(ubyte)(nextHopMtu >> 8);
    icmp.restBytes[3] = cast(ubyte)(nextHopMtu & 0xFF);

    auto outSlice = MutPacketSlice(txIcmpBuf[0 .. totalLen]);
    if (!writeIcmpHeader(outSlice, icmp))
        return false;
    if (!outSlice.writeBytes(origIpPacket[0 .. quoteLen]))
        return false;

    ushort csum = internetChecksum(txIcmpBuf[0 .. totalLen]);
    writeU16BE(txIcmpBuf[2 .. 4], csum);
    txLen = totalLen;
    return true;
}

/// Returns true when the ICMP type is an error message (never reply with an error to an error).
bool isIcmpErrorType(ubyte type)
{
    return type == ICMP_DEST_UNREACH || type == ICMP_TIME_EXCEEDED || type == 4
        || type == 5 || type == 12;
}

private void parseQuotedIpv4(const(ubyte)[] quoted, ref IcmpProcessResult res)
{
    auto qSlice = PacketSlice(quoted);
    Ipv4Header qHdr;
    if (!parseIpv4Header(qSlice, qHdr) || !qHdr.isValid())
        return;

    res.origSrcIp = qHdr.srcAddr;
    res.origDstIp = qHdr.dstAddr;
    res.origProtocol = qHdr.protocol;

    size_t optLen = qHdr.headerLength() - IPV4_HLEN_MIN;
    if (!qSlice.skip(optLen))
        return;

    if (qSlice.remaining() >= 4)
    {
        ushort sPort;
        ushort dPort;
        if (qSlice.takeU16BE(sPort) && qSlice.takeU16BE(dPort))
        {
            res.origSrcPort = sPort;
            res.origDstPort = dPort;
        }
        // RFC 5927 section 4.1 needs the quoted sequence number too.
        // A TCP quote carries it right after the port pair. [Ticket 3610db37d5]
        if (qHdr.protocol == IPPROTO_TCP)
        {
            uint seq;
            if (qSlice.takeU32BE(seq))
            {
                res.origSeq = seq;
                res.origSeqValid = true;
            }
        }
    }
}

unittest
{
    // Build an ICMP Echo Request and verify Echo Reply generation.
    ubyte[16] echoReq;
    echoReq[0] = ICMP_ECHO_REQUEST;
    echoReq[1] = 0;
    echoReq[2] = 0;
    echoReq[3] = 0;
    echoReq[4] = 0x12; // id = 0x1234
    echoReq[5] = 0x34;
    echoReq[6] = 0x00; // seq = 1
    echoReq[7] = 0x01;
    ubyte[8] echoPayload = [1, 2, 3, 4, 5, 6, 7, 8];
    echoReq[8 .. 16] = echoPayload[];
    ushort csum = internetChecksum(echoReq[]);
    writeU16BE(echoReq[2 .. 4], csum);

    ubyte[64] txBuf;
    auto res = processIcmpPacket(echoReq[], txBuf[]);
    assert(res.action == IcmpAction.sendReply);
    assert(res.txLen == 16);
    assert(txBuf[0] == ICMP_ECHO_REPLY);
    assert(txBuf[4] == 0x12 && txBuf[5] == 0x34);
    assert(txBuf[6] == 0x00 && txBuf[7] == 0x01);
    assert(verifyChecksum(txBuf[0 .. res.txLen]));

    // Build an ICMP Fragmentation Needed error and parse it back.
    ubyte[28] origIp = 0;
    origIp[0] = 0x45; // v4, IHL=5
    writeU16BE(origIp[2 .. 4], 28);
    origIp[8] = 64;
    origIp[9] = 6; // TCP
    ubyte[4] ipSrcOctets = [10, 0, 2, 15];
    ubyte[4] ipDstOctets = [93, 184, 216, 34];
    origIp[12 .. 16] = ipSrcOctets[];
    origIp[16 .. 20] = ipDstOctets[];
    writeU16BE(origIp[20 .. 22], 12345); // srcPort
    writeU16BE(origIp[22 .. 24], 80); // dstPort

    ubyte[64] errBuf;
    size_t errLen;
    assert(buildIcmpError(ICMP_DEST_UNREACH, ICMP_CODE_FRAG_NEEDED, 1400,
            origIp[], errBuf[], errLen));
    assert(errLen == ICMP_HLEN + 28);
    assert(verifyChecksum(errBuf[0 .. errLen]));

    auto errRes = processIcmpPacket(errBuf[0 .. errLen], txBuf[]);
    assert(errRes.action == IcmpAction.pmtuUpdate);
    assert(errRes.nextHopMtu == 1400);
    assert(errRes.origDstIp == [93, 184, 216, 34]);
    assert(errRes.origProtocol == 6);
    assert(errRes.origSrcPort == 12345);
    assert(errRes.origDstPort == 80);
}

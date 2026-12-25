/// Dual-stack Layer 3 facade combining `Ipv4Stack` and `Ipv6Stack` (`Ticket 697ed8dc39`).
module netkraft.net.dual_stack;

import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4DispatchResult, Ipv4Stack;
import netkraft.net.ipv6.dispatch : Ipv6Config, Ipv6DispatchResult, Ipv6Stack;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_ARP, ETH_P_IP, ETH_P_IPV6,
    EthHeader, TCP_HLEN_MIN, parseEthHeader;
import netkraft.net.wire.ipv6 : IPV6_HLEN, IPV6_MIN_MTU;
import netkraft.net.wire.slice : PacketSlice;

@safe @nogc nothrow:

/// Minimum TCP MSS over IPv6 (1280 - 40 - 20 = 1220, RFC 8200 / RFC 9293).
enum ushort IPV6_TCP_MSS_MIN = IPV6_MIN_MTU - IPV6_HLEN - TCP_HLEN_MIN;

/// Default TCP MSS over IPv6 on 1500-byte Ethernet (1500 - 40 - 20 = 1440).
enum ushort IPV6_TCP_MSS_DEFAULT = 1500 - IPV6_HLEN - TCP_HLEN_MIN;

/// Computes the IPv6 TCP MSS from an interface or path MTU, clamped to `IPV6_TCP_MSS_MIN`.
ushort ipv6TcpMss(ushort mtu) pure
{
    if (mtu <= IPV6_MIN_MTU)
        return IPV6_TCP_MSS_MIN;
    return cast(ushort)(mtu - IPV6_HLEN - TCP_HLEN_MIN);
}

/// Dual-stack frame family tag.
enum DualRxFamily : ubyte
{
    none = 0,
    ipv4 = 4,
    ipv6 = 6,
}

/// Unified result of `DualStack.receiveFrame`.
struct DualDispatchResult
{
    DualRxFamily family;
    Ipv4DispatchResult v4;
    Ipv6DispatchResult v6;

    size_t txLen() const pure
    {
        if (family == DualRxFamily.ipv4)
            return v4.txLen;
        if (family == DualRxFamily.ipv6)
            return v6.txLen;
        return 0;
    }
}

/// Dual-stack Layer 2/3 stack owning both `Ipv4Stack` and `Ipv6Stack`.
struct DualStack
{
@safe @nogc nothrow:
    Ipv4Stack v4;
    Ipv6Stack v6;
    bool v4Enabled;
    bool v6Enabled;

    /// Initializes the IPv4 side.
    bool initV4(const ref Ipv4Config cfg) pure
    {
        if (!v4.init(cfg))
            return false;
        v4Enabled = true;
        return true;
    }

    /// Initializes the IPv6 side.
    bool initV6(const ref Ipv6Config cfg, ulong nowMs = 0) pure
    {
        if (!v6.init(cfg, nowMs))
            return false;
        v6Enabled = true;
        return true;
    }

    /// True when both IPv4 and IPv6 are initialized.
    bool isDualStack() const pure
    {
        return v4Enabled && v6Enabled;
    }

    /// Demultiplexes an Ethernet frame by EtherType to `v4` or `v6`.
    DualDispatchResult receiveFrame(const(ubyte)[] rxFrame, ulong nowMs,
            ubyte[] txFrameBuf, const bool hwCsumValid = false)
    {
        DualDispatchResult res;
        auto s = PacketSlice(rxFrame);
        EthHeader eth;
        if (!parseEthHeader(s, eth))
            return res;

        immutable ushort et = eth.etherType();
        if (et == ETH_P_IP || et == ETH_P_ARP)
        {
            if (!v4Enabled)
                return res;
            res.family = DualRxFamily.ipv4;
            res.v4 = v4.receiveFrame(rxFrame, nowMs, txFrameBuf, hwCsumValid);
            return res;
        }
        if (et == ETH_P_IPV6)
        {
            if (!v6Enabled)
                return res;
            res.family = DualRxFamily.ipv6;
            res.v6 = v6.receiveFrame(rxFrame, nowMs, txFrameBuf, hwCsumValid);
            return res;
        }
        return res;
    }

    /// Ticks IPv4 cache expiry and IPv6 DAD/NDP timers when enabled.
    size_t tickTimers(ulong nowMs, ubyte[] txFrameBuf)
    {
        v4.arp.expire(nowMs);
        v4.pmtu.expire(nowMs);
        if (!v6Enabled)
            return 0;
        return v6.tickTimers(nowMs, txFrameBuf);
    }
}

unittest
{
    static assert(IPV6_TCP_MSS_MIN == 1220);
    static assert(IPV6_TCP_MSS_DEFAULT == 1440);
    assert(ipv6TcpMss(1500) == 1440);
    assert(ipv6TcpMss(1280) == 1220);
    assert(ipv6TcpMss(900) == 1220);

    DualStack ds;
    Ipv4Config c4;
    c4.localIp = [10, 88, 0, 2];
    c4.netmask = [255, 255, 255, 0];
    c4.localMac = [0x02, 0, 0, 0, 0, 1];
    Ipv6Config c6;
    c6.localIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    c6.localMac = [0x02, 0, 0, 0, 0, 1];
    assert(ds.initV4(c4));
    assert(ds.initV6(c6));
    assert(ds.isDualStack());
}

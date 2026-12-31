/// Run-to-completion pump for the host platform (ticket 890759119f).
///
/// HostRuntime glues Ipv4Stack and SocketTable to a NetDevice and
/// runs the same pump order the Unikraft guest uses: drain device
/// reads, ingest each frame, then fire every due timer. Every produced
/// frame goes to a caller-supplied sink, so an app writes it to the
/// device, records it, or both. The pump owns no app logic and no test
/// logic; apps drive it once per poll round with a clock value they
/// read themselves.
module netkraft.plat.host.runtime;

import netkraft.meta.config : AppLimits;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.ipv6.dispatch : Ipv6Config, Ipv6Stack;
import netkraft.net.tcp.endpoint : TcpEndpointT;
import netkraft.net.udp.endpoint : UdpEndpointT;
import netkraft.plat.host.device;
import netkraft.plat.host.raw_rx : repairDeferredChecksum;
import netkraft.plat.host.tuntap : readFrame, writeFrame;
import netkraft.posix.socket;

@safe @nogc nothrow:

/// Largest frame the pump stages: 1500 MTU + 14 Ethernet + 4 VLAN + 4 FCS.
enum size_t HOST_FRAME_MAX = 1522;

/// Maximum RX frames drained per step() call to prevent timer starvation.
enum size_t MAX_RX_PER_STEP = 64;

/// Emits one produced frame. The sink is @trusted so host code can
/// bridge C descriptors through a pointer context; the runtime only
/// calls through it.
alias FrameSink = void function(const(ubyte)[] frame, void* ctx) @trusted @nogc nothrow;

/// The default sink: write the frame to the device. ctx is a NetDevice*.
@trusted void deviceSink(const(ubyte)[] frame, void* ctx)
{
    writeFrame((*cast(NetDevice*) ctx).txFd, frame);
}

/// Owns one stack instance wired to one device. Exactly one owner
/// drives it, matching the single-threaded core invariant.
struct HostRuntime
{
@safe @nogc nothrow:
    Ipv4Stack stack;
    Ipv6Stack stack6;
    bool hasIpv6;
    UdpEndpointT!AppLimits udp;
    TcpEndpointT!AppLimits tcp;
    // AppLimits, not the plain SocketTable alias: the alias carries
    // the small test profile (8 TCP slots, backlog 4, 16 TIME_WAIT),
    // which cannot hold a benchmark's concurrency and wedges the
    // accept path under connection churn. The Unikraft runtime uses
    // the same AppLimits profile; -d-version=NETKRAFT_SERVE_LIMITS
    // selects the serve profile. [Ticket 4cc35e1a32]
    SocketTableT!AppLimits tbl;
    NetDevice dev;
    ubyte[HOST_FRAME_MAX] rx;
    ubyte[HOST_FRAME_MAX] tx;

    /// Wires the stack and socket table onto dev. The runtime takes
    /// ownership of dev and closes it in close().
    bool init(ref Ipv4Config cfg, NetDevice d)
    {
        dev = d;
        hasIpv6 = false;
        if (!stack.init(cfg))
            return false;
        return tbl.link(&stack, &udp, &tcp);
    }

    /// Wires both IPv4 and IPv6 stacks onto dev for dual-stack host operation (`Ticket 953a1254cf`).
    bool initDual(ref Ipv4Config cfg4, ref Ipv6Config cfg6, NetDevice d, ulong nowMs = 0)
    {
        dev = d;
        if (!stack.init(cfg4))
            return false;
        if (!stack6.init(cfg6, nowMs))
            return false;
        if (!tbl.link(&stack, &udp, &tcp))
            return false;
        if (!tbl.linkV6(&stack6))
            return false;
        hasIpv6 = true;
        return true;
    }

    /// Runs one pump round at nowMs: every readable frame is ingested
    /// and every due timer fires, each producing at most one sunk
    /// frame per emit. Returns the number of frames sunk. A hard read
    /// error ends the drain; the caller checks errno.
    size_t step(ulong nowMs, FrameSink sink, void* ctx)
    {
        size_t sunk;
        size_t rxCount;
        while (rxCount < MAX_RX_PER_STEP)
        {
            const ptrdiff_t n = readFrame(dev.rxFd, rx[]);
            if (n <= 0) // 0: nothing readable; -1: hard error
                break;
            rxCount += 1;
            if (dev.kind == DeviceKind.raw)
                repairDeferredChecksum(rx[0 .. n]); // [Ticket 5e6d6ed0e7]
            const size_t txLen = tbl.ingest(rx[0 .. n], nowMs, tx[]);
            if (txLen > 0)
            {
                sink(tx[0 .. txLen], ctx);
                sunk += 1;
            }
        }
        size_t fired = 1;
        while (fired != 0)
        {
            size_t txLen;
            fired = tbl.tickTimers(nowMs, tx[], txLen);
            if (txLen > 0)
            {
                sink(tx[0 .. txLen], ctx);
                sunk += 1;
            }
        }
        return sunk;
    }

    /// Releases the device. The stack and table hold no OS resources.
    void close()
    {
        dev.close();
    }
}

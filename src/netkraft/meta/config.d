/// Compile-time determinization policy and RFC 6528 hooks for NetKraft.
module netkraft.meta.config;

@safe @nogc nothrow pure:

/// Target operating system architecture modeled in Netsem predicates.
enum TargetArch : ubyte
{
    bsd,
    linux,
    windows
}

/// The selectable congestion controller (ticket af835536c0). The
/// implementations live in netkraft.net.tcp.congestion.
enum CongestionAlgo : ubyte
{
    newReno,
    cubic,
    bbr,
}

/// Strategy for resolving initial send sequence numbers (ISS).
enum IssStrategy : ubyte
{
    rfc6528SipHash,
    monotonicCounter,
    fixedTestSeed
}

/// Compile-time policy that resolves Netsem non-determinism into deterministic behavior.
struct DeterminizationPolicy
{
    /// Target OS behavior flags. BSD is the default architecture.
    TargetArch targetArch = TargetArch.bsd;
    bool bsd_arch = true;
    bool linux_arch = false;
    bool windows_arch = false;

    /// Delayed ACK strategy thresholds (RFC 1122 / RFC 5681).
    bool delackEnabled = true;
    uint delackTimeoutMs = 200;
    uint delackEveryNSegs = 2;
    bool delackImmediateOnOobOrFin = true;

    /// Deterministic ISS and RFC 6528 clock parameters.
    IssStrategy issStrategy = IssStrategy.rfc6528SipHash;
    uint issFixedSeed = 0x1000_0000u;
    ulong issTickQuantumNs = 4_000u;

    /// Rule priority and TCP option negotiation defaults.
    bool preferFastPath = true;
    bool allowTimeWaitReuse = true;
    bool enableTimestamps = true;
    bool enableWindowScale = true;
    ubyte defaultRcvScale = 4;
    uint defaultAdvmss = 1460;

    /// Congestion controller selection (ticket af835536c0). NewReno is
    /// the default, matching the model's RFC 5681/6582 behaviour.
    CongestionAlgo ccAlgo = CongestionAlgo.newReno;

    /// Duplicate-ACK threshold that starts fast retransmit
    /// (reno_dupseg = 3 in TCP1_params.lem, RFC 5681 section 3.2).
    ubyte dupSegThreshold = 3;
}

/// Default compile-time determinization policy.
enum DeterminizationPolicy defaultPolicy = DeterminizationPolicy.init;

/// Compile-time socket table and buffer limits profile.
struct SocketLimits
{
    uint maxUdp = 8;
    uint maxTcp = 8;
    uint listenBacklog = 4;
    uint txRingBytes = 2048;
    uint rxRingBytes = 2048;
    uint maxTimeWait = 16;
    bool externalRings = false;
    /// UDP receive queue depth per socket. With externalRings this is the
    /// upper bound of the runtime depth (NETKRAFT_UDP_RING_PKTS).
    uint udpRxQueueLen = 4;
}

/// Small limits profile for stack-allocated tests and packet replay.
enum SocketLimits TestLimits = SocketLimits(8, 8, 4, 2048, 2048, 16);

/// Larger runtime limits profile for Unikraft guests and samples.
enum SocketLimits RuntimeLimits = SocketLimits(32, 64, 32, 16384, 16384, 256, false, 32);

/// Serve profile for HTTP workloads: listener and children together
/// hold 2048 TCP descriptors, one listener queues a backlog of 1024,
/// and the 2MSL table recycles 2048 connections. Rings carry 4 KiB,
/// which fits twelve 327 B responses plus ACK slack. The static data
/// image grows by about 40 MiB with this profile. [Ticket a7cd39829e]
enum SocketLimits ServeLimits = SocketLimits(32, 2048, 1024, 4096, 4096, 2048, false, 32);

/// High-scale Linux host profile: 16,384 TCP slots per shard (65,536 across
/// 4 shards), 4096 listen backlog, 16,384 2MSL records, and external mmap
/// TX/RX ring arenas sized at runtime (64 KiB default, up to 4 MiB).
enum SocketLimits ScaleLimits = SocketLimits(64, 16384, 4096, 65536, 65536, 16384, true, 4096);

/// Profile an app instantiates. The default is RuntimeLimits. Build
/// with -d-version=NETKRAFT_SERVE_LIMITS for the serve profile, or
/// -d-version=NETKRAFT_TEST_LIMITS for the small test profile.
/// [Ticket a7cd39829e]
version (NETKRAFT_SERVE_LIMITS)
    enum SocketLimits AppLimits = ServeLimits;
else version (NETKRAFT_TEST_LIMITS)
    enum SocketLimits AppLimits = TestLimits;
else
    enum SocketLimits AppLimits = RuntimeLimits;

/// Validates a SocketLimits profile at compile time. Ring and backlog
/// capacities must be powers of two: the hot paths index them with
/// bitmasks instead of modulo. [Ticket 7aaa4d588c]
bool isValidSocketLimits(SocketLimits limits)
{
    if (limits.maxUdp == 0 || limits.maxTcp == 0)
        return false;
    if (limits.maxUdp > uint.max - limits.maxTcp)
        return false;
    if (limits.maxUdp + limits.maxTcp > int.max)
        return false;
    if (limits.listenBacklog == 0 || limits.listenBacklog > limits.maxTcp)
        return false;
    if (limits.txRingBytes == 0 || (limits.txRingBytes & (limits.txRingBytes - 1)) != 0)
        return false;
    if (limits.rxRingBytes == 0 || (limits.rxRingBytes & (limits.rxRingBytes - 1)) != 0)
        return false;
    if ((limits.listenBacklog & (limits.listenBacklog - 1)) != 0)
        return false;
    if (limits.maxTimeWait == 0)
        return false;
    if (limits.udpRxQueueLen == 0 || limits.udpRxQueueLen > 4096)
        return false;
    if (limits.externalRings && (limits.udpRxQueueLen & (limits.udpRxQueueLen - 1)) != 0)
        return false;
    return true;
}

static assert(isValidSocketLimits(TestLimits));
static assert(isValidSocketLimits(RuntimeLimits));
static assert(isValidSocketLimits(ServeLimits));
static assert(isValidSocketLimits(ScaleLimits));
static assert(ServeLimits.maxTcp >= 1024 && ServeLimits.listenBacklog >= 1024);
static assert(ScaleLimits.maxTcp == 16384 && ScaleLimits.externalRings);

/// Validates a DeterminizationPolicy at compile time.
bool isValidPolicy(DeterminizationPolicy policy)
{
    // Exactly one target architecture flag must be active.
    int activeArchCount = (policy.bsd_arch ? 1 : 0) + (policy.linux_arch
            ? 1 : 0) + (policy.windows_arch ? 1 : 0);
    if (activeArchCount != 1)
        return false;
    final switch (policy.targetArch)
    {
    case TargetArch.bsd:
        if (!policy.bsd_arch)
            return false;
        break;
    case TargetArch.linux:
        if (!policy.linux_arch)
            return false;
        break;
    case TargetArch.windows:
        if (!policy.windows_arch)
            return false;
        break;
    }

    if (policy.delackTimeoutMs == 0 || policy.delackTimeoutMs > 500)
        return false;
    if (policy.delackEveryNSegs == 0)
        return false;
    if (policy.issTickQuantumNs == 0)
        return false;
    if (policy.defaultRcvScale > 14)
        return false;
    if (policy.defaultAdvmss < 64 || policy.defaultAdvmss > 65495)
        return false;
    if (policy.dupSegThreshold < 1 || policy.dupSegThreshold > 16)
        return false;

    return true;
}

static assert(isValidPolicy(defaultPolicy));

/// Decides if the stack should send an immediate ACK instead of arming tt_delack.
bool shouldAckImmediately(bool hasSynOrFin, bool isOutOfOrder, uint unackedSegs,
        DeterminizationPolicy policy = defaultPolicy)
{
    if (!policy.delackEnabled)
        return true;
    if (policy.delackImmediateOnOobOrFin && hasSynOrFin)
        return true;
    if (isOutOfOrder)
        return true;
    return unackedSegs >= policy.delackEveryNSegs;
}

/// Returns the delayed ACK timeout in milliseconds, or 0 when immediate ACK is required.
uint selectDelayedAckMs(bool hasSynOrFin, bool isOutOfOrder, uint unackedSegs,
        DeterminizationPolicy policy = defaultPolicy)
{
    if (shouldAckImmediately(hasSynOrFin, isOutOfOrder, unackedSegs, policy))
        return 0;
    return policy.delackTimeoutMs;
}

private ulong rotl64(ulong x, uint b)
{
    return (x << b) | (x >> (64 - b));
}

private void sipRound(ref ulong v0, ref ulong v1, ref ulong v2, ref ulong v3)
{
    v0 += v1;
    v1 = rotl64(v1, 13);
    v1 ^= v0;
    v0 = rotl64(v0, 32);
    v2 += v3;
    v3 = rotl64(v3, 16);
    v3 ^= v2;
    v0 += v3;
    v3 = rotl64(v3, 21);
    v3 ^= v0;
    v2 += v1;
    v1 = rotl64(v1, 17);
    v1 ^= v2;
    v2 = rotl64(v2, 32);
}

private ulong readLe64(const(ubyte)[] bytes)
{
    ulong v = 0;
    foreach (i; 0 .. 8)
        v |= cast(ulong)(bytes[i]) << (i * 8);
    return v;
}

/// Computes a deterministic SipHash-2-4 digest over a 12-byte connection tuple.
ulong sipHash24Tuple(uint localIp, ushort localPort, uint remoteIp,
        ushort remotePort, const(ubyte[16]) secretKey)
{
    ulong k0 = readLe64(secretKey[0 .. 8]);
    ulong k1 = readLe64(secretKey[8 .. 16]);

    ulong v0 = 0x736f6d6570736575UL ^ k0;
    ulong v1 = 0x646f72616e646f6dUL ^ k1;
    ulong v2 = 0x6c7967656e657261UL ^ k0;
    ulong v3 = 0x7465646279746573UL ^ k1;

    ulong m0 = cast(ulong) localIp | (cast(ulong) remoteIp << 32);
    v3 ^= m0;
    sipRound(v0, v1, v2, v3);
    sipRound(v0, v1, v2, v3);
    v0 ^= m0;

    // Second block includes ports and SipHash length byte (12 bytes = 0x0c).
    ulong m1 = (cast(ulong) 12 << 56) | cast(ulong) localPort | (cast(ulong) remotePort << 16);
    v3 ^= m1;
    sipRound(v0, v1, v2, v3);
    sipRound(v0, v1, v2, v3);
    v0 ^= m1;

    v2 ^= 0xff;
    sipRound(v0, v1, v2, v3);
    sipRound(v0, v1, v2, v3);
    sipRound(v0, v1, v2, v3);
    sipRound(v0, v1, v2, v3);

    return v0 ^ v1 ^ v2 ^ v3;
}

/// Computes a deterministic Initial Send Sequence (ISS) number per RFC 6528.
uint computeDeterministicIss(uint localIp, ushort localPort, uint remoteIp, ushort remotePort,
        ulong timeNs, const(ubyte[16]) secretKey, DeterminizationPolicy policy = defaultPolicy)
{
    final switch (policy.issStrategy)
    {
    case IssStrategy.fixedTestSeed:
        return policy.issFixedSeed;
    case IssStrategy.monotonicCounter:
        return policy.issFixedSeed + cast(uint)(timeNs / policy.issTickQuantumNs);
    case IssStrategy.rfc6528SipHash:
        ulong timerTicks = timeNs / policy.issTickQuantumNs;
        ulong hash = sipHash24Tuple(localIp, localPort, remoteIp, remotePort, secretKey);
        return cast(uint)(timerTicks + hash);
    }
}

unittest
{
    // Verify BSD default policy.
    static assert(defaultPolicy.bsd_arch == true);
    static assert(!defaultPolicy.linux_arch);
    static assert(!defaultPolicy.windows_arch);
    static assert(defaultPolicy.delackTimeoutMs == 200);
    static assert(defaultPolicy.delackEveryNSegs == 2);

    // Verify delayed ACK strategy thresholds.
    assert(selectDelayedAckMs(false, false, 1) == 200);
    assert(selectDelayedAckMs(false, false, 2) == 0);
    assert(selectDelayedAckMs(true, false, 1) == 0);
    assert(selectDelayedAckMs(false, true, 1) == 0);

    // Verify deterministic RFC 6528 ISS hook at compile time and runtime.
    enum ubyte[16] key = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    enum uint issA = computeDeterministicIss(0x0A000001u, 8080, 0x0A000002u,
                54321, 1_000_000UL, key);
    enum uint issB = computeDeterministicIss(0x0A000001u, 8080, 0x0A000002u,
                54321, 1_000_000UL, key);
    enum uint issC = computeDeterministicIss(0x0A000001u, 8080, 0x0A000002u,
                54322, 1_000_000UL, key);
    static assert(issA == issB);
    static assert(issA != issC);
    assert(issA == issB);
}

@("congestion-control policy fields validate")
unittest
{
    static assert(defaultPolicy.ccAlgo == CongestionAlgo.newReno);
    static assert(defaultPolicy.dupSegThreshold == 3);
    assert(isValidPolicy(defaultPolicy));
    DeterminizationPolicy p = defaultPolicy;
    p.ccAlgo = CongestionAlgo.cubic;
    assert(isValidPolicy(p));
    p.ccAlgo = CongestionAlgo.bbr;
    assert(isValidPolicy(p));
    p.dupSegThreshold = 0;
    assert(!isValidPolicy(p));
    p = defaultPolicy;
    p.dupSegThreshold = 17;
    assert(!isValidPolicy(p));
    p = defaultPolicy;
    p.defaultRcvScale = 15;
    assert(!isValidPolicy(p));
}

@("socket limits profiles validate")
unittest
{
    static assert(isValidSocketLimits(TestLimits));
    static assert(isValidSocketLimits(RuntimeLimits));
    static assert(isValidSocketLimits(ServeLimits));
    assert(TestLimits.maxUdp == 8 && TestLimits.maxTcp == 8);
    assert(TestLimits.listenBacklog == 4 && TestLimits.maxTimeWait == 16);
    assert(RuntimeLimits.maxTcp > 8 && RuntimeLimits.txRingBytes > 2048);
    assert(ServeLimits.maxTcp == 2048 && ServeLimits.listenBacklog == 1024);
    assert(ServeLimits.maxTimeWait == 2048);
    // AppLimits follows the build version flags. Default build:
    // RuntimeLimits. [Ticket a7cd39829e]
    version (NETKRAFT_SERVE_LIMITS)
        assert(AppLimits.maxTcp == 2048);
    else version (NETKRAFT_TEST_LIMITS)
        assert(AppLimits.maxTcp == 8);
    else
        assert(AppLimits.maxTcp == RuntimeLimits.maxTcp);

    SocketLimits bad = TestLimits;
    bad.maxTcp = 0;
    assert(!isValidSocketLimits(bad));
    bad = TestLimits;
    bad.listenBacklog = bad.maxTcp + 1;
    assert(!isValidSocketLimits(bad));
    bad = TestLimits;
    bad.rxRingBytes = 0;
    assert(!isValidSocketLimits(bad));
    // Ring and backlog capacities must be powers of two.
    // [Ticket 7aaa4d588c]
    bad = TestLimits;
    bad.rxRingBytes = 2047;
    assert(!isValidSocketLimits(bad));
    bad = TestLimits;
    bad.txRingBytes = 3000;
    assert(!isValidSocketLimits(bad));
    bad = TestLimits;
    bad.listenBacklog = 6;
    assert(!isValidSocketLimits(bad));
    bad = TestLimits;
    bad.maxTimeWait = 0;
    assert(!isValidSocketLimits(bad));
    bad = TestLimits;
    bad.maxUdp = uint.max;
    bad.maxTcp = 1;
    assert(!isValidSocketLimits(bad));
    bad = TestLimits;
    bad.maxUdp = int.max;
    bad.maxTcp = 1;
    assert(!isValidSocketLimits(bad));

    DeterminizationPolicy badPol = defaultPolicy;
    badPol.targetArch = TargetArch.linux;
    assert(!isValidPolicy(badPol));
}

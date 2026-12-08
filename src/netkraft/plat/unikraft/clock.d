/// Platform clock hooks for Unikraft monotonic and wall-clock time.
module netkraft.plat.unikraft.clock;

@safe @nogc nothrow:

/// Function pointer type returning time in nanoseconds.
alias ClockReadFn = ulong function() @nogc nothrow;

version (Unikraft)
{
    extern (C) @nogc nothrow
    {
        ulong ukplat_monotonic_clock();
        ulong ukplat_wall_clock();
    }

    private ulong unikraftMonotonicNs() @trusted @nogc nothrow
    {
        return ukplat_monotonic_clock();
    }

    private ulong unikraftWallNs() @trusted @nogc nothrow
    {
        return ukplat_wall_clock();
    }
}
else
{
    // Thread-local fallback counter keeps concurrent host tests lock-free.
    private ulong hostTickCounter = 0;

    private ulong hostFallbackMonotonicNs() @trusted @nogc nothrow
    {
        hostTickCounter += 1_000;
        return hostTickCounter;
    }

    private ulong hostFallbackWallNs() @trusted @nogc nothrow
    {
        return 1_700_000_000_000_000_000UL + hostFallbackMonotonicNs();
    }
}

/// Platform clock wrapper with injectable hooks for deterministic testing.
struct PlatformClock
{
@safe @nogc nothrow:
    private ClockReadFn monotonicHook;
    private ClockReadFn wallHook;

    /// Creates a clock using Unikraft hooks or host fallbacks.
    static PlatformClock createDefault()
    {
        PlatformClock clk;
        version (Unikraft)
        {
            clk.monotonicHook = &unikraftMonotonicNs;
            clk.wallHook = &unikraftWallNs;
        }
        else
        {
            clk.monotonicHook = &hostFallbackMonotonicNs;
            clk.wallHook = &hostFallbackWallNs;
        }
        return clk;
    }

    /// Sets custom clock hooks for unit tests or trace replay.
    void setHooks(ClockReadFn mono, ClockReadFn wall)
    {
        monotonicHook = mono;
        wallHook = wall;
    }

    /// Returns monotonic time in nanoseconds.
    ulong monotonicNs() @trusted
    {
        if (monotonicHook !is null)
            return monotonicHook();
        version (Unikraft)
            return ukplat_monotonic_clock();
        else
            return hostFallbackMonotonicNs();
    }

    /// Returns monotonic time in microseconds.
    ulong monotonicUs()
    {
        return monotonicNs() / 1_000UL;
    }

    /// Returns monotonic time in milliseconds.
    ulong monotonicMs()
    {
        return monotonicNs() / 1_000_000UL;
    }

    /// Returns wall-clock time in nanoseconds since the Unix epoch.
    ulong wallNs() @trusted
    {
        if (wallHook !is null)
            return wallHook();
        version (Unikraft)
            return ukplat_wall_clock();
        else
            return hostFallbackWallNs();
    }
}

unittest
{
    static ulong fakeMono = 0;
    static ulong fakeWall = 5_000_000_000UL;

    static ulong readMono() @nogc nothrow
    {
        fakeMono += 2_500_000UL;
        return fakeMono;
    }

    static ulong readWall() @nogc nothrow
    {
        return fakeWall;
    }

    auto clk = PlatformClock.createDefault();
    assert(clk.monotonicNs() > 0);
    assert(clk.wallNs() > 0);

    clk.setHooks(&readMono, &readWall);
    assert(clk.monotonicNs() == 2_500_000UL);
    assert(clk.monotonicUs() == 5_000UL);
    assert(clk.monotonicMs() == 7UL);
    assert(clk.wallNs() == 5_000_000_000UL);
}

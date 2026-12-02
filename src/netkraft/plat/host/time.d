/// Real monotonic clock for the host platform (ticket 890759119f).
///
/// SocketTable timers advance on an explicit nowMs argument, one tick
/// per millisecond, so an app reads this clock once per pump round and
/// passes the value through. Tests never need this module: they drive
/// a virtual clock by counting pump rounds.
module netkraft.plat.host.time;

import core.sys.posix.time : clock_gettime, CLOCK_MONOTONIC, timespec;

@safe @nogc nothrow:

/// Monotonic time in nanoseconds since an arbitrary boot point.
ulong monotonicNs() @trusted // clock_gettime with a stack timespec
{
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return cast(ulong) ts.tv_sec * 1_000_000_000UL + cast(ulong) ts.tv_nsec;
}

/// Monotonic time in milliseconds: the unit SocketTable timers use.
ulong monotonicMs()
{
    return monotonicNs() / 1_000_000UL;
}

unittest
{
    // Two reads never run backwards, and the ms view stays between the
    // two ns views taken around it.
    const ulong a = monotonicNs();
    const ulong ms = monotonicMs();
    const ulong b = monotonicNs();
    assert(b >= a);
    assert(ms * 1_000_000UL >= a - 1_000_000UL);
    assert(ms * 1_000_000UL <= b + 1_000_000UL);
}

/// Platform-neutral FFM ABI table registry and activation state.
///
/// Exports the C symbols declared in ffm_abi.h without Unikraft headers or
/// lock dependencies. Platform glue installs an optional activate hook via
/// netkraft_ffm_set_activate_hook().
module netkraft.ffm.registry;

import core.atomic : MemoryOrder, atomicLoad, atomicStore, cas;
import netkraft.ffm.abi : FfmAbiTable, NK_FFM_MAGIC, NK_FFM_V1_SIZE,
    NK_FFM_V2_SIZE, NK_FFM_V3_SIZE, NK_FFM_V4_SIZE, NK_FFM_V5_SIZE,
    NK_FFM_V6_SIZE, NK_FFM_V7_SIZE, NK_FFM_V8_SIZE, NK_FFM_V9_SIZE, NK_FFM_VERSION_1,
    NK_FFM_VERSION_2, NK_FFM_VERSION_3, NK_FFM_VERSION_4, NK_FFM_VERSION_5,
    NK_FFM_VERSION_6, NK_FFM_VERSION_7, NK_FFM_VERSION_8, NK_FFM_VERSION_9;

@safe @nogc nothrow:

/// Environment variable name that carries the registered table address.
enum string NK_FFM_ENV_VAR = "NETKRAFT_FFM_TABLE";

/// Optional callback run after the default activate() sets the active flag.
alias FfmActivateHook = extern (C) void function() @nogc nothrow;

private __gshared FfmAbiTable g_nk_ffm_abi;
// 0 = empty, 1 = registering, 2 = registered.
private shared int g_nk_ffm_state = 0;
private shared int g_nk_ffm_active = 0;
private shared size_t g_nk_ffm_activate_hook = 0;

extern (C) private int netkraft_ffm_activate_impl() @trusted @nogc nothrow
{
    atomicStore!(MemoryOrder.rel)(g_nk_ffm_active, 1);
    immutable size_t rawHook = atomicLoad!(MemoryOrder.acq)(g_nk_ffm_activate_hook);
    if (rawHook != 0)
    {
        auto hook = cast(FfmActivateHook) rawHook;
        hook();
    }
    return 0;
}

/// Installs or clears the optional post-activate hook.
export extern (C) void netkraft_ffm_set_activate_hook(FfmActivateHook fn) @trusted @nogc nothrow
{
    atomicStore!(MemoryOrder.rel)(g_nk_ffm_activate_hook, cast(size_t) fn);
}

/// Returns 1 after activate() runs, else 0.
export extern (C) int netkraft_ffm_is_active() @trusted @nogc nothrow
{
    return atomicLoad!(MemoryOrder.acq)(g_nk_ffm_active);
}

/// Copies and validates one FFM ABI table into static storage.
/// Stamps magic, version, structSize, and default activate when zero.
export extern (C) int netkraft_ffm_register(const(FfmAbiTable)* ops) @trusted @nogc nothrow
{
    if (ops is null)
        return -1;
    if (!cas(&g_nk_ffm_state, 0, 1))
        return -1;

    size_t copySize;
    uint effVersion;

    if (ops.structSize == 0)
    {
        if (ops.version_ == NK_FFM_VERSION_1)
        {
            copySize = NK_FFM_V1_SIZE;
            effVersion = NK_FFM_VERSION_1;
        }
        else if (ops.version_ == NK_FFM_VERSION_2)
        {
            copySize = NK_FFM_V2_SIZE;
            effVersion = NK_FFM_VERSION_2;
        }
        else if (ops.version_ == NK_FFM_VERSION_3)
        {
            copySize = NK_FFM_V3_SIZE;
            effVersion = NK_FFM_VERSION_3;
        }
        else if (ops.version_ == NK_FFM_VERSION_4)
        {
            copySize = NK_FFM_V4_SIZE;
            effVersion = NK_FFM_VERSION_4;
        }
        else if (ops.version_ == NK_FFM_VERSION_5)
        {
            copySize = NK_FFM_V5_SIZE;
            effVersion = NK_FFM_VERSION_5;
        }
        else if (ops.version_ == NK_FFM_VERSION_6)
        {
            copySize = NK_FFM_V6_SIZE;
            effVersion = NK_FFM_VERSION_6;
        }
        else if (ops.version_ == NK_FFM_VERSION_7)
        {
            copySize = NK_FFM_V7_SIZE;
            effVersion = NK_FFM_VERSION_7;
        }
        else if (ops.version_ == NK_FFM_VERSION_8)
        {
            copySize = NK_FFM_V8_SIZE;
            effVersion = NK_FFM_VERSION_8;
        }
        else if (ops.version_ == 0 || ops.version_ == NK_FFM_VERSION_9)
        {
            copySize = NK_FFM_V9_SIZE;
            effVersion = NK_FFM_VERSION_9;
        }
        else
        {
            atomicStore!(MemoryOrder.rel)(g_nk_ffm_state, 0);
            return -1;
        }
    }
    else
    {
        if (ops.structSize > FfmAbiTable.sizeof)
        {
            atomicStore!(MemoryOrder.rel)(g_nk_ffm_state, 0);
            return -1;
        }
        if (ops.structSize == NK_FFM_V1_SIZE)
            effVersion = NK_FFM_VERSION_1;
        else if (ops.structSize == NK_FFM_V2_SIZE)
            effVersion = NK_FFM_VERSION_2;
        else if (ops.structSize == NK_FFM_V3_SIZE)
            effVersion = NK_FFM_VERSION_3;
        else if (ops.structSize == NK_FFM_V4_SIZE)
            effVersion = NK_FFM_VERSION_4;
        else if (ops.structSize == NK_FFM_V5_SIZE)
            effVersion = NK_FFM_VERSION_5;
        else if (ops.structSize == NK_FFM_V6_SIZE)
            effVersion = NK_FFM_VERSION_6;
        else if (ops.structSize == NK_FFM_V7_SIZE)
            effVersion = NK_FFM_VERSION_7;
        else if (ops.structSize == NK_FFM_V8_SIZE)
            effVersion = NK_FFM_VERSION_8;
        else if (ops.structSize == NK_FFM_V9_SIZE)
            effVersion = NK_FFM_VERSION_9;
        else
        {
            atomicStore!(MemoryOrder.rel)(g_nk_ffm_state, 0);
            return -1;
        }
        if (ops.version_ != 0 && ops.version_ != effVersion)
        {
            atomicStore!(MemoryOrder.rel)(g_nk_ffm_state, 0);
            return -1;
        }
        copySize = ops.structSize;
    }

    ubyte* dst = cast(ubyte*)&g_nk_ffm_abi;
    const(ubyte)* src = cast(const(ubyte)*) ops;
    foreach (i; 0 .. FfmAbiTable.sizeof)
        dst[i] = 0;
    foreach (i; 0 .. copySize)
        dst[i] = src[i];

    if (g_nk_ffm_abi.magic == 0)
        g_nk_ffm_abi.magic = NK_FFM_MAGIC;
    if (g_nk_ffm_abi.version_ == 0)
        g_nk_ffm_abi.version_ = effVersion;
    if (g_nk_ffm_abi.structSize == 0)
        g_nk_ffm_abi.structSize = cast(uint) copySize;
    if (g_nk_ffm_abi.activate is null)
        g_nk_ffm_abi.activate = &netkraft_ffm_activate_impl;

    atomicStore!(MemoryOrder.rel)(g_nk_ffm_state, 2);
    return 0;
}

/// Clears the registered state and active flag so a host runtime can re-init.
/// Preserves the platform activate hook and leaves storage intact for readers.
export extern (C) void netkraft_ffm_unregister() @trusted @nogc nothrow
{
    atomicStore!(MemoryOrder.rel)(g_nk_ffm_active, 0);
    atomicStore!(MemoryOrder.rel)(g_nk_ffm_state, 0);
}

/// Returns the registered static FFM ABI table pointer, or null.
export extern (C) const(FfmAbiTable)* netkraft_ffm_get_abi() @trusted @nogc nothrow
{
    if (atomicLoad!(MemoryOrder.acq)(g_nk_ffm_state) != 2)
        return null;
    return &g_nk_ffm_abi;
}

/// Formats the registered table pointer as lowercase "0x<hex>" into buf.
/// Returns the written length without the trailing NUL, or -1 on error.
export extern (C) int netkraft_ffm_format_addr(char* buf, size_t bufLen) @trusted @nogc nothrow
{
    if (atomicLoad!(MemoryOrder.acq)(g_nk_ffm_state) != 2)
        return -1;
    if (buf is null || bufLen < 4)
        return -1;

    static immutable char[16] HEX = "0123456789abcdef";
    size_t addr = cast(size_t)&g_nk_ffm_abi;
    char[20] tmp;
    size_t digits = 0;
    if (addr == 0)
    {
        tmp[digits++] = '0';
    }
    else
    {
        while (addr != 0)
        {
            tmp[digits++] = HEX[addr & 0xF];
            addr >>= 4;
        }
    }

    immutable size_t total = 2 + digits;
    if (total + 1 > bufLen)
        return -1;

    buf[0] = '0';
    buf[1] = 'x';
    foreach (i; 0 .. digits)
        buf[2 + i] = tmp[digits - 1 - i];
    buf[total] = '\0';
    return cast(int) total;
}

version (Unikraft)
{
    // Unikraft supplies netkraft_ffm_publish_env in plat/unikraft/ffm_abi.c so
    // it can log with uk_pr_info and bind the Unikraft lock hook.
}
else
{
    extern (C) private int setenv(const(char)* name, const(char)* value, int overwrite) @nogc nothrow;

    /// Publishes the registered table address in NETKRAFT_FFM_TABLE.
    export extern (C) int netkraft_ffm_publish_env() @trusted @nogc nothrow
    {
        char[32] addrBuf;
        if (netkraft_ffm_format_addr(addrBuf.ptr, addrBuf.length) <= 0)
            return -1;
        return setenv(NK_FFM_ENV_VAR.ptr, addrBuf.ptr, 1) == 0 ? 0 : -1;
    }
}

version (unittest)
{
    package void resetFfmRegistryForTest() @trusted @nogc nothrow
    {
        atomicStore!(MemoryOrder.rel)(g_nk_ffm_state, 0);
        atomicStore!(MemoryOrder.rel)(g_nk_ffm_active, 0);
        atomicStore!(MemoryOrder.rel)(g_nk_ffm_activate_hook, 0);
        g_nk_ffm_abi = FfmAbiTable.init;
    }

    private __gshared int g_testHookCalls = 0;

    extern (C) private void testActivateHook() @trusted @nogc nothrow
    {
        g_testHookCalls += 1;
    }

    extern (C) private int testCustomActivate() @nogc nothrow
    {
        return 7;
    }

    extern (C) private long testFakePending(int fd) @trusted @nogc nothrow
    {
        return -cast(long) fd;
    }

    extern (C) private int testFakeConnect6(int fd, const(ubyte)* ip6, int port) @trusted @nogc nothrow
    {
        return -cast(int) fd;
    }

    extern (C) private int testFakeLocalAddr6(int fd, ubyte* ip6Out, int* portOut) @trusted @nogc nothrow
    {
        return -cast(int) fd;
    }

    @("FFM registry: version validation, double register, activate hook, env publish")
    @trusted unittest
    {
        import core.stdc.stdlib : getenv;

        resetFfmRegistryForTest();
        scope (exit)
            resetFfmRegistryForTest();

        assert(netkraft_ffm_get_abi() is null);
        assert(netkraft_ffm_is_active() == 0);
        assert(netkraft_ffm_register(null) == -1);

        char[32] smallBuf;
        assert(netkraft_ffm_format_addr(smallBuf.ptr, smallBuf.length) == -1);

        // Reject invalid struct size and version mismatch.
        FfmAbiTable bad;
        bad.structSize = 100;
        assert(netkraft_ffm_register(&bad) == -1);
        bad.structSize = cast(uint) NK_FFM_V2_SIZE;
        bad.version_ = NK_FFM_VERSION_3;
        assert(netkraft_ffm_register(&bad) == -1);
        bad.structSize = 0;
        bad.version_ = 99;
        assert(netkraft_ffm_register(&bad) == -1);
        bad.structSize = cast(uint)(FfmAbiTable.sizeof + 8);
        bad.version_ = 0;
        assert(netkraft_ffm_register(&bad) == -1);

        // Register v1 by version with structSize == 0.
        FfmAbiTable v1;
        v1.version_ = NK_FFM_VERSION_1;
        assert(netkraft_ffm_register(&v1) == 0);
        const(FfmAbiTable)* got = netkraft_ffm_get_abi();
        assert(got !is null);
        assert(got.magic == NK_FFM_MAGIC);
        assert(got.version_ == NK_FFM_VERSION_1);
        assert(got.structSize == NK_FFM_V1_SIZE);
        assert(got.activate !is null);
        assert(netkraft_ffm_register(&v1) == -1); // double register refused

        // Verify v2 and v3 size stamping.
        resetFfmRegistryForTest();
        FfmAbiTable v2;
        v2.structSize = cast(uint) NK_FFM_V2_SIZE;
        assert(netkraft_ffm_register(&v2) == 0);
        assert(netkraft_ffm_get_abi().version_ == NK_FFM_VERSION_2);

        resetFfmRegistryForTest();
        FfmAbiTable v3;
        v3.version_ = NK_FFM_VERSION_3;
        assert(netkraft_ffm_register(&v3) == 0);
        assert(netkraft_ffm_get_abi().structSize == NK_FFM_V3_SIZE);

        // Verify the v6 default table stamps the newest size, invokes the
        // custom activate hook, and matches publish_env.
        resetFfmRegistryForTest();
        g_testHookCalls = 0;
        netkraft_ffm_set_activate_hook(&testActivateHook);
        FfmAbiTable v6;
        assert(netkraft_ffm_register(&v6) == 0);
        got = netkraft_ffm_get_abi();
        assert(got.version_ == NK_FFM_VERSION_9);
        assert(got.structSize == NK_FFM_V9_SIZE);

        assert(netkraft_ffm_format_addr(smallBuf.ptr, 3) == -1);
        immutable int len = netkraft_ffm_format_addr(smallBuf.ptr, smallBuf.length);
        assert(len > 2 && smallBuf[0] == '0' && smallBuf[1] == 'x');

        assert(got.activate() == 0);
        assert(netkraft_ffm_is_active() == 1);
        assert(g_testHookCalls == 1);

        version (Unikraft)
        {
        }
        else
        {
            assert(netkraft_ffm_publish_env() == 0);
            const(char)* envVal = getenv(NK_FFM_ENV_VAR.ptr);
            assert(envVal !is null);
            foreach (i; 0 .. len + 1)
                assert(envVal[i] == smallBuf[i]);
        }

        // v4 tables with an explicit 208-byte stamp keep negotiating as v4.
        resetFfmRegistryForTest();
        FfmAbiTable v4Pin;
        v4Pin.version_ = NK_FFM_VERSION_4;
        v4Pin.structSize = cast(uint) NK_FFM_V4_SIZE;
        assert(netkraft_ffm_register(&v4Pin) == 0);
        assert(netkraft_ffm_get_abi().version_ == NK_FFM_VERSION_4);
        assert(netkraft_ffm_get_abi().structSize == NK_FFM_V4_SIZE);

        // A v5 table with an explicit 240-byte stamp keeps negotiating as
        // v5. The registry zeroes the tail, so the older consumer never
        // sees the v6 pending_bytes slot.
        resetFfmRegistryForTest();
        FfmAbiTable v5Pin;
        v5Pin.version_ = NK_FFM_VERSION_5;
        v5Pin.structSize = cast(uint) NK_FFM_V5_SIZE;
        v5Pin.pendingBytes = &testFakePending;
        assert(netkraft_ffm_register(&v5Pin) == 0);
        assert(netkraft_ffm_get_abi().version_ == NK_FFM_VERSION_5);
        assert(netkraft_ffm_get_abi().structSize == NK_FFM_V5_SIZE);
        assert(netkraft_ffm_get_abi().pendingBytes is null);

        // A v6 table with an explicit 248-byte stamp keeps negotiating as v6.
        // The registry zeroes the v7 UDP slots. [Ticket 8ed5a0d3cc]
        resetFfmRegistryForTest();
        FfmAbiTable v6Pin;
        v6Pin.version_ = NK_FFM_VERSION_6;
        v6Pin.structSize = cast(uint) NK_FFM_V6_SIZE;
        v6Pin.pendingBytes = &testFakePending;
        v6Pin.socketUdp = cast(typeof(v6Pin.socketUdp)) &testFakePending;
        assert(netkraft_ffm_register(&v6Pin) == 0);
        assert(netkraft_ffm_get_abi().version_ == NK_FFM_VERSION_6);
        assert(netkraft_ffm_get_abi().structSize == NK_FFM_V6_SIZE);
        assert(netkraft_ffm_get_abi().pendingBytes !is null);
        assert(netkraft_ffm_get_abi().socketUdp is null);

        // A v7 table with an explicit 304-byte stamp keeps negotiating
        // as v7. The registry zeroes the tail, so a v7 consumer never
        // sees the v8 connect6 slot (ticket ee381e295a).
        resetFfmRegistryForTest();
        FfmAbiTable v7Pin;
        v7Pin.version_ = NK_FFM_VERSION_7;
        v7Pin.structSize = cast(uint) NK_FFM_V7_SIZE;
        v7Pin.socketUdp = cast(typeof(v7Pin.socketUdp)) &testFakePending;
        assert(netkraft_ffm_register(&v7Pin) == 0);
        assert(netkraft_ffm_get_abi().version_ == NK_FFM_VERSION_7);
        assert(netkraft_ffm_get_abi().structSize == NK_FFM_V7_SIZE);
        assert(netkraft_ffm_get_abi().socketUdp !is null);
        assert(netkraft_ffm_get_abi().connect6 is null);

        // A v8 table round-trips: registration copies the full 320
        // bytes, so both new slots survive (ticket ee381e295a).
        resetFfmRegistryForTest();
        FfmAbiTable v8Pin;
        v8Pin.version_ = NK_FFM_VERSION_8;
        v8Pin.structSize = cast(uint) NK_FFM_V8_SIZE;
        v8Pin.connect6 = &testFakeConnect6;
        v8Pin.localAddr6 = &testFakeLocalAddr6;
        assert(netkraft_ffm_register(&v8Pin) == 0);
        assert(netkraft_ffm_get_abi().version_ == NK_FFM_VERSION_8);
        assert(netkraft_ffm_get_abi().structSize == NK_FFM_V8_SIZE);
        assert(netkraft_ffm_get_abi().connect6 == &testFakeConnect6);
        assert(netkraft_ffm_get_abi().localAddr6 == &testFakeLocalAddr6);

        // A v8 version stamp with a v7 size contradicts itself and
        // must be rejected.
        resetFfmRegistryForTest();
        FfmAbiTable v8Bad;
        v8Bad.version_ = NK_FFM_VERSION_8;
        v8Bad.structSize = cast(uint) NK_FFM_V7_SIZE;
        assert(netkraft_ffm_register(&v8Bad) == -1);
        assert(netkraft_ffm_get_abi() is null);

        // Caller-supplied activate overrides the default implementation.
        resetFfmRegistryForTest();
        FfmAbiTable custom;
        custom.activate = &testCustomActivate;
        assert(netkraft_ffm_register(&custom) == 0);
        assert(netkraft_ffm_get_abi().activate() == 7);
        assert(netkraft_ffm_is_active() == 0);
    }
}

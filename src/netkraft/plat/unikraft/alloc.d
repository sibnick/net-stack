/// Unikraft ukalloc memory allocator wrappers with @safe slice boundaries.
module netkraft.plat.unikraft.alloc;

@safe @nogc nothrow:

/// Opaque handle to a Unikraft uk_alloc instance.
struct UkAllocHandle;

/// Function table for allocator operations.
struct UkAllocOps
{
@system @nogc nothrow:
    void* ctx;
    void* function(void* ctx, size_t size) allocFn;
    void* function(void* ctx, size_t nmemb, size_t size) callocFn;
    void* function(void* ctx, size_t alignment, size_t size) memalignFn;
    void function(void* ctx, void* ptr) freeFn;
}

version (Unikraft)
{
    private extern (C) @nogc nothrow
    {
        UkAllocHandle* netkraft_uk_alloc_get_default();
        void* netkraft_uk_malloc(UkAllocHandle* a, size_t size);
        void* netkraft_uk_calloc(UkAllocHandle* a, size_t nmemb, size_t size);
        void* netkraft_uk_memalign(UkAllocHandle* a, size_t alignment, size_t size);
        void netkraft_uk_free(UkAllocHandle* a, void* ptr);
    }

    private void* ukAllocWrap(void* ctx, size_t size) @system @nogc nothrow
    {
        return netkraft_uk_malloc(cast(UkAllocHandle*) ctx, size);
    }

    private void* ukCallocWrap(void* ctx, size_t nmemb, size_t size) @system @nogc nothrow
    {
        return netkraft_uk_calloc(cast(UkAllocHandle*) ctx, nmemb, size);
    }

    private void* ukMemalignWrap(void* ctx, size_t alignment, size_t size) @system @nogc nothrow
    {
        return netkraft_uk_memalign(cast(UkAllocHandle*) ctx, alignment, size);
    }

    private void ukFreeWrap(void* ctx, void* ptr) @system @nogc nothrow
    {
        netkraft_uk_free(cast(UkAllocHandle*) ctx, ptr);
    }
}
else
{
    import core.stdc.stdlib : malloc, calloc, free;

    extern (C) @nogc nothrow int posix_memalign(void** memptr, size_t alignment, size_t size);

    private void* hostAllocWrap(void* ctx, size_t size) @system @nogc nothrow
    {
        return malloc(size);
    }

    private void* hostCallocWrap(void* ctx, size_t nmemb, size_t size) @system @nogc nothrow
    {
        return calloc(nmemb, size);
    }

    private void* hostMemalignWrap(void* ctx, size_t alignment, size_t size) @system @nogc nothrow
    {
        if (alignment < (void*).sizeof)
            alignment = (void*).sizeof;
        void* ptr = null;
        if (posix_memalign(&ptr, alignment, size) != 0)
            return null;
        return ptr;
    }

    private void hostFreeWrap(void* ctx, void* ptr) @system @nogc nothrow
    {
        free(ptr);
    }
}

/// Safe allocator wrapper that keeps raw pointers inside this module.
struct UkAllocator
{
@safe @nogc nothrow:
    private UkAllocOps ops;
    private size_t activeAllocs;

    /// Creates an allocator bound to the default Unikraft or host allocator.
    static UkAllocator createDefault() @trusted
    {
        UkAllocator alloc;
        version (Unikraft)
        {
            alloc.ops.ctx = cast(void*) netkraft_uk_alloc_get_default();
            alloc.ops.allocFn = &ukAllocWrap;
            alloc.ops.callocFn = &ukCallocWrap;
            alloc.ops.memalignFn = &ukMemalignWrap;
            alloc.ops.freeFn = &ukFreeWrap;
        }
        else
        {
            alloc.ops.ctx = null;
            alloc.ops.allocFn = &hostAllocWrap;
            alloc.ops.callocFn = &hostCallocWrap;
            alloc.ops.memalignFn = &hostMemalignWrap;
            alloc.ops.freeFn = &hostFreeWrap;
        }
        return alloc;
    }

    /// Creates an allocator from a custom operation table.
    static UkAllocator fromOps(UkAllocOps customOps) @trusted
    {
        UkAllocator alloc;
        alloc.ops = customOps;
        return alloc;
    }

    /// Returns the raw allocator context pointer for driver configuration.
    void* rawHandle() @system
    {
        return ops.ctx;
    }

    /// Returns the number of active unfreed allocations.
    size_t activeCount() const
    {
        return activeAllocs;
    }

    /// Allocates a mutable byte slice of len bytes. Returns null on failure.
    ubyte[] allocSlice(size_t len) @trusted
    {
        if (len == 0 || ops.allocFn is null)
            return null;
        void* raw = ops.allocFn(ops.ctx, len);
        if (raw is null)
            return null;
        activeAllocs++;
        return (cast(ubyte*) raw)[0 .. len];
    }

    /// Allocates a zero-initialized byte slice of len bytes.
    ubyte[] allocZeroed(size_t len) @trusted
    {
        if (len == 0 || ops.callocFn is null)
            return null;
        void* raw = ops.callocFn(ops.ctx, len, 1);
        if (raw is null)
            return null;
        activeAllocs++;
        return (cast(ubyte*) raw)[0 .. len];
    }

    /// Allocates a byte slice aligned to alignment bytes.
    ubyte[] allocAligned(size_t alignment, size_t len) @trusted
    {
        if (len == 0 || alignment == 0 || ops.memalignFn is null)
            return null;
        if ((alignment & (alignment - 1)) != 0)
            return null;
        void* raw = ops.memalignFn(ops.ctx, alignment, len);
        if (raw is null)
            return null;
        activeAllocs++;
        return (cast(ubyte*) raw)[0 .. len];
    }

    /// Frees a slice allocated by this allocator and clears the caller reference.
    /// Marked @system because callers must pass a slice previously returned
    /// by this allocator.
    void freeSlice(ref ubyte[] buf) @system
    {
        if (buf.ptr !is null && ops.freeFn !is null)
        {
            ops.freeFn(ops.ctx, cast(void*) buf.ptr);
            if (activeAllocs > 0)
                activeAllocs--;
        }
        buf = null;
    }
}

@system unittest
{
    auto alloc = UkAllocator.createDefault();
    assert(alloc.activeCount() == 0);

    // Zero-length allocation returns null.
    assert(alloc.allocSlice(0) is null);

    // Normal allocation and free.
    auto buf = alloc.allocSlice(128);
    assert(buf !is null && buf.length == 128);
    assert(alloc.activeCount() == 1);
    buf[0] = 0x5A;
    buf[127] = 0xA5;
    alloc.freeSlice(buf);
    assert(buf is null);
    assert(alloc.activeCount() == 0);

    // Zeroed allocation.
    auto zbuf = alloc.allocZeroed(64);
    assert(zbuf !is null && zbuf.length == 64);
    foreach (b; zbuf)
        assert(b == 0);
    alloc.freeSlice(zbuf);
    assert(alloc.activeCount() == 0);

    // Aligned allocation (non-power-of-two must fail).
    assert(alloc.allocAligned(3, 64) is null);
    auto abuf = alloc.allocAligned(64, 256);
    assert(abuf !is null && abuf.length == 256);
    alloc.freeSlice(abuf);
    assert(alloc.activeCount() == 0);
}

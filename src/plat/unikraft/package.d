/// Unikraft platform shims (uknetdev, ukalloc, platform clock).
module netkraft.plat.unikraft;

@safe @nogc nothrow:

unittest
{
    assert(size_t.sizeof >= 4);
}

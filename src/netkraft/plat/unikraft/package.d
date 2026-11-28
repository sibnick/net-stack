/// Unikraft platform shims (uknetdev, ukalloc, platform clock).
module netkraft.plat.unikraft;

@safe @nogc nothrow:

public import netkraft.plat.unikraft.clock;
public import netkraft.plat.unikraft.alloc;
public import netkraft.plat.unikraft.ring;
public import netkraft.plat.unikraft.netdev;

unittest
{
    assert(size_t.sizeof >= 4);
    assert(MAX_PACKET_LEN == 2048);
}

/// Unikraft platform shims (uknetdev, ukalloc, platform clock).
module netkraft.plat.unikraft;

@safe @nogc nothrow:

public import plat.unikraft.clock;
public import plat.unikraft.alloc;
public import plat.unikraft.ring;
public import plat.unikraft.netdev;

unittest
{
    assert(size_t.sizeof >= 4);
    assert(MAX_PACKET_LEN == 2048);
}

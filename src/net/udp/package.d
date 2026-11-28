/// Stateless UDP endpoint handling.
module netkraft.net.udp;

public import net.udp.endpoint;

@safe @nogc nothrow:

unittest
{
    assert(ushort.sizeof == 2);
}

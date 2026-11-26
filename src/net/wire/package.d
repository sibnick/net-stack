/// Wire-level packet headers, bitfields, endianness, and zero-copy slices.
module netkraft.net.wire;

@safe @nogc nothrow:

public import net.wire.endian;
public import net.wire.checksum;
public import net.wire.slice;
public import net.wire.headers;

unittest
{
    assert(ubyte.sizeof == 1);
    assert(ETH_HLEN == 14);
}

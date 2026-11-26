/// Wire-level packet headers, bitfields, endianness, and zero-copy slices.
module netkraft.net.wire;

@safe @nogc nothrow:

unittest
{
    assert(ubyte.sizeof == 1);
}

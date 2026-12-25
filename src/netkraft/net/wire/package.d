/// Wire-level packet headers, bitfields, endianness, and zero-copy slices.
module netkraft.net.wire;

@safe @nogc nothrow:

public import netkraft.net.wire.endian;
public import netkraft.net.wire.checksum;
public import netkraft.net.wire.slice;
public import netkraft.net.wire.addr;
public import netkraft.net.wire.headers;
public import netkraft.net.wire.ipv6;

unittest
{
    assert(ubyte.sizeof == 1);
    assert(ETH_HLEN == 14);
}

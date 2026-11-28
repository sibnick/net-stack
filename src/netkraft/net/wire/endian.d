/// Endianness conversion and big-endian slice helpers.
module netkraft.net.wire.endian;

@safe @nogc nothrow pure:

/// Swaps the two bytes of a 16-bit unsigned integer.
ushort bswap16(ushort v)
{
    return cast(ushort)(((v & 0x00FF) << 8) | ((v & 0xFF00) >> 8));
}

/// Swaps the four bytes of a 32-bit unsigned integer.
uint bswap32(uint v)
{
    return ((v & 0x000000FFU) << 24)
         | ((v & 0x0000FF00U) << 8)
         | ((v & 0x00FF0000U) >> 8)
         | ((v & 0xFF000000U) >> 24);
}

/// Converts a 16-bit integer from network byte order to host byte order.
ushort ntohs(ushort v)
{
    version (BigEndian)
        return v;
    else
        return bswap16(v);
}

/// Converts a 16-bit integer from host byte order to network byte order.
ushort htons(ushort v)
{
    return ntohs(v);
}

/// Converts a 32-bit integer from network byte order to host byte order.
uint ntohl(uint v)
{
    version (BigEndian)
        return v;
    else
        return bswap32(v);
}

/// Converts a 32-bit integer from host byte order to network byte order.
uint htonl(uint v)
{
    return ntohl(v);
}

/// Reads a big-endian 16-bit integer from a fixed 2-byte array.
ushort readU16BE(const ref ubyte[2] b)
{
    return cast(ushort)((cast(ushort)b[0] << 8) | cast(ushort)b[1]);
}

/// Writes a 16-bit integer in big-endian order into a fixed 2-byte array.
void writeU16BE(ref ubyte[2] b, ushort v)
{
    b[0] = cast(ubyte)(v >> 8);
    b[1] = cast(ubyte)(v & 0xFF);
}

/// Reads a big-endian 32-bit integer from a fixed 4-byte array.
uint readU32BE(const ref ubyte[4] b)
{
    return (cast(uint)b[0] << 24)
         | (cast(uint)b[1] << 16)
         | (cast(uint)b[2] << 8)
         | cast(uint)b[3];
}

/// Writes a 32-bit integer in big-endian order into a fixed 4-byte array.
void writeU32BE(ref ubyte[4] b, uint v)
{
    b[0] = cast(ubyte)(v >> 24);
    b[1] = cast(ubyte)((v >> 16) & 0xFF);
    b[2] = cast(ubyte)((v >> 8) & 0xFF);
    b[3] = cast(ubyte)(v & 0xFF);
}

/// Reads a big-endian 16-bit integer from a byte slice. Returns false if too short.
bool readU16BE(const(ubyte)[] buf, out ushort val)
{
    if (buf.length < 2)
        return false;
    val = cast(ushort)((cast(ushort)buf[0] << 8) | cast(ushort)buf[1]);
    return true;
}

/// Writes a 16-bit integer in big-endian order into a byte slice. Returns false if too short.
bool writeU16BE(ubyte[] buf, ushort val)
{
    if (buf.length < 2)
        return false;
    buf[0] = cast(ubyte)(val >> 8);
    buf[1] = cast(ubyte)(val & 0xFF);
    return true;
}

/// Reads a big-endian 32-bit integer from a byte slice. Returns false if too short.
bool readU32BE(const(ubyte)[] buf, out uint val)
{
    if (buf.length < 4)
        return false;
    val = (cast(uint)buf[0] << 24)
        | (cast(uint)buf[1] << 16)
        | (cast(uint)buf[2] << 8)
        | cast(uint)buf[3];
    return true;
}

/// Writes a 32-bit integer in big-endian order into a byte slice. Returns false if too short.
bool writeU32BE(ubyte[] buf, uint val)
{
    if (buf.length < 4)
        return false;
    buf[0] = cast(ubyte)(val >> 24);
    buf[1] = cast(ubyte)((val >> 16) & 0xFF);
    buf[2] = cast(ubyte)((val >> 8) & 0xFF);
    buf[3] = cast(ubyte)(val & 0xFF);
    return true;
}

unittest
{
    assert(bswap16(0x1234) == 0x3412);
    assert(bswap32(0x12345678U) == 0x78563412U);

    version (LittleEndian)
    {
        assert(htons(0x0800) == 0x0008);
        assert(ntohs(0x0008) == 0x0800);
        assert(htonl(0x01020304U) == 0x04030201U);
        assert(ntohl(0x04030201U) == 0x01020304U);
    }

    ubyte[2] b2;
    writeU16BE(b2, 0xABCD);
    assert(b2[0] == 0xAB && b2[1] == 0xCD);
    assert(readU16BE(b2) == 0xABCD);

    ubyte[4] b4;
    writeU32BE(b4, 0xDEADBEEFU);
    assert(b4[0] == 0xDE && b4[1] == 0xAD && b4[2] == 0xBE && b4[3] == 0xEF);
    assert(readU32BE(b4) == 0xDEADBEEFU);

    ushort u16;
    assert(readU16BE(b2[], u16) && u16 == 0xABCD);
    assert(!readU16BE(b2[0 .. 1], u16));
    assert(!writeU16BE(b2[0 .. 1], 0x1234));

    uint u32;
    assert(readU32BE(b4[], u32) && u32 == 0xDEADBEEFU);
    assert(!readU32BE(b4[0 .. 3], u32));
    assert(!writeU32BE(b4[0 .. 3], 0x12345678U));

    // Verify CTFE compatibility.
    static immutable ubyte[2] ctBytes = [0x12, 0x34];
    enum ct16 = readU16BE(ctBytes);
    assert(ct16 == 0x1234);
}

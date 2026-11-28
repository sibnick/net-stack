/// Zero-copy packet slice cursors for bounds-checked reading and writing.
module netkraft.net.wire.slice;

import netkraft.net.wire.endian : readU16BE, readU32BE, beWriteU16 = writeU16BE, beWriteU32 = writeU32BE;

@safe @nogc nothrow pure:

/// Zero-copy read-only cursor over a byte slice.
struct PacketSlice
{
@safe @nogc nothrow pure:
    private const(ubyte)[] buf;

    /// Creates a cursor over the given byte slice.
    this(const(ubyte)[] data)
    {
        this.buf = data;
    }

    /// Returns the number of unread bytes.
    size_t remaining() const
    {
        return buf.length;
    }

    /// Returns true when no unread bytes remain.
    bool empty() const
    {
        return buf.length == 0;
    }

    /// Returns the remaining unread slice without advancing.
    const(ubyte)[] data() const
    {
        return buf;
    }

    /// Consumes n bytes into result. Returns false if fewer than n bytes remain.
    bool take(size_t n, out const(ubyte)[] result)
    {
        if (n > buf.length)
            return false;
        result = buf[0 .. n];
        buf = buf[n .. $];
        return true;
    }

    /// Reads n bytes into result without advancing. Returns false if fewer than n bytes remain.
    bool peek(size_t n, out const(ubyte)[] result) const
    {
        if (n > buf.length)
            return false;
        result = buf[0 .. n];
        return true;
    }

    /// Advances the cursor by n bytes. Returns false if fewer than n bytes remain.
    bool skip(size_t n)
    {
        if (n > buf.length)
            return false;
        buf = buf[n .. $];
        return true;
    }

    /// Consumes one byte. Returns false if empty.
    bool takeU8(out ubyte val)
    {
        if (buf.length < 1)
            return false;
        val = buf[0];
        buf = buf[1 .. $];
        return true;
    }

    /// Reads one byte without advancing. Returns false if empty.
    bool peekU8(out ubyte val) const
    {
        if (buf.length < 1)
            return false;
        val = buf[0];
        return true;
    }

    /// Consumes a big-endian 16-bit integer. Returns false if fewer than 2 bytes remain.
    bool takeU16BE(out ushort val)
    {
        if (!readU16BE(buf, val))
            return false;
        buf = buf[2 .. $];
        return true;
    }

    /// Reads a big-endian 16-bit integer without advancing.
    bool peekU16BE(out ushort val) const
    {
        return readU16BE(buf, val);
    }

    /// Consumes a big-endian 32-bit integer. Returns false if fewer than 4 bytes remain.
    bool takeU32BE(out uint val)
    {
        if (!readU32BE(buf, val))
            return false;
        buf = buf[4 .. $];
        return true;
    }

    /// Reads a big-endian 32-bit integer without advancing.
    bool peekU32BE(out uint val) const
    {
        return readU32BE(buf, val);
    }
}

/// Zero-copy mutable cursor over a byte slice for serialization.
struct MutPacketSlice
{
@safe @nogc nothrow pure:
    private ubyte[] buf;

    /// Creates a mutable cursor over the given byte slice.
    this(ubyte[] data)
    {
        this.buf = data;
    }

    /// Returns the number of writable bytes remaining.
    size_t remaining() const
    {
        return buf.length;
    }

    /// Returns true when no writable bytes remain.
    bool empty() const
    {
        return buf.length == 0;
    }

    /// Returns the remaining writable slice without advancing.
    ubyte[] data()
    {
        return buf;
    }

    /// Consumes n writable bytes into result. Returns false if fewer than n bytes remain.
    bool take(size_t n, out ubyte[] result)
    {
        if (n > buf.length)
            return false;
        result = buf[0 .. n];
        buf = buf[n .. $];
        return true;
    }

    /// Advances the cursor by n bytes. Returns false if fewer than n bytes remain.
    bool skip(size_t n)
    {
        if (n > buf.length)
            return false;
        buf = buf[n .. $];
        return true;
    }

    /// Writes src bytes and advances the cursor. Returns false if space is insufficient.
    bool writeBytes(const(ubyte)[] src)
    {
        if (src.length > buf.length)
            return false;
        foreach (i; 0 .. src.length)
            buf[i] = src[i];
        buf = buf[src.length .. $];
        return true;
    }

    /// Writes one byte and advances the cursor. Returns false if full.
    bool writeU8(ubyte val)
    {
        if (buf.length < 1)
            return false;
        buf[0] = val;
        buf = buf[1 .. $];
        return true;
    }

    /// Writes a big-endian 16-bit integer and advances the cursor.
    bool writeU16BE(ushort val)
    {
        if (!beWriteU16(buf, val))
            return false;
        buf = buf[2 .. $];
        return true;
    }

    /// Writes a big-endian 32-bit integer and advances the cursor.
    bool writeU32BE(uint val)
    {
        if (!beWriteU32(buf, val))
            return false;
        buf = buf[4 .. $];
        return true;
    }
}

unittest
{
    static immutable ubyte[8] raw = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
    ];
    auto s = PacketSlice(raw[]);

    assert(s.remaining() == 8);
    assert(!s.empty());

    const(ubyte)[] peeked;
    assert(s.peek(3, peeked));
    assert(peeked.length == 3 && peeked[0] == 0x01 && peeked[2] == 0x03);
    assert(s.remaining() == 8);

    ubyte u8;
    assert(s.peekU8(u8) && u8 == 0x01);
    assert(s.takeU8(u8) && u8 == 0x01);
    assert(s.remaining() == 7);

    ushort u16;
    assert(s.peekU16BE(u16) && u16 == 0x0203);
    assert(s.takeU16BE(u16) && u16 == 0x0203);
    assert(s.remaining() == 5);

    uint u32;
    assert(s.peekU32BE(u32) && u32 == 0x04050607U);
    assert(s.takeU32BE(u32) && u32 == 0x04050607U);
    assert(s.remaining() == 1);

    assert(!s.take(2, peeked));
    assert(!s.skip(2));
    assert(s.skip(1));
    assert(s.empty());
    assert(!s.takeU8(u8));

    // MutPacketSlice tests.
    ubyte[8] outBuf;
    auto m = MutPacketSlice(outBuf[]);
    assert(m.writeU8(0xAA));
    assert(m.writeU16BE(0xBBCC));
    assert(m.writeU32BE(0x11223344U));
    assert(m.remaining() == 1);
    assert(!m.writeU16BE(0x5566));
    assert(m.writeU8(0xFF));
    assert(m.empty());
    assert(outBuf == [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33, 0x44, 0xFF]);
}

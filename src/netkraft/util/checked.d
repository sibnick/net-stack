/// Explicit overflow-checked arithmetic (ticket 5fce520246).
///
/// This module wraps `core.checkedint` so every call site states in one
/// word what must happen when an operation crosses the type range:
///
/// * `addExact` / `subExact` / `mulExact`: the operation must not
///   overflow. The build halts on overflow through `assert`. The guest
///   runs with `-checkaction=halt`, so a halt is a loud stop, not a
///   thrown error.
/// * `addSat` / `subSat` / `mulSat`: the result saturates at the type
///   bound. These replace the hand-rolled widened clamp idiom.
/// * `addChecked` / `subChecked` / `mulChecked`: the wrapped result plus
///   an overflow flag, for callers that carry their own policy.
/// * `toExact`: a narrowing cast that halts when the value does not fit
///   the target type.
///
/// The checked path is the source default. LDC lowers each operation to
/// the hardware with-overflow instruction, so the cost is one `adc`-class
/// operation per site. Compile with `-d-version=CheckedIntOff` to select
/// the plain wrapping path. `make CHECKED_INT=off` threads that flag
/// through the host builds and the guest library. The flag exists for
/// performance A/B runs only (ticket f1a77ce5fa).
///
/// Deliberate exclusions. Some arithmetic in this stack must wrap,
/// because the wrap is the specification. Never route these through
/// this module:
///
/// * TCP serial-number arithmetic: `Seq32` and the `seq32_plus`,
///   `seq32_diff` and `seq32_minus` model atoms (mod 2^32 by design).
/// * Hash mixers: SipHash and FNV in `net/classify.d`, Toeplitz RSS in
///   `net/flow_steer.d`.
/// * Power-of-two ring index masks and monotone ring counters.
/// * The IPv4 identification counter in `net/ipv4/dispatch.d`.
/// * The one's-complement end-around carry fold in `net/wire/checksum.d`.
///   Only an input-length guard there may use this module.
module netkraft.util.checked;

import core.checkedint : addu, subu, mulu, adds, subs, muls;

@safe:
@nogc:
nothrow:
pure:

/// Unsigned addition that reports its carry. The result wraps; the flag
/// records the carry out of the top bit.
T addChecked(T)(T x, T y, ref bool overflow) if (is(T == uint) || is(T == ulong))
{
    version (CheckedIntOff)
    {
        immutable T r = x + y;
        overflow = overflow || r < x;
        return r;
    }
    else
    {
        bool ovf;
        immutable T r = addu(x, y, ovf);
        overflow = overflow || ovf;
        return r;
    }
}

/// Unsigned subtraction that reports its borrow. The result wraps; the
/// flag records the borrow below zero.
T subChecked(T)(T x, T y, ref bool overflow) if (is(T == uint) || is(T == ulong))
{
    version (CheckedIntOff)
    {
        immutable T r = x - y;
        overflow = overflow || r > x;
        return r;
    }
    else
    {
        bool ovf;
        immutable T r = subu(x, y, ovf);
        overflow = overflow || ovf;
        return r;
    }
}

/// Unsigned multiplication that reports overflow beyond the type range.
/// The result wraps to the low bits.
T mulChecked(T)(T x, T y, ref bool overflow) if (is(T == uint) || is(T == ulong))
{
    version (CheckedIntOff)
    {
        static if (T.max == ulong.max)
        {
            // The ulong product would itself wrap, so guard with a
            // divide. The multiply deliberately wraps to the low bits.
            overflow = overflow || (y != 0 && x > T.max / y);
            return x * y;
        }
        else
        {
            immutable ulong product = cast(ulong) x * cast(ulong) y;
            overflow = overflow || product > T.max;
            return cast(T) product;
        }
    }
    else
    {
        bool ovf;
        immutable T r = mulu(x, y, ovf);
        overflow = overflow || ovf;
        return r;
    }
}

/// Addition that must not overflow. Halts on overflow.
T addExact(T)(T x, T y)
        if (is(T == uint) || is(T == ulong) || is(T == int) || is(T == long))
{
    version (CheckedIntOff)
    {
        return x + y;
    }
    else
    {
        bool ovf;
        static if (T.min == 0)
            immutable T r = addu(x, y, ovf);
        else
            immutable T r = adds(x, y, ovf);
        assert(!ovf, "checked arithmetic: addExact overflow");
        return r;
    }
}

/// Subtraction that must not underflow or overflow. Halts on overflow.
T subExact(T)(T x, T y)
        if (is(T == uint) || is(T == ulong) || is(T == int) || is(T == long))
{
    version (CheckedIntOff)
    {
        return x - y;
    }
    else
    {
        bool ovf;
        static if (T.min == 0)
            immutable T r = subu(x, y, ovf);
        else
            immutable T r = subs(x, y, ovf);
        assert(!ovf, "checked arithmetic: subExact overflow");
        return r;
    }
}

/// Multiplication that must stay inside the type range. Halts on overflow.
T mulExact(T)(T x, T y)
        if (is(T == uint) || is(T == ulong) || is(T == int) || is(T == long))
{
    version (CheckedIntOff)
    {
        return x * y;
    }
    else
    {
        bool ovf;
        static if (T.min == 0)
            immutable T r = mulu(x, y, ovf);
        else
            immutable T r = muls(x, y, ovf);
        assert(!ovf, "checked arithmetic: mulExact overflow");
        return r;
    }
}

/// Unsigned addition clamped at the type maximum. Saturating is the
/// result in both builds: the CheckedIntOff flag does not relax it.
T addSat(T)(T x, T y) if (is(T == uint) || is(T == ulong))
{
    version (CheckedIntOff)
    {
        return y > T.max - x ? T.max : x + y;
    }
    else
    {
        bool ovf;
        immutable T r = addu(x, y, ovf);
        return ovf ? T.max : r;
    }
}

/// Unsigned subtraction clamped at zero.
T subSat(T)(T x, T y) if (is(T == uint) || is(T == ulong))
{
    version (CheckedIntOff)
    {
        return y > x ? 0 : x - y;
    }
    else
    {
        bool ovf;
        immutable T r = subu(x, y, ovf);
        return ovf ? 0 : r;
    }
}

/// Unsigned multiplication clamped at the type maximum.
T mulSat(T)(T x, T y) if (is(T == uint) || is(T == ulong))
{
    version (CheckedIntOff)
    {
        return y != 0 && x > T.max / y ? T.max : x * y;
    }
    else
    {
        bool ovf;
        immutable T r = mulu(x, y, ovf);
        return ovf ? T.max : r;
    }
}

/// Narrowing cast that halts when the value does not fit the target.
/// Use it wherever a wider length or count crosses into a wire field
/// or a stored narrower type.
T toExact(T, U)(U value)
        if ((is(T == ushort) || is(T == uint) || is(T == ulong) || is(T == int))
            && (is(U == int) || is(U == uint) || is(U == long) || is(U == ulong)))
{
    version (CheckedIntOff)
    {
        return cast(T) value;
    }
    else
    {
        enum srcUnsigned = U.min == 0;
        enum dstUnsigned = T.min == 0;
        static if (srcUnsigned)
        {
            assert(value <= cast(U) T.max, "checked arithmetic: toExact truncation");
        }
        else static if (dstUnsigned)
        {
            // U is signed here, so compare where T.max always fits: a
            // ulong target covers every non-negative value, and any
            // smaller unsigned T.max fits in long. Casting T.max to U
            // would wrap negative for U == int.
            static if (T.max == ulong.max)
                assert(value >= 0, "checked arithmetic: toExact truncation");
            else
                assert(value >= 0 && value <= cast(long) T.max,
                        "checked arithmetic: toExact truncation");
        }
        else
        {
            assert(value >= T.min && value <= T.max, "checked arithmetic: toExact truncation");
        }
        return cast(T) value;
    }
}

@system unittest
{
    // Exact operations return the plain result when they stay in range.
    assert(addExact(1u, 2u) == 3u);
    assert(subExact(5u, 2u) == 3u);
    assert(mulExact(3u, 4u) == 12u);
    assert(addExact(-5, 3) == -2);
    assert(addExact(ulong.max - 1, 1UL) == ulong.max);
}

@system unittest
{
    // Checked primitives report the carry, the borrow and the overflow
    // without halting, so callers can test the boundary.
    bool ovf;
    assert(addChecked(uint.max, 1u, ovf) == 0u && ovf);
    ovf = false;
    assert(addChecked(1u, 2u, ovf) == 3u && !ovf);
    assert(subChecked(0u, 1u, ovf) == uint.max && ovf);
    ovf = false;
    assert(subChecked(2u, 1u, ovf) == 1u && !ovf);
    assert(mulChecked(0x1_0000u, 0x1_0000u, ovf) == 0u && ovf);
    ovf = false;
    assert(mulChecked(3u, 4u, ovf) == 12u && !ovf);
    assert(mulChecked(ulong.max, 2UL, ovf) == 0xFFFF_FFFF_FFFF_FFFEUL && ovf);
}

@system unittest
{
    // Saturating operations clamp at the type bound.
    assert(addSat(uint.max, 5u) == uint.max);
    assert(addSat(5u, 5u) == 10u);
    assert(addSat(ulong.max, 2UL) == ulong.max);
    assert(subSat(3u, 9u) == 0u);
    assert(subSat(9u, 3u) == 6u);
    assert(mulSat(0x1_0000u, 0x1_0000u) == uint.max);
    assert(mulSat(3u, 0u) == 0u);
    assert(mulSat(ulong.max / 2, 2UL) == ulong.max - 1);
    assert(mulSat(ulong.max / 2 + 1, 2UL) == ulong.max);
}

@system unittest
{
    // toExact keeps values that fit the target.
    assert(toExact!ushort(1460u) == 1460);
    assert(toExact!uint(65535UL) == 65535u);
    assert(toExact!uint(7) == 7u);
    assert(toExact!uint(int.max) == 2147483647u);
    assert(toExact!ulong(0) == 0UL);
}

// The checked path also computes at compile time, so the model
// compiler and other CTFE users can use it too.
enum ceAdd = addExact(2u, 3u);
enum ceSat = addSat(uint.max, 1u);
enum ceTo = toExact!ushort(1460u);
static assert(ceAdd == 5u);
static assert(ceSat == uint.max);
static assert(ceTo == 1460);

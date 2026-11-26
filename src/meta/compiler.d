/// Compile-time formal rule synthesis engine for NetKraft.
module netkraft.meta.compiler;

@safe @nogc nothrow:

/// Returns the NetKraft CTFE compiler version string.
string compilerVersion() pure
{
    return "0.1.0-alpha";
}

unittest
{
    enum ver = compilerVersion();
    assert(ver.length > 0);
}

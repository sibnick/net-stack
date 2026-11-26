/// Host smoke test importing all NetKraft top-level modules.
module netkraft.tests.smoke;

import netkraft.meta.compiler;
import netkraft.net.wire;
import netkraft.net.ipv4;
import netkraft.net.tcp;
import netkraft.net.udp;
import netkraft.posix;
import netkraft.plat.unikraft;

@safe @nogc nothrow:

unittest
{
    enum ver = compilerVersion();
    assert(ver == "0.1.0-alpha");
}

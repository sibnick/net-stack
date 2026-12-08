/// POSIX socket shims for Unikraft integration.
module netkraft.posix;

public import netkraft.posix.socket;
public import netkraft.posix.epoll;
public import netkraft.posix.shard;

@safe @nogc nothrow:

unittest
{
    assert(int.sizeof == 4);
    assert(NDESCRIPTORS_ == POSIX_MAX_UDP_SOCKETS + POSIX_MAX_TCP_SOCKETS);
}

private enum NDESCRIPTORS_ = SocketTable.NDESCRIPTORS;

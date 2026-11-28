/// poll, epoll, and fcntl mappings over SocketTable readiness (ticket
/// cf2dc557f0).
///
/// A unikernel posix_netsock glue layer answers poll(2), epoll(7),
/// and fcntl(F_SETFL) by translating the readiness mask from
/// SocketTable.ready. The shim core is always non-blocking, so
/// fcntl(F_SETFL, O_NONBLOCK) is accepted and has no further effect:
/// every call already returns wouldBlock instead of waiting.
///
/// Mapping:
///   READY_READABLE -> POLLIN / EPOLLIN  (bytes, EOF, or a new child;
///                                        accept or recv will proceed)
///   READY_WRITABLE -> POLLOUT / EPOLLOUT (send will proceed; for a
///                                        connect in progress it also
///                                        reports handshake success)
///   READY_ERROR    -> POLLERR / EPOLLERR (read SocketTable.softError
///                                        as SO_ERROR, then close)
///   EOF additionally raises POLLHUP / EPOLLHUP (recv returns 0).
///   Closed or unknown descriptor -> POLLNVAL.
///
/// The mapping functions are host-testable and carry no Unikraft
/// dependency. The extern(C) entry points at the end compile into a
/// Unikraft build (version(Unikraft)) as the thinnest possible glue;
/// they call the same functions, so the host tests cover the logic.
module netkraft.posix.epoll;

import netkraft.posix.socket;

@safe @nogc nothrow:

/// poll(2) event bits (POSIX values; Unikraft posix_poll uses the
/// same numbers).
enum short POLL_IN = 0x0001;
enum short POLL_OUT = 0x0004;
enum short POLL_ERR = 0x0008;
enum short POLL_HUP = 0x0010;
enum short POLL_NVAL = 0x0020;

/// epoll(7) event bits (Linux values; the Unikraft posix_epoll shim
/// registers these).
enum uint EPOLL_IN = 0x001;
enum uint EPOLL_OUT = 0x004;
enum uint EPOLL_ERR = 0x008;
enum uint EPOLL_HUP = 0x010;

/// Translate one readiness mask into poll(2) revents. Pass atEof from
/// SocketTable.atEof so a drained connection also raises POLLHUP, as
/// poll does for a read end that reached EOF.
short pollEvents(const(ubyte) readiness, bool valid, bool atEof) pure @nogc nothrow
{
    if (!valid)
        return POLL_NVAL;
    short revents = 0;
    if ((readiness & READY_READABLE) != 0)
        revents |= POLL_IN;
    if ((readiness & READY_WRITABLE) != 0)
        revents |= POLL_OUT;
    if ((readiness & READY_ERROR) != 0)
        revents |= POLL_ERR;
    if (atEof)
        revents |= POLL_HUP;
    return revents;
}

/// Translate one readiness mask into epoll event bits.
uint epollEvents(const(ubyte) readiness, bool valid, bool atEof) pure @nogc nothrow
{
    if (!valid)
        return 0; // epoll_ctl on a closed fd reports EBADF at the shim
    uint events = 0;
    if ((readiness & READY_READABLE) != 0)
        events |= EPOLL_IN;
    if ((readiness & READY_WRITABLE) != 0)
        events |= EPOLL_OUT;
    if ((readiness & READY_ERROR) != 0)
        events |= EPOLL_ERR;
    if (atEof)
        events |= EPOLL_HUP;
    return events;
}

/// True when a SocketError means "try again later" (EAGAIN /
/// EWOULDBLOCK). The shim reports this instead of blocking.
bool isWouldBlock(in SocketError err) pure @nogc nothrow
{
    return err == SocketError.wouldBlock;
}

/// fcntl(F_SETFL, flags) mapping. The shim core is permanently in
/// non-blocking mode, so O_NONBLOCK needs no state: the call is
/// accepted for open descriptors and rejected with -1 (the glue
/// reports EBADF) for closed ones.
int fcntlSetFl(const SocketTable* table, int fd, int flags) @nogc nothrow
{
    if (table is null || !table.isOpen(fd))
        return -1;
    return 0; // O_NONBLOCK is already the behavior; other flags unused
}

/// Convenience: epoll event bits for one open descriptor.
uint epollOf(const SocketTable* table, int fd) @nogc nothrow
{
    if (table is null)
        return 0;
    return epollEvents(table.ready(fd), table.isOpen(fd), table.atEof(fd));
}

/// poll(2) single-descriptor driver: revents for one fd.
short pollOne(const SocketTable* table, int fd) @nogc nothrow
{
    if (table is null)
        return POLL_NVAL;
    return pollEvents(table.ready(fd), table.isOpen(fd), table.atEof(fd));
}

/// poll(2) array driver: fills reventsOut[i] for each fds[i] and
/// returns the number of descriptors with a nonzero mask (the poll
/// return convention). Output capacity shorter than the input stops
/// early; the return counts only reported pairs.
int pollArray(const SocketTable* table, const int[] fds, short[] reventsOut) @nogc nothrow
{
    if (table is null)
        return -1;
    int ready = 0;
    immutable size_t n = fds.length < reventsOut.length ? fds.length : reventsOut.length;
    foreach (i; 0 .. n)
    {
        reventsOut[i] = pollOne(table, fds[i]);
        if (reventsOut[i] != 0)
            ready += 1;
    }
    return ready;
}

// ---------------------------------------------------------------------------
// Unikraft posix_netsock glue (thin; logic is host-tested above)
// ---------------------------------------------------------------------------

version (Unikraft)
{
    // The posix_netsock library calls through one bound table. The
    // stack owner binds it once at init. These entry points carry the
    // C ABI names a glue layer registers; each is a two-line mapping
    // onto the host-tested functions above, so no logic is unikraft-
    // specific and the host tests cover all of it.

    private SocketTable* glueTable;

    /// Bind the descriptor table the C entry points drive.
    void bindGlueTable(SocketTable* table)
    {
        glueTable = table;
    }

    /// fcntl(fd, F_SETFL, flags): accept non-blocking mode.
    extern (C) int uk_posix_fcntl_setfl(int fd, int flags)
    {
        return fcntlSetFl(glueTable, fd, flags);
    }

    /// poll/pollout readiness for one descriptor (POLL* bits).
    extern (C) short uk_posix_poll_one(int fd)
    {
        return pollOne(glueTable, fd);
    }

    /// epoll readiness for one descriptor (EPOLL* bits).
    extern (C) uint uk_posix_epoll_events(int fd)
    {
        if (glueTable is null)
            return 0;
        return epollEvents(glueTable.ready(fd), glueTable.isOpen(fd), glueTable.atEof(fd));
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

@("readiness maps to poll and epoll bits, EOF adds HUP, closed gives NVAL")
unittest
{
    assert(pollEvents(READY_READABLE, true, false) == POLL_IN);
    assert(pollEvents(READY_WRITABLE, true, false) == POLL_OUT);
    assert(pollEvents(READY_ERROR, true, false) == POLL_ERR);
    assert(pollEvents(READY_READABLE | READY_WRITABLE, true, false) == (POLL_IN | POLL_OUT));
    assert(pollEvents(READY_READABLE, true, true) == (POLL_IN | POLL_HUP));
    assert(pollEvents(0, false, false) == POLL_NVAL);

    assert(epollEvents(READY_READABLE, true, false) == EPOLL_IN);
    assert(epollEvents(READY_WRITABLE, true, false) == EPOLL_OUT);
    assert(epollEvents(READY_ERROR | READY_READABLE, true, false) == (EPOLL_ERR | EPOLL_IN));
    assert(epollEvents(READY_READABLE, true, true) == (EPOLL_IN | EPOLL_HUP));
    assert(epollEvents(READY_READABLE, false, false) == 0);

    assert(POLL_IN == 1 && POLL_OUT == 4 && POLL_ERR == 8 && POLL_HUP == 16 && POLL_NVAL == 32);
    assert(EPOLL_IN == 1 && EPOLL_OUT == 4 && EPOLL_ERR == 8 && EPOLL_HUP == 16);
}

@("wouldBlock is the only retry condition; fcntl accepts open fds only")
unittest
{
    assert(isWouldBlock(SocketError.wouldBlock));
    assert(!isWouldBlock(SocketError.ok));
    assert(!isWouldBlock(SocketError.closed));
    assert(!isWouldBlock(SocketError.connRefused));
    assert(!isWouldBlock(SocketError.timeout));
    assert(!isWouldBlock(SocketError.invalid));
    assert(!isWouldBlock(SocketError.full));

    static SocketTable t;
    int fd = t.socket(SocketType.stream);
    assert(fcntlSetFl(&t, fd, 0) == 0);
    assert(fcntlSetFl(&t, fd + 40, 0) == -1); // not open
    assert(fcntlSetFl(null, fd, 0) == -1);

    short[2] revents;
    int[2] fds = [fd, 99];
    assert(pollArray(&t, fds[], revents[]) == 1); // only the NVAL pair sets bits
    assert(revents[1] == POLL_NVAL);
    assert(pollOne(&t, fd) == 0); // open but no readiness yet
    assert(pollOne(null, fd) == POLL_NVAL);
}

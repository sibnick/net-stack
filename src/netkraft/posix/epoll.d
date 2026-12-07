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

import netkraft.meta.config : SocketLimits, TestLimits;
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
/// accepted for open descriptors and rejected with -EBADF for closed
/// ones, matching what fcntl(2) reports for a gone descriptor.
int fcntlSetFl(const SocketTable* table, int fd, int flags) @nogc nothrow
{
    if (table is null || !table.isOpen(fd))
        return -E_BADF;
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

// ---------------------------------------------------------------------------
// posix_netsock glue binding (host-tested; one table for every view)
// ---------------------------------------------------------------------------

// The posix_netsock library calls through one bound table. The stack
// owner binds it once at init, through netkraft_posix_register, so the
// socket, poll, epoll, and fcntl views always agree. The extern(C)
// entry points below are two-line mappings onto these functions, so
// the host tests cover all of the logic.

// __gshared: process-wide state. See the note in netkraft.posix.socket.
private __gshared void* glueCtx;
private __gshared const(PosixGlueOps)* glueOps;

/// Bind any type-erased descriptor table operations for poll/epoll/fcntl.
void bindGlueOps(void* ctx, const(PosixGlueOps)* ops) @trusted
{
    glueCtx = ctx;
    glueOps = ops;
}

/// Bind a parameterized descriptor table for poll/epoll/fcntl.
void bindGlueTableT(SocketLimits L)(SocketTableT!L* table) @trusted
{
    if (table is null)
    {
        bindGlueOps(null, null);
        return;
    }
    bindGlueOps(cast(void*) table, posixGlueOpsFor!L());
}

/// Bind the descriptor table the C entry points drive. Passing null
/// unbinds; every query then reports the descriptor as gone.
/// @trusted: __gshared access. One owner binds; readers only take the
/// pointer value, which is word-sized and never torn.
void bindGlueTable(SocketTable* table) @trusted
{
    bindGlueTableT!TestLimits(table);
}

/// fcntl(fd, F_SETFL, flags) for the bound table: accept non-blocking
/// mode, -EBADF for a descriptor the table does not hold open.
int glueFcntlSetFl(int fd, int flags) @nogc nothrow @trusted
{
    if (glueCtx is null || glueOps is null || !glueOps.isOpenFn(glueCtx, fd))
        return -E_BADF;
    return 0;
}

/// poll/pollout readiness for the bound table (POLL* bits).
short gluePollOne(int fd) @nogc nothrow @trusted
{
    if (glueCtx is null || glueOps is null)
        return POLL_NVAL;
    return pollEvents(glueOps.readyFn(glueCtx, fd),
            glueOps.isOpenFn(glueCtx, fd), glueOps.atEofFn(glueCtx, fd));
}

/// epoll readiness for the bound table (EPOLL* bits).
uint glueEpollEvents(int fd) @nogc nothrow @trusted
{
    if (glueCtx is null || glueOps is null)
        return 0;
    return epollEvents(glueOps.readyFn(glueCtx, fd),
            glueOps.isOpenFn(glueCtx, fd), glueOps.atEofFn(glueCtx, fd));
}

version (Unikraft)
{
    /// fcntl(fd, F_SETFL, flags): accept non-blocking mode.
    extern (C) int uk_posix_fcntl_setfl(int fd, int flags)
    {
        return glueFcntlSetFl(fd, flags);
    }

    /// poll/pollout readiness for one descriptor (POLL* bits).
    extern (C) short uk_posix_poll_one(int fd)
    {
        return gluePollOne(fd);
    }

    /// epoll readiness for one descriptor (EPOLL* bits).
    extern (C) uint uk_posix_epoll_events(int fd)
    {
        return glueEpollEvents(fd);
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
    assert(fcntlSetFl(&t, fd + 40, 0) == -E_BADF); // not open
    assert(fcntlSetFl(null, fd, 0) == -E_BADF);

    short[2] revents;
    int[2] fds = [fd, 99];
    assert(pollArray(&t, fds[], revents[]) == 1); // only the NVAL pair sets bits
    assert(revents[1] == POLL_NVAL);
    assert(pollOne(&t, fd) == 0); // open but no readiness yet
    assert(pollOne(null, fd) == POLL_NVAL);
}

@("bindGlueTable wires poll, epoll, and fcntl to one table")
unittest
{
    static SocketTable t;
    int fd = t.socket(SocketType.dgram);
    bindGlueTable(&t);
    assert(glueFcntlSetFl(fd, 0) == 0); // bound: open descriptor accepted
    assert(gluePollOne(fd) == POLL_OUT); // UDP always has send room
    assert(glueEpollEvents(fd) == EPOLL_OUT);
    assert(glueFcntlSetFl(fd + 40, 0) == -E_BADF); // not open
    assert(gluePollOne(fd + 40) == POLL_NVAL);
    assert(glueEpollEvents(fd + 40) == 0);

    // Unbound glue reports every descriptor as gone, never crashes.
    bindGlueTable(null);
    assert(glueFcntlSetFl(fd, 0) == -E_BADF);
    assert(gluePollOne(fd) == POLL_NVAL);
    assert(glueEpollEvents(fd) == 0);
    bindGlueTable(&t); // leave the table bound for later calls
}

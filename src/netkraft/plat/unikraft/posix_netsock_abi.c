/* Header-backed posix_netsock binding for the netkraft SocketTable.
 *
 * This adapter registers netkraft as an AF_INET socket-family driver
 * with the Unikraft posix-socket layer. Each operation parses the
 * POSIX sockaddr and calls a thin extern(C) entry point that the D
 * SocketTable bridge exports (see src/netkraft/posix/socket.d and
 * src/netkraft/posix/epoll.d). The poll, epoll, and fcntl entry points
 * come from the same D bridge, so the socket, poll, and epoll views of
 * a descriptor agree.
 *
 * The driver data of a posix socket packs the netkraft descriptor
 * number plus one, shifted left by one bit, with the SOCK_DGRAM flag
 * in the low bit. The shift keeps descriptor 0, the first UDP slot, a
 * non-NULL pointer: the posix layer reads a NULL sock_data as a
 * creation failure. The send path reads the flag to size its message
 * rules (ticket 75e0f99a3a). */
#include <uk/config.h>

#if defined(CONFIG_LIBPOSIX_SOCKET)

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <uk/file.h>
#include <uk/socket_driver.h>
#include <uk/errptr.h>

/* Host-endian to network byte order for a 16-bit port. The unikraft
 * libc here has no arpa/inet.h, and the guest is little-endian. */
static inline uint16_t nk_swap16(uint16_t v)
{
	return (uint16_t) ((v >> 8) | (v << 8));
}

#define nk_htons(v) nk_swap16(v)
#define nk_ntohs(v) nk_swap16(v)

/* Largest message this shim gathers into one send. It matches
 * UDP_MAX_DATAGRAM in src/netkraft/net/udp/endpoint.d: a datagram
 * larger than this never reaches the wire, so gathering above it buys
 * nothing. Keep the two values equal. */
#define NK_UDP_MAX_DATAGRAM 1472

/* D bridge entry points. */
extern int netkraft_posix_create(int type);

/* Wake helper exported to the guest pump (see samples/nginx): raises
 * or clears readiness events on the posix socket file so a thread
 * blocked in select(2)/poll(2) returns when the stack state changes.
 * The polled driver hook reports fresh levels on every query, so the
 * event bits only need to break the wait; the hook is the truth. */
void netkraft_posix_wake(int fd, int evset, int evclr);
extern int netkraft_posix_bind(int fd, const unsigned char *ip, int port);
extern int netkraft_posix_listen(int fd, int backlog);
extern int netkraft_posix_accept(int fd, unsigned char *peer_ip, int *peer_port);
extern int netkraft_posix_connect(int fd, const unsigned char *ip, int port);
extern long netkraft_posix_sendto(int fd, const unsigned char *ip, int port,
                                  const unsigned char *data, size_t len);
extern long netkraft_posix_recvfrom(int fd, unsigned char *buf, size_t len,
                                    unsigned char *src_ip, int *src_port);
extern int netkraft_posix_close(int fd);
extern int netkraft_posix_getsockname(int fd, unsigned char *ip, int *port);
extern int netkraft_posix_getpeername(int fd, unsigned char *ip, int *port);
extern int netkraft_posix_getsockopt_error(int fd);
extern void netkraft_posix_set_sock_handle(int fd, void *handle);
extern void *netkraft_posix_get_sock_handle(int fd);
extern int netkraft_posix_fd_shard(int fd);
extern int netkraft_posix_shard_count(void);
extern void *netkraft_posix_get_sock_handle_on_shard(int shard_id, int fd);
void netkraft_posix_wake_shard(int shard_id, int fd, int evset, int evclr);

/* D readiness entry points from the epoll/poll/fcntl bridge. */
extern int uk_posix_fcntl_setfl(int fd, int flags);
extern short uk_posix_poll_one(int fd);
extern unsigned int uk_posix_epoll_events(int fd);

/* F_SETFL, as passed by fcntl(2): 4 on Linux and Unikraft libc.
 * fcntl.h defines it; the fallback only covers a header-less libc. */
#ifndef F_SETFL
#define F_SETFL 4
#endif

/* Pack the descriptor number and the datagram flag into one
 * non-NULL pointer. The caller has already checked fd >= 0. */
static void *nk_driver_data(int fd, int type)
{
	uintptr_t v = ((uintptr_t) (fd + 1) << 1);

	if ((type & ~SOCK_FLAGS) == SOCK_DGRAM)
		v |= 1;
	return (void *) v;
}

/* Decode the driver data back to the netkraft descriptor number. */
static int nk_fd(posix_sock *sock)
{
	return (int) ((uintptr_t) posix_sock_get_data(sock) >> 1) - 1;
}

/* Nonzero when the socket was created as SOCK_DGRAM. */
static int nk_dgram(posix_sock *sock)
{
	return ((uintptr_t) posix_sock_get_data(sock) & 1) != 0;
}

/* poll(2) bits as the D readiness bridge reports them. See POLL_IN,
 * POLL_OUT, POLL_ERR and POLL_HUP in src/netkraft/posix/epoll.d. */
#define NK_POLL_IN  0x0001
#define NK_POLL_OUT 0x0004
#define NK_POLL_ERR 0x0008
#define NK_POLL_HUP 0x0010

/* ukfile poll event groups. uk_file_event_set takes these, not the
 * poll(2) bits. The D wake path uses the same values as WAKE_POLLIN,
 * WAKE_POLLOUT, WAKE_POLLERR and WAKE_POLLHUP in
 * src/netkraft/posix/shard.d. */
#define NK_EV_POLLIN  0x141
#define NK_EV_POLLOUT 0x304
#define NK_EV_POLLERR 0x008
#define NK_EV_POLLHUP 0x010

/* Maps the poll(2) level of one descriptor to ukfile event bits. */
static uk_pollevent nk_level_events(short level)
{
	uk_pollevent ev = 0;

	if (level & NK_POLL_IN)
		ev |= NK_EV_POLLIN;
	if (level & NK_POLL_OUT)
		ev |= NK_EV_POLLOUT;
	if (level & NK_POLL_ERR)
		ev |= NK_EV_POLLERR;
	if (level & NK_POLL_HUP)
		ev |= NK_EV_POLLHUP;
	return ev;
}

/* Raises the current readiness level on the socket file. */
static void nk_publish_level(posix_sock *sock, int fd)
{
	uk_pollevent ev = nk_level_events(uk_posix_poll_one(fd));

	if (ev)
		uk_file_event_set(sock, ev);
}

/* Track the posix_sock* inside the D descriptor slot so wakeups work
 * for any SocketLimits capacity without a fixed C array.
 *
 * A descriptor that becomes tracked here may already hold readiness
 * the D side reported while no file existed: that wake had nowhere to
 * go, and the D wake pass has since committed the level. Publish the
 * fresh level on attach so a waiter cannot sleep through it. The
 * polled hook stays the truth; these bits only break the wait. */
static void nk_track(posix_sock *sock)
{
	int fd = nk_fd(sock);
	void *old;

	if (fd < 0)
		return;
	old = netkraft_posix_get_sock_handle(fd);
	if (old == sock)
		return;
	netkraft_posix_set_sock_handle(fd, sock);
	if (!old)
		nk_publish_level(sock, fd);
}

void netkraft_posix_wake_shard(int shard_id, int fd, int evset, int evclr)
{
	posix_sock *f;

	if (shard_id < 0 || fd < 0)
		return;
	if (netkraft_posix_fd_shard(fd) != shard_id)
		return;
	f = (posix_sock *) netkraft_posix_get_sock_handle_on_shard(shard_id, fd);
	if (!f)
		return;
	if (evset)
		uk_file_event_set(f, (uk_pollevent) evset);
	if (evclr)
		uk_file_event_clear(f, (uk_pollevent) evclr);
}

void netkraft_posix_wake(int fd, int evset, int evclr)
{
	int shard_id;

	if (fd < 0)
		return;
	shard_id = netkraft_posix_fd_shard(fd);
	if (shard_id < 0)
		return;
	netkraft_posix_wake_shard(shard_id, fd, evset, evclr);
}

static int nk_ipv4(const struct sockaddr *addr, socklen_t len,
                   unsigned char *ip, int *port)
{
	struct sockaddr_in sin;

	if (!addr)
		return -EINVAL;
	/* Check the length before reading any field. A short len can
	 * point at fewer bytes than sa_family occupies, so reading the
	 * family first reads past the caller's buffer. */
	if (len < sizeof(sin))
		return -EINVAL;
	if (addr->sa_family != AF_INET)
		return -EAFNOSUPPORT;
	memcpy(&sin, addr, sizeof(sin));
	memcpy(ip, &sin.sin_addr.s_addr, 4);
	*port = nk_ntohs(sin.sin_port);
	return 0;
}

static void nk_fill(struct sockaddr *addr, socklen_t *len,
                    const unsigned char *ip, int port)
{
	struct sockaddr_in sin;

	if (!addr || !len)
		return;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = nk_htons((uint16_t) port);
	memcpy(&sin.sin_addr.s_addr, ip, 4);
	if (*len < sizeof(sin))
		memcpy(addr, &sin, *len);
	else
		memcpy(addr, &sin, sizeof(sin));
	*len = sizeof(sin);
}

static void *nk_create(struct posix_socket_driver *d __unused, int family,
                       int type, int protocol __unused)
{
	int fd;

	if (family != AF_INET)
		return ERR2PTR(-EAFNOSUPPORT);
	fd = netkraft_posix_create(type);
	if (fd < 0)
		return ERR2PTR(fd);
	return nk_driver_data(fd, type);
}

static int nk_bind(posix_sock *sock, const struct sockaddr *addr,
                   socklen_t len)
{
	nk_track(sock);
	unsigned char ip[4];
	int port;
	int rc = nk_ipv4(addr, len, ip, &port);

	if (rc)
		return rc;
	return netkraft_posix_bind(nk_fd(sock), ip, port);
}

static int nk_listen(posix_sock *sock, int backlog)
{
	nk_track(sock);
	return netkraft_posix_listen(nk_fd(sock), backlog);
}

static void *nk_accept4(posix_sock *sock, struct sockaddr *restrict addr,
                        socklen_t *restrict addr_len, int flags __unused)
{
	nk_track(sock);
	unsigned char ip[4] = { 0, 0, 0, 0 };
	int port = 0;
	int child = netkraft_posix_accept(nk_fd(sock), ip, &port);

	if (child < 0)
		return ERR2PTR(child);
	nk_fill(addr, addr_len, ip, port);
	/* The child keeps the parent's type: an accepted stream stays a
	 * stream under the send rules. */
	return nk_driver_data(child, nk_dgram(sock) ? SOCK_DGRAM : SOCK_STREAM);
}

static int nk_connect(posix_sock *sock, const struct sockaddr *addr,
                      socklen_t len)
{
	nk_track(sock);
	unsigned char ip[4];
	int port;
	int rc = nk_ipv4(addr, len, ip, &port);

	if (rc)
		return rc;
	return netkraft_posix_connect(nk_fd(sock), ip, port);
}

static ssize_t nk_sendto(posix_sock *sock, const void *buf, size_t len,
                         int flags __unused, const struct sockaddr *addr,
                         socklen_t addrlen)
{
	nk_track(sock);
	unsigned char ip[4] = { 0, 0, 0, 0 };
	int port = 0;

	if (addr) {
		int rc = nk_ipv4(addr, addrlen, ip, &port);

		if (rc)
			return rc;
	}
	return netkraft_posix_sendto(nk_fd(sock), ip, port, buf, len);
}

static ssize_t nk_recvfrom(posix_sock *sock, void *restrict buf, size_t len,
                           int flags __unused, struct sockaddr *restrict from,
                           socklen_t *restrict fromlen)
{
	nk_track(sock);
	unsigned char ip[4] = { 0, 0, 0, 0 };
	int port = 0;
	long n = netkraft_posix_recvfrom(nk_fd(sock), buf, len, ip, &port);

	if (n >= 0)
		nk_fill(from, fromlen, ip, port);
	return n;
}

/* Outcomes of nk_iov_plan: gather into one send, or walk the buffers
 * one send at a time. */
#define NK_IOV_GATHER 1
#define NK_IOV_SPLIT  0

/* Decide how nk_send_iov must emit one writev/sendmsg payload.
 *
 * The running total never exceeds NK_UDP_MAX_DATAGRAM: an entry that
 * no longer fits the staging block is decided on the spot, so a pair
 * of huge lengths whose wrapped sum looks small never selects the
 * gather branch and never overruns the staging buffer.
 * [Ticket 75e0f99a3a]
 *
 * Returns NK_IOV_GATHER, NK_IOV_SPLIT, or a negative errno:
 *   -EINVAL   iovcnt buffers with no iovec array
 *   -EMSGSIZE a datagram message larger than one datagram
 * A buffer with no data falls to the split path, where the sendto
 * entry point reports it. */
static int nk_iov_plan(const struct iovec *iov, size_t iovcnt, int dgram)
{
	size_t need = 0;
	size_t i;

	if (!iov)
		return -EINVAL;
	for (i = 0; i < iovcnt; i++) {
		if (!iov[i].iov_base && iov[i].iov_len) {
			if (dgram)
				return -EFAULT;
			return NK_IOV_SPLIT; /* let sendto report it */
		}
		if (iov[i].iov_len > NK_UDP_MAX_DATAGRAM - need) {
			if (dgram)
				return -EMSGSIZE;
			return NK_IOV_SPLIT;
		}
		need += iov[i].iov_len;
	}
	return NK_IOV_GATHER;
}

/* Sends the buffers of one writev(2)/sendmsg(2) call as one message.
 *
 * Under the gather limit, the helper copies every buffer into one
 * staging block and sends it once. A datagram socket then keeps one
 * datagram instead of one datagram per buffer, and a stream socket
 * sends the same bytes in the same order.
 *
 * Over the limit, a datagram socket gets -EMSGSIZE: splitting would
 * put several datagrams on the wire for one send call, while POSIX
 * refuses the whole message. [Ticket 75e0f99a3a] A stream socket
 * sends buffer by buffer and stops at the first short write. The
 * count it returns is what the stream took. Sending the next buffer
 * as well would push bytes the peer never acknowledged past the ones
 * it still waits for. */
static ssize_t nk_send_iov(posix_sock *sock, const struct iovec *iov,
                           size_t iovcnt, int flags,
                           const struct sockaddr *name, socklen_t namelen)
{
	unsigned char stage[NK_UDP_MAX_DATAGRAM];
	size_t off = 0;
	size_t i;
	ssize_t total = 0;
	int plan;

	if (iovcnt == 0)
		return 0;
	plan = nk_iov_plan(iov, iovcnt, nk_dgram(sock));
	if (plan < 0)
		return plan;
	if (plan == NK_IOV_GATHER) {
		for (i = 0; i < iovcnt; i++) {
			if (iov[i].iov_len) {
				memcpy(stage + off, iov[i].iov_base, iov[i].iov_len);
				off += iov[i].iov_len;
			}
		}
		return nk_sendto(sock, stage, off, flags, name, namelen);
	}
	for (i = 0; i < iovcnt; i++) {
		if (iov[i].iov_len == 0)
			continue;
		ssize_t n = nk_sendto(sock, iov[i].iov_base, iov[i].iov_len,
		                      flags, name, namelen);

		if (n < 0)
			return total ? total : n;
		total += n;
		if ((size_t) n < iov[i].iov_len)
			break; /* short write: report the partial count */
	}
	return total;
}

static ssize_t nk_sendmsg(posix_sock *sock, const struct msghdr *msg,
                          int flags)
{
	nk_track(sock);

	if (msg->msg_iovlen == 0)
		return 0;
	return nk_send_iov(sock, msg->msg_iov, msg->msg_iovlen, flags,
	                   msg->msg_name, msg->msg_namelen);
}

static ssize_t nk_recvmsg(posix_sock *sock, struct msghdr *msg, int flags)
{
	nk_track(sock);
	const struct iovec *iov = msg->msg_iov;
	ssize_t total = 0;
	size_t i;

	if (msg->msg_iovlen == 0)
		return 0;
	for (i = 0; i < msg->msg_iovlen; i++) {
		ssize_t n = nk_recvfrom(sock, iov[i].iov_base, iov[i].iov_len,
		                        flags, msg->msg_name, &msg->msg_namelen);

		if (n < 0)
			return total ? total : n;
		total += n;
		if ((size_t) n < iov[i].iov_len)
			break;
	}
	return total;
}

static ssize_t nk_write(posix_sock *sock, const struct iovec *iov,
                        size_t iovcnt)
{
	nk_track(sock);
	return nk_send_iov(sock, iov, iovcnt, 0, NULL, 0);
}

static ssize_t nk_read(posix_sock *sock, const struct iovec *iov,
                       size_t iovcnt)
{
	nk_track(sock);
	ssize_t total = 0;
	size_t i;

	for (i = 0; i < iovcnt; i++) {
		ssize_t n = netkraft_posix_recvfrom(nk_fd(sock), iov[i].iov_base,
		                                    iov[i].iov_len, NULL, NULL);

		if (n < 0)
			return total ? total : n;
		total += n;
		/* A short read or EOF (0) drains the stream: stop here so
		 * read(2) reports what arrived instead of spinning over
		 * the remaining buffers. */
		if ((size_t) n < iov[i].iov_len)
			break;
	}
	return total;
}

static int nk_close(posix_sock *sock)
{
	int fd = nk_fd(sock);
	int rc;

	if (fd >= 0)
		netkraft_posix_set_sock_handle(fd, NULL);
	rc = netkraft_posix_close(fd);
	return rc;
}

static int nk_shutdown(posix_sock *sock __unused, int how __unused)
{
	nk_track(sock);
	/* The shim is non-blocking; a close releases the connection. */
	return 0;
}

static int nk_getpeername(posix_sock *sock, struct sockaddr *restrict addr,
                          socklen_t *restrict addr_len)
{
	nk_track(sock);
	unsigned char ip[4];
	int port;
	int rc = netkraft_posix_getpeername(nk_fd(sock), ip, &port);

	if (rc)
		return rc;
	nk_fill(addr, addr_len, ip, port);
	return 0;
}

static int nk_getsockname(posix_sock *sock, struct sockaddr *restrict addr,
                          socklen_t *restrict addr_len)
{
	nk_track(sock);
	unsigned char ip[4];
	int port;
	int rc = netkraft_posix_getsockname(nk_fd(sock), ip, &port);

	if (rc)
		return rc;
	nk_fill(addr, addr_len, ip, port);
	return 0;
}

static int nk_getsockopt(posix_sock *sock, int level, int optname,
                         void *optval, socklen_t *optlen)
{
	nk_track(sock);
	int value;

	if (!optval || !optlen)
		return -EFAULT;

	if (level == SOL_SOCKET) {
		if (optname == SO_LINGER) {
			struct linger lg = { 0, 0 };

			if (*optlen < sizeof(lg))
				return -EINVAL;
			memcpy(optval, &lg, sizeof(lg));
			*optlen = sizeof(lg);
			return 0;
		}
		switch (optname) {
		case SO_ERROR:
			/* The bridge returns the SO_ERROR value as a positive
			 * errno, or a negative errno when the descriptor is
			 * gone. SO_ERROR itself must never read as negative. */
			value = netkraft_posix_getsockopt_error(nk_fd(sock));
			if (value < 0)
				return value;
			break;
		case SO_SNDBUF:
		case SO_RCVBUF:
			value = 4096;
			break;
		case SO_TYPE:
			value = nk_dgram(sock) ? SOCK_DGRAM : SOCK_STREAM;
			break;
		case SO_REUSEADDR:
			value = 1;
			break;
		case SO_KEEPALIVE:
		case SO_OOBINLINE:
			value = 0;
			break;
		default:
			return -EINVAL;
		}
		if (*optlen < sizeof(int))
			return -EINVAL;
		memcpy(optval, &value, sizeof(int));
		*optlen = sizeof(int);
		return 0;
	}
	if (level == IPPROTO_TCP && optname == TCP_NODELAY) {
		value = 1;
		if (*optlen < sizeof(int))
			return -EINVAL;
		memcpy(optval, &value, sizeof(int));
		*optlen = sizeof(int);
		return 0;
	}
	return -EINVAL;
}

static int nk_setsockopt(posix_sock *sock __unused, int level __unused,
                         int optname __unused, const void *optval __unused,
                         socklen_t optlen __unused)
{
	nk_track(sock);
	return 0;
}

static int nk_ioctl(posix_sock *sock, int request, void *argp)
{
	nk_track(sock);
	if (request == F_SETFL)
		return uk_posix_fcntl_setfl(nk_fd(sock),
		                            (int) (intptr_t) argp);
#if defined(FIONBIO)
	if (request == FIONBIO && argp) {
		/* ioctl(FIONBIO, &on) is how nginx puts a socket in
		 * non-blocking mode. The shim is always non-blocking,
		 * so the request is accepted exactly like
		 * fcntl(F_SETFL, O_NONBLOCK). Returning EINVAL here
		 * makes nginx drop the whole listener with
		 * "listen() ... failed, ignored (22)". */
		int *on = argp;

		return uk_posix_fcntl_setfl(nk_fd(sock),
		                            *on ? O_NONBLOCK : 0);
	}
#endif
	return -EINVAL;
}

#if CONFIG_LIBPOSIX_SOCKET_POLLED
static unsigned int nk_poll(posix_sock *sock, unsigned int mask)
{
	nk_track(sock);
	return (unsigned int) uk_posix_poll_one(nk_fd(sock)) & mask;
}
#endif

/* Registers the descriptor for polling. Track it here: the readiness
 * wake pass already committed its snapshot for this descriptor, so a
 * wake that fired before this call had nowhere to go. Tracking makes
 * the D side replay that edge (see setOsSockHandle in
 * src/netkraft/posix/socket.d), and the polled hook below reports the
 * fresh level, so the wait cannot miss the event either. */
static void nk_poll_setup(posix_sock *sock)
{
	nk_track(sock);
}

static const struct posix_socket_ops netkraft_socket_ops = {
	.create = nk_create,
	.accept4 = nk_accept4,
	.bind = nk_bind,
	.shutdown = nk_shutdown,
	.getpeername = nk_getpeername,
	.getsockname = nk_getsockname,
	.getsockopt = nk_getsockopt,
	.setsockopt = nk_setsockopt,
	.connect = nk_connect,
	.listen = nk_listen,
	.recvfrom = nk_recvfrom,
	.recvmsg = nk_recvmsg,
	.sendmsg = nk_sendmsg,
	.sendto = nk_sendto,
	.write = nk_write,
	.read = nk_read,
	.close = nk_close,
	.ioctl = nk_ioctl,
#if CONFIG_LIBPOSIX_SOCKET_POLLED
	.poll = nk_poll,
#endif
	.poll_setup = nk_poll_setup,
};

/* Expose the epoll readiness view for one netkraft socket file so the
   posix epoll shim can call it. The mapping lives in the D bridge.
   Track the descriptor first: epoll_ctl(ADD) can be the first call on
   a socket file, and an untracked descriptor receives no wake. */
unsigned int uk_posix_netkraft_epoll_events(posix_sock *sock)
{
	nk_track(sock);
	return uk_posix_epoll_events(nk_fd(sock));
}

/* Expose the poll(2) readiness view for one netkraft socket file. */
short uk_posix_netkraft_poll_one(posix_sock *sock)
{
	nk_track(sock);
	return uk_posix_poll_one(nk_fd(sock));
}

POSIX_SOCKET_FAMILY_REGISTER(AF_INET, &netkraft_socket_ops);

#else /* !CONFIG_LIBPOSIX_SOCKET */

/* Keep the translation unit non-empty when posix-socket is off. */
typedef int netkraft_posix_netsock_disabled;

#endif /* CONFIG_LIBPOSIX_SOCKET */
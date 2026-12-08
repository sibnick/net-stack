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
 * The driver data of a posix socket is the netkraft descriptor number
 * plus one, stored as the sock_data pointer. The plus-one offset keeps
 * descriptor 0, the first UDP slot, a non-NULL pointer: the posix
 * layer reads a NULL sock_data as a creation failure. */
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

/* Decode the driver data back to the netkraft descriptor number. */
static int nk_fd(posix_sock *sock)
{
	return (int) (intptr_t) posix_sock_get_data(sock) - 1;
}

/* Track the posix_sock* inside the D descriptor slot so wakeups work
 * for any SocketLimits capacity without a fixed C array. */
static void nk_track(posix_sock *sock)
{
	int fd = nk_fd(sock);

	if (fd >= 0 && netkraft_posix_get_sock_handle(fd) != sock)
		netkraft_posix_set_sock_handle(fd, sock);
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
	if (addr->sa_family != AF_INET)
		return -EAFNOSUPPORT;
	if (len < sizeof(sin))
		return -EINVAL;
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
	return (void *) (intptr_t) (fd + 1);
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
	return (void *) (intptr_t) (child + 1);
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

static ssize_t nk_sendmsg(posix_sock *sock, const struct msghdr *msg,
                          int flags)
{
	nk_track(sock);
	const struct iovec *iov = msg->msg_iov;
	ssize_t total = 0;
	size_t i;

	if (msg->msg_iovlen == 0)
		return 0;
	for (i = 0; i < msg->msg_iovlen; i++) {
		ssize_t n = nk_sendto(sock, iov[i].iov_base, iov[i].iov_len,
		                      flags, msg->msg_name, msg->msg_namelen);

		if (n < 0)
			return total ? total : n;
		total += n;
	}
	return total;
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
	ssize_t total = 0;
	size_t i;

	for (i = 0; i < iovcnt; i++) {
		ssize_t n = netkraft_posix_sendto(nk_fd(sock), NULL, 0,
		                                  iov[i].iov_base, iov[i].iov_len);

		if (n < 0)
			return total ? total : n;
		total += n;
	}
	return total;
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

	if (level == SOL_SOCKET && optname == SO_ERROR) {
		/* The bridge returns the SO_ERROR value as a positive
		 * errno, or a negative errno when the descriptor is
		 * gone. SO_ERROR itself must never read as negative. */
		value = netkraft_posix_getsockopt_error(nk_fd(sock));
		if (value < 0)
			return value;
		if (optval && optlen && *optlen >= sizeof(int)) {
			memcpy(optval, &value, sizeof(int));
			*optlen = sizeof(int);
			return 0;
		}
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

static void nk_poll_setup(posix_sock *sock __unused)
{
	/* The shim is non-blocking; readiness is queried on demand. */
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
   posix epoll shim can call it. The mapping lives in the D bridge. */
unsigned int uk_posix_netkraft_epoll_events(posix_sock *sock)
{
	return uk_posix_epoll_events(nk_fd(sock));
}

/* Expose the poll(2) readiness view for one netkraft socket file. */
short uk_posix_netkraft_poll_one(posix_sock *sock)
{
	return uk_posix_poll_one(nk_fd(sock));
}

POSIX_SOCKET_FAMILY_REGISTER(AF_INET, &netkraft_socket_ops);

#else /* !CONFIG_LIBPOSIX_SOCKET */

/* Keep the translation unit non-empty when posix-socket is off. */
typedef int netkraft_posix_netsock_disabled;

#endif /* CONFIG_LIBPOSIX_SOCKET */
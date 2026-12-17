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
#include <uk/file.h>
#include <uk/socket_driver.h>
#include <uk/errptr.h>
#include <uk/lcpu.h>
#include <uk/sched.h>
#include <uk/thread.h>

/* The unikraft libc here has no netinet/tcp.h. The value is the
 * Linux x86-64 ABI constant that guest applications expect. */
#ifndef TCP_NODELAY
#define TCP_NODELAY 1
#endif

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
void netkraft_posix_lock(void);
void netkraft_posix_unlock(void);
void *netkraft_posix_wake_acquire(int fd);
void netkraft_posix_wake_commit(void *handle, int evset, int evclr);

static volatile int nk_lock = 0;

void netkraft_posix_lock(void)
{
	unsigned int spins = 0;

	for (;;) {
		if (!__atomic_load_n(&nk_lock, __ATOMIC_RELAXED) &&
		    !__atomic_exchange_n(&nk_lock, 1, __ATOMIC_ACQUIRE))
			return;
		if (++spins < 64) {
			__asm__ __volatile__("pause" ::: "memory");
		} else {
			spins = 0;
			if (uk_thread_current() != NULL &&
			    !uk_lcpu_irqs_disabled())
				uk_sched_yield();
			else
				__asm__ __volatile__("pause" ::: "memory");
		}
	}
}

void netkraft_posix_unlock(void)
{
	__atomic_store_n(&nk_lock, 0, __ATOMIC_RELEASE);
}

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

/* Track the posix_sock* inside the D descriptor slot under nk_lock.
 * Takes a weak reference on the uk_file so the descriptor memory stays
 * valid until nk_close detaches and drops it outside nk_lock.
 * Returns initial readiness bits to publish AFTER releasing nk_lock. */
static uk_pollevent nk_track_locked(posix_sock *sock)
{
	int fd = nk_fd(sock);
	void *old;

	if (fd < 0)
		return 0;
	old = netkraft_posix_get_sock_handle(fd);
	if (old == sock)
		return 0;
	uk_file_acquire_weak(sock);
	netkraft_posix_set_sock_handle(fd, (void *) sock);
	if (!old)
		return nk_level_events(uk_posix_poll_one(fd));
	return 0;
}

static inline void nk_publish_unlocked(posix_sock *sock, uk_pollevent ev)
{
	if (ev)
		uk_file_event_set(sock, ev);
}

/* Acquires a weak reference on the tracked posix_sock under nk_lock.
 * Using weak refs keeps struct socket_alloc live across wake_commit
 * without touching uk_file_release() (avoids uk/file.h:443 finalize bug). */
void *netkraft_posix_wake_acquire(int fd)
{
	posix_sock *f;

	if (fd < 0)
		return NULL;
	f = (posix_sock *) netkraft_posix_get_sock_handle(fd);
	if (!f)
		return NULL;
	uk_file_acquire_weak(f);
	return (void *) f;
}

/* Publishes readiness changes and drops the weak reference outside nk_lock. */
void netkraft_posix_wake_commit(void *handle, int evset, int evclr)
{
	posix_sock *f = (posix_sock *) handle;

	if (!f)
		return;
	if (evclr)
		uk_file_event_clear(f, (uk_pollevent) evclr);
	if (evset)
		uk_file_event_set(f, (uk_pollevent) evset);
	uk_file_release_weak(f);
}

void netkraft_posix_wake_shard(int shard_id, int fd, int evset, int evclr)
{
	posix_sock *f = NULL;

	if (shard_id < 0 || fd < 0)
		return;
	netkraft_posix_lock();
	if (netkraft_posix_fd_shard(fd) == shard_id) {
		posix_sock *cand = (posix_sock *) netkraft_posix_get_sock_handle_on_shard(shard_id, fd);
		if (cand) {
			uk_file_acquire_weak(cand);
			f = cand;
		}
	}
	netkraft_posix_unlock();
	if (f)
		netkraft_posix_wake_commit((void *) f, evset, evclr);
}

void netkraft_posix_wake(int fd, int evset, int evclr)
{
	posix_sock *f;

	netkraft_posix_lock();
	f = (posix_sock *) netkraft_posix_wake_acquire(fd);
	netkraft_posix_unlock();
	if (f)
		netkraft_posix_wake_commit((void *) f, evset, evclr);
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
	netkraft_posix_lock();
	fd = netkraft_posix_create(type);
	netkraft_posix_unlock();
	if (fd < 0)
		return ERR2PTR(fd);
	return nk_driver_data(fd, type);
}

static int nk_bind(posix_sock *sock, const struct sockaddr *addr,
                   socklen_t len)
{
	unsigned char ip[4];
	int port;
	int rc = nk_ipv4(addr, len, ip, &port);
	uk_pollevent ev;

	if (rc)
		return rc;
	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	rc = netkraft_posix_bind(nk_fd(sock), ip, port);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
	return rc;
}

static int nk_listen(posix_sock *sock, int backlog)
{
	uk_pollevent ev;
	int rc;

	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	rc = netkraft_posix_listen(nk_fd(sock), backlog);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
	return rc;
}

static void *nk_accept4(posix_sock *sock, struct sockaddr *restrict addr,
                        socklen_t *restrict addr_len, int flags __unused)
{
	unsigned char ip[4] = { 0, 0, 0, 0 };
	int port = 0;
	int is_dgram = nk_dgram(sock);
	uk_pollevent ev;
	int child;

	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	child = netkraft_posix_accept(nk_fd(sock), ip, &port);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);

	if (child < 0)
		return ERR2PTR(child);
	nk_fill(addr, addr_len, ip, port);
	return nk_driver_data(child, is_dgram ? SOCK_DGRAM : SOCK_STREAM);
}

static int nk_connect(posix_sock *sock, const struct sockaddr *addr,
                      socklen_t len)
{
	unsigned char ip[4];
	int port;
	int rc = nk_ipv4(addr, len, ip, &port);
	uk_pollevent ev;

	if (rc)
		return rc;
	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	rc = netkraft_posix_connect(nk_fd(sock), ip, port);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
	return rc;
}

static ssize_t nk_sendto_locked(posix_sock *sock, const void *buf, size_t len,
                                int flags __unused, const struct sockaddr *addr,
                                socklen_t addrlen)
{
	unsigned char ip[4] = { 0, 0, 0, 0 };
	int port = 0;

	if (addr) {
		int rc = nk_ipv4(addr, addrlen, ip, &port);

		if (rc)
			return rc;
	}
	return netkraft_posix_sendto(nk_fd(sock), ip, port, buf, len);
}

static ssize_t nk_sendto(posix_sock *sock, const void *buf, size_t len,
                         int flags, const struct sockaddr *addr,
                         socklen_t addrlen)
{
	uk_pollevent ev;
	ssize_t n;

	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	n = nk_sendto_locked(sock, buf, len, flags, addr, addrlen);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
	return n;
}

static ssize_t nk_recvfrom_locked(posix_sock *sock, void *restrict buf,
                                  size_t len, int flags __unused,
                                  struct sockaddr *restrict from,
                                  socklen_t *restrict fromlen)
{
	unsigned char ip[4] = { 0, 0, 0, 0 };
	int port = 0;
	long n = netkraft_posix_recvfrom(nk_fd(sock), buf, len, ip, &port);

	if (n >= 0)
		nk_fill(from, fromlen, ip, port);
	return n;
}

static ssize_t nk_recvfrom(posix_sock *sock, void *restrict buf, size_t len,
                           int flags, struct sockaddr *restrict from,
                           socklen_t *restrict fromlen)
{
	uk_pollevent ev;
	ssize_t n;

	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	n = nk_recvfrom_locked(sock, buf, len, flags, from, fromlen);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
	return n;
}

#define NK_IOV_GATHER 1
#define NK_IOV_SPLIT  0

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
			return NK_IOV_SPLIT;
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

static ssize_t nk_send_iov_locked(posix_sock *sock, const struct iovec *iov,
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
		return nk_sendto_locked(sock, stage, off, flags, name, namelen);
	}
	for (i = 0; i < iovcnt; i++) {
		if (iov[i].iov_len == 0)
			continue;
		ssize_t n = nk_sendto_locked(sock, iov[i].iov_base, iov[i].iov_len,
		                             flags, name, namelen);

		if (n < 0)
			return total ? total : n;
		total += n;
		if ((size_t) n < iov[i].iov_len)
			break;
	}
	return total;
}

static ssize_t nk_sendmsg(posix_sock *sock, const struct msghdr *msg,
                          int flags)
{
	uk_pollevent ev;
	ssize_t n;

	if (msg->msg_iovlen == 0)
		return 0;
	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	n = nk_send_iov_locked(sock, msg->msg_iov, msg->msg_iovlen, flags,
	                       msg->msg_name, msg->msg_namelen);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
	return n;
}

static ssize_t nk_recvmsg(posix_sock *sock, struct msghdr *msg, int flags)
{
	const struct iovec *iov = msg->msg_iov;
	ssize_t total = 0;
	size_t i;
	uk_pollevent ev;

	if (msg->msg_iovlen == 0)
		return 0;
	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	for (i = 0; i < msg->msg_iovlen; i++) {
		ssize_t n = nk_recvfrom_locked(sock, iov[i].iov_base, iov[i].iov_len,
		                               flags, msg->msg_name, &msg->msg_namelen);

		if (n < 0) {
			if (!total)
				total = n;
			break;
		}
		total += n;
		if ((size_t) n < iov[i].iov_len)
			break;
	}
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
	return total;
}

static ssize_t nk_write(posix_sock *sock, const struct iovec *iov,
                        size_t iovcnt)
{
	uk_pollevent ev;
	ssize_t n;

	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	n = nk_send_iov_locked(sock, iov, iovcnt, 0, NULL, 0);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
	return n;
}

static ssize_t nk_read(posix_sock *sock, const struct iovec *iov,
                       size_t iovcnt)
{
	ssize_t total = 0;
	size_t i;
	uk_pollevent ev;

	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	for (i = 0; i < iovcnt; i++) {
		ssize_t n = netkraft_posix_recvfrom(nk_fd(sock), iov[i].iov_base,
		                                    iov[i].iov_len, NULL, NULL);

		if (n < 0) {
			if (!total)
				total = n;
			break;
		}
		total += n;
		if ((size_t) n < iov[i].iov_len)
			break;
	}
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
	return total;
}

static int nk_close(posix_sock *sock)
{
	int fd = nk_fd(sock);
	void *old = NULL;
	int rc;

	netkraft_posix_lock();
	if (fd >= 0) {
		old = netkraft_posix_get_sock_handle(fd);
		if (old == sock)
			netkraft_posix_set_sock_handle(fd, NULL);
	}
	rc = netkraft_posix_close(fd);
	netkraft_posix_unlock();
	if (old == sock)
		uk_file_release_weak(sock);
	return rc;
}

static int nk_shutdown(posix_sock *sock, int how __unused)
{
	uk_pollevent ev;

	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
	return 0;
}

static int nk_getpeername(posix_sock *sock, struct sockaddr *restrict addr,
                          socklen_t *restrict addr_len)
{
	unsigned char ip[4];
	int port;
	uk_pollevent ev;
	int rc;

	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	rc = netkraft_posix_getpeername(nk_fd(sock), ip, &port);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);

	if (rc)
		return rc;
	nk_fill(addr, addr_len, ip, port);
	return 0;
}

static int nk_getsockname(posix_sock *sock, struct sockaddr *restrict addr,
                          socklen_t *restrict addr_len)
{
	unsigned char ip[4];
	int port;
	uk_pollevent ev;
	int rc;

	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	rc = netkraft_posix_getsockname(nk_fd(sock), ip, &port);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);

	if (rc)
		return rc;
	nk_fill(addr, addr_len, ip, port);
	return 0;
}

static int nk_getsockopt(posix_sock *sock, int level, int optname,
                         void *optval, socklen_t *optlen)
{
	uk_pollevent ev;
	int value;
	int rc = 0;

	if (!optval || !optlen) {
		netkraft_posix_lock();
		ev = nk_track_locked(sock);
		netkraft_posix_unlock();
		nk_publish_unlocked(sock, ev);
		return -EFAULT;
	}

	if (level == SOL_SOCKET) {
		if (optname == SO_LINGER) {
			struct linger lg = { 0, 0 };

			netkraft_posix_lock();
			ev = nk_track_locked(sock);
			netkraft_posix_unlock();
			nk_publish_unlocked(sock, ev);
			if (*optlen < sizeof(lg))
				return -EINVAL;
			memcpy(optval, &lg, sizeof(lg));
			*optlen = sizeof(lg);
			return 0;
		}
		switch (optname) {
		case SO_ERROR:
			netkraft_posix_lock();
			ev = nk_track_locked(sock);
			value = netkraft_posix_getsockopt_error(nk_fd(sock));
			netkraft_posix_unlock();
			nk_publish_unlocked(sock, ev);
			if (value < 0)
				return value;
			break;
		case SO_SNDBUF:
		case SO_RCVBUF:
			rc = 4096;
			goto out_unlocked;
		case SO_TYPE:
			rc = nk_dgram(sock) ? SOCK_DGRAM : SOCK_STREAM;
			goto out_unlocked;
		case SO_REUSEADDR:
			rc = 1;
			goto out_unlocked;
		case SO_KEEPALIVE:
		case SO_OOBINLINE:
			rc = 0;
			goto out_unlocked;
		default:
			netkraft_posix_lock();
			ev = nk_track_locked(sock);
			netkraft_posix_unlock();
			nk_publish_unlocked(sock, ev);
			return -EINVAL;
		}
		if (*optlen < sizeof(int))
			return -EINVAL;
		memcpy(optval, &value, sizeof(int));
		*optlen = sizeof(int);
		return 0;
	}
	if (level == IPPROTO_TCP && optname == TCP_NODELAY) {
		rc = 1;
		goto out_unlocked;
	}
	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
	return -EINVAL;

out_unlocked:
	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
	value = rc;
	if (*optlen < sizeof(int))
		return -EINVAL;
	memcpy(optval, &value, sizeof(int));
	*optlen = sizeof(int);
	return 0;
}

static int nk_setsockopt(posix_sock *sock, int level __unused,
                         int optname __unused, const void *optval __unused,
                         socklen_t optlen __unused)
{
	uk_pollevent ev;

	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
	return 0;
}

static int nk_ioctl(posix_sock *sock, int request, void *argp)
{
	uk_pollevent ev;
	int rc = -EINVAL;

	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	if (request == F_SETFL) {
		rc = uk_posix_fcntl_setfl(nk_fd(sock), (int) (intptr_t) argp);
	}
#if defined(FIONBIO)
	else if (request == FIONBIO && argp) {
		int *on = argp;

		rc = uk_posix_fcntl_setfl(nk_fd(sock), *on ? O_NONBLOCK : 0);
	}
#endif
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
	return rc;
}

#if CONFIG_LIBPOSIX_SOCKET_POLLED
static unsigned int nk_poll(posix_sock *sock, unsigned int mask)
{
	unsigned int ev;

	netkraft_posix_lock();
	(void) nk_track_locked(sock);
	ev = (unsigned int) uk_posix_poll_one(nk_fd(sock)) & mask;
	netkraft_posix_unlock();
	return ev;
}
#endif

static void nk_poll_setup(posix_sock *sock)
{
	uk_pollevent ev;

	netkraft_posix_lock();
	ev = nk_track_locked(sock);
	netkraft_posix_unlock();
	nk_publish_unlocked(sock, ev);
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

unsigned int uk_posix_netkraft_epoll_events(posix_sock *sock)
{
	unsigned int ev;

	netkraft_posix_lock();
	(void) nk_track_locked(sock);
	ev = uk_posix_epoll_events(nk_fd(sock));
	netkraft_posix_unlock();
	return ev;
}

short uk_posix_netkraft_poll_one(posix_sock *sock)
{
	short ev;

	netkraft_posix_lock();
	(void) nk_track_locked(sock);
	ev = uk_posix_poll_one(nk_fd(sock));
	netkraft_posix_unlock();
	return ev;
}

POSIX_SOCKET_FAMILY_REGISTER(AF_INET, &netkraft_socket_ops);

#else /* !CONFIG_LIBPOSIX_SOCKET */

/* Keep the translation unit non-empty when posix-socket is off. */
typedef int netkraft_posix_netsock_disabled;

#endif /* CONFIG_LIBPOSIX_SOCKET */
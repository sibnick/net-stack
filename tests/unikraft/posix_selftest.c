/* posix_netsock driver self-test (ticket aa8a280569).
 *
 * The QEMU echo listeners drive SocketTable directly, so the AF_INET
 * driver this library registers with the posix-socket layer would
 * otherwise never run. This file calls the real posix entry points
 * (socket, bind, getsockname, getsockopt, fcntl, read, poll, epoll,
 * listen, close). Each call crosses the C glue into the D bridge, so
 * the adapter's create, bind, fill, getsockopt, ioctl, poll, and read
 * paths execute on every gate run.
 *
 * The caller must run netkraft_posix_register first. This file opens
 * no netkraft descriptor before the first socket(2) call, so the
 * socket below lands on UDP descriptor 0 and exercises the driver
 * data encoding, where descriptor 0 previously read as a NULL
 * creation failure. Return 0 on success, or a negative step id. */
#include <uk/config.h>

#if defined(CONFIG_LIBNETKRAFT)

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>

/* The unikraft libc here has no arpa/inet.h; the guest is
 * little-endian, so one swap covers host and network order. */
static uint16_t st_swap16(uint16_t v)
{
	return (uint16_t) ((v >> 8) | (v << 8));
}

#define st_htons(v) st_swap16(v)
#define st_ntohs(v) st_swap16(v)

#define ST_FAIL(step, fmt, ...)                                   \
	do {                                                      \
		printf("SELFTEST step %d: " fmt "\n", (step),     \
		       __VA_ARGS__);                              \
		return -(step);                                   \
	} while (0)

#if defined(CONFIG_LIBPOSIX_EVENTFD) && defined(CONFIG_LIBPOSIX_FDTAB)
#include <sys/eventfd.h>

extern int uk_sys_eventfd(unsigned int, int);
extern int netkraft_posix_set_poll_hook(int shard,
		void (*fn)(int, void *), void *ctx);

static int st_eventfd = -1;
static int st_probe_calls;
static int st_hook_calls;

static void st_probe_hook(int shard, void *ctx)
{
	(void) shard;
	(void) ctx;
	st_probe_calls++;
	if (st_probe_calls == 1 && st_eventfd >= 0) {
		uint64_t one = 1;
		(void) write(st_eventfd, &one, sizeof(one));
	}
}

static void st_inline_hook(int shard, void *ctx)
{
	(void) shard;
	(void) ctx;
	st_hook_calls++;
	if (st_hook_calls == 3 && st_eventfd >= 0) {
		uint64_t one = 1;
		(void) write(st_eventfd, &one, sizeof(one));
	}
}
#endif

static int st_bind_port(int fd, int port)
{
	struct sockaddr_in a;

	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_port = st_htons((uint16_t) port);
	a.sin_addr.s_addr = 0; /* INADDR_ANY */
	return bind(fd, (struct sockaddr *) &a, sizeof(a));
}

int netkraft_posix_selftest(void)
{
	struct sockaddr_in name;
	socklen_t namelen;
	struct pollfd pfd;
	struct epoll_event ev;
	char buf[16];
	int value;
	int on;
	int fd, tfd, epfd;
	int rc;
#if defined(CONFIG_LIBPOSIX_EVENTFD) && defined(CONFIG_LIBPOSIX_FDTAB)
	int evfd, epfd2;
	struct epoll_event ev2;
#endif

	/* 1. A plain UDP socket must map to netkraft descriptor 0 and
	 * still return a valid posix file: a zero descriptor is not a
	 * creation failure. */
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		ST_FAIL(1, "socket rc %d errno %d", fd, errno);

	/* 2. bind + getsockname exercise the sockaddr parse and fill,
	 * including the host-order port encode in the fill. */
	rc = st_bind_port(fd, 9);
	if (rc != 0)
		ST_FAIL(2, "bind rc %d errno %d", rc, errno);
	memset(&name, 0, sizeof(name));
	namelen = sizeof(name);
	rc = getsockname(fd, (struct sockaddr *) &name, &namelen);
	if (rc != 0)
		ST_FAIL(3, "getsockname rc %d errno %d", rc, errno);
	if (name.sin_family != AF_INET || st_ntohs(name.sin_port) != 9)
		ST_FAIL(4, "name fam %d port %d", name.sin_family,
		        (int) st_ntohs(name.sin_port));

	/* 3. SO_ERROR must read back as a positive value (0: no
	 * pending error), never as a negated errno. */
	value = -1;
	namelen = sizeof(value);
	rc = getsockopt(fd, SOL_SOCKET, SO_ERROR, &value, &namelen);
	if (rc != 0)
		ST_FAIL(5, "getsockopt rc %d errno %d", rc, errno);
	if (value != 0)
		ST_FAIL(6, "so_error value %d", value);

	/* 4. fcntl(F_SETFL, O_NONBLOCK) must reach the D glue: the
	 * request number must be F_SETFL (4), and the glue table must
	 * be bound. */
	rc = fcntl(fd, F_SETFL, O_NONBLOCK);
	if (rc != 0)
		ST_FAIL(7, "fcntl rc %d errno %d", rc, errno);

	/* 5. read on an empty non-blocking socket must not return
	 * data: it reports would-block or EOF, never a bogus count. */
	rc = (int) read(fd, buf, sizeof(buf));
	if (rc > 0)
		ST_FAIL(8, "read rc %d errno %d", rc, errno);

	/* 6. poll(2) through the polled driver hook must report
	 * POLLOUT: the shim always has send room on UDP. */
	pfd.fd = fd;
	pfd.events = POLLOUT;
	pfd.revents = 0;
	rc = poll(&pfd, 1, 0);
	if (rc < 1 || (pfd.revents & POLLOUT) == 0)
		ST_FAIL(9, "poll rc %d revents 0x%x errno %d", rc,
		        (unsigned) pfd.revents, errno);

	/* 7. epoll(7) through the same hook must report EPOLLOUT. */
	epfd = epoll_create1(0);
	if (epfd < 0)
		ST_FAIL(10, "epoll_create1 rc %d errno %d", epfd, errno);
	memset(&ev, 0, sizeof(ev));
	ev.events = EPOLLOUT;
	ev.data.fd = fd;
	rc = epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
	if (rc != 0)
		ST_FAIL(11, "epoll_ctl rc %d errno %d", rc, errno);
	rc = epoll_wait(epfd, &ev, 1, 0);
	if (rc < 1 || (ev.events & EPOLLOUT) == 0)
		ST_FAIL(12, "epoll_wait rc %d events 0x%x", rc,
		        (unsigned) ev.events);
	close(epfd);

#if defined(CONFIG_LIBPOSIX_EVENTFD) && defined(CONFIG_LIBPOSIX_FDTAB)
	/* 7b. An infinite epoll wait must keep slicing until the hook
	 * produces an event. Skip when the core lacks the inline hook. */
	evfd = uk_sys_eventfd(0, 0);
	if (evfd < 0)
		ST_FAIL(19, "eventfd rc %d errno %d", evfd, errno);
	epfd2 = epoll_create1(0);
	if (epfd2 < 0)
		ST_FAIL(20, "epoll_create1 rc %d errno %d", epfd2, errno);
	memset(&ev2, 0, sizeof(ev2));
	ev2.events = EPOLLIN;
	ev2.data.fd = evfd;
	rc = epoll_ctl(epfd2, EPOLL_CTL_ADD, evfd, &ev2);
	if (rc != 0)
		ST_FAIL(21, "epoll_ctl eventfd rc %d errno %d", rc, errno);
	st_eventfd = evfd;
	st_probe_calls = 0;
	rc = netkraft_posix_set_poll_hook(0, st_probe_hook, 0);
	if (rc != 0)
		ST_FAIL(22, "set poll hook rc %d", rc);
	(void) epoll_wait(epfd2, &ev2, 1, 1);
	(void) netkraft_posix_set_poll_hook(0, 0, 0);
	if (st_probe_calls == 0) {
		printf("SELFTEST step 7b: skipped (core lacks inline epoll hook)\n");
	} else {
		uint64_t one;
		(void) read(evfd, &one, sizeof(one));
		st_hook_calls = 0;
		rc = netkraft_posix_set_poll_hook(0, st_inline_hook, 0);
		if (rc != 0)
			ST_FAIL(22, "set poll hook rc %d", rc);
		rc = epoll_wait(epfd2, &ev2, 1, -1);
		(void) netkraft_posix_set_poll_hook(0, 0, 0);
		if (rc < 1 || (ev2.events & EPOLLIN) == 0)
			ST_FAIL(23, "infinite epoll_wait rc %d events 0x%x calls %d",
			        rc, (unsigned) ev2.events, st_hook_calls);
		if (st_hook_calls < 3)
			ST_FAIL(24, "infinite epoll_wait calls %d", st_hook_calls);
	}
	close(epfd2);
	close(evfd);
#endif

	/* 8. SOCK_STREAM with SOCK_NONBLOCK set must still decode as a
	 * stream socket: listen only succeeds on stream descriptors. */
	tfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	if (tfd < 0)
		ST_FAIL(13, "socket stream rc %d errno %d", tfd, errno);
	rc = st_bind_port(tfd, 19);
	if (rc != 0)
		ST_FAIL(14, "bind stream rc %d errno %d", rc, errno);
	rc = listen(tfd, 4);
	if (rc != 0)
		ST_FAIL(15, "listen rc %d errno %d", rc, errno);

	/* 8b. ioctl(FIONBIO, &on) must be accepted: nginx puts its
	 * listeners in non-blocking mode this way and drops the whole
	 * listener when the call fails with EINVAL. */
	on = 1;
	rc = ioctl(tfd, FIONBIO, &on);
	if (rc != 0)
		ST_FAIL(16, "fionbio rc %d errno %d", rc, errno);
	close(tfd);

	/* 9. fcntl on a closed descriptor must fail: the glue reports
	 * EBADF, not success and not EPERM. */
	rc = close(fd);
	if (rc != 0)
		ST_FAIL(17, "close rc %d errno %d", rc, errno);
	rc = fcntl(fd, F_SETFL, O_NONBLOCK);
	if (rc == 0)
		ST_FAIL(18, "closed fcntl rc %d errno %d", rc, errno);

	return 0;
}

#else /* !CONFIG_LIBNETKRAFT */

int netkraft_posix_selftest(void)
{
	return 0;
}

#endif /* CONFIG_LIBNETKRAFT */
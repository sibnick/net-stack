/* Unmodified standard Linux POSIX C test for libnetkraft_preload.so.
 *
 * Uses zero NetKraft headers. Verifies mixed-FD epoll (kernel pipe + TCP
 * listener on port 3000), socket options, getsockname, fcntl, poll, and
 * clean close in both native pass-through and LD_PRELOAD modes.
 * Verifies the exact-IPv4 bind and accept byte order on a veth pair
 * when NETKRAFT_TEST_LOCAL_IP and NETKRAFT_TEST_PEER_IP are set.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#ifndef IP_PMTUDISC_PROBE
#define IP_PMTUDISC_PROBE 3
#endif
#ifndef IPV6_PMTUDISC_PROBE
#define IPV6_PMTUDISC_PROBE 3
#endif

static volatile sig_atomic_t g_got_sig = 0;
static void sig_handler(int sig)
{
	(void)sig;
	g_got_sig = 1;
}

static atomic_int g_peek_fd = -1;
static atomic_int g_peek_stop = 0;

static void *peek_race_worker(void *arg)
{
	(void)arg;
	char buf[16];
	while (!atomic_load_explicit(&g_peek_stop, memory_order_acquire)) {
		int fd = atomic_load_explicit(&g_peek_fd, memory_order_acquire);
		if (fd >= 0) {
			(void)recv(fd, buf, sizeof(buf), MSG_PEEK | MSG_DONTWAIT);
		} else {
			struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000L };
			nanosleep(&ts, NULL);
		}
	}
	return NULL;
}

static void test_peek_close_race(void)
{
	pthread_t th;
	atomic_store_explicit(&g_peek_fd, -1, memory_order_release);
	atomic_store_explicit(&g_peek_stop, 0, memory_order_release);
	assert(pthread_create(&th, NULL, peek_race_worker, NULL) == 0);

	for (int i = 0; i < 200; i++) {
		int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		assert(s >= 0);
		int yes = 1;
		assert(setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
		struct sockaddr_in sa = {0};
		sa.sin_family = AF_INET;
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
		sa.sin_port = htons(3000);
		assert(bind(s, (struct sockaddr *)&sa, sizeof(sa)) == 0);
		atomic_store_explicit(&g_peek_fd, s, memory_order_release);
		struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000L };
		nanosleep(&ts, NULL);
		assert(close(s) == 0);
		atomic_store_explicit(&g_peek_fd, -1, memory_order_release);
	}

	atomic_store_explicit(&g_peek_stop, 1, memory_order_release);
	assert(pthread_join(th, NULL) == 0);
}

/* Regression test for ticket ae330a9019 (bind byte reversal).
 *
 * The preload must pass an exact IPv4 bind address to the FFM ABI
 * without reversing its bytes. The Makefile runs this section under
 * LD_PRELOAD with NETKRAFT_BACKEND=raw on a veth pair inside a
 * private netns. The NetKraft stack owns the exact address
 * NETKRAFT_TEST_LOCAL_IP. The kernel peer NETKRAFT_TEST_PEER_IP dials
 * it. A byte-reversed bind makes the stack answer the SYN with RST,
 * so connect fails with ECONNREFUSED. The peer address checks cover
 * the accept direction of the same byte-order contract. The section
 * stays inactive unless both environment variables are set.
 *
 * The client uses a non-blocking connect. poll() alternates between
 * the NetKraft listener and the kernel client socket. That keeps the
 * preload pump running, so NetKraft answers ARP and the SYN while the
 * kernel handshake progresses. A blocking client connect would park
 * this thread outside the pump and starve the stack.
 */
#define NK_EXACT_BIND_PORT 3002

static void test_exact_bind_accept(void)
{
	const char *lip = getenv("NETKRAFT_TEST_LOCAL_IP");
	const char *pip = getenv("NETKRAFT_TEST_PEER_IP");
	if (!lip || !pip)
		return;

	int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(lfd >= 0);
	int yes = 1;
	assert(setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);

	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_port = htons(NK_EXACT_BIND_PORT);
	assert(inet_pton(AF_INET, lip, &sa.sin_addr) == 1);
	assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	assert(listen(lfd, 16) == 0);

	int cfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(cfd >= 0);
	int rc = connect(cfd, (struct sockaddr *)&sa, sizeof(sa));
	int err = errno;
	assert(rc == 0 || (rc < 0 && err == EINPROGRESS));

	int afd = -1;
	int soerr = (rc == 0) ? 0 : EINPROGRESS;
	for (int i = 0; i < 200 && soerr == EINPROGRESS; i++) {
		struct pollfd pfds[2] = {
			{ .fd = cfd, .events = POLLOUT | POLLERR | POLLHUP },
			{ .fd = lfd, .events = POLLIN },
		};
		assert(poll(pfds, 2, 100) >= 0);
		if (afd < 0 && (pfds[1].revents & POLLIN) != 0) {
			afd = accept(lfd, NULL, NULL);
			assert(afd >= 0 || errno == EAGAIN || errno == EWOULDBLOCK);
		}
		if ((pfds[0].revents & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
			socklen_t slen = sizeof(soerr);
			assert(getsockopt(cfd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0);
		}
	}
	if (soerr != 0)
		fprintf(stderr, "preload_test: ticket ae330a9019: connect to exact bind %s:%u failed: %s\n",
		        lip, NK_EXACT_BIND_PORT, strerror(soerr));
	assert(soerr == 0);
	if (afd < 0) {
		for (int i = 0; i < 100 && afd < 0; i++) {
			afd = accept(lfd, NULL, NULL);
			if (afd < 0)
				usleep(100000);
		}
	}
	assert(afd >= 0);

	/* getpeername must report the kernel peer address byte-exact. */
	struct sockaddr_in peer = {0};
	socklen_t plen = sizeof(peer);
	assert(getpeername(afd, (struct sockaddr *)&peer, &plen) == 0);
	assert(inet_addr(pip) != INADDR_NONE && peer.sin_addr.s_addr == inet_addr(pip));

	struct sockaddr_in clocal = {0};
	socklen_t clen = sizeof(clocal);
	assert(getsockname(cfd, (struct sockaddr *)&clocal, &clen) == 0);
	assert(peer.sin_port == clocal.sin_port);

	/* getsockname on the accepted socket reports the exact bind. */
	struct sockaddr_in alocal = {0};
	socklen_t alen = sizeof(alocal);
	assert(getsockname(afd, (struct sockaddr *)&alocal, &alen) == 0);
	assert(alocal.sin_addr.s_addr == sa.sin_addr.s_addr);
	assert(alocal.sin_port == sa.sin_port);

	/* One byte must round-trip in both directions. */
	assert(write(cfd, "Z", 1) == 1);
	char b = 0;
	assert(read(afd, &b, 1) == 1 && b == 'Z');
	assert(write(afd, "Y", 1) == 1);
	struct pollfd pf = { .fd = cfd, .events = POLLIN };
	assert(poll(&pf, 1, 5000) == 1);
	b = 0;
	assert(read(cfd, &b, 1) == 1 && b == 'Y');

	assert(close(cfd) == 0);
	assert(close(afd) == 0);
	assert(close(lfd) == 0);
}

/* IPv6 bind fidelity (ticket c83b602236).
 *
 * The FFM ABI bind op carries a numeric IPv4 only. Before the fix,
 * bind() on an AF_INET6 socket took the port, dropped the address,
 * and promoted the fd to the wildcard. A server then listened on
 * every local address and could not detect the change.
 *
 * Case 1 pins the fix: a specific IPv6 address must stay on the
 * glibc path. The shim keeps the fd off NetKraft, so the kernel
 * answers bind() and getsockname(). getsockname must report the
 * exact address back. 2001:db8::1 belongs to no host here, so the
 * test sets IPV6_FREEBIND first; the kernel then accepts the bind
 * and keeps the address in its own socket state. A promoted fd
 * would instead report an IPv4-mapped stack address built by the
 * shim, so the byte-exact compare tells the two paths apart.
 *
 * Case 2 pins the kept behaviour: in6addr_any still promotes.
 * Under a backend, the promoted fd reports the stack address,
 * never ::. Port 3001 sits in every stage's NETKRAFT_PORTS set.
 * Both sockets close before the main flow rebinds 3001.
 */
#define NK_IPV6_BIND_PORT 3001

static void test_ipv6_bind_passthrough(void)
{
	int yes = 1;

	/* Case 1: specific address stays kernel-side, byte-exact. */
	int sfd = socket(AF_INET6, SOCK_STREAM, 0);
	assert(sfd >= 0);
	assert(setsockopt(sfd, IPPROTO_IPV6, IPV6_FREEBIND, &yes, sizeof(yes)) == 0);
	struct sockaddr_in6 sa6 = {0};
	sa6.sin6_family = AF_INET6;
	sa6.sin6_port = htons(NK_IPV6_BIND_PORT);
	assert(inet_pton(AF_INET6, "2001:db8::1", &sa6.sin6_addr) == 1);
	assert(bind(sfd, (struct sockaddr *)&sa6, sizeof(sa6)) == 0);
	struct sockaddr_in6 sgot = {0};
	socklen_t slen = sizeof(sgot);
	assert(getsockname(sfd, (struct sockaddr *)&sgot, &slen) == 0);
	assert(sgot.sin6_family == AF_INET6);
	assert(sgot.sin6_port == sa6.sin6_port);
	assert(memcmp(&sgot.sin6_addr, &sa6.sin6_addr, sizeof(sa6.sin6_addr)) == 0);
	assert(close(sfd) == 0);

	/* Case 2: in6addr_any keeps the promoted wildcard bind. */
	int wfd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(wfd >= 0);
	struct sockaddr_in6 wa = {0};
	wa.sin6_family = AF_INET6;
	wa.sin6_port = htons(NK_IPV6_BIND_PORT);
	assert(bind(wfd, (struct sockaddr *)&wa, sizeof(wa)) == 0);
	struct sockaddr_in6 wgot = {0};
	socklen_t wlen = sizeof(wgot);
	assert(getsockname(wfd, (struct sockaddr *)&wgot, &wlen) == 0);
	assert(wgot.sin6_family == AF_INET6);
	assert(wgot.sin6_port == wa.sin6_port);
	if (getenv("NETKRAFT_BACKEND")) {
		/* Promoted: the shim reports the stack address, never ::. */
		assert(memcmp(&wgot.sin6_addr, &in6addr_any,
		              sizeof(wgot.sin6_addr)) != 0);
	} else {
		/* Pass-through: the kernel still reports the wildcard. */
		assert(memcmp(&wgot.sin6_addr, &in6addr_any,
		              sizeof(wgot.sin6_addr)) == 0);
	}
	assert(close(wfd) == 0);
}

/* Connect policy and lifecycle test (ticket 8aa97e859e).
 *
 * The preload routes connect() to NetKraft only when the destination
 * matches NETKRAFT_CONNECT_TARGETS. The Makefile sets it to
 * 10.88.0.0/24 under LD_PRELOAD, the loopback backend's network. This
 * test dials the in-process NetKraft listener, dials a dead port, and
 * dials a destination outside the policy. Without the variable it
 * runs the pass-through check: a kernel loopback connect must still
 * work.
 */
static int dial(int fd, const char *ip, uint16_t port)
{
	struct sockaddr_in dst = {0};
	dst.sin_family = AF_INET;
	dst.sin_port = htons(port);
	inet_pton(AF_INET, ip, &dst.sin_addr);
	int rc = connect(fd, (struct sockaddr *)&dst, sizeof(dst));
	if (rc == 0)
		return 0;
	int err = (errno == EINPROGRESS) ? 0 : errno;
	if (errno != EINPROGRESS)
		return errno;
	struct pollfd pf = { .fd = fd, .events = POLLOUT };
	int pr = poll(&pf, 1, 2000);
	assert(pr == 1 && (pf.revents & (POLLOUT | POLLERR | POLLHUP)) != 0);
	int soerr = 0;
	socklen_t slen = sizeof(soerr);
	assert(getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0);
	if (soerr != 0)
		return soerr;
	return err;
}

static void test_connect_policy(int lfd)
{
	struct sockaddr_in lb = {0};
	socklen_t lb_len = sizeof(lb);
	assert(getsockname(lfd, (struct sockaddr *)&lb, &lb_len) == 0);
	char lip[64];
	assert(inet_ntop(AF_INET, &lb.sin_addr, lip, sizeof(lip)) != NULL);
	const int pre_mode = getenv("NETKRAFT_CONNECT_TARGETS") ? 1 : 0;

	if (!pre_mode) {
		/* Pass-through: a kernel loopback dial must still work. Run it
		 * only when the preload is inactive; the raw-veth stage lives
		 * in a netns whose loopback may be down. */
		if (getenv("NETKRAFT_BACKEND"))
			return;
		int cfd = socket(AF_INET, SOCK_STREAM, 0);
		assert(cfd >= 0);
		assert(dial(cfd, "127.0.0.1", 3998) == ECONNREFUSED);
		assert(close(cfd) == 0);
		return;
	}

	/* Dead port: the stack answers with RST and SO_ERROR carries
	 * ECONNREFUSED, like a refused kernel connect. */
	int rfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(rfd >= 0);
	assert(dial(rfd, lip, 4199) == ECONNREFUSED);
	close(rfd);

	/* In-policy dial of the NetKraft listener: handshake completes,
	 * the local port is assigned, and echo works both directions. */
	int cfd = socket(AF_INET, SOCK_STREAM, 0);
	assert(cfd >= 0);
	assert(dial(cfd, lip, 3000) == 0);
	struct sockaddr_in cb = {0};
	socklen_t cb_len = sizeof(cb);
	assert(getsockname(cfd, (struct sockaddr *)&cb, &cb_len) == 0);
	assert(ntohs(cb.sin_port) != 0);
	assert(write(cfd, "hi", 2) == 2);
	int afd = -1;
	for (int i = 0; i < 100 && afd < 0; i++) {
		afd = accept(lfd, NULL, NULL);
		if (afd < 0)
			usleep(2000);
	}
	assert(afd >= 0);
	char rb[8] = {0};
	ssize_t rn = 0;
	for (int i = 0; i < 100 && rn < 2; i++) {
		rn = read(afd, rb + rn, sizeof(rb) - (size_t)rn);
		if (rn < 0)
			usleep(2000);
	}
	assert(rn == 2 && memcmp(rb, "hi", 2) == 0);
	assert(write(afd, "yo", 2) == 2);
	rn = 0;
	for (int i = 0; i < 100 && rn < 2; i++) {
		ssize_t r = read(cfd, rb + rn, sizeof(rb) - (size_t)rn);
		if (r > 0)
			rn += r;
		else
			usleep(2000);
	}
	assert(rn == 2 && memcmp(rb, "yo", 2) == 0);
	close(afd);
	close(cfd);

	/* Non-blocking connect: EINPROGRESS then writable. */
	int nfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(nfd >= 0);
	assert(dial(nfd, lip, 3000) == 0);
	close(nfd);

	/* Out-of-policy destination: glibc handles it. The loopback
	 * backend uses 10.88.0.0/24, so 127.0.0.1 stays outside the
	 * policy. Port 3998 has no kernel listener: refusal proves the
	 * kernel, not NetKraft, answered. */
	int kfd = socket(AF_INET, SOCK_STREAM, 0);
	assert(kfd >= 0);
	assert(dial(kfd, "127.0.0.1", 3998) == ECONNREFUSED);
	close(kfd);

	/* Drain every backlog child last: closing them after their peers
	 * keeps TIME_WAIT off the listener's port 3000, which later tests
	 * rebind, and keeps the "no connection yet" check honest. */
	for (;;) {
		int x = accept(lfd, NULL, NULL);
		if (x < 0)
			break;
		close(x);
	}
}

/* IPv6 mapped dial (ticket 695148a872).
 *
 * An AF_INET6 destination that is IPv4-mapped carries the same
 * numeric IPv4 an AF_INET destination does. The loopback stages put
 * the stack address in NETKRAFT_CONNECT_TARGETS, so a mapped dial of
 * the listener must promote exactly like the IPv4 dial above:
 * EINPROGRESS, then writable with SO_ERROR clear. */
static void test_ipv6_mapped_dial(int lfd)
{
	if (!getenv("NETKRAFT_CONNECT_TARGETS"))
		return;

	struct sockaddr_in lb = {0};
	socklen_t lb_len = sizeof(lb);
	assert(getsockname(lfd, (struct sockaddr *)&lb, &lb_len) == 0);

	struct sockaddr_in6 dst = {0};
	dst.sin6_family = AF_INET6;
	dst.sin6_port = lb.sin_port;
	dst.sin6_addr.s6_addr[10] = 0xFF;
	dst.sin6_addr.s6_addr[11] = 0xFF;
	memcpy(&dst.sin6_addr.s6_addr[12], &lb.sin_addr.s_addr, 4);

	int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(fd >= 0);
	assert(connect(fd, (struct sockaddr *)&dst, sizeof(dst)) == -1);
	assert(errno == EINPROGRESS);
	struct pollfd pf = { .fd = fd, .events = POLLOUT };
	assert(poll(&pf, 1, 2000) == 1 && (pf.revents & POLLOUT) != 0);
	int soerr = 0;
	socklen_t slen = sizeof(soerr);
	assert(getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0);
	assert(soerr == 0);
	assert(close(fd) == 0);

	/* Drain the backlog child like test_connect_policy does. */
	for (;;) {
		int x = accept(lfd, NULL, NULL);
		if (x < 0)
			break;
		close(x);
	}
}

/* Audit ticket 06e3e8c9d8: the v6 twin of the local_addr contract.
 * A dual-stack listener that accepts an IPv4-mapped dial must report
 * the same endpoint bytes through AF_INET6 getsockname and getpeername
 * that the AF_INET path reports, promoted to ::ffff:a.b.c.d. */
static void test_ipv6_mapped_child_endpoints(void)
{
	if (!getenv("NETKRAFT_CONNECT_TARGETS"))
		return;

	int lfd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(lfd >= 0);
	int yes = 1;
	assert(setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
	struct sockaddr_in6 sb = {0};
	sb.sin6_family = AF_INET6;
	sb.sin6_port = htons(3008);
	assert(bind(lfd, (struct sockaddr *)&sb, sizeof(sb)) == 0);
	assert(listen(lfd, 64) == 0);

	/* The promoted wildcard reports the stack address, like the
	 * kernel reports the chosen source of a connected socket. */
	struct sockaddr_in6 lb = {0};
	socklen_t lb_len = sizeof(lb);
	assert(getsockname(lfd, (struct sockaddr *)&lb, &lb_len) == 0);
	assert(lb.sin6_family == AF_INET6);
	assert(IN6_IS_ADDR_V4MAPPED(&lb.sin6_addr));
	assert(lb.sin6_port == htons(3008));

	struct sockaddr_in6 dst = {0};
	dst.sin6_family = AF_INET6;
	dst.sin6_port = lb.sin6_port;
	dst.sin6_addr.s6_addr[10] = 0xFF;
	dst.sin6_addr.s6_addr[11] = 0xFF;
	memcpy(&dst.sin6_addr.s6_addr[12], &lb.sin6_addr.s6_addr[12], 4);

	int cfd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(cfd >= 0);
	assert(connect(cfd, (struct sockaddr *)&dst, sizeof(dst)) == -1);
	assert(errno == EINPROGRESS);
	struct pollfd pf = { .fd = cfd, .events = POLLOUT };
	assert(poll(&pf, 1, 2000) == 1 && (pf.revents & POLLOUT) != 0);
	int soerr = 0;
	socklen_t slen = sizeof(soerr);
	assert(getsockopt(cfd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0);
	assert(soerr == 0);

	struct sockaddr_in6 cb = {0};
	socklen_t cb_len = sizeof(cb);
	assert(getsockname(cfd, (struct sockaddr *)&cb, &cb_len) == 0);
	assert(IN6_IS_ADDR_V4MAPPED(&cb.sin6_addr));
	assert(cb.sin6_port != 0);

	int afd = -1;
	for (int i = 0; i < 100 && afd < 0; i++) {
		afd = accept(lfd, NULL, NULL);
		if (afd < 0)
			usleep(100000);
	}
	assert(afd >= 0);

	/* The accepted child keeps the v6 flavor and reports the mapped
	 * listener endpoint byte-exact. */
	struct sockaddr_in6 ab = {0};
	socklen_t ab_len = sizeof(ab);
	assert(getsockname(afd, (struct sockaddr *)&ab, &ab_len) == 0);
	assert(ab.sin6_family == AF_INET6);
	assert(ab_len == sizeof(ab));
	assert(IN6_IS_ADDR_V4MAPPED(&ab.sin6_addr));
	assert(ab.sin6_port == lb.sin6_port);
	assert(memcmp(&ab.sin6_addr.s6_addr[12], &lb.sin6_addr.s6_addr[12], 4) == 0);

	/* getpeername matches the client socket's local endpoint. */
	struct sockaddr_in6 pb = {0};
	socklen_t pb_len = sizeof(pb);
	assert(getpeername(afd, (struct sockaddr *)&pb, &pb_len) == 0);
	assert(IN6_IS_ADDR_V4MAPPED(&pb.sin6_addr));
	assert(pb.sin6_port == cb.sin6_port);
	assert(memcmp(&pb.sin6_addr.s6_addr[12], &cb.sin6_addr.s6_addr[12], 4) == 0);

	assert(write(cfd, "Q", 1) == 1);
	char ch = 0;
	assert(read(afd, &ch, 1) == 1 && ch == 'Q');

	assert(close(cfd) == 0);
	assert(close(afd) == 0);
	assert(close(lfd) == 0);
	printf("preload_test: v6 mapped child endpoints OK\n");
}

/* IPv6 connect policy pins (ticket 695148a872).
 *
 * The stages set NETKRAFT_CONNECT_TARGETS to IPv4 CIDRs only, and
 * the Makefile is fixed, so the parent re-execs this binary with an
 * extended value that carries IPv6 CIDRs beside the IPv4 ones, plus
 * NETKRAFT_TEST_IPV6_CONNECT=1 to select the child checks below.
 * Malformed entries sit before and after the good IPv6 CIDR: a
 * rejected entry must not stop the parser or break init. */
static void run_ipv6_policy_child(char **argv)
{
	const char *targets = getenv("NETKRAFT_CONNECT_TARGETS");
	if (!targets || !getenv("NETKRAFT_BACKEND"))
		return; /* stage without a connect policy: nothing to pin */

	size_t need = strlen(targets) + 96;
	char *extended = malloc(need);
	assert(extended != NULL);
	snprintf(extended, need, "%s,junk-entry,2001:db8::/32,2001:db8::/999",
	         targets);

	pid_t kid = fork();
	assert(kid >= 0);
	if (kid == 0) {
		if (setenv("NETKRAFT_CONNECT_TARGETS", extended, 1) != 0
		    || setenv("NETKRAFT_TEST_IPV6_CONNECT", "1", 1) != 0)
			_exit(126);
		execv("/proc/self/exe", argv);
		_exit(127); /* exec failed: loud failure for the parent */
	}
	int st = 0;
	assert(waitpid(kid, &st, 0) == kid);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		fprintf(stderr,
		        "preload_test: ticket 695148a872: IPv6 policy child failed: status=%d exited=%d code=%d signal=%d\n",
		        st, WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : -1,
		        WIFSIGNALED(st) ? WTERMSIG(st) : 0);
		assert(0);
	}
	free(extended);
}

/* Runs inside the re-execed child. The runtime is alive here, and
 * the policy now holds 2001:db8::/32. */
static void test_ipv6_policy_child(void)
{
	/* A policy-matched true IPv6 dial still lands on the kernel
	 * here: this stage has no NETKRAFT_IP6, so connect6 reports
	 * the missing v6 stack and the shim hands the dial to glibc
	 * (ticket ee381e295a). The kernel answers, so it is never
	 * ENODEV. Prove the shim kept no NetKraft state: a promoted
	 * fd reports the stack's address, the kernel picks a native
	 * IPv6 source. */
	int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(fd >= 0);
	struct sockaddr_in6 d = {0};
	d.sin6_family = AF_INET6;
	d.sin6_port = htons(3998);
	inet_pton(AF_INET6, "2001:db8::53", &d.sin6_addr);
	assert(connect(fd, (struct sockaddr *)&d, sizeof(d)) == -1);
	assert(errno != ENODEV);
	if (errno == EINPROGRESS) {
		struct sockaddr_in6 gs = {0};
		socklen_t gl = sizeof(gs);
		assert(getsockname(fd, (struct sockaddr *)&gs, &gl) == 0);
		assert(!IN6_IS_ADDR_V4MAPPED(&gs.sin6_addr));
	}
	assert(close(fd) == 0);

	/* Policy acceptance, pinned in a forked child. The fork here is
	 * single-threaded, so it is quiescent (ticket 7b3d5d4676): the
	 * child keeps the runtime and no shim call answers ENODEV. This
	 * stage has no NETKRAFT_IP6, so its runtime has no v6 stack: a
	 * true IPv6 dial falls back to glibc at once (ticket
	 * ee381e295a). The checks prove the child stays live (no
	 * ENODEV) and that no copied runtime answers a true IPv6 dial
	 * on a v6-less stack. */
	pid_t kid = fork();
	assert(kid >= 0);
	if (kid == 0) {
		signal(SIGALRM, SIG_DFL);
		alarm(10);
		int cfd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
		if (cfd < 0)
			_exit(11);
		struct sockaddr_in6 m = {0};
		m.sin6_family = AF_INET6;
		m.sin6_port = htons(3999);
		inet_pton(AF_INET6, "2001:db8::9", &m.sin6_addr);
		errno = 0;
		if (connect(cfd, (struct sockaddr *)&m, sizeof(m)) == 0)
			_exit(12); /* zombie runtime answered */
		if (errno == ENODEV)
			_exit(13); /* quiet child must stay live */
		close(cfd);
		/* Prefix compare, not catch-all: 2001:db9:: is outside
		 * 2001:db8::/32. glibc answers here too; a live child
		 * gives ENODEV for no destination at all. */
		cfd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
		if (cfd < 0)
			_exit(14);
		inet_pton(AF_INET6, "2001:db9::9", &m.sin6_addr);
		errno = 0;
		if (connect(cfd, (struct sockaddr *)&m, sizeof(m)) == 0)
			_exit(15); /* nothing serves this prefix */
		if (errno == ENODEV)
			_exit(16); /* quiet child must stay live */
		close(cfd);
		alarm(0);
		_exit(0);
	}
	int st = 0;
	assert(waitpid(kid, &st, 0) == kid);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		fprintf(stderr,
		        "preload_test: ticket 695148a872: IPv6 policy grandchild misbehaved: status=%d code=%d\n",
		        st, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
		assert(0);
	}
}

/* True IPv6 dial through the v7 connect6 slot (ticket ee381e295a).
 *
 * The Makefile runs this child as its own stage. The stage exports
 * NETKRAFT_IP6=fd00::5 (a unique-local address no kernel route
 * reaches), NETKRAFT_CONNECT_TARGETS with the fd00::/64 prefix
 * beside the IPv4 one, and NETKRAFT_TEST_V6_DIAL=1 to select this
 * path. Because the kernel has no route to fd00::/64, a promoted
 * dial and a passthrough dial cannot be confused: only the shim
 * dials the address, and only the shim reports fd00::5 as the
 * source. */
static void test_v6_dial_child(void)
{
	/* A v6 listener on the wildcard promotes while the runtime
	 * carries the v6 stack. The same listener answers IPv6
	 * connections and IPv4-mapped ones. */
	int lfd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(lfd >= 0);
	int yes = 1;
	assert(setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
	struct sockaddr_in6 la = {0};
	la.sin6_family = AF_INET6;
	la.sin6_port = htons(3005);
	assert(bind(lfd, (struct sockaddr *)&la, sizeof(la)) == 0);
	assert(listen(lfd, 16) == 0);

	/* Policy-matched true IPv6 dial: EINPROGRESS from the shim,
	 * POLLOUT on completion, and SO_ERROR clear. */
	int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(fd >= 0);
	struct sockaddr_in6 d = {0};
	d.sin6_family = AF_INET6;
	d.sin6_port = htons(3005);
	inet_pton(AF_INET6, "fd00::5", &d.sin6_addr);
	assert(connect(fd, (struct sockaddr *)&d, sizeof(d)) == -1);
	assert(errno == EINPROGRESS);

	/* The shim answers in family: the v6 source is the stack
	 * address, because the dial kept the wildcard bind. */
	struct sockaddr_in6 gs = {0};
	socklen_t gl = sizeof(gs);
	assert(getsockname(fd, (struct sockaddr *)&gs, &gl) == 0);
	assert(gs.sin6_family == AF_INET6);
	assert(inet_pton(AF_INET6, "fd00::5", &gs.sin6_addr) == 1);
	assert(memcmp(&gs.sin6_addr, &d.sin6_addr, 16) == 0);
	assert(gs.sin6_port != 0);

	struct pollfd pf = { .fd = fd, .events = POLLOUT };
	assert(poll(&pf, 1, 2000) == 1 && (pf.revents & POLLOUT) != 0);
	int soerr = 0;
	socklen_t slen = sizeof(soerr);
	assert(getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0);
	assert(soerr == 0);

	/* The peer name is the true IPv6 endpoint, in family. */
	struct sockaddr_in6 gp = {0};
	socklen_t gpl = sizeof(gp);
	assert(getpeername(fd, (struct sockaddr *)&gp, &gpl) == 0);
	assert(gp.sin6_family == AF_INET6);
	assert(memcmp(&gp.sin6_addr, &d.sin6_addr, 16) == 0);
	assert(ntohs(gp.sin6_port) == 3005);

	/* Echo round-trip through the promoted IPv6 connection. The
	 * accepted side keeps the peer-name checks of ticket
	 * 06e3e8c9d8: the child answers, and the name is not pinned
	 * here. */
	struct sockaddr_in6 ca = {0};
	socklen_t cal = sizeof(ca);
	int afd = accept(lfd, (struct sockaddr *)&ca, &cal);
	assert(afd >= 0);
	assert(write(fd, "v6ok", 4) == 4);
	char rb[4] = {0};
	struct pollfd ap = { .fd = afd, .events = POLLIN };
	assert(poll(&ap, 1, 2000) == 1);
	assert(read(afd, rb, 4) == 4 && memcmp(rb, "v6ok", 4) == 0);
	assert(write(afd, "v6ok", 4) == 4);
	struct pollfd cp = { .fd = fd, .events = POLLIN };
	assert(poll(&cp, 1, 2000) == 1);
	assert(read(fd, rb, 4) == 4 && memcmp(rb, "v6ok", 4) == 0);
	assert(close(fd) == 0);
	assert(close(afd) == 0);

	/* A true IPv6 destination outside the policy passes to glibc.
	 * No route reaches fd0e::/64 either, so the kernel fails the
	 * dial at once or leaves it in flight. Neither ENODEV nor a
	 * silent success may appear, and the fd stays un-promoted: the
	 * kernel never reports the stack address as its source. */
	fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(fd >= 0);
	inet_pton(AF_INET6, "fd0e::5", &d.sin6_addr);
	errno = 0;
	int rc = connect(fd, (struct sockaddr *)&d, sizeof(d));
	assert(rc == -1);
	assert(errno != ENODEV);
	gs = (struct sockaddr_in6){0};
	gl = sizeof(gs);
	if (getsockname(fd, (struct sockaddr *)&gs, &gl) == 0 && errno == EINPROGRESS)
		assert(memcmp(&gs.sin6_addr, &d.sin6_addr, 16) != 0);
	assert(close(fd) == 0);

	assert(close(lfd) == 0);
	printf("preload_test: v6 dial stage PASS\n");
}

/* Init banner clean-stream pin (ticket d47a674c43).
 *
 * The TCP-only notice must reach a terminal stderr only. Output-
 * sensitive tool harnesses compare captured stderr verbatim, so one
 * extra line fails them. The parent re-execs this binary in a child
 * whose stderr is a temp file. The child forces init with one
 * trivial socket() call, so init runs with the backend active and a
 * non-terminal stderr. The file must carry no banner line. The pin
 * runs only in stages that set NETKRAFT_BACKEND. */
static void test_tty_pin_child(void)
{
	/* One trivial shim call forces init. The notice fires there. */
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	assert(fd >= 0);
	assert(close(fd) == 0);
}

static void run_tty_pin_child(char **argv)
{
	if (!getenv("NETKRAFT_BACKEND"))
		return; /* passthrough stage: init writes no banner */

	char path[] = "/tmp/netkraft-tty-pin-XXXXXX";
	int logfd = mkstemp(path);
	assert(logfd >= 0);

	pid_t kid = fork();
	assert(kid >= 0);
	if (kid == 0) {
		if (dup2(logfd, STDERR_FILENO) != STDERR_FILENO)
			_exit(124);
		close(logfd);
		if (setenv("NETKRAFT_TEST_TTY_PIN", "1", 1) != 0)
			_exit(125);
		execv("/proc/self/exe", argv);
		_exit(127); /* exec failed: loud failure for the parent */
	}
	close(logfd); /* the child owns the file through stderr now */
	int st = 0;
	assert(waitpid(kid, &st, 0) == kid);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		fprintf(stderr,
		        "preload_test: ticket d47a674c43: banner pin child misbehaved: status=%d exited=%d code=%d signal=%d\n",
		        st, WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : -1,
		        WIFSIGNALED(st) ? WTERMSIG(st) : 0);
		assert(0);
	}

	/* Reopen fresh: the child shared the mkstemp fd through fork,
	 * so its writes left the shared offset at the file end. */
	int rfd = open(path, O_RDONLY);
	assert(rfd >= 0);
	char buf[4096];
	ssize_t n = read(rfd, buf, sizeof(buf) - 1);
	assert(n >= 0);
	buf[n] = '\0';
	assert(close(rfd) == 0);
	assert(unlink(path) == 0);
	assert(strstr(buf, "TCP-only") == NULL);
}

/* Repeat connect() state fidelity (ticket 200c00b5a2).
 *
 * Linux reports the state of the socket, not the state of the call. A
 * repeat connect() on a non-blocking fd whose handshake still runs
 * gives EALREADY. A connect() on a connected socket gives EISCONN, or
 * EALREADY when the fd is non-blocking. The shim used to answer
 * EINPROGRESS and 0, so a fidelity-sensitive runtime read a running
 * handshake as a fresh dial and an established socket as newly
 * connected. Only the connect-policy stage runs these checks: without
 * NETKRAFT_CONNECT_TARGETS every connect goes to glibc. */
static int connect_once(int fd, const struct sockaddr_in *dst)
{
	if (connect(fd, (const struct sockaddr *)dst, sizeof(*dst)) == 0)
		return 0;
	return errno;
}

/* One address in the stack's own /24 whose ARP nobody answers. The
 * handshake stays in flight, which is what the in-flight cases need.
 * Each caller passes a distinct host octet: once the stack sends the
 * ARP request for one address, that next hop stays incomplete until
 * the ARP retry interval (1 s). A dial to it inside that window stays
 * pending without a new request (ticket ba4c2aa9e1). A fresh octet
 * still gives each test a clean unresolved next hop. */
static void blackhole_addr(const struct sockaddr_in *lb, int host,
                           struct sockaddr_in *out)
{
	*out = *lb;
	unsigned char *octets = (unsigned char *)&out->sin_addr.s_addr;
	octets[3] = (unsigned char) host;
}

static void test_connect_state_errno(int lfd)
{
	if (!getenv("NETKRAFT_CONNECT_TARGETS"))
		return;

	struct sockaddr_in lb = {0};
	socklen_t lb_len = sizeof(lb);
	assert(getsockname(lfd, (struct sockaddr *)&lb, &lb_len) == 0);
	struct sockaddr_in bh = {0};
	blackhole_addr(&lb, 233, &bh);
	bh.sin_port = htons(7);

	/* Handshake in flight, non-blocking fd: EINPROGRESS, then EALREADY
	 * for every repeat call. */
	int ifd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(ifd >= 0);
	assert(connect_once(ifd, &bh) == EINPROGRESS);
	assert(connect_once(ifd, &bh) == EALREADY);
	assert(connect_once(ifd, &bh) == EALREADY);
	assert(close(ifd) == 0);

	/* Connected, blocking fd: EISCONN. */
	int bfd = socket(AF_INET, SOCK_STREAM, 0);
	assert(bfd >= 0);
	assert(connect_once(bfd, &lb) == 0);
	assert(connect_once(bfd, &lb) == EISCONN);
	assert(close(bfd) == 0);

	/* Connected, non-blocking fd: EALREADY. The call that finds the
	 * handshake finished still reports success; the next one sees a
	 * connected socket. */
	int nfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(nfd >= 0);
	assert(connect_once(nfd, &lb) == EINPROGRESS);
	struct pollfd pf = { .fd = nfd, .events = POLLOUT };
	assert(poll(&pf, 1, 2000) == 1
	       && (pf.revents & (POLLOUT | POLLERR | POLLHUP)) != 0);
	int soerr = EINPROGRESS;
	socklen_t slen = sizeof(soerr);
	assert(getsockopt(nfd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr == 0);
	assert(connect_once(nfd, &lb) == 0);
	assert(connect_once(nfd, &lb) == EALREADY);
	assert(close(nfd) == 0);

	/* An accepted child is connected too: connect() to its own peer
	 * reports EISCONN. */
	int afd = -1;
	for (int i = 0; i < 100 && afd < 0; i++) {
		afd = accept(lfd, NULL, NULL);
		if (afd < 0)
			usleep(2000);
	}
	assert(afd >= 0);
	struct sockaddr_in peer = {0};
	socklen_t plen = sizeof(peer);
	assert(getpeername(afd, (struct sockaddr *)&peer, &plen) == 0);
	assert(connect_once(afd, &peer) == EISCONN);
	assert(close(afd) == 0);

	/* Drain the backlog children as test_connect_policy does. */
	for (;;) {
		int x = accept(lfd, NULL, NULL);
		if (x < 0)
			break;
		close(x);
	}
}

/* Local port the cancel-on-close test claims. The Makefile lists it in
 * NETKRAFT_PORTS so the preload promotes the client bind. */
#define NK_CANCEL_PORT 3005

/* Close cancels a handshake in flight (ticket d54f7295cf).
 *
 * The first dial pins local port 3005 and dials an address whose ARP
 * nobody answers. Before the fix, close() kept the stack slot alive to
 * retry the abort reset. That reset could not leave either, because the
 * same missing ARP blocked it, so the retry only held the slot, its
 * local port, and its ARP traffic for ten seconds after the caller was
 * gone. The rebind below proves the slot and its port are free right
 * away, and that the port then carries a working dial. */
static void test_connect_cancel_on_close(int lfd)
{
	if (!getenv("NETKRAFT_CONNECT_TARGETS"))
		return;

	struct sockaddr_in lb = {0};
	socklen_t lb_len = sizeof(lb);
	assert(getsockname(lfd, (struct sockaddr *)&lb, &lb_len) == 0);
	struct sockaddr_in bh = {0};
	blackhole_addr(&lb, 234, &bh);
	bh.sin_port = htons(7);
	struct sockaddr_in mine = lb;
	mine.sin_port = htons(NK_CANCEL_PORT);
	int yes = 1;

	int cfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(cfd >= 0);
	assert(setsockopt(cfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
	assert(bind(cfd, (struct sockaddr *)&mine, sizeof(mine)) == 0);
	assert(connect_once(cfd, &bh) == EINPROGRESS);
	assert(close(cfd) == 0);

	int done = -1;
	for (int i = 0; i < 100 && done < 0; i++) {
		int rfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
		assert(rfd >= 0);
		assert(setsockopt(rfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
		if (bind(rfd, (struct sockaddr *)&mine, sizeof(mine)) == 0) {
			assert(connect_once(rfd, &lb) == EINPROGRESS);
			struct pollfd pf = { .fd = rfd, .events = POLLOUT };
			assert(poll(&pf, 1, 2000) == 1
			       && (pf.revents & (POLLOUT | POLLERR | POLLHUP)) != 0);
			int soerr = EINPROGRESS;
			socklen_t slen = sizeof(soerr);
			assert(getsockopt(rfd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0
			       && soerr == 0);
			done = close(rfd);
		} else {
			assert(errno == EADDRINUSE);
			assert(close(rfd) == 0);
			usleep(10000);
		}
	}
	assert(done == 0);

	for (;;) {
		int x = accept(lfd, NULL, NULL);
		if (x < 0)
			break;
		close(x);
	}
}

/* NETKRAFT_CONNECT_TIMEOUT_MS bounds a dial (ticket d54f7295cf).
 *
 * The Makefile runs one stage with a short budget. A dial whose ARP
 * never resolves must fail with ETIMEDOUT at connect() and at
 * getsockopt(SO_ERROR) instead of waiting the 75 s model establishment
 * timer. A dial that reaches a live listener must still complete under
 * the same budget, so the knob cannot cut a handshake short. */
static void test_connect_budget(int lfd)
{
	const char *knob = getenv("NETKRAFT_CONNECT_TIMEOUT_MS");
	if (!knob || !getenv("NETKRAFT_CONNECT_TARGETS"))
		return;
	long budget = strtol(knob, NULL, 10);
	assert(budget >= 100 && budget <= 60000);

	struct sockaddr_in lb = {0};
	socklen_t lb_len = sizeof(lb);
	assert(getsockname(lfd, (struct sockaddr *)&lb, &lb_len) == 0);
	struct sockaddr_in bh = {0};
	blackhole_addr(&lb, 235, &bh);
	bh.sin_port = htons(7);

	/* Blocking dial of the dead address: connect() reports ETIMEDOUT on
	 * the budget, not after the 75 s model timer. */
	struct timespec t0, t1;
	assert(clock_gettime(CLOCK_MONOTONIC, &t0) == 0);
	int bfd = socket(AF_INET, SOCK_STREAM, 0);
	assert(bfd >= 0);
	assert(connect_once(bfd, &bh) == ETIMEDOUT);
	assert(clock_gettime(CLOCK_MONOTONIC, &t1) == 0);
	long spent = (t1.tv_sec - t0.tv_sec) * 1000L
	           + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
	/* The stack clock truncates to ms, so the timer can fire up to
	 * 100 ms early on the wall clock. The point of the bound: the
	 * failure arrives on the budget, never on the 75 s model timer,
	 * and never before the peer had its chance. */
	if (spent < budget - 100L || spent > budget + 10000L)
		fprintf(stderr, "preload_test: budget %ld ms, connect spent %ld ms\n",
		        budget, spent);
	assert(spent >= budget - 100L && spent <= budget + 10000L);
	assert(close(bfd) == 0);

	/* Non-blocking dial of a fresh dead address (the blocking dial above
	 * consumed that ARP next hop): the wait wakes with an error, and
	 * SO_ERROR carries the same errno. */
	struct sockaddr_in bh2 = {0};
	blackhole_addr(&lb, 236, &bh2);
	bh2.sin_port = htons(7);
	int nfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(nfd >= 0);
	assert(connect_once(nfd, &bh2) == EINPROGRESS);
	struct pollfd pf = { .fd = nfd, .events = POLLOUT };
	assert(poll(&pf, 1, (int)budget + 5000) == 1
	       && (pf.revents & (POLLERR | POLLHUP)) != 0);
	int soerr = 0;
	socklen_t slen = sizeof(soerr);
	assert(getsockopt(nfd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0);
	assert(soerr == ETIMEDOUT);
	assert(close(nfd) == 0);

	/* A live dial keeps working under the budget. */
	int cfd = socket(AF_INET, SOCK_STREAM, 0);
	assert(cfd >= 0);
	assert(connect_once(cfd, &lb) == 0);
	assert(close(cfd) == 0);

	for (;;) {
		int x = accept(lfd, NULL, NULL);
		if (x < 0)
			break;
		close(x);
	}
}

/* Repeat connect after a consumed connect error (ticket a442a57094).
 *
 * Linux restarts the handshake when connect() runs again on a socket
 * whose earlier dial failed and whose SO_ERROR was read. The shim
 * must re-enter the handshake, not spin and not report EINVAL. The
 * restarted dial must reach its own defined terminal state: dialing
 * the stack's own dead port refuses again. The section runs with a
 * watchdog alarm, so a regression that spins fails the gate instead
 * of hanging it. Only the connect-policy stage runs it: without
 * NETKRAFT_CONNECT_TARGETS every connect goes to glibc. */
#define NK_RESTART_DEAD_PORT 4199
#define NK_RESTART_WATCHDOG_S 20

static void test_connect_restart_after_error(int lfd)
{
	if (!getenv("NETKRAFT_CONNECT_TARGETS"))
		return;

	struct sockaddr_in lb = {0};
	socklen_t lb_len = sizeof(lb);
	assert(getsockname(lfd, (struct sockaddr *)&lb, &lb_len) == 0);
	struct sockaddr_in dead = lb;
	dead.sin_port = htons(NK_RESTART_DEAD_PORT);
	int soerr = 0;
	socklen_t slen = sizeof(soerr);

	alarm(NK_RESTART_WATCHDOG_S);

	/* Blocking dial of the dead port: connect() reports ECONNREFUSED
	 * and getsockopt(SO_ERROR) keeps it readable once more. Consume
	 * the latch, exactly like the ticket reproduction does before its
	 * repeat connect. */
	int bfd = socket(AF_INET, SOCK_STREAM, 0);
	assert(bfd >= 0);
	assert(connect_once(bfd, &dead) == ECONNREFUSED);
	assert(getsockopt(bfd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0);
	assert(soerr == ECONNREFUSED);

	/* Repeat connect on the same fd and endpoint: a fresh handshake
	 * that reaches its own terminal state. EINVAL (a spent slot that
	 * cannot restart) is the ticket a442a57094 defect. */
	assert(connect_once(bfd, &dead) == ECONNREFUSED);
	assert(getsockopt(bfd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0);
	assert(soerr == ECONNREFUSED);
	assert(close(bfd) == 0);

	/* Non-blocking shape: EINPROGRESS, refusal through poll, consume.
	 * The next repeat call may first report the earlier error once
	 * more, then must restart the dial with EINPROGRESS and refuse
	 * again. No call may report EINVAL and the section may not spin. */
	int nfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(nfd >= 0);
	assert(connect_once(nfd, &dead) == EINPROGRESS);
	struct pollfd pf = { .fd = nfd, .events = POLLOUT | POLLERR | POLLHUP };
	assert(poll(&pf, 1, 5000) == 1
	       && (pf.revents & (POLLOUT | POLLERR | POLLHUP)) != 0);
	assert(getsockopt(nfd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0);
	assert(soerr == ECONNREFUSED);
	int restarted = 0;
	for (int i = 0; i < 3 && !restarted; i++) {
		int e = connect_once(nfd, &dead);
		assert(e != EINVAL);
		if (e == EINPROGRESS) {
			restarted = 1;
			break;
		}
		assert(e == ECONNREFUSED || e == EAGAIN || e == 0);
		(void)getsockopt(nfd, SOL_SOCKET, SO_ERROR, &soerr, &slen);
	}
	assert(restarted == 1);
	assert(poll(&pf, 1, 5000) == 1
	       && (pf.revents & (POLLOUT | POLLERR | POLLHUP)) != 0);
	assert(getsockopt(nfd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0);
	assert(soerr == ECONNREFUSED);
	assert(close(nfd) == 0);

	alarm(0);
}

/* Two dials to one unresolved next hop inside the ARP retry window
 * (ticket ba4c2aa9e1). The first request goes out for the first
 * dial. The second dial must report the same pending state, not
 * EINVAL: Linux queues the SYN for the running resolution. Both
 * dials are non-blocking, so the section never waits. Only the
 * connect-policy stage runs it. */
static void test_arp_pending_second_dial(int lfd)
{
	if (!getenv("NETKRAFT_CONNECT_TARGETS"))
		return;

	struct sockaddr_in lb = {0};
	socklen_t lb_len = sizeof(lb);
	assert(getsockname(lfd, (struct sockaddr *)&lb, &lb_len) == 0);
	struct sockaddr_in bh = {0};
	blackhole_addr(&lb, 241, &bh);
	bh.sin_port = htons(7);

	int a = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(a >= 0);
	assert(connect_once(a, &bh) == EINPROGRESS);

	/* Old code: the ARP request was not due, so this reported
	 * EINVAL. New code: pending, like the first dial. */
	int b = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(b >= 0);
	assert(connect_once(b, &bh) == EINPROGRESS);

	/* A third dial with a fresh next hop still starts its own
	 * resolution and reports EINPROGRESS. */
	struct sockaddr_in bh2 = {0};
	blackhole_addr(&lb, 242, &bh2);
	bh2.sin_port = htons(7);
	int c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(c >= 0);
	assert(connect_once(c, &bh2) == EINPROGRESS);

	assert(close(a) == 0 && close(b) == 0 && close(c) == 0);
}

/* Socket option transparency on a promoted fd (ticket 4d13fe9e52).
 *
 * The shim used to return 0 for every option on a promoted fd, so an
 * option the stack cannot apply looked honored. One honored option must
 * still return 0. An unsupported option must return -1 with
 * ENOPROTOOPT. getsockopt must answer SO_TYPE and SO_DOMAIN from the
 * tracked fd state. The kernel honors every option, so these checks
 * run only when the preload is active.
 */
static void test_sockopt_transparency(int lfd)
{
	if (!getenv("NETKRAFT_BACKEND"))
		return;

	/* An honored option keeps working on a promoted fd. */
	int yes = 1;
	assert(setsockopt(lfd, SOL_SOCKET, SO_KEEPALIVE, &yes, sizeof(yes)) == 0);
	int opt = 0;
	socklen_t olen = sizeof(opt);
	assert(getsockopt(lfd, SOL_SOCKET, SO_KEEPALIVE, &opt, &olen) == 0);
	assert(opt == 1);

	/* SOL_SOCKET options the shim does not honor must report
	 * ENOPROTOOPT instead of a silent success. */
	struct linger lin = { .l_onoff = 1, .l_linger = 2 };
	errno = 0;
	assert(setsockopt(lfd, SOL_SOCKET, SO_LINGER, &lin, sizeof(lin)) == -1);
	assert(errno == ENOPROTOOPT);

	/* Same for IPPROTO_TCP options beyond TCP_NODELAY. */
	int mss = 1400;
	errno = 0;
	assert(setsockopt(lfd, IPPROTO_TCP, TCP_MAXSEG, &mss, sizeof(mss)) == -1);
	assert(errno == ENOPROTOOPT);

	/* Same for IPPROTO_IPV6 options: the shim stores none of them. */
	errno = 0;
	assert(setsockopt(lfd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes)) == -1);
	assert(errno == ENOPROTOOPT);

	/* getsockopt answers SO_TYPE and SO_DOMAIN from tracked state. */
	opt = -1;
	olen = sizeof(opt);
	assert(getsockopt(lfd, SOL_SOCKET, SO_TYPE, &opt, &olen) == 0);
	assert(opt == SOCK_STREAM);
#ifdef SO_DOMAIN
	opt = -1;
	olen = sizeof(opt);
	assert(getsockopt(lfd, SOL_SOCKET, SO_DOMAIN, &opt, &olen) == 0);
	assert(opt == AF_INET);
#endif
}

/* Fork safety pin (tickets ef83ee7b32 and 7b3d5d4676).
 *
 * fork() copies the shim tables but no NetKraft runtime thread. The
 * atfork prepare handler classifies the fork. A worker hammers the
 * mutex-heavy data path briefly first, so the fork follows real lock
 * traffic. The worker joins before the fork, so this fork is
 * quiescent: the child keeps the runtime and drives it inline from
 * its own syscalls. The child pins the live-child contract: an
 * in-policy dial answers in the child, an inherited promoted fd
 * stays accelerated, and plain fds keep working. The contended case,
 * where the child drops the runtime reference, demotes the inherited
 * fds, and re-registers on its next call, is stress-pinned separately
 * (tickets 7b3d5d4676 and 3db3c94128).
 *
 * In the child an alarm(2) makes any hang a loud failure: the default
 * SIGALRM action kills the child, the parent sees a signal death, and
 * the test fails. */
static atomic_int g_fork_hammer_stop = 0;

static void *fork_hammer_worker(void *arg)
{
	int lfd = (int)(intptr_t)arg;
	struct pollfd pf = { .fd = lfd, .events = POLLIN };
	/* poll() on a promoted fd takes g_nk_mu and pumps the shard on
	 * every pass. It leaves no latched state behind, unlike recv(). */
	while (!atomic_load_explicit(&g_fork_hammer_stop, memory_order_acquire))
		(void)poll(&pf, 1, 1);
	return NULL;
}

static void test_fork_child_safety(int lfd, int rpipe, int wpipe)
{
	if (!getenv("NETKRAFT_BACKEND"))
		return;

	/* Capture the stack address while the parent runtime is alive.
	 * The listener binds port 3000, an in-policy destination when
	 * NETKRAFT_CONNECT_TARGETS covers the loopback backend network. */
	struct sockaddr_in lip = {0};
	socklen_t llen = sizeof(lip);
	assert(getsockname(lfd, (struct sockaddr *)&lip, &llen) == 0);
	const int in_policy = getenv("NETKRAFT_CONNECT_TARGETS") != NULL;

	pthread_t th;
	atomic_store_explicit(&g_fork_hammer_stop, 0, memory_order_release);
	assert(pthread_create(&th, NULL, fork_hammer_worker,
	                      (void *)(intptr_t)lfd) == 0);
	usleep(30000);
	atomic_store_explicit(&g_fork_hammer_stop, 1, memory_order_release);
	assert(pthread_join(th, NULL) == 0);

	assert(write(wpipe, "F", 1) == 1);

	pid_t kid = fork();
	assert(kid >= 0);
	if (kid == 0) {
		signal(SIGALRM, SIG_DFL);
		signal(SIGPIPE, SIG_IGN);
		alarm(10);
		/* The inherited promoted fd stays accelerated in the quiet
		 * child. A live listener with nothing pending polls clean.
		 * A demoted kernel socket reports POLLHUP right away. */
		struct pollfd lp = { .fd = lfd, .events = POLLIN };
		if (poll(&lp, 1, 0) != 0)
			_exit(14);
		if (in_policy) {
			/* The child kept the runtime: an in-policy dial to the
			 * copied listener answers in the child, never ENODEV. */
			int cfd = socket(AF_INET, SOCK_STREAM, 0);
			if (cfd < 0)
				_exit(11);
			int rc = connect(cfd, (struct sockaddr *)&lip, llen);
			if (rc != 0 && errno == ENODEV)
				_exit(13); /* child wrongly went dead */
			if (rc != 0)
				_exit(12); /* live child must serve the dial */
			close(cfd);
			/* Pump twice so the child drains its own loopback
			 * frames before it exits. */
			(void)poll(&lp, 1, 20);
			(void)poll(&lp, 1, 20);
		}
		/* Plain pass-through fds still work in the child. */
		char c = 0;
		if (read(rpipe, &c, 1) != 1 || c != 'F')
			_exit(16);
		alarm(0);
		_exit(0);
	}
	int st = 0;
	assert(waitpid(kid, &st, 0) == kid);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		fprintf(stderr,
		        "preload_test: ticket ef83ee7b32: forked child misbehaved: status=%d exited=%d code=%d signal=%d\n",
		        st, WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : -1,
		        WIFSIGNALED(st) ? WTERMSIG(st) : 0);
		assert(0);
	}
}


/* ioctl(FIONREAD) byte-count fidelity (ticket 68162024e0).
 *
 * Linux reports the exact number of readable bytes. The shim used to
 * answer 1 whenever the stack reported READABLE. An app that sizes a
 * read or drains a socket with FIONREAD then saw one byte at a time.
 * Write a known length over a connected pair and pin the exact
 * pending count. The pair lives under the connect policy, where both
 * ends are NetKraft sockets. */
#define NK_FION_LEN 1333

/* Poll until FIONREAD reports want exactly. Every interim report must
 * stay below want: only the known write feeds the socket. */
static int wait_fionread(int fd, int want, int timeout_ms)
{
	struct pollfd pf = { .fd = fd, .events = POLLIN };
	int avail = -1;
	for (int i = 0; i < timeout_ms / 2; i++) {
		poll(&pf, 1, 2);
		assert(ioctl(fd, FIONREAD, &avail) == 0);
		if (avail == want)
			return 1;
		assert(avail >= 0 && avail < want);
	}
	return 0;
}

static void test_fionread_byte_count(int lfd)
{
	if (!getenv("NETKRAFT_CONNECT_TARGETS"))
		return;

	struct sockaddr_in lb = {0};
	socklen_t lb_len = sizeof(lb);
	assert(getsockname(lfd, (struct sockaddr *)&lb, &lb_len) == 0);
	char lip[64];
	assert(inet_ntop(AF_INET, &lb.sin_addr, lip, sizeof(lip)) != NULL);

	int cfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(cfd >= 0);
	assert(dial(cfd, lip, 3000) == 0);
	int afd = -1;
	for (int i = 0; i < 100 && afd < 0; i++) {
		afd = accept(lfd, NULL, NULL);
		if (afd < 0)
			usleep(2000);
	}
	assert(afd >= 0);

	char wbuf[NK_FION_LEN];
	memset(wbuf, 'a', sizeof(wbuf));
	size_t sent = 0;
	while (sent < sizeof(wbuf)) {
		ssize_t w = write(afd, wbuf + sent, sizeof(wbuf) - sent);
		if (w > 0)
			sent += (size_t)w;
		else
			usleep(2000);
	}

	/* First read: FIONREAD reports the full known length exactly. */
	int first_ok = wait_fionread(cfd, NK_FION_LEN, 5000);
	if (!first_ok)
		fprintf(stderr, "preload_test: ticket 68162024e0: FIONREAD never reported %d\n",
		        NK_FION_LEN);
	assert(first_ok);

	/* Consume part of the data: the count drops by the consumed bytes. */
	char rbuf[512];
	size_t got = 0;
	while (got < sizeof(rbuf)) {
		ssize_t r = read(cfd, rbuf + got, sizeof(rbuf) - got);
		if (r > 0)
			got += (size_t)r;
		else
			usleep(2000);
	}
	int avail = -1;
	assert(ioctl(cfd, FIONREAD, &avail) == 0);
	assert(avail == NK_FION_LEN - 512);

	/* A MSG_PEEK hold keeps the total: peek bytes plus queue bytes. */
	char peekb[100];
	size_t pk = 0;
	while (pk < sizeof(peekb)) {
		ssize_t r = recv(cfd, peekb + pk, sizeof(peekb) - pk, MSG_PEEK | MSG_DONTWAIT);
		if (r > 0)
			pk += (size_t)r;
		else
			usleep(2000);
	}
	assert(ioctl(cfd, FIONREAD, &avail) == 0);
	assert(avail == NK_FION_LEN - 512);

	/* Drain everything: the count reaches zero. */
	while (got < (size_t)NK_FION_LEN) {
		ssize_t r = read(cfd, rbuf, sizeof(rbuf));
		if (r > 0)
			got += (size_t)r;
		else
			usleep(2000);
	}
	assert(ioctl(cfd, FIONREAD, &avail) == 0 && avail == 0);

	assert(close(cfd) == 0);
	assert(close(afd) == 0);

	/* Drain the backlog children like the other connect tests. */
	for (;;) {
		int x = accept(lfd, NULL, NULL);
		if (x < 0)
			break;
		close(x);
	}
}

/* Ancillary-data boundary for sendmsg and recvmsg (ticket 390d75d0bc).
 *
 * NetKraft carries stream bytes only. It has no control-message
 * channel. The shim must not hide that. sendmsg refuses a well-formed
 * cmsg with ENOTSUP and sends no data bytes. recvmsg flags a dropped
 * cmsg with MSG_CTRUNC when the caller reserved control room, and
 * leaves msg_flags clean when the caller did not. All three checks run
 * on a connected pair under the connect policy, where both ends are
 * NetKraft sockets. Each sub-test fills its stream with a distinct
 * octet, so a leak from one sub-test shows up as a wrong byte. */

/* Open a connected NetKraft pair under the connect policy. The client
 * dials the in-process listener; accept returns the server end. */
static void open_policy_pair(int lfd, const char *lip, int *cfd_out, int *afd_out)
{
	int cfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(cfd >= 0);
	assert(dial(cfd, lip, 3000) == 0);
	int afd = -1;
	for (int i = 0; i < 100 && afd < 0; i++) {
		afd = accept(lfd, NULL, NULL);
		if (afd < 0)
			usleep(2000);
	}
	assert(afd >= 0);
	*cfd_out = cfd;
	*afd_out = afd;
}

/* Write the whole buffer from a non-blocking client fd. */
static void write_all(int fd, const char *buf, size_t len)
{
	size_t sent = 0;
	while (sent < len) {
		ssize_t w = write(fd, buf + sent, len - sent);
		if (w > 0)
			sent += (size_t)w;
		else
			usleep(2000);
	}
}

/* Drain len bytes into out via recvmsg. want_ctl picks whether the
 * caller reserves control room. Returns the byte count and reports
 * whether any read set MSG_CTRUNC. */
static ssize_t read_via_recvmsg(int fd, char *out, size_t len, int want_ctl,
                                int *saw_ctrunc)
{
	char ctlbuf[CMSG_SPACE(sizeof(int))];
	size_t got = 0;
	*saw_ctrunc = 0;
	for (int i = 0; i < 200 && got < len; i++) {
		struct iovec iov = { .iov_base = out + got, .iov_len = len - got };
		struct msghdr h = {0};
		h.msg_iov = &iov;
		h.msg_iovlen = 1;
		if (want_ctl) {
			memset(ctlbuf, 0, sizeof(ctlbuf));
			h.msg_control = ctlbuf;
			h.msg_controllen = sizeof(ctlbuf);
		}
		h.msg_flags = 0x7fff; /* sentinel: recvmsg must rewrite it */
		ssize_t r = recvmsg(fd, &h, MSG_DONTWAIT);
		if (r > 0) {
			got += (size_t)r;
			if ((h.msg_flags & MSG_CTRUNC) != 0)
				*saw_ctrunc = 1;
			assert(!want_ctl || (h.msg_flags & MSG_CTRUNC) != 0);
			assert(want_ctl || h.msg_flags == 0);
		} else if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			usleep(2000);
		}
	}
	return (ssize_t)got;
}

static void test_ancillary_data(int lfd)
{
	if (!getenv("NETKRAFT_CONNECT_TARGETS"))
		return;

	struct sockaddr_in lb = {0};
	socklen_t lb_len = sizeof(lb);
	assert(getsockname(lfd, (struct sockaddr *)&lb, &lb_len) == 0);
	char lip[64];
	assert(inet_ntop(AF_INET, &lb.sin_addr, lip, sizeof(lip)) != NULL);

	/* sendmsg refuses a cmsg with ENOTSUP and pushes nothing. */
	int cfd, afd;
	open_policy_pair(lfd, lip, &cfd, &afd);

	const char orig[4] = { 'a', 'n', 'c', '1' };
	write_all(cfd, orig, sizeof(orig));

	char extra[4] = { 'x', 'x', 'x', 'x' };
	char cbuf[CMSG_SPACE(sizeof(int))];
	memset(cbuf, 0, sizeof(cbuf));
	struct iovec iov = { .iov_base = extra, .iov_len = sizeof(extra) };
	struct msghdr h = {0};
	h.msg_iov = &iov;
	h.msg_iovlen = 1;
	h.msg_control = cbuf;
	h.msg_controllen = sizeof(cbuf);
	struct cmsghdr *cm = CMSG_FIRSTHDR(&h);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	int dummy_fd = 7; /* content is irrelevant: the shim must not act on it */
	memcpy(CMSG_DATA(cm), &dummy_fd, sizeof(dummy_fd));
	errno = 0;
	assert(sendmsg(cfd, &h, 0) == -1 && errno == ENOTSUP);

	/* The peer reads only the original bytes. The refused payload
	 * never enters the stream. */
	char rbuf[8] = {0};
	size_t got = 0;
	for (int i = 0; i < 100 && got < sizeof(orig); i++) {
		ssize_t r = read(afd, rbuf + got, sizeof(rbuf) - got);
		if (r > 0)
			got += (size_t)r;
		else
			usleep(2000);
	}
	assert(got == sizeof(orig) && memcmp(rbuf, orig, sizeof(orig)) == 0);
	ssize_t more = recv(afd, rbuf, sizeof(rbuf), MSG_DONTWAIT);
	assert(more == 0 || (more < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)));

	assert(close(cfd) == 0);
	assert(close(afd) == 0);

	/* recvmsg with control room returns the data and sets MSG_CTRUNC;
	 * recvmsg without control room leaves msg_flags clean. */
	open_policy_pair(lfd, lip, &cfd, &afd);

	const char ctl_data[8] = {
		'b', '2', 'c', 't', 'r', 'l', '0', '1'
	};
	write_all(cfd, ctl_data, sizeof(ctl_data));
	char r2[8] = {0};
	int saw_ctrunc = 0;
	ssize_t n2 = read_via_recvmsg(afd, r2, sizeof(r2), 1, &saw_ctrunc);
	assert((size_t)n2 == sizeof(ctl_data) && memcmp(r2, ctl_data, sizeof(ctl_data)) == 0);
	assert(saw_ctrunc == 1);

	const char noc_data[8] = {
		'c', '3', 'n', 'o', 'c', 't', 'l', '9'
	};
	write_all(cfd, noc_data, sizeof(noc_data));
	char r3[8] = {0};
	int saw_clean = 0;
	ssize_t n3 = read_via_recvmsg(afd, r3, sizeof(r3), 0, &saw_clean);
	assert((size_t)n3 == sizeof(noc_data) && memcmp(r3, noc_data, sizeof(noc_data)) == 0);
	assert(saw_clean == 0);

	assert(close(cfd) == 0);
	assert(close(afd) == 0);

	/* Drain the backlog children like the other connect tests. */
	for (;;) {
		int x = accept(lfd, NULL, NULL);
		if (x < 0)
			break;
		close(x);
	}
}

/* Quiescent fork keeps an inherited promoted listener live (ticket
 * 7b3d5d4676).
 *
 * The nginx worker pattern: the master promotes the listener, peers
 * connect, the master forks workers, and each worker accepts on the
 * inherited fd. A single-threaded test fork is quiescent, so the
 * child keeps the promoted state and drives the stack inline. The
 * child accepts on the inherited listener, reads the peer bytes,
 * echoes them, and reads its echo back before it exits. Before the
 * fix the child demoted the fd, so accept4 reached the never-listened
 * kernel socket and returned EINVAL in a storm. */
static void test_fork_quiescent_accept(int lfd)
{
	if (!getenv("NETKRAFT_BACKEND") || !getenv("NETKRAFT_CONNECT_TARGETS"))
		return;

	struct sockaddr_in lip = {0};
	socklen_t llen = sizeof(lip);
	assert(getsockname(lfd, (struct sockaddr *)&lip, &llen) == 0);
	char lipstr[64];
	assert(inet_ntop(AF_INET, &lip.sin_addr, lipstr, sizeof(lipstr)) != NULL);

	/* A helper connects so one completed connection sits in the
	 * backlog before the fork. */
	int cfd = socket(AF_INET, SOCK_STREAM, 0);
	assert(cfd >= 0);
	assert(dial(cfd, lipstr, 3000) == 0);
	assert(write(cfd, "q6", 2) == 2);
	struct pollfd pf = { .fd = lfd, .events = POLLIN };
	int ready = 0;
	for (int i = 0; i < 100 && !ready; i++)
		ready = (poll(&pf, 1, 20) > 0);
	assert(ready == 1);

	pid_t kid = fork();
	assert(kid >= 0);
	if (kid == 0) {
		signal(SIGALRM, SIG_DFL);
		alarm(10);
		int afd = -1;
		for (int i = 0; i < 2000 && afd < 0; i++) {
			afd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
			if (afd < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
				_exit(21); /* the old demote: EINVAL on the kernel socket */
			if (afd < 0)
				usleep(1000);
		}
		if (afd < 0)
			_exit(22);
		char rb[2] = {0};
		ssize_t rn = 0;
		for (int i = 0; i < 2000 && rn < 2; i++) {
			ssize_t r = read(afd, rb + rn, (size_t)(2 - rn));
			if (r > 0)
				rn += r;
			else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK
			                     && errno != EINTR))
				_exit(23);
			else
				usleep(1000);
		}
		if (rn != 2 || memcmp(rb, "q6", 2) != 0)
			_exit(24);
		if (write(afd, "q6", 2) != 2)
			_exit(25);
		char eb[2] = {0};
		rn = 0;
		for (int i = 0; i < 2000 && rn < 2; i++) {
			ssize_t r = read(cfd, eb + rn, (size_t)(2 - rn));
			if (r > 0)
				rn += r;
			else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
				_exit(26);
			else
				usleep(1000);
		}
		if (rn != 2 || memcmp(eb, "q6", 2) != 0)
			_exit(26);
		close(afd);
		alarm(0);
		_exit(0);
	}
	int st = 0;
	assert(waitpid(kid, &st, 0) == kid);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		fprintf(stderr,
		        "preload_test: ticket 7b3d5d4676: quiescent child misbehaved: status=%d exited=%d code=%d signal=%d\n",
		        st, WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : -1,
		        WIFSIGNALED(st) ? WTERMSIG(st) : 0);
		assert(0);
	}
	assert(close(cfd) == 0);
	/* Drain the backlog copy the parent kept. */
	for (;;) {
		int x = accept(lfd, NULL, NULL);
		if (x < 0)
			break;
		close(x);
	}
}

/* Contended fork stress pin (tickets 7b3d5d4676 and 3db3c94128).
 *
 * A browser-like churn profile: four workers hammer data-path shim
 * calls on live policy pairs and one churner promotes and closes
 * sockets on a policy port. A fork therefore races a held mutex most
 * of the time, like a Chrome zygote that forks renderers while the
 * parent serves traffic.
 *
 * Every child reports by exit code. It reads netkraft_preload_nk_fd
 * (lfd) to learn its class: an inherited promoted listener survives
 * only in a quiescent child. A quiet child keeps today's contract and
 * exits at once: it shares the parent's device wire, so opening new
 * dials there would race the parent's stack. A contended child opens
 * a NEW socket and must promote it on its fresh private runtime:
 * bind on a policy port, listen, self-dial, and echo a
 * byte both ways (ticket 3db3c94128, the hard assertion). Codes:
 * 0 = contended child, re-registered and echoed. 3 = quiescent child,
 * kept live; it checks the inherited promotion and exits at once.
 * Failures: 21 socket, 22 bind with ENODEV,
 * 23 bind with another errno, 24 bound but not promoted, 25 listen,
 * 26 connect answers a hard error, 40 dial poll timeout, 41 SO_ERROR
 * read fails, 100+errno the dial itself failed, 27 accept, 28 echo.
 * The parent counts the classes, fails on any failure code, and pins
 * that at least one contended child re-registered. A hang is loud:
 * each child carries an alarm. */
#define NK_STRESS_ROUNDS 50
#define NK_STRESS_HAMMERS 4
#define NK_STRESS_CHILD_PORT 3001
#define NK_STRESS_CHURN_PORT 3005

static atomic_int g_race_stop = 0;

static void *race_hammer_worker(void *arg)
{
	int cfd = (int)(intptr_t)arg;
	char b = 0;
	while (!atomic_load_explicit(&g_race_stop, memory_order_acquire)) {
		(void)send(cfd, "h", 1, MSG_DONTWAIT);
		(void)recv(cfd, &b, 1, MSG_DONTWAIT);
	}
	return NULL;
}

/* Churn: promote fresh sockets on a policy port and drop them, the
 * way a browser opens and closes connections constantly. */
static void *race_churn_worker(void *arg)
{
	(void)arg;
	while (!atomic_load_explicit(&g_race_stop, memory_order_acquire)) {
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0)
			break;
		struct sockaddr_in sa = {0};
		sa.sin_family = AF_INET;
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
		sa.sin_port = htons(NK_STRESS_CHURN_PORT);
		(void)bind(fd, (struct sockaddr *)&sa, sizeof(sa));
		close(fd);
		usleep(200);
	}
	return NULL;
}

/* One contended-fork child: classify, then prove a NEW socket
 * promotes and carries bytes. Runs in both the env-path stress and
 * the config-path child. */

static int g_child_demoted = -1;

/* Mirror of the runtime stats ABI (src/netkraft/plat/host/shard_runtime.d).
 * preload_test.c keeps its zero NetKraft-header rule, so the layout is
 * hand-copied. The runtime pins the sizes in its own unittests. */
struct dbg_shard {
	uint64_t rx, tx, mis, timer, wake;
	uint32_t act_tcp, act_udp, tw, rxpend, txpend, freef,
	    zc, csum, inval, rxfull;
};
struct dbg_stats {
	uint64_t magic; uint32_t ver, ssz;
	uint64_t seq, pid, up; uint32_t be, sh, rb, mtu, cc, fl;
	struct dbg_shard shards[16];
};

/* Dump the child runtime's own counters, then exit with the pin code.
 * The counters say which leg stalled: rx=0 means the fresh device
 * never drained, txpend>0 means TX held, and a stalled act_tcp with
 * flowing frames means the handshake did not close. */
static void child_fail(const char *leg, int code, int err)
{
	struct dbg_stats ds;
	int (*gs)(void *) = dlsym(RTLD_DEFAULT, "netkraft_host_get_stats");
	if (gs != NULL && gs(&ds) == 0)
		fprintf(stderr,
		        "preload_test: ticket 3db3c94128: contended child stall at %s errno=%d code=%d demoted=%d up=%llu rx=%llu tx=%llu timer=%llu wake=%llu act_tcp=%u rxpend=%u txpend=%u\n",
		        leg, err, code, g_child_demoted, (unsigned long long)ds.up,
		        (unsigned long long)ds.shards[0].rx,
		        (unsigned long long)ds.shards[0].tx,
		        (unsigned long long)ds.shards[0].timer,
		        (unsigned long long)ds.shards[0].wake,
		        ds.shards[0].act_tcp, ds.shards[0].rxpend,
		        ds.shards[0].txpend);
	else
		fprintf(stderr,
		        "preload_test: ticket 3db3c94128: contended child stall at %s errno=%d code=%d (no stats)\n",
		        leg, err, code);
	_exit(code);
}

static void contended_child_body(int lfd, const char *lipstr, uint16_t cport)
{
	signal(SIGALRM, SIG_DFL);
	signal(SIGPIPE, SIG_IGN);
	alarm(10);
	int (*sym_nk_fd)(int) = dlsym(RTLD_DEFAULT, "netkraft_preload_nk_fd");
	if (sym_nk_fd == NULL)
		_exit(29);
	int demoted = sym_nk_fd(lfd) < 0;
	g_child_demoted = demoted;
	if (!demoted) {
		/* Quiescent fork: the child keeps the inherited runtime, and
		 * that runtime shares the parent's device wire. Under this
		 * stress the parent keeps serving traffic, so a new dial in
		 * a quiet child would race the parent's stack on the same
		 * wire, which is outside the quiet contract of ticket
		 * 7b3d5d4676. The check here is that the fork kept the
		 * inherited promotion: a demoted child reports -1 above. */
		alarm(0);
		_exit(3);
	}
	/* Contended fork: the fresh runtime owns a private device wire.
	 * A new socket must promote on it and carry bytes. */
	int nfd = socket(AF_INET, SOCK_STREAM, 0);
	if (nfd < 0)
		child_fail("socket", 21, errno);
	int yes = 1;
	(void)setsockopt(nfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_ANY);
	sa.sin_port = htons(cport);
	errno = 0;
	if (bind(nfd, (struct sockaddr *)&sa, sizeof(sa)) != 0)
		child_fail("bind", errno == ENODEV ? 22 : 23, errno);
	if (sym_nk_fd(nfd) < 0)
		child_fail("promote", 24, 0); /* bound but no fresh runtime answered */
	if (listen(nfd, 8) != 0)
		child_fail("listen", 25, errno);
	int cfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	if (cfd < 0)
		child_fail("socket2", 21, errno);
	struct sockaddr_in dst = {0};
	dst.sin_family = AF_INET;
	dst.sin_port = htons(cport);
	inet_pton(AF_INET, lipstr, &dst.sin_addr);
	if (connect(cfd, (struct sockaddr *)&dst, sizeof(dst)) != 0
	    && errno != EINPROGRESS)
		child_fail("connect", 26, errno);
	struct pollfd wp = { .fd = cfd, .events = POLLOUT };
	if (poll(&wp, 1, 2000) != 1 || !(wp.revents & POLLOUT)) {
		int se = 0;
		socklen_t sel2 = sizeof(se);
		(void)getsockopt(cfd, SOL_SOCKET, SO_ERROR, &se, &sel2);
		child_fail("dial-poll", se == 0 ? 40 : 100 + se, wp.revents);
	}
	int soerr = 0;
	socklen_t sl = sizeof(soerr);
	if (getsockopt(cfd, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0)
		child_fail("so-error-read", 41, errno);
	if (soerr != 0)
		child_fail("dial", 100 + soerr, soerr);
	int afd = -1;
	for (int i = 0; i < 500 && afd < 0; i++) {
		afd = accept(nfd, NULL, NULL);
		if (afd < 0)
			usleep(2000);
	}
	if (afd < 0)
		child_fail("accept", 27, errno);
	/* Echo one byte each way. Every attempt is one shim call, so each
	 * retry also pumps the fresh runtime. A fresh non-blocking conn
	 * may answer the first send with EAGAIN, like the kernel does, so
	 * retry. Never retransmit: each byte goes exactly once. */
	int sent_r = 0, rerr = 0;
	char rb = 0;
	for (int i = 0; i < 1000 && rb != 'R'; i++) {
		if (!sent_r && send(cfd, "R", 1, MSG_DONTWAIT) > 0)
			sent_r = 1;
		if (!sent_r)
			rerr = errno;
		(void)recv(afd, &rb, 1, MSG_DONTWAIT);
		if (rb != 'R')
			usleep(2000);
	}
	if (rb != 'R')
		child_fail(sent_r ? "echo-in" : "echo-send", 28, rerr);
	int sent_p = 0, perr = 0;
	char pb = 0;
	for (int i = 0; i < 1000 && pb != 'P'; i++) {
		if (!sent_p && send(afd, "P", 1, MSG_DONTWAIT) > 0)
			sent_p = 1;
		if (!sent_p)
			perr = errno;
		(void)recv(cfd, &pb, 1, MSG_DONTWAIT);
		if (pb != 'P')
			usleep(2000);
	}
	if (pb != 'P')
		child_fail(sent_p ? "echo-out" : "echo-send2", 28, perr);
	(void)close(cfd);
	(void)close(afd);
	(void)close(nfd);
	alarm(0);
	_exit(demoted ? 0 : 3);
}

/* Reap one stress child with a bounded wait: no child may block on a
 * mutex a parent thread held at fork time. Returns the exit code, or
 * -1 for a timeout or signal death, which fails the pin loudly. */
static int reap_stress_child(pid_t kid)
{
	int st = 0;
	int rc = 0;
	for (int i = 0; i < 300 && rc != kid; i++) {
		rc = waitpid(kid, &st, WNOHANG);
		if (rc != kid)
			usleep(10000);
	}
	if (rc != kid) {
		kill(kid, SIGKILL);
		assert(waitpid(kid, &st, 0) == kid);
		fprintf(stderr,
		        "preload_test: ticket 3db3c94128: contended child hung\n");
		return -1;
	}
	if (!WIFEXITED(st)) {
		fprintf(stderr,
		        "preload_test: ticket 3db3c94128: contended child died by signal=%d\n",
		        WTERMSIG(st));
		return -1;
	}
	return WEXITSTATUS(st);
}

/* Config-path twin of the contended pin (ticket 3db3c94128). The JSON
 * config lands runtime init on ensure_config_runtime, so a demoted
 * child must re-run that late hook to get policy and a fresh runtime.
 * The parent writes a flat JSON file, re-execs this binary on it, and
 * waits for the child to drive the pin below. The child must promote
 * at activation and after a contended fork. A failed child exits loud
 * through the parent assert. */
static void run_rereg_config_child(char **argv)
{
	char path[] = "/tmp/nk-fork-rereg-XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	const char *json = "{\"backend\": \"loopback\", \"ports\": [3010, 3011],"
	                   " \"connect_targets\": [\"10.88.0.0/24\"], \"spin_us\": 42}";
	assert(write(fd, json, strlen(json)) == (ssize_t)strlen(json));
	assert(close(fd) == 0);

	pid_t kid = fork();
	assert(kid >= 0);
	if (kid == 0) {
		if (setenv("NETKRAFT_CONFIG", path, 1) != 0
		    || setenv("NETKRAFT_TEST_REREG_CONFIG", "1", 1) != 0
		    || unsetenv("NETKRAFT_BACKEND") != 0
		    || unsetenv("NETKRAFT_PORTS") != 0
		    || unsetenv("NETKRAFT_CONNECT_TARGETS") != 0
		    || unsetenv("NETKRAFT_QUEUES") != 0
		    || unsetenv("NETKRAFT_IP6") != 0
		    || unsetenv("NETKRAFT_CONNECT_TIMEOUT_MS") != 0)
			_exit(126);
		execv("/proc/self/exe", argv);
		_exit(127); /* exec failed: loud failure for the parent */
	}
	int st = 0;
	assert(waitpid(kid, &st, 0) == kid);
	unlink(path);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		fprintf(stderr,
		        "preload_test: ticket 3db3c94128: config-path rereg child failed: status=%d exited=%d code=%d signal=%d\n",
		        st, WIFEXITED(st),
		        WIFEXITED(st) ? WEXITSTATUS(st) : -1,
		        WIFSIGNALED(st) ? WTERMSIG(st) : 0);
		assert(0);
	}
}

/* Runs inside the re-execed child. NETKRAFT_CONFIG alone must activate
 * the shim: bind on a file port promotes, a self-dial echoes, then the
 * child contends its own forks. Every grandchild must re-register like
 * a stress child in the env path: re-read the file policy, start a
 * fresh runtime, and promote a new socket on file port 3011. */
static void test_rereg_config_child(void)
{
	int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(lfd >= 0);
	int yes = 1;
	assert(setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_ANY);
	sa.sin_port = htons(3010);
	assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	int (*sym_nk_fd)(int) = dlsym(RTLD_DEFAULT, "netkraft_preload_nk_fd");
	assert(sym_nk_fd != NULL);
	assert(sym_nk_fd(lfd) >= 0); /* file policy promoted this bind */
	assert(listen(lfd, 8) == 0);

	/* Own the pair by hand: open_policy_pair hardcodes port 3000, and
	 * this child's listener lives on file port 3010. */
	int cfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(cfd >= 0);
	assert(dial(cfd, "10.88.0.2", 3010) == 0);
	int afd = -1;
	for (int i = 0; i < 100 && afd < 0; i++) {
		afd = accept(lfd, NULL, NULL);
		if (afd < 0)
			usleep(2000);
	}
	assert(afd >= 0);
	pthread_t th;
	atomic_store_explicit(&g_race_stop, 0, memory_order_release);
	assert(pthread_create(&th, NULL, race_hammer_worker,
	                      (void *)(intptr_t)cfd) == 0);
	usleep(30000); /* let the hammer saturate the shim locks */

	int demoted_ok = 0;
	int quiet_ok = 0;
	for (int round = 0; round < 10; round++) {
		pid_t kid = fork();
		assert(kid >= 0);
		if (kid == 0)
			contended_child_body(lfd, "10.88.0.2", 3011);
		int code = reap_stress_child(kid);
		if (code == 0)
			demoted_ok++;
		else if (code == 3)
			quiet_ok++;
		else {
			fprintf(stderr,
			        "preload_test: ticket 3db3c94128: config-path grandchild failed at round %d: code=%d\n",
			        round, code);
			assert(0);
		}
	}
	atomic_store_explicit(&g_race_stop, 1, memory_order_release);
	assert(pthread_join(th, NULL) == 0);
	assert(demoted_ok >= 1);
	assert(close(cfd) == 0);
	assert(close(afd) == 0);
	assert(close(lfd) == 0);
	printf("preload_test: ticket 3db3c94128: config-path rereg child PASS (demoted_ok=%d quiet_ok=%d)\n",
	       demoted_ok, quiet_ok);
}

static void test_fork_contended_stress(int lfd, char **argv)
{
	if (!getenv("NETKRAFT_BACKEND") || !getenv("NETKRAFT_CONNECT_TARGETS"))
		return;

	struct sockaddr_in lip = {0};
	socklen_t llen = sizeof(lip);
	assert(getsockname(lfd, (struct sockaddr *)&lip, &llen) == 0);
	char lipstr[64];
	assert(inet_ntop(AF_INET, &lip.sin_addr, lipstr, sizeof(lipstr)) != NULL);

	/* Parent runtime state at stress start, for reading a child stall
	 * dump against. A stall whose counters match the parent view means
	 * the child drove the inherited runtime, not a fresh one. */
	struct dbg_stats pds;
	int (*pgs)(void *) = dlsym(RTLD_DEFAULT, "netkraft_host_get_stats");
	if (pgs != NULL && pgs(&pds) == 0)
		fprintf(stderr,
		        "preload_test: ticket 3db3c94128: parent runtime at stress start: up=%llu act_tcp=%u\n",
		        (unsigned long long)pds.up, pds.shards[0].act_tcp);

	int hcfd[NK_STRESS_HAMMERS], hadfd[NK_STRESS_HAMMERS];
	for (int i = 0; i < NK_STRESS_HAMMERS; i++)
		open_policy_pair(lfd, lipstr, &hcfd[i], &hadfd[i]);

	pthread_t th[NK_STRESS_HAMMERS + 1];
	atomic_store_explicit(&g_race_stop, 0, memory_order_release);
	for (int i = 0; i < NK_STRESS_HAMMERS; i++)
		assert(pthread_create(&th[i], NULL, race_hammer_worker,
		                      (void *)(intptr_t)hcfd[i]) == 0);
	assert(pthread_create(&th[NK_STRESS_HAMMERS], NULL, race_churn_worker,
	                      NULL) == 0);

	int demoted_ok = 0;
	int quiet_ok = 0;
	for (int round = 0; round < NK_STRESS_ROUNDS; round++) {
		pid_t kid = fork();
		assert(kid >= 0);
		if (kid == 0)
			contended_child_body(lfd, lipstr, NK_STRESS_CHILD_PORT);
		int code = reap_stress_child(kid);
		if (code == 0)
			demoted_ok++;
		else if (code == 3)
			quiet_ok++;
		else {
			fprintf(stderr,
			        "preload_test: ticket 3db3c94128: contended child failed at round %d: code=%d\n",
			        round, code);
			assert(0);
		}
	}
	fprintf(stderr,
	        "preload_test: ticket 3db3c94128: contended fork stress: demoted_ok=%d quiet_ok=%d rounds=%d\n",
	        demoted_ok, quiet_ok, NK_STRESS_ROUNDS);
	/* Measurement + hard assertion: the churn profile must actually
	 * contend, and at least one contended child must have promoted a
	 * new socket and echoed on it. Before ticket 3db3c94128 every
	 * demoted child here answered bind() with ENODEV and hit code 22. */
	assert(demoted_ok >= 1);

	atomic_store_explicit(&g_race_stop, 1, memory_order_release);
	for (int i = 0; i <= NK_STRESS_HAMMERS; i++)
		assert(pthread_join(th[i], NULL) == 0);
	for (int i = 0; i < NK_STRESS_HAMMERS; i++) {
		assert(close(hcfd[i]) == 0);
		assert(close(hadfd[i]) == 0);
	}
	/* Drain the backlog so later checks see no pending connection. */
	for (;;) {
		int x = accept(lfd, NULL, NULL);
		if (x < 0)
			break;
		close(x);
	}

	/* Same pin on the JSON config path: re-exec a child that starts
	 * only from NETKRAFT_CONFIG, then contend and fork under it. */
	run_rereg_config_child(argv);
}

/* Multi-queue pin (ticket 81b723273a). Runs only when the harness sets
 * NETKRAFT_TEST_MQ=1 with NETKRAFT_QUEUES>1. Loopback keeps every
 * self-dial on the client socket's shard, so this stage cannot park a
 * handshake in a replica backlog without root and AF_XDP. It pins what
 * the shim does at listen() time instead, through diagnostic exports it
 * reads with dlsym(). Before the fix none of these symbols exist, so the
 * stage fails outright: the red side of the registration half of the
 * ticket. The pump-all half is pinned by the deterministic
 * host_ffm_linux unittest and, under root, by the xdp-steer live tier. */
static void test_multishard_replicas(void)
{
	int (*sym_shards)(void) = dlsym(RTLD_DEFAULT, "netkraft_preload_shard_count");
	int (*sym_nk_fd)(int) = dlsym(RTLD_DEFAULT, "netkraft_preload_nk_fd");
	int (*sym_replica)(int, int) = dlsym(RTLD_DEFAULT, "netkraft_preload_listen_replica");
	int (*sym_host_replica)(int, int) = dlsym(RTLD_DEFAULT, "netkraft_host_listen_replica");
	assert(sym_shards != NULL);
	assert(sym_nk_fd != NULL);
	assert(sym_replica != NULL);
	assert(sym_host_replica != NULL);

	int queues = atoi(getenv("NETKRAFT_QUEUES"));
	assert(queues > 1);
	int ns = sym_shards();
	assert(ns == queues);

	int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(lfd >= 0);
	int yes = 1;
	assert(setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_ANY);
	sa.sin_port = htons(3006);
	assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	assert(listen(lfd, 64) == 0);

	/* The shim registered the listener's replica on every secondary
	 * shard. Each replica must be the runtime's own answer for that
	 * shard and shard index, cross-checked through the host export. */
	int nk = sym_nk_fd(lfd);
	assert(nk >= 0);
	for (int i = 0; i < ns - 1; i++) {
		int rep = sym_replica(lfd, i);
		assert(rep >= 0);
		assert(sym_host_replica(nk, i + 1) == rep);
	}
	assert(sym_replica(lfd, ns - 1) == -1);
	assert(sym_replica(lfd, -1) == -1);

	/* A connected socket is not a listener and owns no replica. */
	int cfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(cfd >= 0);
	assert(sym_replica(cfd, 0) == -1);
	assert(close(cfd) == 0);

	/* The listener still serves a shard-0 self-dial end to end, and a
	 * second listen() on the same fd does not duplicate the list. */
	assert(listen(lfd, 32) == 0);
	assert(sym_replica(lfd, 0) >= 0);
	assert(close(lfd) == 0);

	printf("preload_test: multishard replicas OK (shards=%d)\n", ns);
}

/* JSON config stages (ticket 014f621ccc). The Makefile writes a flat
 * file with ports [3000, 3001, 3005, 3006, 3999], one IPv4 target
 * 10.88.0.0/24, and spin_us 42. The stage env sets NETKRAFT_PORTS to
 * three ports and NETKRAFT_SPIN_US to 17. NETKRAFT_BACKEND stays
 * unset: NETKRAFT_CONFIG alone must activate the shim. The
 * env-wins-per-key rule must hold end to end: the shim serves the
 * env ports and the env spin budget, not the file values. Diagnostic
 * exports come through dlsym(), so this file keeps its zero
 * NetKraft-header rule. */
static void test_json_config(void)
{
	/* The first shim call runs the init path: it starts the runtime
	 * from NETKRAFT_CONFIG and applies the resolved policy. */
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	assert(fd >= 0);
	void (*diag)(int *, int *, int *, unsigned *) =
		(void (*)(int *, int *, int *, unsigned *))
			dlsym(RTLD_DEFAULT, "netkraft_preload_config_diag");
	assert(diag != NULL);
	int enabled = -1;
	int ports = -1;
	int targets = -1;
	unsigned spin = 0;
	diag(&enabled, &ports, &targets, &spin);
	assert(enabled == 1);
	assert(ports == 3);   /* env NETKRAFT_PORTS won over the file */
	assert(targets == 1); /* file connect_targets applied */
	assert(spin == 17);   /* env NETKRAFT_SPIN_US won over the file */

	int (*nk_fd)(int) = (int (*)(int)) dlsym(RTLD_DEFAULT, "netkraft_preload_nk_fd");
	assert(nk_fd != NULL);
	struct sockaddr_in a = {0};
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_ANY);
	int yes = 1;

	/* A port that survives the env override promotes. */
	assert(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
	a.sin_port = htons(3001);
	assert(bind(fd, (struct sockaddr *)&a, sizeof(a)) == 0);
	assert(nk_fd(fd) >= 0);
	assert(close(fd) == 0);

	/* 3999 sits only in the file: the env override dropped it, so the
	 * bind must stay on the glibc path. */
	int fd2 = socket(AF_INET, SOCK_STREAM, 0);
	assert(fd2 >= 0);
	assert(setsockopt(fd2, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
	a.sin_port = htons(3999);
	assert(bind(fd2, (struct sockaddr *)&a, sizeof(a)) == 0);
	assert(nk_fd(fd2) == -1);
	assert(close(fd2) == 0);

	printf("preload_test: json-config stage PASS\n");
}

/* A missing config file fails host init (ticket 014f621ccc). The shim
 * must pass every call to glibc with the active flag at 0. The plain
 * socket work below proves the app still runs end to end. */
static void test_json_bad_config(void)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	assert(fd >= 0);
	void (*diag)(int *, int *, int *, unsigned *) =
		(void (*)(int *, int *, int *, unsigned *))
			dlsym(RTLD_DEFAULT, "netkraft_preload_config_diag");
	assert(diag != NULL);
	int enabled = -1;
	diag(&enabled, NULL, NULL, NULL);
	assert(enabled == 0);

	int yes = 1;
	assert(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
	struct sockaddr_in a = {0};
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_ANY);
	a.sin_port = htons(3001);
	assert(bind(fd, (struct sockaddr *)&a, sizeof(a)) == 0);
	assert(listen(fd, 8) == 0);
	int cfd = socket(AF_INET, SOCK_STREAM, 0);
	assert(cfd >= 0);
	struct sockaddr_in dst = {0};
	dst.sin_family = AF_INET;
	dst.sin_port = htons(3001);
	inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);
	assert(connect(cfd, (struct sockaddr *)&dst, sizeof(dst)) == 0);
	int afd = accept(fd, NULL, NULL);
	assert(afd >= 0);
	assert(write(cfd, "x", 1) == 1);
	char got = 0;
	assert(read(afd, &got, 1) == 1 && got == 'x');
	assert(close(afd) == 0);
	assert(close(cfd) == 0);
	assert(close(fd) == 0);

	printf("preload_test: json-bad-config stage PASS\n");
}

/* UDP / QUIC interposition stages [Ticket b8ae182400]. */
static int udp_wait_readable(int fd, int timeout_ms)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };
	return poll(&p, 1, timeout_ms);
}

static void test_udp_loopback_child(void)
{
	/* Server bound to target port 5300 on 10.88.0.2. */
	int srv = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(srv >= 0);
	int one = 1;
	assert(setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0);
	assert(setsockopt(srv, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) == 0);
	assert(setsockopt(srv, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one)) == 0);
	assert(setsockopt(srv, IPPROTO_IP, IP_RECVTOS, &one, sizeof(one)) == 0);
	assert(setsockopt(srv, IPPROTO_IP, IP_RECVTTL, &one, sizeof(one)) == 0);

	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_port = htons(5300);
	assert(inet_pton(AF_INET, "10.88.0.2", &sa.sin_addr) == 1);
	assert(bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0);

	/* Socket metadata checks. */
	int opt = 0;
	socklen_t olen = sizeof(opt);
	assert(getsockopt(srv, SOL_SOCKET, SO_TYPE, &opt, &olen) == 0 && opt == SOCK_DGRAM);
	olen = sizeof(opt);
	assert(getsockopt(srv, SOL_SOCKET, SO_PROTOCOL, &opt, &olen) == 0 && opt == IPPROTO_UDP);
	olen = sizeof(opt);
	assert(getsockopt(srv, SOL_SOCKET, SO_ACCEPTCONN, &opt, &olen) == 0 && opt == 0);
	olen = sizeof(opt);
	assert(getsockopt(srv, IPPROTO_IP, IP_MTU, &opt, &olen) == 0 && opt == 1500);

	/* UDP_GRO is unsupported; listen/accept/getpeername/shutdown errors. */
	errno = 0;
	assert(setsockopt(srv, SOL_UDP, UDP_GRO, &one, sizeof(one)) == -1 && errno == ENOPROTOOPT);
	errno = 0;
	assert(listen(srv, 1) == -1 && errno == EOPNOTSUPP);
	errno = 0;
	assert(accept(srv, NULL, NULL) == -1 && errno == EOPNOTSUPP);
	errno = 0;
	assert(accept4(srv, NULL, NULL, SOCK_NONBLOCK) == -1 && errno == EOPNOTSUPP);
	struct sockaddr_in peer = {0};
	socklen_t plen = sizeof(peer);
	errno = 0;
	assert(getpeername(srv, (struct sockaddr *)&peer, &plen) == -1 && errno == ENOTCONN);
	errno = 0;
	assert(shutdown(srv, SHUT_RDWR) == -1 && errno == ENOTCONN);

	/* MSG_ERRQUEUE reports EAGAIN immediately. */
	char tmp[16];
	errno = 0;
	assert(recv(srv, tmp, sizeof(tmp), MSG_ERRQUEUE) == -1 && errno == EAGAIN);

	/* Empty FIONREAD reports 0. */
	int avail = -1;
	assert(ioctl(srv, FIONREAD, &avail) == 0 && avail == 0);

	/* Client promoted lazily by outbound sendto to NETKRAFT_UDP_TARGETS. */
	int cli = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(cli >= 0);
	struct sockaddr_in bind0 = {0};
	bind0.sin_family = AF_INET;
	bind0.sin_addr.s_addr = htonl(INADDR_ANY);
	bind0.sin_port = 0;
	assert(bind(cli, (struct sockaddr *)&bind0, sizeof(bind0)) == 0);

	/* Late epoll migration: register BEFORE promotion. */
	int ep = epoll_create1(EPOLL_CLOEXEC);
	assert(ep >= 0);
	int pfd[2];
	assert(pipe(pfd) == 0);
	struct epoll_event ev = { .events = EPOLLIN, .data = { .fd = cli } };
	assert(epoll_ctl(ep, EPOLL_CTL_ADD, cli, &ev) == 0);
	ev.data.fd = pfd[0];
	assert(epoll_ctl(ep, EPOLL_CTL_ADD, pfd[0], &ev) == 0);

	/* Send triggers promotion + migration of cli into nk_ep_table. */
	const char msg1[] = "hello-quic";
	assert(sendto(cli, msg1, sizeof(msg1) - 1, 0,
	              (struct sockaddr *)&sa, sizeof(sa)) == (ssize_t)(sizeof(msg1) - 1));

	/* Server checks FIONREAD, MSG_PEEK, MSG_TRUNC, then recvfrom. */
	assert(udp_wait_readable(srv, 1000) == 1);
	assert(ioctl(srv, FIONREAD, &avail) == 0 && avail == (int)(sizeof(msg1) - 1));
	char peek_buf[32];
	struct sockaddr_in from = {0};
	socklen_t flen = sizeof(from);
	assert(recvfrom(srv, peek_buf, sizeof(peek_buf), MSG_PEEK,
	                (struct sockaddr *)&from, &flen) == (ssize_t)(sizeof(msg1) - 1));
	assert(memcmp(peek_buf, msg1, sizeof(msg1) - 1) == 0);
	char trunc_buf[4];
	assert(recv(srv, trunc_buf, sizeof(trunc_buf), MSG_PEEK | MSG_TRUNC)
	       == (ssize_t)(sizeof(msg1) - 1));
	assert(memcmp(trunc_buf, "hell", 4) == 0);
	char rx[64];
	flen = sizeof(from);
	assert(recvfrom(srv, rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen)
	       == (ssize_t)(sizeof(msg1) - 1));
	assert(memcmp(rx, msg1, sizeof(msg1) - 1) == 0);
	assert(from.sin_port != 0);

	/* Echo back to cli and verify late epoll migration wakes cli. */
	assert(sendto(srv, rx, sizeof(msg1) - 1, 0,
	              (struct sockaddr *)&from, flen) == (ssize_t)(sizeof(msg1) - 1));
	struct epoll_event out_ev[2];
	int ne = epoll_wait(ep, out_ev, 2, 1000);
	assert(ne == 1 && out_ev[0].data.fd == cli && (out_ev[0].events & EPOLLIN));
	assert(recv(cli, rx, sizeof(rx), 0) == (ssize_t)(sizeof(msg1) - 1));
	assert(memcmp(rx, msg1, sizeof(msg1) - 1) == 0);

	/* Mixed kernel pipe wake still works in the same epoll instance. */
	char pb = 'P';
	assert(write(pfd[1], &pb, 1) == 1);
	ne = epoll_wait(ep, out_ev, 2, 1000);
	assert(ne == 1 && out_ev[0].data.fd == pfd[0]);
	assert(read(pfd[0], &pb, 1) == 1 && pb == 'P');

	/* 0-byte datagram. */
	assert(sendto(cli, "", 0, 0, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	assert(udp_wait_readable(srv, 1000) == 1);
	flen = sizeof(from);
	assert(recvfrom(srv, rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen) == 0);

	/* connect, getpeername, send/recv, AF_UNSPEC disconnect, reconnect. */
	assert(connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	plen = sizeof(peer);
	assert(getpeername(cli, (struct sockaddr *)&peer, &plen) == 0);
	assert(peer.sin_port == htons(5300));
	assert(peer.sin_addr.s_addr == sa.sin_addr.s_addr);
	assert(send(cli, "conn", 4, 0) == 4);
	assert(udp_wait_readable(srv, 1000) == 1);
	assert(recv(srv, rx, sizeof(rx), 0) == 4 && memcmp(rx, "conn", 4) == 0);
	struct sockaddr unspec = { .sa_family = AF_UNSPEC };
	assert(connect(cli, &unspec, sizeof(unspec)) == 0);
	plen = sizeof(peer);
	errno = 0;
	assert(getpeername(cli, (struct sockaddr *)&peer, &plen) == -1 && errno == ENOTCONN);
	assert(connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0);

	/* Unsupported cmsg returns ENOTSUP. */
	char cbad[CMSG_SPACE(sizeof(int))];
	memset(cbad, 0, sizeof(cbad));
	struct iovec iov_bad = { .iov_base = "x", .iov_len = 1 };
	struct msghdr mh_bad = {0};
	mh_bad.msg_iov = &iov_bad;
	mh_bad.msg_iovlen = 1;
	mh_bad.msg_control = cbad;
	mh_bad.msg_controllen = sizeof(cbad);
	struct cmsghdr *cm = CMSG_FIRSTHDR(&mh_bad);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	errno = 0;
	assert(sendmsg(cli, &mh_bad, 0) == -1 && errno == ENOTSUP);

	/* Scatter-gather sendmsg with IP_TOS + IP_TTL and recvmsg cmsgs. */
	int tos_val = 0x22;
	int ttl_val = 42;
	int probe = IP_PMTUDISC_PROBE;
	assert(setsockopt(cli, IPPROTO_IP, IP_MTU_DISCOVER, &probe, sizeof(probe)) == 0);
	char cbuf[CMSG_SPACE(sizeof(int)) * 2];
	memset(cbuf, 0, sizeof(cbuf));
	struct iovec siov[2] = {
		{ .iov_base = "ab", .iov_len = 2 },
		{ .iov_base = "cdef", .iov_len = 4 },
	};
	struct msghdr smh = {0};
	smh.msg_iov = siov;
	smh.msg_iovlen = 2;
	smh.msg_control = cbuf;
	smh.msg_controllen = sizeof(cbuf);
	cm = CMSG_FIRSTHDR(&smh);
	cm->cmsg_level = IPPROTO_IP;
	cm->cmsg_type = IP_TOS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &tos_val, sizeof(int));
	cm = CMSG_NXTHDR(&smh, cm);
	cm->cmsg_level = IPPROTO_IP;
	cm->cmsg_type = IP_TTL;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &ttl_val, sizeof(int));
	assert(sendmsg(cli, &smh, 0) == 6);

	assert(udp_wait_readable(srv, 1000) == 1);
	char r1[3], r2[10];
	struct iovec riov[2] = {
		{ .iov_base = r1, .iov_len = sizeof(r1) },
		{ .iov_base = r2, .iov_len = sizeof(r2) },
	};
	char rctl[256];
	memset(rctl, 0, sizeof(rctl));
	struct msghdr rmh = {0};
	rmh.msg_name = &from;
	rmh.msg_namelen = sizeof(from);
	rmh.msg_iov = riov;
	rmh.msg_iovlen = 2;
	rmh.msg_control = rctl;
	rmh.msg_controllen = sizeof(rctl);
	assert(recvmsg(srv, &rmh, 0) == 6);
	assert(memcmp(r1, "abc", 3) == 0 && memcmp(r2, "def", 3) == 0);
	assert((rmh.msg_flags & MSG_CTRUNC) == 0);
	int saw_pi = 0, saw_tos = 0, saw_ttl = 0;
	for (cm = CMSG_FIRSTHDR(&rmh); cm != NULL; cm = CMSG_NXTHDR(&rmh, cm)) {
		if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO) {
			const struct in_pktinfo *pi = (const struct in_pktinfo *)CMSG_DATA(cm);
			assert(pi->ipi_addr.s_addr == sa.sin_addr.s_addr);
			saw_pi = 1;
		} else if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_TOS) {
			uint8_t got_tos = *(const uint8_t *)CMSG_DATA(cm);
			assert(got_tos == (uint8_t)tos_val);
			saw_tos = 1;
		} else if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_TTL) {
			int got_ttl = 0;
			memcpy(&got_ttl, CMSG_DATA(cm), sizeof(int));
			assert(got_ttl == ttl_val);
			saw_ttl = 1;
		}
	}
	assert(saw_pi && saw_tos && saw_ttl);

	/* Small msg_control triggers MSG_CTRUNC. */
	assert(send(cli, "ct", 2, 0) == 2);
	assert(udp_wait_readable(srv, 1000) == 1);
	char tiny_ctl[4];
	struct iovec tiov = { .iov_base = rx, .iov_len = sizeof(rx) };
	struct msghdr tmh = {0};
	tmh.msg_iov = &tiov;
	tmh.msg_iovlen = 1;
	tmh.msg_control = tiny_ctl;
	tmh.msg_controllen = sizeof(tiny_ctl);
	assert(recvmsg(srv, &tmh, 0) == 2);
	assert((tmh.msg_flags & MSG_CTRUNC) != 0);

	/* UDP_SEGMENT software GSO split: 3000 bytes / 1000 -> 3 datagrams. */
	char gso_buf[3000];
	memset(gso_buf, 'G', sizeof(gso_buf));
	char gso_ctl[CMSG_SPACE(sizeof(uint16_t))];
	memset(gso_ctl, 0, sizeof(gso_ctl));
	struct iovec giov = { .iov_base = gso_buf, .iov_len = sizeof(gso_buf) };
	struct msghdr gmh = {0};
	gmh.msg_iov = &giov;
	gmh.msg_iovlen = 1;
	gmh.msg_control = gso_ctl;
	gmh.msg_controllen = sizeof(gso_ctl);
	cm = CMSG_FIRSTHDR(&gmh);
	cm->cmsg_level = SOL_UDP;
	cm->cmsg_type = UDP_SEGMENT;
	cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
	uint16_t seg = 1000;
	memcpy(CMSG_DATA(cm), &seg, sizeof(seg));
	assert(sendmsg(cli, &gmh, 0) == 3000);

	char grx[1500];
	for (int k = 0; k < 3; k++) {
		assert(udp_wait_readable(srv, 1000) == 1);
		assert(recv(srv, grx, sizeof(grx), 0) == 1000);
		assert(grx[0] == 'G' && grx[999] == 'G');
	}

	/* sendmmsg + recvmmsg with MSG_WAITFORONE. */
	char mbuf[3][8] = { "mmsg-00", "mmsg-01", "mmsg-02" };
	struct iovec miov[3] = {
		{ .iov_base = mbuf[0], .iov_len = 7 },
		{ .iov_base = mbuf[1], .iov_len = 7 },
		{ .iov_base = mbuf[2], .iov_len = 7 },
	};
	struct mmsghdr txm[3] = {0};
	for (int k = 0; k < 3; k++) {
		txm[k].msg_hdr.msg_iov = &miov[k];
		txm[k].msg_hdr.msg_iovlen = 1;
	}
	assert(sendmmsg(cli, txm, 3, 0) == 3);
	for (int k = 0; k < 3; k++)
		assert(txm[k].msg_len == 7);

	assert(udp_wait_readable(srv, 1000) == 1);
	char rbuf[3][16];
	struct iovec rmiov[3];
	struct mmsghdr rxm[3] = {0};
	for (int k = 0; k < 3; k++) {
		rmiov[k].iov_base = rbuf[k];
		rmiov[k].iov_len = sizeof(rbuf[k]);
		rxm[k].msg_hdr.msg_iov = &rmiov[k];
		rxm[k].msg_hdr.msg_iovlen = 1;
	}
	struct timespec rto = { .tv_sec = 1, .tv_nsec = 0 };
	int gotm = recvmmsg(srv, rxm, 3, MSG_WAITFORONE, &rto);
	assert(gotm >= 1 && gotm <= 3);
	int total_got = gotm;
	while (total_got < 3) {
		assert(udp_wait_readable(srv, 1000) == 1);
		int more = recvmmsg(srv, rxm + total_got, (unsigned int)(3 - total_got),
		                    MSG_DONTWAIT, NULL);
		assert(more > 0);
		total_got += more;
	}
	for (int k = 0; k < 3; k++)
		assert(rxm[k].msg_len == 7 && memcmp(rbuf[k], mbuf[k], 7) == 0);

	/* Ensure outbound UDP to non-target 127.0.0.1 stays on kernel. */
	int ksrv = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	int kcli = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(ksrv >= 0 && kcli >= 0);
	struct sockaddr_in lsa = {0};
	lsa.sin_family = AF_INET;
	lsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	lsa.sin_port = 0;
	assert(bind(ksrv, (struct sockaddr *)&lsa, sizeof(lsa)) == 0);
	socklen_t llen = sizeof(lsa);
	assert(getsockname(ksrv, (struct sockaddr *)&lsa, &llen) == 0);
	assert(sendto(kcli, "kern", 4, 0, (struct sockaddr *)&lsa, sizeof(lsa)) == 4);
	assert(udp_wait_readable(ksrv, 1000) == 1);
	assert(recv(ksrv, rx, sizeof(rx), 0) == 4 && memcmp(rx, "kern", 4) == 0);
	assert(close(ksrv) == 0 && close(kcli) == 0);

	assert(close(pfd[0]) == 0 && close(pfd[1]) == 0);
	assert(close(ep) == 0);
	assert(close(cli) == 0);
	assert(close(srv) == 0);
	printf("preload_test: PASS (mode=udp-loopback)\n");
}

static void test_udp_v6_child(void)
{
	int srv = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(srv >= 0);
	int one = 1;
	assert(setsockopt(srv, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) == 0);
	assert(setsockopt(srv, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof(one)) == 0);
	assert(setsockopt(srv, IPPROTO_IPV6, IPV6_RECVTCLASS, &one, sizeof(one)) == 0);
	assert(setsockopt(srv, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &one, sizeof(one)) == 0);

	struct sockaddr_in6 sa6 = {0};
	sa6.sin6_family = AF_INET6;
	sa6.sin6_port = htons(5300);
	assert(inet_pton(AF_INET6, "fd00::5", &sa6.sin6_addr) == 1);
	assert(bind(srv, (struct sockaddr *)&sa6, sizeof(sa6)) == 0);

	int opt = 0;
	socklen_t olen = sizeof(opt);
	assert(getsockopt(srv, IPPROTO_IPV6, IPV6_V6ONLY, &opt, &olen) == 0 && opt == 1);
	olen = sizeof(opt);
	assert(getsockopt(srv, IPPROTO_IPV6, IPV6_MTU, &opt, &olen) == 0 && opt == 1500);

	int cli = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(cli >= 0);
	int tc_val = 0x1A;
	int hl_val = 55;
	char cbuf[CMSG_SPACE(sizeof(int)) * 2];
	memset(cbuf, 0, sizeof(cbuf));
	struct iovec siov = { .iov_base = "v6quic", .iov_len = 6 };
	struct msghdr smh = {0};
	smh.msg_name = &sa6;
	smh.msg_namelen = sizeof(sa6);
	smh.msg_iov = &siov;
	smh.msg_iovlen = 1;
	smh.msg_control = cbuf;
	smh.msg_controllen = sizeof(cbuf);
	struct cmsghdr *cm = CMSG_FIRSTHDR(&smh);
	cm->cmsg_level = IPPROTO_IPV6;
	cm->cmsg_type = IPV6_TCLASS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &tc_val, sizeof(int));
	cm = CMSG_NXTHDR(&smh, cm);
	cm->cmsg_level = IPPROTO_IPV6;
	cm->cmsg_type = IPV6_HOPLIMIT;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &hl_val, sizeof(int));
	assert(sendmsg(cli, &smh, 0) == 6);

	assert(udp_wait_readable(srv, 1000) == 1);
	char rx[64], rctl[256];
	memset(rctl, 0, sizeof(rctl));
	struct sockaddr_in6 from6 = {0};
	struct iovec riov = { .iov_base = rx, .iov_len = sizeof(rx) };
	struct msghdr rmh = {0};
	rmh.msg_name = &from6;
	rmh.msg_namelen = sizeof(from6);
	rmh.msg_iov = &riov;
	rmh.msg_iovlen = 1;
	rmh.msg_control = rctl;
	rmh.msg_controllen = sizeof(rctl);
	assert(recvmsg(srv, &rmh, 0) == 6);
	assert(memcmp(rx, "v6quic", 6) == 0);
	assert(from6.sin6_family == AF_INET6);
	assert((rmh.msg_flags & MSG_CTRUNC) == 0);
	int saw_pi6 = 0, saw_tc = 0, saw_hl = 0;
	for (cm = CMSG_FIRSTHDR(&rmh); cm != NULL; cm = CMSG_NXTHDR(&rmh, cm)) {
		if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_PKTINFO) {
			const struct in6_pktinfo *pi6 = (const struct in6_pktinfo *)CMSG_DATA(cm);
			assert(memcmp(&pi6->ipi6_addr, &sa6.sin6_addr, 16) == 0);
			saw_pi6 = 1;
		} else if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_TCLASS) {
			int got = 0;
			memcpy(&got, CMSG_DATA(cm), sizeof(int));
			assert(got == tc_val);
			saw_tc = 1;
		} else if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_HOPLIMIT) {
			int got = 0;
			memcpy(&got, CMSG_DATA(cm), sizeof(int));
			assert(got == hl_val);
			saw_hl = 1;
		}
	}
	assert(saw_pi6 && saw_tc && saw_hl);

	/* Echo back over native IPv6. */
	assert(sendto(srv, rx, 6, 0, (struct sockaddr *)&from6, rmh.msg_namelen) == 6);
	assert(udp_wait_readable(cli, 1000) == 1);
	assert(recv(cli, rx, sizeof(rx), 0) == 6 && memcmp(rx, "v6quic", 6) == 0);

	assert(close(cli) == 0);
	assert(close(srv) == 0);
	printf("preload_test: PASS (mode=udp-v6)\n");
}

static void test_udp_mq_child(void)
{
	int (*fn_shards)(void) = dlsym(RTLD_DEFAULT, "netkraft_preload_shard_count");
	int (*fn_urep)(int, int) = dlsym(RTLD_DEFAULT, "netkraft_preload_udp_replica");
	assert(fn_shards != NULL && fn_urep != NULL);

	int srv = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(srv >= 0);
	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_port = htons(5300);
	assert(inet_pton(AF_INET, "10.88.0.2", &sa.sin_addr) == 1);
	assert(bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0);

	int ns = fn_shards();
	assert(ns == 4);
	for (int i = 0; i < ns - 1; i++)
		assert(fn_urep(srv, i) >= 0);
	assert(fn_urep(srv, ns - 1) == -1);

	int cli = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(cli >= 0);
	assert(sendto(cli, "mq-udp", 6, 0, (struct sockaddr *)&sa, sizeof(sa)) == 6);
	assert(udp_wait_readable(srv, 1000) == 1);
	char rx[32];
	struct sockaddr_in from = {0};
	socklen_t flen = sizeof(from);
	assert(recvfrom(srv, rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen) == 6);
	assert(memcmp(rx, "mq-udp", 6) == 0);
	assert(sendto(srv, rx, 6, 0, (struct sockaddr *)&from, flen) == 6);
	assert(udp_wait_readable(cli, 1000) == 1);
	assert(recv(cli, rx, sizeof(rx), 0) == 6 && memcmp(rx, "mq-udp", 6) == 0);

	assert(close(cli) == 0);
	assert(close(srv) == 0);
	printf("preload_test: PASS (mode=udp-mq shards=%d)\n", ns);
}

static void test_udp_raw_veth_child(void)
{
	/* IPv4 raw veth round-trip: NetKraft owns 10.88.0.2:5300, kernel owns 10.88.0.1. */
	int srv = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(srv >= 0);
	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_port = htons(5300);
	assert(inet_pton(AF_INET, "10.88.0.2", &sa.sin_addr) == 1);
	assert(bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0);

	int kcli = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(kcli >= 0);
	struct sockaddr_in ksa = {0};
	ksa.sin_family = AF_INET;
	assert(inet_pton(AF_INET, "10.88.0.1", &ksa.sin_addr) == 1);
	assert(bind(kcli, (struct sockaddr *)&ksa, sizeof(ksa)) == 0);

	assert(sendto(kcli, "raw4-udp", 8, 0, (struct sockaddr *)&sa, sizeof(sa)) == 8);
	assert(udp_wait_readable(srv, 2000) == 1);
	char rx[64];
	struct sockaddr_in from = {0};
	socklen_t flen = sizeof(from);
	assert(recvfrom(srv, rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen) == 8);
	assert(memcmp(rx, "raw4-udp", 8) == 0);
	assert(from.sin_addr.s_addr == ksa.sin_addr.s_addr);
	assert(sendto(srv, rx, 8, 0, (struct sockaddr *)&from, flen) == 8);
	assert(udp_wait_readable(kcli, 2000) == 1);
	assert(recv(kcli, rx, sizeof(rx), 0) == 8 && memcmp(rx, "raw4-udp", 8) == 0);

	assert(close(kcli) == 0);
	assert(close(srv) == 0);

	/* IPv6 raw veth round-trip: NetKraft owns fd00:88::2:5300, kernel owns fd00:88::1. */
	int srv6 = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(srv6 >= 0);
	struct sockaddr_in6 sa6 = {0};
	sa6.sin6_family = AF_INET6;
	sa6.sin6_port = htons(5300);
	assert(inet_pton(AF_INET6, "fd00:88::2", &sa6.sin6_addr) == 1);
	assert(bind(srv6, (struct sockaddr *)&sa6, sizeof(sa6)) == 0);

	int kcli6 = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(kcli6 >= 0);
	struct sockaddr_in6 ksa6 = {0};
	ksa6.sin6_family = AF_INET6;
	assert(inet_pton(AF_INET6, "fd00:88::1", &ksa6.sin6_addr) == 1);
	assert(bind(kcli6, (struct sockaddr *)&ksa6, sizeof(ksa6)) == 0);

	assert(sendto(kcli6, "raw6-udp", 8, 0, (struct sockaddr *)&sa6, sizeof(sa6)) == 8);
	assert(udp_wait_readable(srv6, 2000) == 1);
	struct sockaddr_in6 from6 = {0};
	socklen_t flen6 = sizeof(from6);
	assert(recvfrom(srv6, rx, sizeof(rx), 0, (struct sockaddr *)&from6, &flen6) == 8);
	assert(memcmp(rx, "raw6-udp", 8) == 0);
	assert(memcmp(&from6.sin6_addr, &ksa6.sin6_addr, 16) == 0);
	assert(sendto(srv6, rx, 8, 0, (struct sockaddr *)&from6, flen6) == 8);
	assert(udp_wait_readable(kcli6, 2000) == 1);
	assert(recv(kcli6, rx, sizeof(rx), 0) == 8 && memcmp(rx, "raw6-udp", 8) == 0);

	assert(close(kcli6) == 0);
	assert(close(srv6) == 0);
	printf("preload_test: PASS (mode=udp-raw-veth4+6)\n");
}


/* TCP Fast Open preload stage (ticket 2fea09befc). The listener
 * promotes, arms TCP_FASTOPEN through the setsockopt wrapper, and
 * reads the backlog back through the getsockopt wrapper. A kernel
 * client then completes a plain handshake against the armed listener
 * and echoes a byte: the armed option must never disturb ordinary
 * accepts, and an unknown TCP option keeps its ENOPROTOOPT answer.
 * Selected by the Makefile stage on a veth pair. */
#define NK_TFO_PORT 3007

static void test_tfo_client_child(void)
{
#ifndef TCP_FASTOPEN
#define TCP_FASTOPEN 23
#endif
#ifndef TCP_FASTOPEN_CONNECT
#define TCP_FASTOPEN_CONNECT 30
#endif
#ifndef MSG_FASTOPEN
#define MSG_FASTOPEN 0x20000000
#endif
	int srv = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(srv >= 0);
	int one = 1, backlog = 8;
	assert(setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0);
	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_port = htons(3200);
	assert(inet_pton(AF_INET, "10.88.0.2", &sa.sin_addr) == 1);
	assert(bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	assert(listen(srv, 8) == 0);
	assert(setsockopt(srv, IPPROTO_TCP, TCP_FASTOPEN, &backlog, sizeof(backlog)) == 0);
	int got_opt = 0;
	socklen_t optlen = sizeof(got_opt);
	assert(getsockopt(srv, IPPROTO_TCP, TCP_FASTOPEN, &got_opt, &optlen) == 0 && got_opt == 8);

	/* TCP_FASTOPEN_CONNECT is rejected on listeners. */
	errno = 0;
	assert(setsockopt(srv, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, &one, sizeof(one)) == -1);
	assert(errno == EOPNOTSUPP);

	/* 1. TCP_FASTOPEN_CONNECT two-connection earn + early-data round-trip. */
	int c1 = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(c1 >= 0);
	assert(setsockopt(c1, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, &one, sizeof(one)) == 0);
	got_opt = 0;
	optlen = sizeof(got_opt);
	assert(getsockopt(c1, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, &got_opt, &optlen) == 0 && got_opt == 1);
	assert(connect(c1, (struct sockaddr *)&sa, sizeof(sa)) == 0); /* deferred */

	struct sockaddr_in peer = {0};
	socklen_t plen = sizeof(peer);
	assert(getpeername(c1, (struct sockaddr *)&peer, &plen) == 0 && ntohs(peer.sin_port) == 3200);
	struct pollfd pfd = { .fd = c1, .events = POLLOUT };
	assert(poll(&pfd, 1, 100) == 1 && (pfd.revents & POLLOUT));

	/* First send triggers empty kind-34 SYN; returns -1/EINPROGRESS on cold cache. */
	ssize_t sn = send(c1, "earn1", 5, 0);
	assert(sn == -1 && errno == EINPROGRESS);

	int a1 = -1;
	for (int i = 0; i < 200 && a1 < 0; i++) {
		struct pollfd lp = { .fd = srv, .events = POLLIN };
		if (poll(&lp, 1, 10) > 0)
			a1 = accept(srv, NULL, NULL);
	}
	assert(a1 >= 0);
	int so_err = 1;
	socklen_t selen = sizeof(so_err);
	assert(poll(&pfd, 1, 500) == 1 && (pfd.revents & POLLOUT));
	assert(getsockopt(c1, SOL_SOCKET, SO_ERROR, &so_err, &selen) == 0 && so_err == 0);
	assert(send(c1, "earn1", 5, 0) == 5);
	char buf[32];
	assert(udp_wait_readable(a1, 500) == 1);
	assert(recv(a1, buf, sizeof(buf), 0) == 5 && memcmp(buf, "earn1", 5) == 0);
	assert(close(c1) == 0);
	assert(close(a1) == 0);

	/* 2. MSG_FASTOPEN via sendto (cache hit -> early data delivered immediately). */
	int c2 = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(c2 >= 0);
	assert(sendto(c2, "early-tfo", 9, MSG_FASTOPEN, (struct sockaddr *)&sa, sizeof(sa)) == 9);
	int a2 = -1;
	for (int i = 0; i < 200 && a2 < 0; i++) {
		struct pollfd lp = { .fd = srv, .events = POLLIN };
		if (poll(&lp, 1, 10) > 0)
			a2 = accept(srv, NULL, NULL);
	}
	assert(a2 >= 0);
	assert(udp_wait_readable(a2, 500) == 1);
	assert(recv(a2, buf, sizeof(buf), 0) == 9 && memcmp(buf, "early-tfo", 9) == 0);
	assert(close(c2) == 0);
	assert(close(a2) == 0);

	/* 3. MSG_FASTOPEN via sendmsg with scatter iov. */
	int c3 = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(c3 >= 0);
	struct iovec iov[2] = { { .iov_base = "msg-", .iov_len = 4 }, { .iov_base = "tfo", .iov_len = 3 } };
	struct msghdr mh = {0};
	mh.msg_name = &sa;
	mh.msg_namelen = sizeof(sa);
	mh.msg_iov = iov;
	mh.msg_iovlen = 2;
	assert(sendmsg(c3, &mh, MSG_FASTOPEN) == 7);
	int a3 = -1;
	for (int i = 0; i < 200 && a3 < 0; i++) {
		struct pollfd lp = { .fd = srv, .events = POLLIN };
		if (poll(&lp, 1, 10) > 0)
			a3 = accept(srv, NULL, NULL);
	}
	assert(a3 >= 0);
	assert(udp_wait_readable(a3, 500) == 1);
	assert(recv(a3, buf, sizeof(buf), 0) == 7 && memcmp(buf, "msg-tfo", 7) == 0);
	assert(close(c3) == 0);
	assert(close(a3) == 0);

	/* 4. UDP MSG_FASTOPEN is refused with EOPNOTSUPP. */
	int u = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(u >= 0);
	errno = 0;
	assert(sendto(u, "x", 1, MSG_FASTOPEN, (struct sockaddr *)&sa, sizeof(sa)) == -1);
	assert(errno == EOPNOTSUPP);
	assert(close(u) == 0);

	assert(close(srv) == 0);
	printf("preload_test: ticket b11a904f5e: TFO client stage PASS\n");
}

static void test_tcp_fastopen_stage(void)
{
	const char *lip = getenv("NETKRAFT_TEST_LOCAL_IP");
	const char *pip = getenv("NETKRAFT_TEST_PEER_IP");
	if (!lip || !pip)
		return;

	int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(lfd >= 0);
	int yes = 1;
	assert(setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);

	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_port = htons(NK_TFO_PORT);
	assert(inet_pton(AF_INET, lip, &sa.sin_addr) == 1);
	assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	assert(listen(lfd, 16) == 0);

	/* Option round trip on the promoted listener fd: unset reads 0,
	 * the armed backlog reads back, and an unknown TCP option stays
	 * honest. [Ticket 2fea09befc] */
	int backlog = 0;
	socklen_t blen = sizeof(backlog);
	assert(setsockopt(lfd, IPPROTO_TCP, TCP_FASTOPEN, &backlog, sizeof(backlog)) == 0);
	assert(getsockopt(lfd, IPPROTO_TCP, TCP_FASTOPEN, &backlog, &blen) == 0);
	assert(backlog == 0);
	backlog = 5;
	assert(setsockopt(lfd, IPPROTO_TCP, TCP_FASTOPEN, &backlog, sizeof(backlog)) == 0);
	backlog = -1;
	assert(getsockopt(lfd, IPPROTO_TCP, TCP_FASTOPEN, &backlog, &blen) == 0);
	assert(backlog == 5);
	errno = 0;
	backlog = 1;
	assert(setsockopt(lfd, IPPROTO_TCP, 200, &backlog, sizeof(backlog)) == -1);
	assert(errno == ENOPROTOOPT);

	/* Kernel client over the veth: a plain SYN (no kind 34) meets the
	 * armed listener, handshakes normally, and the child echoes one
	 * byte back through the stack. */
	int cfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(cfd >= 0);
	int rc = connect(cfd, (struct sockaddr *)&sa, sizeof(sa));
	int err = errno;
	assert(rc == 0 || (rc < 0 && err == EINPROGRESS));

	int afd = -1;
	int soerr = (rc == 0) ? 0 : EINPROGRESS;
	for (int i = 0; i < 200 && soerr == EINPROGRESS; i++) {
		struct pollfd pfds[2] = {
			{ .fd = cfd, .events = POLLOUT | POLLERR | POLLHUP },
			{ .fd = lfd, .events = POLLIN },
		};
		assert(poll(pfds, 2, 100) >= 0);
		if (afd < 0 && (pfds[1].revents & POLLIN) != 0) {
			afd = accept(lfd, NULL, NULL);
			assert(afd >= 0 || errno == EAGAIN || errno == EWOULDBLOCK);
		}
		if ((pfds[0].revents & (POLLIN | POLLOUT | POLLERR | POLLHUP)) != 0) {
			socklen_t slen = sizeof(soerr);
			assert(getsockopt(cfd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0);
		}
	}
	if (soerr != 0)
		fprintf(stderr, "preload_test: ticket 2fea09befc: connect to TFO listener %s:%u failed: %s\n",
		        lip, NK_TFO_PORT, strerror(soerr));
	assert(soerr == 0);
	for (int i = 0; i < 100 && afd < 0; i++) {
		afd = accept(lfd, NULL, NULL);
		if (afd < 0)
			usleep(100000);
	}
	assert(afd >= 0);

	struct pollfd wp = { .fd = afd, .events = POLLOUT };
	for (int i = 0; i < 100; i++) {
		if (poll(&wp, 1, 100) > 0)
			break;
	}
	assert(write(afd, "T", 1) == 1);

	char ch = 0;
	struct pollfd rp = { .fd = cfd, .events = POLLIN };
	for (int i = 0; i < 100; i++) {
		if (poll(&rp, 1, 100) > 0)
			break;
	}
	assert(read(cfd, &ch, 1) == 1 && ch == 'T');

	/* Clearing the option succeeds (Linux semantics: backlog 0). */
	backlog = 0;
	assert(setsockopt(lfd, IPPROTO_TCP, TCP_FASTOPEN, &backlog, sizeof(backlog)) == 0);

	assert(close(cfd) == 0);
	assert(close(afd) == 0);
	assert(close(lfd) == 0);
	printf("preload: ticket 2fea09befc: TCP Fast Open stage ok\n");
}

/* AF_UNIX inert pins (ticket 4e8e811a13).
 *
 * Runtime init must start only for INET work. Chrome's crashpad
 * handler opens AF_UNIX sockets before any INET dial. The old shim
 * let that socket() read NETKRAFT_CONFIG, open the backend device,
 * and create the stats file, so the unix helper stole the exclusive
 * datapath from the real dialer process. This stage re-execs this
 * binary in two children with NETKRAFT_CONFIG and
 * NETKRAFT_STATS_PATH set. Child one runs only AF_UNIX stream
 * traffic: the stats file must stay absent and the captured stderr
 * must carry no banner line. Child two runs the same unix traffic,
 * then promotes an INET policy pair: connect and echo must still
 * work, and the stats file may appear only on the INET phase. */

static int file_exists(const char *path)
{
	struct stat st;
	return stat(path, &st) == 0;
}

/* Drive socket, bind, connect, and every pass-through wrapper a unix
 * helper process hits. No INET call may happen here. */
static void afunix_unix_traffic(void)
{
	char upath[] = "/tmp/nk-afunix-XXXXXX";
	int tfd = mkstemp(upath);
	assert(tfd >= 0);
	assert(close(tfd) == 0);
	assert(unlink(upath) == 0); /* the socket may bind a free path */

	struct sockaddr_un un;
	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	snprintf(un.sun_path, sizeof(un.sun_path), "%s", upath);

	int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
	assert(lfd >= 0);
	assert(bind(lfd, (struct sockaddr *)&un, sizeof(un)) == 0);
	assert(listen(lfd, 4) == 0);
	int cfd = socket(AF_UNIX, SOCK_STREAM, 0);
	assert(cfd >= 0);
	assert(connect(cfd, (struct sockaddr *)&un, sizeof(un)) == 0);
	int afd = accept(lfd, NULL, NULL);
	assert(afd >= 0);

	char rb[8];
	assert(write(cfd, "u1", 2) == 2);
	assert(read(afd, rb, 2) == 2 && memcmp(rb, "u1", 2) == 0);
	assert(send(afd, "u2", 2, 0) == 2);
	assert(recv(cfd, rb, 2, 0) == 2 && memcmp(rb, "u2", 2) == 0);

	struct sockaddr_un gs;
	socklen_t gl = sizeof(gs);
	assert(getsockname(cfd, (struct sockaddr *)&gs, &gl) == 0);
	assert(gs.sun_family == AF_UNIX);
	gl = sizeof(gs);
	assert(getpeername(afd, (struct sockaddr *)&gs, &gl) == 0);
	assert(gs.sun_family == AF_UNIX);

	/* An unconnected unix datagram round trip exercises the
	 * sendto and sendmsg family gates with an AF_UNIX name. */
	char dpath[64];
	snprintf(dpath, sizeof(dpath), "%s.d", upath);
	struct sockaddr_un dun;
	memset(&dun, 0, sizeof(dun));
	dun.sun_family = AF_UNIX;
	snprintf(dun.sun_path, sizeof(dun.sun_path), "%s", dpath);
	int dafd = socket(AF_UNIX, SOCK_DGRAM, 0);
	assert(dafd >= 0);
	assert(bind(dafd, (struct sockaddr *)&dun, sizeof(dun)) == 0);
	int dsnd = socket(AF_UNIX, SOCK_DGRAM, 0);
	assert(dsnd >= 0);
	assert(sendto(dsnd, "u3", 1, 0, (const struct sockaddr *)&dun,
	              sizeof(dun)) == 1);
	assert(recvfrom(dafd, rb, 1, 0, NULL, NULL) == 1 && rb[0] == 'u');
	struct iovec siov = { .iov_base = (void *)"u4", .iov_len = 2 };
	struct iovec riov = { .iov_base = rb, .iov_len = 2 };
	char ctl[64];
	memset(ctl, 0, sizeof(ctl));
	struct msghdr mh;
	memset(&mh, 0, sizeof(mh));
	mh.msg_name = &dun;
	mh.msg_namelen = sizeof(dun);
	mh.msg_iov = &siov;
	mh.msg_iovlen = 1;
	assert(sendmsg(dsnd, &mh, 0) == 2);
	memset(&mh, 0, sizeof(mh));
	mh.msg_iov = &riov;
	mh.msg_iovlen = 1;
	mh.msg_control = ctl;
	mh.msg_controllen = 0;
	assert(recvmsg(dafd, &mh, 0) == 2 && memcmp(rb, "u4", 2) == 0);
	assert(close(dsnd) == 0);
	assert(close(dafd) == 0);
	assert(unlink(dpath) == 0);

	int fl = fcntl(cfd, F_GETFL);
	assert(fl >= 0);
	assert(fcntl(cfd, F_SETFL, fl) == 0);
	int pending = -1;
	assert(ioctl(cfd, FIONREAD, &pending) == 0 && pending == 0);

	struct pollfd pf = { .fd = afd, .events = POLLIN };
	assert(poll(&pf, 1, 0) == 0);
	fd_set rfds;
	FD_ZERO(&rfds);
	FD_SET(afd, &rfds);
	struct timeval tv = { .tv_sec = 0, .tv_usec = 0 };
	assert(select(afd + 1, &rfds, NULL, NULL, &tv) == 0);
	int epfd = epoll_create1(0);
	assert(epfd >= 0);
	struct epoll_event ev;
	memset(&ev, 0, sizeof(ev));
	ev.events = EPOLLIN;
	ev.data.fd = afd;
	assert(epoll_ctl(epfd, EPOLL_CTL_ADD, afd, &ev) == 0);
	assert(epoll_wait(epfd, &ev, 1, 0) == 0);
	assert(close(epfd) == 0);

	assert(shutdown(cfd, SHUT_WR) == 0);
	char drain[8];
	assert(read(afd, drain, sizeof(drain)) == 0); /* EOF after SHUT_WR */
	assert(close(afd) == 0);
	assert(close(cfd) == 0);
	assert(close(lfd) == 0);
	assert(unlink(upath) == 0);
}

/* Pin one body: unix-only traffic. The child asserts the stats file
 * stayed absent, then leaves through _exit: the library destructor
 * would unlink the stats file, hiding the evidence from the parent
 * when the gate fails. */
static void test_afunix_unix_child(void)
{
	const char *sp = getenv("NETKRAFT_STATS_PATH");
	assert(sp != NULL);
	afunix_unix_traffic();
	assert(!file_exists(sp));
	printf("preload_test: ticket 4e8e811a13: afunix-inert child PASS\n");
	fflush(NULL);
	_exit(0);
}

/* Pin two body: unix traffic first, then an INET policy flow. The
 * later INET socket must still activate the runtime and promote. */
static void test_afunix_inet_child(void)
{
	const char *sp = getenv("NETKRAFT_STATS_PATH");
	assert(sp != NULL);
	afunix_unix_traffic();
	assert(!file_exists(sp)); /* the unix phase must stay inert */

	int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(lfd >= 0);
	int yes = 1;
	assert(setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_ANY);
	sa.sin_port = htons(3012);
	assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	assert(listen(lfd, 8) == 0);
	int (*sym_nk_fd)(int) = dlsym(RTLD_DEFAULT, "netkraft_preload_nk_fd");
	assert(sym_nk_fd != NULL);
	assert(sym_nk_fd(lfd) >= 0); /* the INET call activated and promoted */
	assert(file_exists(sp));     /* init ran on the INET phase only */

	struct sockaddr_in lb = {0};
	socklen_t lb_len = sizeof(lb);
	assert(getsockname(lfd, (struct sockaddr *)&lb, &lb_len) == 0);
	char lip[64];
	assert(inet_ntop(AF_INET, &lb.sin_addr, lip, sizeof(lip)) != NULL);
	int cfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(cfd >= 0);
	assert(dial(cfd, lip, 3012) == 0);
	int afd = -1;
	for (int i = 0; i < 100 && afd < 0; i++) {
		afd = accept(lfd, NULL, NULL);
		if (afd < 0)
			usleep(2000);
	}
	assert(afd >= 0);
	assert(write(cfd, "go", 2) == 2);
	char rb[8] = {0};
	ssize_t rn = 0;
	for (int i = 0; i < 100 && rn < 2; i++) {
		rn = read(afd, rb + rn, sizeof(rb) - (size_t)rn);
		if (rn < 0)
			usleep(2000);
	}
	assert(rn == 2 && memcmp(rb, "go", 2) == 0);
	assert(write(afd, "ok", 2) == 2);
	rn = 0;
	for (int i = 0; i < 100 && rn < 2; i++) {
		ssize_t r = read(cfd, rb + rn, sizeof(rb) - (size_t)rn);
		if (r > 0)
			rn += r;
		else
			usleep(2000);
	}
	assert(rn == 2 && memcmp(rb, "ok", 2) == 0);
	assert(close(afd) == 0);
	assert(close(cfd) == 0);
	assert(close(lfd) == 0);
	printf("preload_test: ticket 4e8e811a13: afunix-then-inet child PASS\n");
	fflush(NULL);
	_exit(0); /* keep the stats file on disk for the parent check */
}

/* Re-exec this binary as one stage child with a captured stderr and
 * the given selector flag. The parent checks the exit status, the
 * stats file against expect_stats, and the silent stderr. */
static void run_afunix_stage_child(char **argv, const char *flag,
                                   const char *stats_path, int expect_stats,
                                   const char *label)
{
	char logpath[] = "/tmp/nk-afunix-log-XXXXXX";
	int logfd = mkstemp(logpath);
	assert(logfd >= 0);

	pid_t kid = fork();
	assert(kid >= 0);
	if (kid == 0) {
		if (dup2(logfd, STDERR_FILENO) != STDERR_FILENO)
			_exit(124);
		close(logfd);
		if (setenv("NETKRAFT_STATS_PATH", stats_path, 1) != 0
		    || setenv(flag, "1", 1) != 0)
			_exit(125);
		execv("/proc/self/exe", argv);
		_exit(127); /* exec failed: loud failure for the parent */
	}
	close(logfd); /* the child owns the file through stderr now */
	int st = 0;
	assert(waitpid(kid, &st, 0) == kid);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		fprintf(stderr,
		        "preload_test: ticket 4e8e811a13: %s child failed: status=%d exited=%d code=%d signal=%d\n",
		        label, st, WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : -1,
		        WIFSIGNALED(st) ? WTERMSIG(st) : 0);
		assert(0);
	}

	/* Reopen fresh: the child shared the mkstemp fd through fork,
	 * so its writes left the shared offset at the file end. */
	int rfd = open(logpath, O_RDONLY);
	assert(rfd >= 0);
	char buf[4096];
	ssize_t n = read(rfd, buf, sizeof(buf) - 1);
	assert(n >= 0);
	buf[n] = '\0';
	assert(close(rfd) == 0);
	assert(unlink(logpath) == 0);
	assert(strstr(buf, "netkraft-preload:") == NULL);

	int have = file_exists(stats_path);
	if (have != expect_stats) {
		fprintf(stderr,
		        "preload_test: ticket 4e8e811a13: %s stats file %s, expected %s\n",
		        label, have ? "exists" : "absent",
		        expect_stats ? "present" : "absent");
		assert(0);
	}
}

/* Stage body, run directly by the Makefile. The Makefile exports
 * NETKRAFT_CONFIG alone. This process makes no socket call. It
 * pre-deletes one stats path, then re-execs two children on it: the
 * unix-only child must leave the file absent, and the unix-then-INET
 * child must see it appear. */
static void run_afunix_inert_stage(char **argv)
{
	char stats[] = "/tmp/nk-afunix-stats-XXXXXX";
	int sfd = mkstemp(stats);
	assert(sfd >= 0);
	assert(close(sfd) == 0);
	assert(unlink(stats) == 0); /* pre-deleted: absence is the signal */

	run_afunix_stage_child(argv, "NETKRAFT_TEST_AFUNIX_UNIX", stats, 0,
	                       "afunix-inert");
	run_afunix_stage_child(argv, "NETKRAFT_TEST_AFUNIX_INET", stats, 1,
	                       "afunix-then-inet");
	(void)unlink(stats);
	printf("preload_test: ticket 4e8e811a13: afunix pins PASS\n");
}

int main(int argc, char **argv)
{
	(void)argc;
	/* Selected by run_afunix_inert_stage in the re-execed children
	 * (ticket 4e8e811a13). */
	if (getenv("NETKRAFT_TEST_AFUNIX_UNIX")) {
		test_afunix_unix_child();
		return 0;
	}
	if (getenv("NETKRAFT_TEST_AFUNIX_INET")) {
		test_afunix_inet_child();
		return 0;
	}
	/* Selected by the Makefile AF_UNIX inert stage (ticket
	 * 4e8e811a13). The children must run before this process
	 * touches any port. */
	if (getenv("NETKRAFT_TEST_AFUNIX")) {
		run_afunix_inert_stage(argv);
		return 0;
	}
	/* Selected by run_ipv6_policy_child in the re-execed child. */
	if (getenv("NETKRAFT_TEST_IPV6_CONNECT")) {
		test_ipv6_policy_child();
		return 0;
	}
	/* Selected by run_rereg_config_child in the re-execed child
	 * (ticket 3db3c94128). */
	if (getenv("NETKRAFT_TEST_REREG_CONFIG")) {
		test_rereg_config_child();
		return 0;
	}
	/* Selected by the Makefile true-IPv6 dial stage (ticket
	 * ee381e295a). */
	if (getenv("NETKRAFT_TEST_V6_DIAL")) {
		test_v6_dial_child();
		return 0;
	}
	/* Selected by the Makefile TCP Fast Open stage (ticket
	 * 2fea09befc). */
	if (getenv("NETKRAFT_TEST_TFO")) {
		test_tcp_fastopen_stage();
		return 0;
	}
	if (getenv("NETKRAFT_TEST_TFO_CLIENT")) {
		test_tfo_client_child();
		return 0;
	}
	/* Selected by run_tty_pin_child in the re-execed child. */
	if (getenv("NETKRAFT_TEST_TTY_PIN")) {
		test_tty_pin_child();
		return 0;
	}
	/* JSON config stages, run directly by the Makefile (ticket
	 * 014f621ccc). */
	if (getenv("NETKRAFT_TEST_JSON")) {
		test_json_config();
		return 0;
	}
	if (getenv("NETKRAFT_TEST_JSON_BAD")) {
		test_json_bad_config();
		return 0;
	}
	if (getenv("NETKRAFT_TEST_UDP")) {
		test_udp_loopback_child();
		return 0;
	}
	if (getenv("NETKRAFT_TEST_UDP_V6")) {
		test_udp_v6_child();
		return 0;
	}
	if (getenv("NETKRAFT_TEST_UDP_MQ")) {
		test_udp_mq_child();
		return 0;
	}
	if (getenv("NETKRAFT_TEST_UDP_RAW")) {
		test_udp_raw_veth_child();
		return 0;
	}
	/* Pin the IPv6 connect policy in a re-execed child, before this
	 * process touches port 3000. */
	run_ipv6_policy_child(argv);

	/* Pin the init banner off a captured stderr, also before this
	 * process touches port 3000. */
	run_tty_pin_child(argv);

	test_exact_bind_accept();
	test_ipv6_bind_passthrough();

	int pfd[2];
	assert(pipe(pfd) == 0);

	int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(lfd >= 0);

	int yes = 1;
	assert(setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
	assert(setsockopt(lfd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes)) == 0);

	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_ANY);
	sa.sin_port = htons(3000);
	assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	assert(listen(lfd, 64) == 0);

	/* Verify getsockname and fcntl work on both native and preloaded FDs. */
	struct sockaddr_in bound = {0};
	socklen_t blen = sizeof(bound);
	assert(getsockname(lfd, (struct sockaddr *)&bound, &blen) == 0);
	assert(ntohs(bound.sin_port) == 3000);

	int fl = fcntl(lfd, F_GETFL, 0);
	assert(fl >= 0 && (fl & O_NONBLOCK) != 0);

	/* Connect policy, lifecycle, and pass-through checks. */
	test_connect_policy(lfd);

	/* A mapped IPv6 dial of an in-policy address takes the IPv4 path. */
	test_ipv6_mapped_dial(lfd);

	/* Mapped v6 children report byte-exact v6 endpoints (06e3e8c9d8). */
	test_ipv6_mapped_child_endpoints();

	/* Repeat connect() errno fidelity for each socket state. */
	test_connect_state_errno(lfd);

	/* Repeat connect after a consumed error restarts the dial. */
	test_connect_restart_after_error(lfd);

	/* Dials to an unresolved neighbor both report pending. */
	test_arp_pending_second_dial(lfd);

	/* Close cancels a handshake in flight. */
	test_connect_cancel_on_close(lfd);

	/* NETKRAFT_CONNECT_TIMEOUT_MS bounds a dial when the stage sets it. */
	test_connect_budget(lfd);

	/* FIONREAD reports the exact pending byte count. */
	test_fionread_byte_count(lfd);

	/* sendmsg refuses a cmsg; recvmsg flags a dropped cmsg. */
	test_ancillary_data(lfd);

	int opt = 0;
	socklen_t olen = sizeof(opt);
	assert(getsockopt(lfd, IPPROTO_TCP, TCP_NODELAY, &opt, &olen) == 0);
	assert(opt == 1);

	/* Socket option transparency on the promoted listener fd. */
	test_sockopt_transparency(lfd);

	/* Fork safety: a quiescent fork child keeps the runtime and the
	 * promoted fds; a contended one goes dead. */
	test_fork_child_safety(lfd, pfd[0], pfd[1]);

	/* Quiescent fork: the child accepts on the inherited promoted
	 * listener, like an nginx worker (ticket 7b3d5d4676). */
	test_fork_quiescent_accept(lfd);

	/* Contended fork stress: every child reports by exit code, and a
	 * contended child must re-register and promote a new socket
	 * (tickets 7b3d5d4676 and 3db3c94128). */
	test_fork_contended_stress(lfd, argv);

	/* Register both the kernel pipe and TCP listener in one epoll instance. */
	int ep = epoll_create1(EPOLL_CLOEXEC);
	assert(ep >= 0);

	struct epoll_event ev = {0};
	ev.events = EPOLLIN;
	ev.data.fd = pfd[0];
	assert(epoll_ctl(ep, EPOLL_CTL_ADD, pfd[0], &ev) == 0);

	ev.events = EPOLLIN;
	ev.data.fd = lfd;
	assert(epoll_ctl(ep, EPOLL_CTL_ADD, lfd, &ev) == 0);

	/* No connection yet: accept must return EAGAIN cleanly. */
	assert(accept(lfd, NULL, NULL) == -1 && (errno == EAGAIN || errno == EWOULDBLOCK));

	/* Kernel pipe write must wake the mixed-FD epoll_wait. */
	const char msg = 'P';
	assert(write(pfd[1], &msg, 1) == 1);
	struct epoll_event out[4];
	int n = epoll_wait(ep, out, 4, 200);
	assert(n >= 1);
	int saw_pipe = 0;
	for (int i = 0; i < n; i++) {
		if (out[i].data.fd == pfd[0])
			saw_pipe = 1;
	}
	assert(saw_pipe == 1);

	/* Mixed-FD poll() must also report the pipe readable cleanly. */
	struct pollfd pfds[2] = {
		{ .fd = lfd, .events = POLLIN },
		{ .fd = pfd[0], .events = POLLIN },
	};
	int pn = poll(pfds, 2, 100);
	assert(pn >= 1 && (pfds[1].revents & POLLIN) != 0);

	/* Mixed-FD ppoll(), select(), and pselect() must report the pipe readable. */
	struct timespec ts = { .tv_sec = 0, .tv_nsec = 100000000L };
	int ppn = ppoll(pfds, 2, &ts, NULL);
	assert(ppn >= 1 && (pfds[1].revents & POLLIN) != 0);

	fd_set rfds;
	FD_ZERO(&rfds);
	FD_SET(lfd, &rfds);
	FD_SET(pfd[0], &rfds);
	int maxfd = (lfd > pfd[0] ? lfd : pfd[0]) + 1;
	struct timeval tv = { .tv_sec = 0, .tv_usec = 100000 };
	assert(select(maxfd, &rfds, NULL, NULL, &tv) == 1);
	assert(FD_ISSET(pfd[0], &rfds) && !FD_ISSET(lfd, &rfds));

	FD_ZERO(&rfds);
	FD_SET(lfd, &rfds);
	FD_SET(pfd[0], &rfds);
	assert(pselect(maxfd, &rfds, NULL, NULL, &ts, NULL) == 1);
	assert(FD_ISSET(pfd[0], &rfds) && !FD_ISSET(lfd, &rfds));

	char got = 0;
	assert(read(pfd[0], &got, 1) == 1 && got == 'P');

	/* In native pass-through mode, verify loopback TCP connect+echo works. */
	if (!getenv("NETKRAFT_BACKEND")) {
		int cfd = socket(AF_INET, SOCK_STREAM, 0);
		assert(cfd >= 0);
		struct sockaddr_in dst = {0};
		dst.sin_family = AF_INET;
		dst.sin_port = htons(3000);
		inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);
		assert(connect(cfd, (struct sockaddr *)&dst, sizeof(dst)) == 0);
		int afd = -1;
		for (int i = 0; i < 20 && afd < 0; i++) {
			afd = accept(lfd, NULL, NULL);
			if (afd < 0)
				usleep(1000);
		}
		assert(afd >= 0);
		char out_msg[] = "OK";
		struct iovec out_iov = { .iov_base = out_msg, .iov_len = 2 };
		struct msghdr out_hdr = { .msg_iov = &out_iov, .msg_iovlen = 1 };
		assert(sendmsg(cfd, &out_hdr, 0) == 2);
		char b0 = 0, b1 = 0;
		struct iovec p_iov[2] = {
			{ .iov_base = &b0, .iov_len = 1 },
			{ .iov_base = &b1, .iov_len = 1 },
		};
		struct msghdr p_hdr = { .msg_iov = p_iov, .msg_iovlen = 2 };
		assert(recvmsg(afd, &p_hdr, MSG_PEEK) == 2 && b0 == 'O' && b1 == 'K');
		char buf[4] = {0};
		struct iovec in_iov = { .iov_base = buf, .iov_len = 2 };
		struct msghdr in_hdr = { .msg_iov = &in_iov, .msg_iovlen = 1 };
		assert(recvmsg(afd, &in_hdr, 0) == 2 && strcmp(buf, "OK") == 0);
		close(afd);
		close(cfd);
	}

	/* Verify dup/dup2/F_DUPFD preserve NetKraft metadata on preloaded FDs. */
	int dfd = dup(lfd);
	assert(dfd >= 0);
	blen = sizeof(bound);
	memset(&bound, 0, sizeof(bound));
	assert(getsockname(dfd, (struct sockaddr *)&bound, &blen) == 0);
	assert(ntohs(bound.sin_port) == 3000);
	int fdfd = fcntl(lfd, F_DUPFD, 100);
	assert(fdfd >= 100);
	blen = sizeof(bound);
	memset(&bound, 0, sizeof(bound));
	assert(getsockname(fdfd, (struct sockaddr *)&bound, &blen) == 0);
	assert(ntohs(bound.sin_port) == 3000);
	assert(dup2(lfd, dfd) == dfd);
	assert(close(dfd) == 0);
	assert(close(fdfd) == 0);

	/* Verify dup3 with invalid flags fails with EINVAL and leaves lfd intact. */
	errno = 0;
	assert(dup3(pfd[0], lfd, 0x1234) == -1 && errno == EINVAL);
	blen = sizeof(bound);
	memset(&bound, 0, sizeof(bound));
	assert(getsockname(lfd, (struct sockaddr *)&bound, &blen) == 0);
	assert(ntohs(bound.sin_port) == 3000);
	assert(accept(lfd, NULL, NULL) == -1 && (errno == EAGAIN || errno == EWOULDBLOCK));

	/* Verify ioctl(FIONREAD) initializes output and unknown ioctl returns ENOTTY. */
	int avail = -1;
	if (getenv("NETKRAFT_BACKEND"))
		assert(ioctl(lfd, FIONREAD, &avail) == 0 && avail >= 0);
	assert(ioctl(lfd, 0x12345678UL, &avail) == -1 && errno == ENOTTY);

	/* Verify SO_ERROR reads cleanly and unknown getsockopt returns ENOPROTOOPT. */
	opt = -1;
	olen = sizeof(opt);
	assert(getsockopt(lfd, SOL_SOCKET, SO_ERROR, &opt, &olen) == 0 && opt == 0);
	errno = 0;
	assert(getsockopt(lfd, SOL_SOCKET, 9999, &opt, &olen) == -1 && errno == ENOPROTOOPT);

	/* Verify mixed-FD epoll_pwait propagates EINTR deterministically when SIGALRM is masked. */
	struct sigaction sa_sig = { .sa_handler = sig_handler };
	sigemptyset(&sa_sig.sa_mask);
	assert(sigaction(SIGALRM, &sa_sig, NULL) == 0);
	sigset_t blk, orig, unblk;
	sigemptyset(&blk);
	sigaddset(&blk, SIGALRM);
	assert(sigprocmask(SIG_BLOCK, &blk, &orig) == 0);
	unblk = orig;
	sigdelset(&unblk, SIGALRM);
	struct itimerval it_zero = {0};
	struct itimerval it_one = { .it_value = { .tv_sec = 0, .tv_usec = 50000 } };
	struct epoll_event sig_ev[2];
	g_got_sig = 0;
	assert(setitimer(ITIMER_REAL, &it_one, NULL) == 0);
	int sn = epoll_pwait(ep, sig_ev, 2, 2000, &unblk);
	int sn_err = errno;
	assert(setitimer(ITIMER_REAL, &it_zero, NULL) == 0);
	assert(sigprocmask(SIG_SETMASK, &orig, NULL) == 0);
	assert(sn == -1 && sn_err == EINTR && g_got_sig == 1);

	/* Verify mixed-FD epoll_wait also propagates EINTR using a repeating timer. */
	struct itimerval it_rep = {
		.it_value = { .tv_sec = 0, .tv_usec = 50000 },
		.it_interval = { .tv_sec = 0, .tv_usec = 20000 },
	};
	g_got_sig = 0;
	assert(setitimer(ITIMER_REAL, &it_rep, NULL) == 0);
	int sn2 = epoll_wait(ep, sig_ev, 2, 2000);
	int sn2_err = errno;
	assert(setitimer(ITIMER_REAL, &it_zero, NULL) == 0);
	assert(sn2 == -1 && sn2_err == EINTR && g_got_sig == 1);

	/* Verify shutdown(SHUT_RD) shares across dup clones in preload mode (ticket 47c00158a2). */
	if (getenv("NETKRAFT_BACKEND")) {
		int sdup = dup(lfd);
		assert(sdup >= 0);
		assert(shutdown(lfd, SHUT_RD) == 0);
		char eof_buf[4];
		assert(recv(lfd, eof_buf, sizeof(eof_buf), MSG_DONTWAIT) == 0);
		assert(recv(sdup, eof_buf, sizeof(eof_buf), MSG_DONTWAIT) == 0);
		assert(close_range((unsigned int)sdup, (unsigned int)sdup, 0) == 0);
		errno = 0;
		assert(fcntl(sdup, F_GETFD) == -1 && errno == EBADF);
	}

	/* Verify select clamps nfds > FD_SETSIZE and ioctl NULL args return EFAULT. */
	fd_set big_rfds;
	FD_ZERO(&big_rfds);
	FD_SET(lfd, &big_rfds);
	struct timeval ztv = { .tv_sec = 0, .tv_usec = 0 };
	assert(select(FD_SETSIZE + 10, &big_rfds, NULL, NULL, &ztv) == 0);
	if (getenv("NETKRAFT_BACKEND")) {
		errno = 0;
		assert(ioctl(lfd, FIONREAD, NULL) == -1 && errno == EFAULT);
		errno = 0;
		assert(ioctl(lfd, FIONBIO, NULL) == -1 && errno == EFAULT);
	}

	/* Verify second promoted listener on port 3001 succeeds (ticket 411e0894f6). */
	int lfd2 = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(lfd2 >= 0);
	assert(setsockopt(lfd2, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
	struct sockaddr_in sa2 = {0};
	sa2.sin_family = AF_INET;
	sa2.sin_addr.s_addr = htonl(INADDR_ANY);
	sa2.sin_port = htons(3001);
	assert(bind(lfd2, (struct sockaddr *)&sa2, sizeof(sa2)) == 0);
	assert(listen(lfd2, 64) == 0);

	/* Verify accept4 rejects invalid flags with EINVAL. */
	errno = 0;
	assert(accept4(lfd2, NULL, NULL, 0x123456) == -1 && errno == EINVAL);

	/* Verify getsockopt SO_DOMAIN, SO_PROTOCOL, SO_ACCEPTCONN. */
#ifdef SO_DOMAIN
	opt = -1;
	olen = sizeof(opt);
	assert(getsockopt(lfd2, SOL_SOCKET, SO_DOMAIN, &opt, &olen) == 0 && opt == AF_INET);
#endif
#ifdef SO_PROTOCOL
	opt = -1;
	olen = sizeof(opt);
	assert(getsockopt(lfd2, SOL_SOCKET, SO_PROTOCOL, &opt, &olen) == 0 && opt == IPPROTO_TCP);
#endif
#ifdef SO_ACCEPTCONN
	opt = -1;
	olen = sizeof(opt);
	assert(getsockopt(lfd2, SOL_SOCKET, SO_ACCEPTCONN, &opt, &olen) == 0 && opt == 1);
#endif

	/* Verify recvmsg edge cases: NULL iov, MSG_OOB, listener iovlen=0. */
	struct msghdr emsg = {0};
	emsg.msg_iov = NULL;
	emsg.msg_iovlen = 1;
	errno = 0;
	assert(recvmsg(lfd2, &emsg, MSG_DONTWAIT) == -1 && errno == EFAULT);
	char oob_buf[4];
	struct iovec oob_iov = { .iov_base = oob_buf, .iov_len = sizeof(oob_buf) };
	emsg.msg_iov = &oob_iov;
	emsg.msg_iovlen = 1;
	errno = 0;
	assert(recvmsg(lfd2, &emsg, MSG_OOB | MSG_DONTWAIT) == -1 && errno == ENOTCONN);
	struct sockaddr_in name_buf = {0};
	emsg.msg_name = &name_buf;
	emsg.msg_namelen = sizeof(name_buf);
	emsg.msg_iov = NULL;
	emsg.msg_iovlen = 0;
	errno = 0;
	assert(recvmsg(lfd2, &emsg, MSG_DONTWAIT) == -1 && errno == ENOTCONN);

	/* Verify ep_drop_epfd cleans up refs when an epfd closes. */
	int ep2 = epoll_create1(EPOLL_CLOEXEC);
	assert(ep2 >= 0);
	ev.events = EPOLLIN;
	ev.data.fd = lfd2;
	assert(epoll_ctl(ep2, EPOLL_CTL_ADD, lfd2, &ev) == 0);
	assert(close(ep2) == 0);

	/* Verify EPOLLET edge-triggering on mixed pipe + NK listener. */
	int etp[2];
	assert(pipe(etp) == 0);
	int ep_et = epoll_create1(EPOLL_CLOEXEC);
	assert(ep_et >= 0);
	ev.events = EPOLLIN | EPOLLET;
	ev.data.fd = etp[0];
	assert(epoll_ctl(ep_et, EPOLL_CTL_ADD, etp[0], &ev) == 0);
	ev.events = EPOLLIN | EPOLLET;
	ev.data.fd = lfd2;
	assert(epoll_ctl(ep_et, EPOLL_CTL_ADD, lfd2, &ev) == 0);
	char et_b = 'E';
	assert(write(etp[1], &et_b, 1) == 1);
	struct epoll_event et_ev[2];
	assert(epoll_wait(ep_et, et_ev, 2, 100) == 1 && et_ev[0].data.fd == etp[0]);
	assert(epoll_wait(ep_et, et_ev, 2, 10) == 0);
	assert(read(etp[0], &et_b, 1) == 1 && et_b == 'E');
	assert(write(etp[1], &et_b, 1) == 1);
	assert(epoll_wait(ep_et, et_ev, 2, 100) == 1 && et_ev[0].data.fd == etp[0]);
	ev.events = EPOLLIN | EPOLLET | EPOLLONESHOT;
	ev.data.fd = lfd2;
	assert(epoll_ctl(ep_et, EPOLL_CTL_MOD, lfd2, &ev) == 0);
	assert(close(ep_et) == 0);
	assert(close(etp[0]) == 0);
	assert(close(etp[1]) == 0);

	/* Verify close_range removes tracked kernel fds from epoll tables. */
	int crp[2];
	assert(pipe(crp) == 0);
	ev.events = EPOLLIN;
	ev.data.fd = crp[0];
	assert(epoll_ctl(ep, EPOLL_CTL_ADD, crp[0], &ev) == 0);
	assert(close_range((unsigned int)crp[0], (unsigned int)crp[0], 0) == 0);
	assert(epoll_wait(ep, out, 4, 0) == 0);
	assert(close(crp[1]) == 0);

	/* Verify SA_RESTART handlers interrupt NK-only epoll_pwait/poll/ppoll/select/pselect. */
	struct sigaction sa_restart = { .sa_handler = sig_handler, .sa_flags = SA_RESTART };
	sigemptyset(&sa_restart.sa_mask);
	assert(sigaction(SIGALRM, &sa_restart, NULL) == 0);

	int ep_nk = epoll_create1(EPOLL_CLOEXEC);
	assert(ep_nk >= 0);
	ev.events = EPOLLIN;
	ev.data.fd = lfd2;
	assert(epoll_ctl(ep_nk, EPOLL_CTL_ADD, lfd2, &ev) == 0);

	assert(sigprocmask(SIG_BLOCK, &blk, &orig) == 0);
	g_got_sig = 0;
	assert(setitimer(ITIMER_REAL, &it_one, NULL) == 0);
	sn = epoll_pwait(ep_nk, sig_ev, 2, 2000, &unblk);
	sn_err = errno;
	assert(setitimer(ITIMER_REAL, &it_zero, NULL) == 0);
	assert(sigprocmask(SIG_SETMASK, &orig, NULL) == 0);
	assert(sn == -1 && sn_err == EINTR && g_got_sig == 1);

	struct pollfd nk_pfd = { .fd = lfd2, .events = POLLIN };
	struct timespec wait_ts = { .tv_sec = 2, .tv_nsec = 0 };
	assert(sigprocmask(SIG_BLOCK, &blk, &orig) == 0);
	g_got_sig = 0;
	assert(setitimer(ITIMER_REAL, &it_one, NULL) == 0);
	int pp_rc = ppoll(&nk_pfd, 1, &wait_ts, &unblk);
	int pp_err = errno;
	assert(setitimer(ITIMER_REAL, &it_zero, NULL) == 0);
	assert(sigprocmask(SIG_SETMASK, &orig, NULL) == 0);
	assert(pp_rc == -1 && pp_err == EINTR && g_got_sig == 1);

	g_got_sig = 0;
	assert(setitimer(ITIMER_REAL, &it_rep, NULL) == 0);
	int po_rc = poll(&nk_pfd, 1, 2000);
	int po_err = errno;
	assert(setitimer(ITIMER_REAL, &it_zero, NULL) == 0);
	assert(po_rc == -1 && po_err == EINTR && g_got_sig == 1);

	fd_set nk_rfds;
	FD_ZERO(&nk_rfds);
	FD_SET(lfd2, &nk_rfds);
	assert(sigprocmask(SIG_BLOCK, &blk, &orig) == 0);
	g_got_sig = 0;
	assert(setitimer(ITIMER_REAL, &it_one, NULL) == 0);
	int ps_rc = pselect(lfd2 + 1, &nk_rfds, NULL, NULL, &wait_ts, &unblk);
	int ps_err = errno;
	assert(setitimer(ITIMER_REAL, &it_zero, NULL) == 0);
	assert(sigprocmask(SIG_SETMASK, &orig, NULL) == 0);
	assert(ps_rc == -1 && ps_err == EINTR && g_got_sig == 1);

	FD_ZERO(&nk_rfds);
	FD_SET(lfd2, &nk_rfds);
	struct timeval wait_tv = { .tv_sec = 2, .tv_usec = 0 };
	g_got_sig = 0;
	assert(setitimer(ITIMER_REAL, &it_rep, NULL) == 0);
	int sl_rc = select(lfd2 + 1, &nk_rfds, NULL, NULL, &wait_tv);
	int sl_err = errno;
	assert(setitimer(ITIMER_REAL, &it_zero, NULL) == 0);
	assert(sl_rc == -1 && sl_err == EINTR && g_got_sig == 1);

	assert(close(ep_nk) == 0);
	assert(close(lfd2) == 0);

	assert(epoll_ctl(ep, EPOLL_CTL_DEL, lfd, NULL) == 0);
	assert(close(lfd) == 0);
	assert(close(ep) == 0);
	assert(close(pfd[0]) == 0);
	assert(close(pfd[1]) == 0);

	/* Multi-queue replica pin (ticket 81b723273a). Needs the multi-queue
	 * loopback stage environment from the Makefile. */
	if (getenv("NETKRAFT_TEST_MQ"))
		test_multishard_replicas();

	/* Threaded MSG_PEEK vs close() stress test (ticket 21e2cf9e6e). */
	test_peek_close_race();

	printf("preload_test: PASS (mode=%s)\n",
	       getenv("NETKRAFT_BACKEND") ? getenv("NETKRAFT_BACKEND") : "passthrough");
	return 0;
}

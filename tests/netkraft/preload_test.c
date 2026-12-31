/* Unmodified standard Linux POSIX C test for libnetkraft_preload.so.
 *
 * Uses zero NetKraft headers. Verifies mixed-FD epoll (kernel pipe + TCP
 * listener on port 3000), socket options, getsockname, fcntl, poll, and
 * clean close in both native pass-through and LD_PRELOAD modes.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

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

int main(void)
{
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

	int opt = 0;
	socklen_t olen = sizeof(opt);
	assert(getsockopt(lfd, IPPROTO_TCP, TCP_NODELAY, &opt, &olen) == 0);
	assert(opt == 1);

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

	/* Verify shutdown(SHUT_RD) causes subsequent read to return EOF in preload mode. */
	if (getenv("NETKRAFT_BACKEND")) {
		assert(shutdown(lfd, SHUT_RD) == 0);
		char eof_buf[4];
		assert(recv(lfd, eof_buf, sizeof(eof_buf), MSG_DONTWAIT) == 0);
	}

	assert(epoll_ctl(ep, EPOLL_CTL_DEL, lfd, NULL) == 0);
	assert(close(lfd) == 0);
	assert(close(ep) == 0);
	assert(close(pfd[0]) == 0);
	assert(close(pfd[1]) == 0);

	/* Threaded MSG_PEEK vs close() stress test (ticket 21e2cf9e6e). */
	test_peek_close_race();

	printf("preload_test: PASS (mode=%s)\n",
	       getenv("NETKRAFT_BACKEND") ? getenv("NETKRAFT_BACKEND") : "passthrough");
	return 0;
}

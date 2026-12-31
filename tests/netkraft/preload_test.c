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

	/* Threaded MSG_PEEK vs close() stress test (ticket 21e2cf9e6e). */
	test_peek_close_race();

	printf("preload_test: PASS (mode=%s)\n",
	       getenv("NETKRAFT_BACKEND") ? getenv("NETKRAFT_BACKEND") : "passthrough");
	return 0;
}

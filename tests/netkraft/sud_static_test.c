/* Static ELF SUD test harness using raw x86-64 SYSCALL instructions
 * directly (no glibc socket, epoll, or clone wrappers) [Ticket ed3f9b85f5].
 *
 * Modes (selected via NETKRAFT_SUD_TEST_MODE):
 *   loopback (default): Go signal/clone guards, TCP, UDPv4+v6, QUIC cmsgs,
 *                       UDP_SEGMENT GSO, sendmmsg/recvmmsg, late epoll
 *                       migration, epoll_pwait/epoll_pwait2/ppoll.
 *   smoke:              minimal static-PIE check (guards + TCP + UDPv4).
 *   raw-veth:           TCP + UDPv4 + UDPv6 client/server + kernel isolation
 *                       against an external kernel peer on 10.88.0.1/fd00:88::1. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef IP_RECVTOS
#define IP_RECVTOS 13
#endif
#ifndef IPV6_RECVTCLASS
#define IPV6_RECVTCLASS 66
#endif
#ifndef IPV6_RECVPKTINFO
#define IPV6_RECVPKTINFO 49
#endif
#ifndef IPV6_PKTINFO
#define IPV6_PKTINFO 50
#endif

static inline long raw_sc6(long nr, long a1, long a2, long a3, long a4, long a5, long a6)
{
	long ret;
	register long r10 __asm__("r10") = a4;
	register long r8  __asm__("r8")  = a5;
	register long r9  __asm__("r9")  = a6;
	__asm__ volatile("syscall"
	                 : "=a"(ret)
	                 : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
	                 : "rcx", "r11", "memory");
	return ret;
}

static inline long raw_sc3(long nr, long a1, long a2, long a3)
{
	return raw_sc6(nr, a1, a2, a3, 0, 0, 0);
}

#define CHECK(cond, msg)                                                       \
	do {                                                                   \
		if (!(cond)) {                                                 \
			fprintf(stderr, "sud_static_test FAIL line %d: %s\n",  \
			        __LINE__, msg);                                \
			raw_sc3(SYS_exit_group, 1, 0, 0);                      \
		}                                                              \
	} while (0)

struct k_sigaction {
	uint64_t handler;
	uint64_t flags;
	uint64_t restorer;
	uint64_t mask;
};

static void dummy_handler(int sig)
{
	(void)sig;
}

static volatile int g_child_done = 0;
static volatile int g_child_ok = 0;
static volatile uint64_t g_child_fs = 0;

/* Minimal fake TLS block for testing raw clone(CLONE_SETTLS). */
static __attribute__((aligned(64))) uint8_t g_fake_tls[256];
static __attribute__((aligned(16))) uint8_t g_child_stack[65536];

static long raw_clone_thread(uint8_t *stack_top, uint64_t tls_base,
                             void (*fn)(void))
{
	/* Note: child returns directly in asm right after syscall, runs fn()
	 * using untouched stack_top, and exits via SYS_exit. */
	long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND
	           | CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS;
	long ret;
	register long r10 __asm__("r10") = 0;
	register long r8  __asm__("r8")  = (long)tls_base;
	register void (*r12)(void) __asm__("r12") = fn;
	__asm__ volatile(
		"syscall\n\t"
		"test %%rax, %%rax\n\t"
		"jnz 1f\n\t"
		"and $-16, %%rsp\n\t"
		"call *%%r12\n\t"
		"mov $60, %%eax\n\t" /* SYS_exit */
		"xor %%edi, %%edi\n\t"
		"syscall\n\t"
		"1:\n\t"
		: "=a"(ret)
		: "a"((long)SYS_clone), "D"(flags), "S"(stack_top), "d"(0L),
		  "r"(r10), "r"(r8), "r"(r12)
		: "rcx", "r11", "memory");
	return ret;
}

static void child_tls_worker(void)
{
	/* Read %fs:0 directly without touching glibc. */
	uint64_t fs = 0;
	__asm__ volatile("mov %%fs:0, %0" : "=r"(fs));
	g_child_fs = fs;
	/* Verify raw syscalls still work under custom %fs (e.g. getpid). */
	long pid = raw_sc3(SYS_getpid, 0, 0, 0);
	g_child_ok = (pid > 0) ? 1 : 0;
	__atomic_store_n(&g_child_done, 1, __ATOMIC_RELEASE);
	(void)raw_sc6(SYS_futex, (long)&g_child_done, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
}

static void test_go_guards(void)
{
	/* 1. rt_sigaction(SIGSYS) must be trapped and emulated (must not break SUD). */
	struct k_sigaction act, old;
	memset(&act, 0, sizeof(act));
	memset(&old, 0, sizeof(old));
	act.handler = (uint64_t)(uintptr_t)dummy_handler;
	act.flags = SA_ONSTACK | SA_SIGINFO;
	act.mask = ~0ULL;
	long rc = raw_sc6(SYS_rt_sigaction, SIGSYS, (long)&act, (long)&old, 8, 0, 0);
	CHECK(rc == 0, "rt_sigaction(SIGSYS) emulated");

	/* 2. rt_sigprocmask(SIG_SETMASK, ~0ULL) must clear SIGSYS bit. */
	uint64_t all_bits = ~0ULL;
	uint64_t prev_mask = 0;
	rc = raw_sc6(SYS_rt_sigprocmask, SIG_SETMASK, (long)&all_bits, (long)&prev_mask, 8, 0, 0);
	CHECK(rc == 0, "rt_sigprocmask(SIG_SETMASK) ok");

	/* Verify syscalls still trap cleanly after masking all signals. */
	long fd = raw_sc3(SYS_socket, AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
	CHECK(fd >= 0, "socket works after rt_sigprocmask(~0)");
	raw_sc3(SYS_close, fd, 0, 0);

	/* Restore previous mask. */
	raw_sc6(SYS_rt_sigprocmask, SIG_SETMASK, (long)&prev_mask, 0, 8, 0, 0);

	/* 3. sigaltstack probe (small Go-like stack). */
	static uint8_t alt[32768];
	stack_t ss, oss;
	memset(&ss, 0, sizeof(ss));
	ss.ss_sp = alt;
	ss.ss_size = sizeof(alt);
	CHECK(raw_sc3(SYS_sigaltstack, (long)&ss, (long)&oss, 0) == 0, "sigaltstack ok");

	/* 4. Raw clone(CLONE_SETTLS) overwriting %fs. */
	uint64_t tls_val = 0xCAFEBABE12345678ULL;
	memcpy(g_fake_tls, &tls_val, sizeof(tls_val));
	g_child_done = 0;
	g_child_ok = 0;
	g_child_fs = 0;
	long tid = raw_clone_thread(g_child_stack + sizeof(g_child_stack),
	                            (uint64_t)(uintptr_t)g_fake_tls, child_tls_worker);
	CHECK(tid > 0, "raw SYS_clone(CLONE_SETTLS) succeeded");
	while (__atomic_load_n(&g_child_done, __ATOMIC_ACQUIRE) == 0) {
		raw_sc6(SYS_futex, (long)&g_child_done, FUTEX_WAIT_PRIVATE, 0, 0, 0, 0);
	}
	CHECK(g_child_ok == 1, "cloned child executed raw syscalls");
	CHECK(g_child_fs == tls_val, "cloned child ran with custom %fs");

	/* Restore original sigaltstack. */
	raw_sc3(SYS_sigaltstack, (long)&oss, 0, 0);
}

static void test_tcp_loopback(void)
{
	long srv = raw_sc3(SYS_socket, AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
	CHECK(srv >= 0, "tcp srv socket");
	int one = 1;
	CHECK(raw_sc6(SYS_setsockopt, srv, SOL_SOCKET, SO_REUSEADDR, (long)&one, sizeof(one), 0) == 0,
	      "tcp SO_REUSEADDR");

	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons(3100);
	sin.sin_addr.s_addr = htonl(INADDR_ANY);
	CHECK(raw_sc3(SYS_bind, srv, (long)&sin, sizeof(sin)) == 0, "tcp bind 3100");
	CHECK(raw_sc3(SYS_listen, srv, 16, 0) == 0, "tcp listen");

	struct sockaddr_in name;
	socklen_t namelen = sizeof(name);
	CHECK(raw_sc3(SYS_getsockname, srv, (long)&name, (long)&namelen) == 0, "tcp getsockname");
	CHECK(ntohs(name.sin_port) == 3100, "tcp local port 3100");

	long ep = raw_sc3(SYS_epoll_create1, EPOLL_CLOEXEC, 0, 0);
	CHECK(ep >= 0, "epoll_create1");
	struct epoll_event ev;
	memset(&ev, 0, sizeof(ev));
	ev.events = EPOLLIN;
	ev.data.u64 = 0x1111;
	CHECK(raw_sc6(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, srv, (long)&ev, 0, 0) == 0, "epoll_ctl srv");

	long cli = raw_sc3(SYS_socket, AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
	CHECK(cli >= 0, "tcp cli socket");
	struct sockaddr_in dst;
	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_port = htons(3100);
	inet_pton(AF_INET, "10.88.0.2", &dst.sin_addr);
	long crc = raw_sc3(SYS_connect, cli, (long)&dst, sizeof(dst));
	CHECK(crc == 0 || crc == -EINPROGRESS, "tcp connect");

	struct epoll_event out[4];
	int accepted = -1;
	for (int i = 0; i < 50 && accepted < 0; i++) {
		long n = raw_sc6(SYS_epoll_pwait, ep, (long)out, 4, 20, 0, 0);
		if (n > 0) {
			accepted = (int)raw_sc6(SYS_accept4, srv, 0, 0, SOCK_NONBLOCK | SOCK_CLOEXEC, 0, 0);
		}
	}
	CHECK(accepted >= 0, "tcp accept4 via epoll_pwait");

	struct sockaddr_in peer;
	socklen_t peerlen = sizeof(peer);
	CHECK(raw_sc3(SYS_getpeername, accepted, (long)&peer, (long)&peerlen) == 0, "tcp getpeername");

	const char *msg = "hello-sud-tcp";
	long wn = raw_sc3(SYS_write, cli, (long)msg, strlen(msg));
	CHECK(wn == (long)strlen(msg), "tcp write");

	struct pollfd pfd;
	pfd.fd = accepted;
	pfd.events = POLLIN;
	pfd.revents = 0;
	struct timespec pts = {0, 200000000L};
	long prc = raw_sc6(SYS_ppoll, (long)&pfd, 1, (long)&pts, 0, 0, 0);
	CHECK(prc == 1 && (pfd.revents & POLLIN), "tcp ppoll readable");

	char buf[64];
	long rn = raw_sc3(SYS_read, accepted, (long)buf, sizeof(buf));
	CHECK(rn == (long)strlen(msg) && memcmp(buf, msg, (size_t)rn) == 0, "tcp read exact");

	/* Exercise epoll_pwait2 (zero timeout) when available. */
#ifdef SYS_epoll_pwait2
	struct timespec zts = {0, 0};
	long e2 = raw_sc6(SYS_epoll_pwait2, ep, (long)out, 4, (long)&zts, 0, 0);
	CHECK(e2 >= 0, "epoll_pwait2 ok");
#endif

	CHECK(raw_sc3(SYS_shutdown, cli, SHUT_WR, 0) == 0, "tcp shutdown");
	raw_sc3(SYS_close, accepted, 0, 0);
	raw_sc3(SYS_close, cli, 0, 0);
	raw_sc3(SYS_close, srv, 0, 0);
	raw_sc3(SYS_close, ep, 0, 0);
}

static void test_udp_v4_quic(void)
{
	long srv = raw_sc3(SYS_socket, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
	CHECK(srv >= 0, "udp4 srv socket");
	int one = 1;
	CHECK(raw_sc6(SYS_setsockopt, srv, SOL_SOCKET, SO_REUSEPORT, (long)&one, sizeof(one), 0) == 0,
	      "udp4 SO_REUSEPORT");
	CHECK(raw_sc6(SYS_setsockopt, srv, IPPROTO_IP, IP_PKTINFO, (long)&one, sizeof(one), 0) == 0,
	      "udp4 IP_PKTINFO");
	CHECK(raw_sc6(SYS_setsockopt, srv, IPPROTO_IP, IP_RECVTOS, (long)&one, sizeof(one), 0) == 0,
	      "udp4 IP_RECVTOS");

	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons(5400);
	sin.sin_addr.s_addr = htonl(INADDR_ANY);
	CHECK(raw_sc3(SYS_bind, srv, (long)&sin, sizeof(sin)) == 0, "udp4 bind 5400");

	/* Late epoll migration: register client fd BEFORE outbound sendmsg promotes it. */
	long ep = raw_sc3(SYS_epoll_create1, EPOLL_CLOEXEC, 0, 0);
	CHECK(ep >= 0, "udp4 epoll_create1");
	long cli = raw_sc3(SYS_socket, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
	CHECK(cli >= 0, "udp4 cli socket");
	struct epoll_event ev;
	memset(&ev, 0, sizeof(ev));
	ev.events = EPOLLIN;
	ev.data.u64 = 0x2222;
	CHECK(raw_sc6(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, cli, (long)&ev, 0, 0) == 0,
	      "udp4 late epoll_ctl add");

	struct sockaddr_in dst;
	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_port = htons(5400);
	inet_pton(AF_INET, "10.88.0.2", &dst.sin_addr);

	/* sendmsg with UDP_SEGMENT (GSO split into two 20-byte datagrams). */
	char gso_payload[40];
	memset(gso_payload, 'Q', sizeof(gso_payload));
	struct iovec iov = {gso_payload, sizeof(gso_payload)};
	uint8_t cbuf[64];
	memset(cbuf, 0, sizeof(cbuf));
	struct msghdr msg;
	memset(&msg, 0, sizeof(msg));
	msg.msg_name = &dst;
	msg.msg_namelen = sizeof(dst);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = CMSG_SPACE(sizeof(uint16_t));
	struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_UDP;
	cm->cmsg_type = UDP_SEGMENT;
	cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
	uint16_t seg_sz = 20;
	memcpy(CMSG_DATA(cm), &seg_sz, sizeof(seg_sz));
	long sn = raw_sc3(SYS_sendmsg, cli, (long)&msg, 0);
	CHECK(sn == 40, "udp4 sendmsg UDP_SEGMENT");

	/* recvmmsg receives both 20-byte segments. */
	char rbuf[2][64];
	struct iovec riov[2] = {{rbuf[0], 64}, {rbuf[1], 64}};
	struct sockaddr_in rfrom[2];
	uint8_t rcbuf[2][128];
	struct mmsghdr mm[2];
	memset(mm, 0, sizeof(mm));
	for (int i = 0; i < 2; i++) {
		mm[i].msg_hdr.msg_name = &rfrom[i];
		mm[i].msg_hdr.msg_namelen = sizeof(rfrom[i]);
		mm[i].msg_hdr.msg_iov = &riov[i];
		mm[i].msg_hdr.msg_iovlen = 1;
		mm[i].msg_hdr.msg_control = rcbuf[i];
		mm[i].msg_hdr.msg_controllen = sizeof(rcbuf[i]);
	}
	int got = 0;
	for (int tries = 0; tries < 20 && got < 2; tries++) {
		long n = raw_sc6(SYS_recvmmsg, srv, (long)(mm + got), (long)(2 - got), 0, 0, 0);
		if (n > 0)
			got += (int)n;
	}
	CHECK(got == 2 && mm[0].msg_len == 20 && mm[1].msg_len == 20, "udp4 recvmmsg got 2 segments");

	/* sendmmsg reply triggers late-migrated client epoll fd. */
	char rep[2][4] = {"ok1", "ok2"};
	struct iovec siov[2] = {{rep[0], 3}, {rep[1], 3}};
	struct mmsghdr smm[2];
	memset(smm, 0, sizeof(smm));
	for (int i = 0; i < 2; i++) {
		smm[i].msg_hdr.msg_name = &rfrom[0];
		smm[i].msg_hdr.msg_namelen = sizeof(rfrom[0]);
		smm[i].msg_hdr.msg_iov = &siov[i];
		smm[i].msg_hdr.msg_iovlen = 1;
	}
	CHECK(raw_sc6(SYS_sendmmsg, srv, (long)smm, 2, 0, 0, 0) == 2, "udp4 sendmmsg reply");

	struct epoll_event out[4];
	long evn = raw_sc6(SYS_epoll_pwait, ep, (long)out, 4, 200, 0, 0);
	CHECK(evn >= 1 && out[0].data.u64 == 0x2222, "udp4 late epoll wake after promotion");

	char rrep[16];
	long rlen = raw_sc6(SYS_recvfrom, cli, (long)rrep, sizeof(rrep), 0, 0, 0);
	CHECK(rlen == 3 && memcmp(rrep, "ok1", 3) == 0, "udp4 client recvfrom reply");

	raw_sc3(SYS_close, cli, 0, 0);
	raw_sc3(SYS_close, srv, 0, 0);
	raw_sc3(SYS_close, ep, 0, 0);
}

static void test_udp_v6(void)
{
	long srv = raw_sc3(SYS_socket, AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
	CHECK(srv >= 0, "udp6 srv socket");
	int one = 1;
	CHECK(raw_sc6(SYS_setsockopt, srv, IPPROTO_IPV6, IPV6_V6ONLY, (long)&one, sizeof(one), 0) == 0,
	      "udp6 IPV6_V6ONLY");
	CHECK(raw_sc6(SYS_setsockopt, srv, IPPROTO_IPV6, IPV6_RECVPKTINFO, (long)&one, sizeof(one), 0) == 0,
	      "udp6 IPV6_RECVPKTINFO");
	CHECK(raw_sc6(SYS_setsockopt, srv, IPPROTO_IPV6, IPV6_RECVTCLASS, (long)&one, sizeof(one), 0) == 0,
	      "udp6 IPV6_RECVTCLASS");

	struct sockaddr_in6 s6;
	memset(&s6, 0, sizeof(s6));
	s6.sin6_family = AF_INET6;
	s6.sin6_port = htons(5400);
	CHECK(raw_sc3(SYS_bind, srv, (long)&s6, sizeof(s6)) == 0, "udp6 bind 5400");

	long cli = raw_sc3(SYS_socket, AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
	CHECK(cli >= 0, "udp6 cli socket");
	struct sockaddr_in6 dst6;
	memset(&dst6, 0, sizeof(dst6));
	dst6.sin6_family = AF_INET6;
	dst6.sin6_port = htons(5400);
	inet_pton(AF_INET6, "fd00::5", &dst6.sin6_addr);
	CHECK(raw_sc3(SYS_connect, cli, (long)&dst6, sizeof(dst6)) == 0, "udp6 connect");

	const char *m6 = "hello-v6-sud";
	CHECK(raw_sc6(SYS_sendto, cli, (long)m6, strlen(m6), 0, 0, 0) == (long)strlen(m6),
	      "udp6 sendto");

	char buf[64];
	struct sockaddr_in6 from6;
	memset(&from6, 0, sizeof(from6));
	struct iovec iov = {buf, sizeof(buf)};
	uint8_t cbuf[128];
	struct msghdr msg;
	memset(&msg, 0, sizeof(msg));
	msg.msg_name = &from6;
	msg.msg_namelen = sizeof(from6);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	long n = -EAGAIN;
	for (int i = 0; i < 20 && n == -EAGAIN; i++)
		n = raw_sc3(SYS_recvmsg, srv, (long)&msg, 0);
	CHECK(n == (long)strlen(m6) && memcmp(buf, m6, (size_t)n) == 0, "udp6 recvmsg exact");

	raw_sc3(SYS_close, cli, 0, 0);
	raw_sc3(SYS_close, srv, 0, 0);
}

static void test_raw_veth(void)
{
	/* Kernel UDP isolation: non-target 127.0.0.1:15354 stays on kernel. */
	long ks = raw_sc3(SYS_socket, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
	CHECK(ks >= 0, "kernel iso socket");
	struct sockaddr_in kdst;
	memset(&kdst, 0, sizeof(kdst));
	kdst.sin_family = AF_INET;
	kdst.sin_port = htons(15354);
	inet_pton(AF_INET, "127.0.0.1", &kdst.sin_addr);
	CHECK(raw_sc6(SYS_sendto, ks, (long)"iso", 3, 0, (long)&kdst, sizeof(kdst)) == 3,
	      "kernel iso sendto");
	raw_sc3(SYS_close, ks, 0, 0);

	/* TCP server on 3100. */
	long tsrv = raw_sc3(SYS_socket, AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
	CHECK(tsrv >= 0, "raw tcp srv");
	int one = 1;
	CHECK(raw_sc6(SYS_setsockopt, tsrv, SOL_SOCKET, SO_REUSEADDR, (long)&one, sizeof(one), 0) == 0,
	      "raw tcp reuseaddr");
	struct sockaddr_in tsin;
	memset(&tsin, 0, sizeof(tsin));
	tsin.sin_family = AF_INET;
	tsin.sin_port = htons(3100);
	tsin.sin_addr.s_addr = htonl(INADDR_ANY);
	CHECK(raw_sc3(SYS_bind, tsrv, (long)&tsin, sizeof(tsin)) == 0, "raw tcp bind");
	CHECK(raw_sc3(SYS_listen, tsrv, 8, 0) == 0, "raw tcp listen");

	long cli = raw_sc6(SYS_accept4, tsrv, 0, 0, SOCK_CLOEXEC, 0, 0);
	CHECK(cli >= 0, "raw tcp accept4");
	char tbuf[64];
	long tn = raw_sc3(SYS_read, cli, (long)tbuf, sizeof(tbuf));
	CHECK(tn > 0, "raw tcp read");
	CHECK(raw_sc3(SYS_write, cli, (long)tbuf, (size_t)tn) == tn, "raw tcp echo write");
	raw_sc3(SYS_close, cli, 0, 0);
	raw_sc3(SYS_close, tsrv, 0, 0);

	/* UDPv4 echo server on 5400. */
	long u4 = raw_sc3(SYS_socket, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
	CHECK(u4 >= 0, "raw udp4 srv");
	struct sockaddr_in u4a;
	memset(&u4a, 0, sizeof(u4a));
	u4a.sin_family = AF_INET;
	u4a.sin_port = htons(5400);
	inet_pton(AF_INET, "10.88.0.2", &u4a.sin_addr);
	CHECK(raw_sc3(SYS_bind, u4, (long)&u4a, sizeof(u4a)) == 0, "raw udp4 bind");
	struct sockaddr_in from4;
	socklen_t fl4 = sizeof(from4);
	long un4 = raw_sc6(SYS_recvfrom, u4, (long)tbuf, sizeof(tbuf), 0, (long)&from4, (long)&fl4);
	CHECK(un4 > 0, "raw udp4 recvfrom");
	CHECK(raw_sc6(SYS_sendto, u4, (long)tbuf, (size_t)un4, 0, (long)&from4, fl4) == un4,
	      "raw udp4 echo");
	raw_sc3(SYS_close, u4, 0, 0);

	/* UDPv6 echo server on 5400. */
	long u6 = raw_sc3(SYS_socket, AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
	CHECK(u6 >= 0, "raw udp6 srv");
	CHECK(raw_sc6(SYS_setsockopt, u6, IPPROTO_IPV6, IPV6_V6ONLY, (long)&one, sizeof(one), 0) == 0,
	      "raw udp6 v6only");
	struct sockaddr_in6 u6a;
	memset(&u6a, 0, sizeof(u6a));
	u6a.sin6_family = AF_INET6;
	u6a.sin6_port = htons(5400);
	inet_pton(AF_INET6, "fd00:88::2", &u6a.sin6_addr);
	CHECK(raw_sc3(SYS_bind, u6, (long)&u6a, sizeof(u6a)) == 0, "raw udp6 bind");
	struct sockaddr_in6 from6;
	socklen_t fl6 = sizeof(from6);
	long un6 = raw_sc6(SYS_recvfrom, u6, (long)tbuf, sizeof(tbuf), 0, (long)&from6, (long)&fl6);
	CHECK(un6 > 0, "raw udp6 recvfrom");
	CHECK(raw_sc6(SYS_sendto, u6, (long)tbuf, (size_t)un6, 0, (long)&from6, fl6) == un6,
	      "raw udp6 echo");
	raw_sc3(SYS_close, u6, 0, 0);
}

int main(void)
{
	const char *mode = getenv("NETKRAFT_SUD_TEST_MODE");
	if (!mode || mode[0] == '\0')
		mode = "loopback";

	test_go_guards();
	if (strcmp(mode, "raw-veth") == 0) {
		test_raw_veth();
		printf("sud_static_test: PASS (mode=raw-veth)\n");
	} else if (strcmp(mode, "smoke") == 0) {
		test_tcp_loopback();
		test_udp_v4_quic();
		printf("sud_static_test: PASS (mode=smoke)\n");
	} else {
		test_tcp_loopback();
		test_udp_v4_quic();
		test_udp_v6();
		printf("sud_static_test: PASS (mode=loopback)\n");
	}
	fflush(stdout);
	raw_sc3(SYS_exit_group, 0, 0, 0);
	return 0;
}

/* SUD glibc pthread worker pool and arming entry point [Ticket ed3f9b85f5].
 *
 * Workers run with PR_SET_SYSCALL_USER_DISPATCH OFF, intact glibc %fs TCBs,
 * and 512 KiB stacks. They execute preload.c's POSIX wrappers on behalf of
 * trapped guest threads. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "netkraft/plat/host/sud_internal.h"

static int g_sud_armed = 0;

struct nk_pselect_sigarg {
	const uint64_t *ss;
	size_t ss_len;
};

static const sigset_t *k_mask_to_sigset(const uint64_t *kmask, size_t ksize, sigset_t *out)
{
	if (!kmask || ksize != 8)
		return NULL;
	uint64_t m = *kmask;
	sigemptyset(out);
	for (int s = 1; s <= 64; s++) {
		if (s == SIGSYS)
			continue;
		if (m & (1ULL << (s - 1)))
			sigaddset(out, s);
	}
	return out;
}

static int ts_to_timeout_ms(const struct timespec *ts)
{
	if (!ts)
		return -1;
	if (ts->tv_sec < 0 || ts->tv_nsec < 0)
		return 0;
	if (ts->tv_sec == 0 && ts->tv_nsec == 0)
		return 0;
	uint64_t ms = (uint64_t)ts->tv_sec * 1000ULL + ((uint64_t)ts->tv_nsec + 999999ULL) / 1000000ULL;
	if (ms > (uint64_t)INT_MAX)
		return INT_MAX;
	return (int)ms;
}

static long dispatch_one(long nr, const long a[6])
{
	long rc;
	errno = 0;

	switch (nr) {
	case NK_SUD_OP_SHUTDOWN:
		netkraft_preload_shutdown();
		return 0;

	case SYS_socket:
		rc = socket((int)a[0], (int)a[1], (int)a[2]);
		break;
	case SYS_bind:
		rc = bind((int)a[0], (const struct sockaddr *)a[1], (socklen_t)a[2]);
		break;
	case SYS_listen:
		rc = listen((int)a[0], (int)a[1]);
		break;
	case SYS_connect:
		rc = connect((int)a[0], (const struct sockaddr *)a[1], (socklen_t)a[2]);
		break;
	case SYS_accept:
		rc = accept((int)a[0], (struct sockaddr *)a[1], (socklen_t *)a[2]);
		break;
	case SYS_accept4:
		rc = accept4((int)a[0], (struct sockaddr *)a[1], (socklen_t *)a[2], (int)a[3]);
		break;
	case SYS_read:
		rc = read((int)a[0], (void *)a[1], (size_t)a[2]);
		break;
	case SYS_write:
		rc = write((int)a[0], (const void *)a[1], (size_t)a[2]);
		break;
	case SYS_readv:
		rc = readv((int)a[0], (const struct iovec *)a[1], (int)a[2]);
		break;
	case SYS_writev:
		rc = writev((int)a[0], (const struct iovec *)a[1], (int)a[2]);
		break;
	case SYS_sendto:
		rc = sendto((int)a[0], (const void *)a[1], (size_t)a[2], (int)a[3],
		            (const struct sockaddr *)a[4], (socklen_t)a[5]);
		break;
	case SYS_recvfrom:
		rc = recvfrom((int)a[0], (void *)a[1], (size_t)a[2], (int)a[3],
		              (struct sockaddr *)a[4], (socklen_t *)a[5]);
		break;
	case SYS_sendmsg:
		rc = sendmsg((int)a[0], (const struct msghdr *)a[1], (int)a[2]);
		break;
	case SYS_recvmsg:
		rc = recvmsg((int)a[0], (struct msghdr *)a[1], (int)a[2]);
		break;
	case SYS_sendmmsg:
		rc = sendmmsg((int)a[0], (struct mmsghdr *)a[1], (unsigned int)a[2], (int)a[3]);
		break;
	case SYS_recvmmsg:
		rc = recvmmsg((int)a[0], (struct mmsghdr *)a[1], (unsigned int)a[2],
		              (int)a[3], (struct timespec *)a[4]);
		break;
	case SYS_setsockopt:
		rc = setsockopt((int)a[0], (int)a[1], (int)a[2], (const void *)a[3], (socklen_t)a[4]);
		break;
	case SYS_getsockopt:
		rc = getsockopt((int)a[0], (int)a[1], (int)a[2], (void *)a[3], (socklen_t *)a[4]);
		break;
	case SYS_getsockname:
		rc = getsockname((int)a[0], (struct sockaddr *)a[1], (socklen_t *)a[2]);
		break;
	case SYS_getpeername:
		rc = getpeername((int)a[0], (struct sockaddr *)a[1], (socklen_t *)a[2]);
		break;
	case SYS_shutdown:
		rc = shutdown((int)a[0], (int)a[1]);
		break;
	case SYS_close:
		rc = close((int)a[0]);
		break;
	case SYS_close_range:
		rc = close_range((unsigned int)a[0], (unsigned int)a[1], (int)a[2]);
		break;
	case SYS_dup:
		rc = dup((int)a[0]);
		break;
	case SYS_dup2:
		rc = dup2((int)a[0], (int)a[1]);
		break;
	case SYS_dup3:
		rc = dup3((int)a[0], (int)a[1], (int)a[2]);
		break;
	case SYS_fcntl:
		rc = fcntl((int)a[0], (int)a[1], a[2]);
		break;
	case SYS_ioctl:
		rc = ioctl((int)a[0], (unsigned long)a[1], a[2]);
		break;
	case SYS_epoll_ctl:
		rc = epoll_ctl((int)a[0], (int)a[1], (int)a[2], (struct epoll_event *)a[3]);
		break;
	case SYS_epoll_wait:
		rc = epoll_wait((int)a[0], (struct epoll_event *)a[1], (int)a[2], (int)a[3]);
		break;
	case SYS_epoll_pwait: {
		sigset_t ss;
		const sigset_t *pss = k_mask_to_sigset((const uint64_t *)a[4], (size_t)a[5], &ss);
		rc = epoll_pwait((int)a[0], (struct epoll_event *)a[1], (int)a[2], (int)a[3], pss);
		break;
	}
#ifdef SYS_epoll_pwait2
	case SYS_epoll_pwait2: {
		sigset_t ss;
		const sigset_t *pss = k_mask_to_sigset((const uint64_t *)a[4], (size_t)a[5], &ss);
		int tmo_ms = ts_to_timeout_ms((const struct timespec *)a[3]);
		rc = epoll_pwait((int)a[0], (struct epoll_event *)a[1], (int)a[2], tmo_ms, pss);
		break;
	}
#endif
	case SYS_poll:
		rc = poll((struct pollfd *)a[0], (nfds_t)a[1], (int)a[2]);
		break;
	case SYS_ppoll: {
		sigset_t ss;
		const sigset_t *pss = k_mask_to_sigset((const uint64_t *)a[3], (size_t)a[4], &ss);
		rc = ppoll((struct pollfd *)a[0], (nfds_t)a[1], (const struct timespec *)a[2], pss);
		break;
	}
	case SYS_select:
		rc = select((int)a[0], (fd_set *)a[1], (fd_set *)a[2], (fd_set *)a[3],
		            (struct timeval *)a[4]);
		break;
#ifdef SYS_pselect6
	case SYS_pselect6: {
		sigset_t ss;
		const sigset_t *pss = NULL;
		const struct nk_pselect_sigarg *sa = (const struct nk_pselect_sigarg *)a[5];
		if (sa && sa->ss && sa->ss_len == 8)
			pss = k_mask_to_sigset(sa->ss, sa->ss_len, &ss);
		rc = pselect((int)a[0], (fd_set *)a[1], (fd_set *)a[2], (fd_set *)a[3],
		             (const struct timespec *)a[4], pss);
		break;
	}
#endif
	default:
		return nk_raw_syscall6(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
	}

	if (rc < 0)
		return (errno > 0) ? -((long)errno) : -EIO;
	return rc;
}

static void *sud_worker_main(void *arg)
{
	(void)arg;
	/* Ensure SUD stays off in worker threads even if inherited. */
	(void)prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);

	/* Block process-directed signals so Go threads receive them. */
	sigset_t mask;
	sigemptyset(&mask);
	sigaddset(&mask, SIGTERM);
	sigaddset(&mask, SIGINT);
	sigaddset(&mask, SIGQUIT);
	sigaddset(&mask, SIGHUP);
	sigaddset(&mask, SIGURG);
	sigaddset(&mask, SIGUSR1);
	sigaddset(&mask, SIGUSR2);
	sigaddset(&mask, SIGALRM);
	sigaddset(&mask, SIGPIPE);
	pthread_sigmask(SIG_BLOCK, &mask, NULL);

	for (;;) {
		int seq = __atomic_load_n(&g_sud_work_seq, __ATOMIC_ACQUIRE);
		int did_work = 0;

		for (int i = 0; i < NK_SUD_SLOTS; i++) {
			if (__atomic_load_n(&g_sud_slots[i].state, __ATOMIC_ACQUIRE) != NK_REQ_READY)
				continue;
			int expected = NK_REQ_READY;
			if (!__atomic_compare_exchange_n(&g_sud_slots[i].state, &expected,
			                                 NK_REQ_CLAIM, 0,
			                                 __ATOMIC_ACQ_REL,
			                                 __ATOMIC_RELAXED))
				continue;
			/* Use a private state value while executing so no other worker steals it. */
			long args[6];
			long nr = g_sud_slots[i].nr;
			for (int k = 0; k < 6; k++)
				args[k] = g_sud_slots[i].args[k];
			long res = dispatch_one(nr, args);
			g_sud_slots[i].result = res;
			__atomic_store_n(&g_sud_slots[i].state, NK_REQ_DONE, __ATOMIC_RELEASE);
			(void)nk_raw_syscall6(SYS_futex, (long)&g_sud_slots[i].state,
			                      FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
			did_work = 1;
		}

		if (__atomic_load_n(&g_sud_workers_stop, __ATOMIC_ACQUIRE))
			return NULL;

		if (!did_work) {
			(void)nk_raw_syscall6(SYS_futex, (long)&g_sud_work_seq,
			                      FUTEX_WAIT_PRIVATE, seq, 0, 0, 0);
		}
	}
}

int nk_sud_arm(void)
{
	if (__atomic_exchange_n(&g_sud_armed, 1, __ATOMIC_ACQ_REL) != 0)
		return 0;

	int enabled = netkraft_preload_ensure_init();
	if (!enabled)
		return 0;

	netkraft_preload_get_fast_tables(&g_sud_fast);

	/* Spawn detached worker pool with 512 KiB stacks. */
	pthread_attr_t attr;
	if (pthread_attr_init(&attr) != 0)
		return -1;
	(void)pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	(void)pthread_attr_setstacksize(&attr, 512U * 1024U);
	for (int i = 0; i < NK_SUD_WORKERS; i++) {
		pthread_t tid;
		if (pthread_create(&tid, &attr, sud_worker_main, NULL) != 0) {
			pthread_attr_destroy(&attr);
			return -1;
		}
	}
	pthread_attr_destroy(&attr);

	/* Install a 64 KiB alternate signal stack if none is active. */
	stack_t cur_ss;
	if (sigaltstack(NULL, &cur_ss) != 0 || (cur_ss.ss_flags & SS_DISABLE)) {
		void *ss_mem = malloc(64U * 1024U);
		if (!ss_mem)
			return -1;
		stack_t ss;
		memset(&ss, 0, sizeof(ss));
		ss.ss_sp = ss_mem;
		ss.ss_size = 64U * 1024U;
		ss.ss_flags = 0;
		if (sigaltstack(&ss, NULL) != 0)
			return -1;
	}

	/* Install SIGSYS dispatcher with SA_NODEFER so cloned threads never block it,
	 * and a restorer inside .text.nk_sud_allow so rt_sigreturn never traps. */
	struct nk_k_sigaction ksa;
	memset(&ksa, 0, sizeof(ksa));
	ksa.k_sa_handler = (uint64_t)(uintptr_t)nk_sud_sigsys_handler;
	ksa.k_sa_flags = (uint64_t)(SA_SIGINFO | SA_ONSTACK | SA_NODEFER) | 0x04000000ULL; /* SA_RESTORER */
	ksa.k_sa_restorer = (uint64_t)(uintptr_t)&nk_sud_sigreturn_restorer;
	ksa.k_sa_mask = 0;
	if (nk_raw_syscall6(SYS_rt_sigaction, SIGSYS, (long)&ksa, 0, 8, 0, 0) != 0)
		return -1;

	/* Arm SYSCALL_USER_DISPATCH with allow range covering only sud_asm.S helpers. */
	unsigned long allow_start = (unsigned long)&__nk_sud_allow_start;
	unsigned long allow_len = (unsigned long)&__nk_sud_allow_end - allow_start;
	if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON,
	          allow_start, allow_len, (unsigned long)&g_sud_block_const) != 0)
		return -1;

	return 0;
}

__attribute__((constructor))
static void sud_ctor(void)
{
	const char *active = getenv("NETKRAFT_SUD_ACTIVE");
	if (active && strcmp(active, "1") == 0) {
		if (nk_sud_arm() != 0)
			_exit(127);
	}
}

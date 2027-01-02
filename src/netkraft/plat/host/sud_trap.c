/* Zero-glibc SYSCALL_USER_DISPATCH SIGSYS trap handler [Ticket ed3f9b85f5].
 *
 * Compiled with -fno-stack-protector so it emits zero %fs accesses and zero
 * PLT calls. Safe on Go's custom %fs TCB and Go's 32 KiB gsignal stack. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <ucontext.h>

#include "netkraft/plat/host/sud_internal.h"

volatile char g_sud_block_const = SYSCALL_DISPATCH_FILTER_BLOCK;
struct nk_preload_fast_tables g_sud_fast;
struct nk_sud_slot g_sud_slots[NK_SUD_SLOTS];
volatile int g_sud_work_seq = 0;
volatile int g_sud_workers_stop = 0;

static struct nk_k_sigaction g_guest_sigsys_act;
static int g_shutdown_sent = 0;

static inline int fast_enabled(void)
{
	if (!g_sud_fast.enabled)
		return 0;
	return __atomic_load_n(g_sud_fast.enabled, __ATOMIC_ACQUIRE) != 0;
}

static inline int fast_max_tracked(void)
{
	if (!g_sud_fast.max_tracked_fd)
		return -1;
	return __atomic_load_n(g_sud_fast.max_tracked_fd, __ATOMIC_ACQUIRE);
}

static inline int fast_is_nk(long fd)
{
	if (fd < 0 || fd >= g_sud_fast.max_fds || !g_sud_fast.is_nk)
		return 0;
	return __atomic_load_n(&g_sud_fast.is_nk[fd], __ATOMIC_ACQUIRE) != 0;
}

static inline int fast_is_tracked(long fd)
{
	if (fd < 0 || fd >= g_sud_fast.max_fds)
		return 0;
	if (g_sud_fast.is_nk && __atomic_load_n(&g_sud_fast.is_nk[fd], __ATOMIC_ACQUIRE) != 0)
		return 1;
	if (g_sud_fast.is_cand && __atomic_load_n(&g_sud_fast.is_cand[fd], __ATOMIC_ACQUIRE) != 0)
		return 1;
	return 0;
}

static inline int fast_ep_has_nk(long epfd)
{
	if (epfd < 0 || epfd >= g_sud_fast.max_fds || !g_sud_fast.ep_has_nk)
		return 0;
	return __atomic_load_n(&g_sud_fast.ep_has_nk[epfd], __ATOMIC_ACQUIRE) != 0;
}

static inline void copy_bytes(void *dst, const void *src, unsigned long n)
{
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;
	for (unsigned long i = 0; i < n; i++)
		d[i] = s[i];
}

static inline void clear_sigsys_bit(uint64_t *mask)
{
	*mask &= ~(1ULL << (SIGSYS - 1));
}

static long sud_rpc_worker(long nr, long a1, long a2, long a3, long a4, long a5, long a6)
{
	struct nk_sud_slot *slot = (struct nk_sud_slot *)0;
	for (;;) {
		for (int i = 0; i < NK_SUD_SLOTS; i++) {
			int expected = NK_REQ_FREE;
			if (__atomic_compare_exchange_n(&g_sud_slots[i].state, &expected,
			                                NK_REQ_CLAIM, 0,
			                                __ATOMIC_ACQ_REL,
			                                __ATOMIC_RELAXED)) {
				slot = &g_sud_slots[i];
				break;
			}
		}
		if (slot)
			break;
		__asm__ volatile("pause" ::: "memory");
	}

	slot->nr = nr;
	slot->args[0] = a1;
	slot->args[1] = a2;
	slot->args[2] = a3;
	slot->args[3] = a4;
	slot->args[4] = a5;
	slot->args[5] = a6;
	__atomic_store_n(&slot->state, NK_REQ_READY, __ATOMIC_RELEASE);
	__atomic_add_fetch(&g_sud_work_seq, 1, __ATOMIC_RELEASE);
	(void)nk_raw_syscall6(SYS_futex, (long)&g_sud_work_seq, FUTEX_WAKE_PRIVATE,
	                      1, 0, 0, 0);

	for (;;) {
		int st = __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE);
		if (st == NK_REQ_DONE)
			break;
		(void)nk_raw_syscall6(SYS_futex, (long)&slot->state, FUTEX_WAIT_PRIVATE,
		                      st, 0, 0, 0);
	}

	long res = slot->result;
	__atomic_store_n(&slot->state, NK_REQ_FREE, __ATOMIC_RELEASE);
	return res;
}

static int needs_worker(long nr, long a1, long a2, long a3)
{
	if (!fast_enabled())
		return 0;

	switch (nr) {
	case SYS_socket:
		return (a1 == AF_INET || a1 == AF_INET6);

	case SYS_read:
	case SYS_write:
	case SYS_readv:
	case SYS_writev:
		return fast_is_nk(a1);

	case SYS_bind:
	case SYS_listen:
	case SYS_connect:
	case SYS_accept:
	case SYS_accept4:
	case SYS_sendto:
	case SYS_recvfrom:
	case SYS_sendmsg:
	case SYS_recvmsg:
	case SYS_sendmmsg:
	case SYS_recvmmsg:
	case SYS_setsockopt:
	case SYS_getsockopt:
	case SYS_getsockname:
	case SYS_getpeername:
	case SYS_shutdown:
	case SYS_close:
	case SYS_dup:
	case SYS_fcntl:
	case SYS_ioctl:
		return fast_is_tracked(a1);

	case SYS_dup2:
	case SYS_dup3:
		return fast_is_tracked(a1) || fast_is_tracked(a2);

	case SYS_close_range:
		return (long)(uint32_t)a1 <= fast_max_tracked();

	case SYS_epoll_ctl:
		/* Always track kernel fds and candidate migrations when enabled. */
		(void)a3;
		return 1;

	case SYS_epoll_wait:
	case SYS_epoll_pwait:
#ifdef SYS_epoll_pwait2
	case SYS_epoll_pwait2:
#endif
		return fast_ep_has_nk(a1);

	case SYS_poll:
	case SYS_ppoll: {
		const struct pollfd *fds = (const struct pollfd *)a1;
		unsigned long nfds = (unsigned long)a2;
		if (!fds || nfds == 0 || nfds > 4096UL)
			return 0;
		for (unsigned long i = 0; i < nfds; i++) {
			if (fast_is_nk(fds[i].fd))
				return 1;
		}
		return 0;
	}

	case SYS_select:
#ifdef SYS_pselect6
	case SYS_pselect6:
#endif
		return fast_max_tracked() >= 0;

	default:
		return 0;
	}
}

void nk_sud_sigsys_handler(int sig, siginfo_t *si, void *uctx)
{
	(void)sig;
	if (!si || si->si_code != SYS_USER_DISPATCH || !uctx)
		return;

	ucontext_t *uc = (ucontext_t *)uctx;
	greg_t *g = uc->uc_mcontext.gregs;
	long nr = (long)g[REG_RAX];
	long a1 = (long)g[REG_RDI];
	long a2 = (long)g[REG_RSI];
	long a3 = (long)g[REG_RDX];
	long a4 = (long)g[REG_R10];
	long a5 = (long)g[REG_R8];
	long a6 = (long)g[REG_R9];
	long res;

	/* Critical Go runtime signal and thread guards (inline raw syscalls). */
	if (nr == SYS_rt_sigaction) {
		if (a1 == SIGSYS) {
			if (a4 != 8) {
				g[REG_RAX] = (greg_t)(-EINVAL);
				return;
			}
			if (a3 != 0)
				copy_bytes((void *)a3, &g_guest_sigsys_act, sizeof(g_guest_sigsys_act));
			if (a2 != 0)
				copy_bytes(&g_guest_sigsys_act, (const void *)a2, sizeof(g_guest_sigsys_act));
			g[REG_RAX] = 0;
			return;
		}
		if (a2 != 0 && a4 == 8) {
			struct nk_k_sigaction tmp;
			copy_bytes(&tmp, (const void *)a2, sizeof(tmp));
			clear_sigsys_bit(&tmp.k_sa_mask);
			if (tmp.k_sa_handler > 1ULL) {
				tmp.k_sa_flags |= 0x04000000ULL; /* SA_RESTORER */
				tmp.k_sa_restorer = (uint64_t)(uintptr_t)&nk_sud_sigreturn_restorer;
			}
			g[REG_RAX] = (greg_t)nk_raw_syscall6(nr, a1, (long)&tmp, a3, a4, 0, 0);
			return;
		}
		g[REG_RAX] = (greg_t)nk_raw_syscall6(nr, a1, a2, a3, a4, a5, a6);
		return;
	}

	if (nr == SYS_rt_sigprocmask) {
		if (a2 != 0 && a4 == 8 && (a1 == SIG_BLOCK || a1 == SIG_SETMASK)) {
			uint64_t m;
			copy_bytes(&m, (const void *)a2, sizeof(m));
			clear_sigsys_bit(&m);
			g[REG_RAX] = (greg_t)nk_raw_syscall6(nr, a1, (long)&m, a3, a4, 0, 0);
			return;
		}
		g[REG_RAX] = (greg_t)nk_raw_syscall6(nr, a1, a2, a3, a4, a5, a6);
		return;
	}

	if (nr == SYS_rt_sigsuspend) {
		if (a1 != 0 && a2 == 8) {
			uint64_t m;
			copy_bytes(&m, (const void *)a1, sizeof(m));
			clear_sigsys_bit(&m);
			g[REG_RAX] = (greg_t)nk_raw_syscall6(nr, (long)&m, a2, 0, 0, 0, 0);
			return;
		}
		g[REG_RAX] = (greg_t)nk_raw_syscall6(nr, a1, a2, a3, a4, a5, a6);
		return;
	}

	if (nr == SYS_sigaltstack) {
		/* Emulate sigaltstack against uc->uc_stack because SUD runs with SA_ONSTACK.
		 * rt_sigreturn restores uc->uc_stack into the thread's kernel altstack state. */
		stack_t *oss = (stack_t *)a2;
		const stack_t *ss = (const stack_t *)a1;
		if (oss != (stack_t *)0) {
			stack_t cur;
			cur.ss_sp = uc->uc_stack.ss_sp;
			cur.ss_flags = uc->uc_stack.ss_flags;
			cur.ss_size = uc->uc_stack.ss_size;
			copy_bytes(oss, &cur, sizeof(cur));
		}
		if (ss != (const stack_t *)0) {
			stack_t next;
			copy_bytes(&next, ss, sizeof(next));
			int mode = next.ss_flags & ~(int)0x80000000U; /* strip SS_AUTODISARM */
			if (mode != 0 && mode != SS_DISABLE) {
				g[REG_RAX] = (greg_t)(-EINVAL);
				return;
			}
			if (mode == SS_DISABLE) {
				uc->uc_stack.ss_sp = (void *)0;
				uc->uc_stack.ss_flags = SS_DISABLE;
				uc->uc_stack.ss_size = 0;
			} else {
				if (next.ss_size < 2048UL) {
					g[REG_RAX] = (greg_t)(-ENOMEM);
					return;
				}
				uc->uc_stack.ss_sp = next.ss_sp;
				uc->uc_stack.ss_flags = next.ss_flags;
				uc->uc_stack.ss_size = next.ss_size;
			}
			uc->uc_flags |= 2UL; /* UC_SIGCONTEXT_SS */
		}
		g[REG_RAX] = 0;
		return;
	}

	if (nr == SYS_clone) {
		if (a2 != 0) {
			struct nk_sud_clone_ctx ctx;
			ctx.args[0] = (uint64_t)a1;
			ctx.args[1] = (uint64_t)a2;
			ctx.args[2] = (uint64_t)a3;
			ctx.args[3] = (uint64_t)a4;
			ctx.args[4] = (uint64_t)a5;
			ctx.args[5] = (uint64_t)a6;
			ctx.rip = (uint64_t)g[REG_RIP];
			ctx.rbx = (uint64_t)g[REG_RBX];
			ctx.rbp = (uint64_t)g[REG_RBP];
			ctx.rdi = (uint64_t)g[REG_RDI];
			ctx.rsi = (uint64_t)g[REG_RSI];
			ctx.rdx = (uint64_t)g[REG_RDX];
			ctx.r8  = (uint64_t)g[REG_R8];
			ctx.r9  = (uint64_t)g[REG_R9];
			ctx.r10 = (uint64_t)g[REG_R10];
			ctx.r12 = (uint64_t)g[REG_R12];
			ctx.r13 = (uint64_t)g[REG_R13];
			ctx.r14 = (uint64_t)g[REG_R14];
			ctx.r15 = (uint64_t)g[REG_R15];
			ctx.done = 0;
			ctx._pad = 0;
			ctx.allow_start = (uint64_t)(uintptr_t)&__nk_sud_allow_start;
			ctx.allow_len = (uint64_t)(uintptr_t)&__nk_sud_allow_end - ctx.allow_start;
			ctx.selector_addr = (uint64_t)(uintptr_t)&g_sud_block_const;
			g[REG_RAX] = (greg_t)nk_sud_clone_trampoline(&ctx);
			return;
		}
		g[REG_RAX] = (greg_t)nk_raw_syscall6(nr, a1, a2, a3, a4, a5, a6);
		return;
	}

#ifdef SYS_clone3
	if (nr == SYS_clone3) {
		g[REG_RAX] = (greg_t)(-ENOSYS);
		return;
	}
#endif

	if (nr == SYS_exit_group) {
		if (__atomic_exchange_n(&g_shutdown_sent, 1, __ATOMIC_ACQ_REL) == 0 && fast_enabled())
			(void)sud_rpc_worker(NK_SUD_OP_SHUTDOWN, 0, 0, 0, 0, 0, 0);
		(void)nk_raw_syscall6(SYS_exit_group, a1, 0, 0, 0, 0, 0);
		return;
	}

	if (!needs_worker(nr, a1, a2, a3)) {
		res = nk_raw_syscall6(nr, a1, a2, a3, a4, a5, a6);
		g[REG_RAX] = (greg_t)res;
		return;
	}

	res = sud_rpc_worker(nr, a1, a2, a3, a4, a5, a6);
	g[REG_RAX] = (greg_t)res;
}

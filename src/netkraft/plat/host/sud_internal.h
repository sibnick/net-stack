/* Internal shared definitions between sud_asm.S, sud_trap.c, and sud_worker.c
 * [Ticket ed3f9b85f5]. */
#ifndef NETKRAFT_PLAT_HOST_SUD_INTERNAL_H
#define NETKRAFT_PLAT_HOST_SUD_INTERNAL_H

#include <signal.h>
#include <stdint.h>

#include "netkraft/plat/host/preload_sud.h"

#define NK_SUD_SLOTS       32
#define NK_SUD_WORKERS     32
#define NK_SUD_OP_SHUTDOWN (-1000L)

#define NK_REQ_FREE  0
#define NK_REQ_CLAIM 1
#define NK_REQ_READY 2
#define NK_REQ_DONE  3

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#endif
#ifndef PR_SYS_DISPATCH_OFF
#define PR_SYS_DISPATCH_OFF 0
#endif
#ifndef PR_SYS_DISPATCH_ON
#define PR_SYS_DISPATCH_ON 1
#endif
#ifndef SYSCALL_DISPATCH_FILTER_ALLOW
#define SYSCALL_DISPATCH_FILTER_ALLOW 0
#endif
#ifndef SYSCALL_DISPATCH_FILTER_BLOCK
#define SYSCALL_DISPATCH_FILTER_BLOCK 1
#endif
#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2
#endif

/* Must match offsets in src/netkraft/plat/host/sud_asm.S. */
struct nk_sud_clone_ctx {
	uint64_t args[6]; /*   0..47 */
	uint64_t rip;     /*  48 */
	uint64_t rbx;     /*  56 */
	uint64_t rbp;     /*  64 */
	uint64_t rdi;     /*  72 */
	uint64_t rsi;     /*  80 */
	uint64_t rdx;     /*  88 */
	uint64_t r8;      /*  96 */
	uint64_t r9;      /* 104 */
	uint64_t r10;     /* 112 */
	uint64_t r12;     /* 120 */
	uint64_t r13;     /* 128 */
	uint64_t r14;     /* 136 */
	uint64_t r15;     /* 144 */
	volatile int done;/* 152 */
	int _pad;         /* 156 */
	uint64_t allow_start;   /* 160 */
	uint64_t allow_len;     /* 168 */
	uint64_t selector_addr; /* 176 */
};

_Static_assert(sizeof(struct nk_sud_clone_ctx) == 184, "nk_sud_clone_ctx size mismatch");
_Static_assert(__builtin_offsetof(struct nk_sud_clone_ctx, rip) == 48, "rip offset");
_Static_assert(__builtin_offsetof(struct nk_sud_clone_ctx, r15) == 144, "r15 offset");
_Static_assert(__builtin_offsetof(struct nk_sud_clone_ctx, done) == 152, "done offset");
_Static_assert(__builtin_offsetof(struct nk_sud_clone_ctx, allow_start) == 160, "allow_start offset");
_Static_assert(__builtin_offsetof(struct nk_sud_clone_ctx, allow_len) == 168, "allow_len offset");
_Static_assert(__builtin_offsetof(struct nk_sud_clone_ctx, selector_addr) == 176, "selector_addr offset");

/* Exact Linux x86-64 kernel sigaction layout (differs from glibc sigaction). */
struct nk_k_sigaction {
	uint64_t k_sa_handler;
	uint64_t k_sa_flags;
	uint64_t k_sa_restorer;
	uint64_t k_sa_mask;
};

_Static_assert(sizeof(struct nk_k_sigaction) == 32, "nk_k_sigaction size mismatch");

struct nk_sud_slot {
	volatile int state;
	int _pad;
	long nr;
	long args[6];
	long result;
} __attribute__((aligned(64)));

/* Assembly symbols in sud_asm.S. */
extern char __nk_sud_allow_start[];
extern char __nk_sud_allow_end[];
long nk_raw_syscall6(long nr, long a1, long a2, long a3, long a4, long a5, long a6);
long nk_sud_clone_trampoline(struct nk_sud_clone_ctx *ctx);
void nk_sud_sigreturn_restorer(void);
void nk_sud_jump_entry(void *entry, void *target_sp);

/* Shared state defined in sud_trap.c and used by sud_worker.c. */
extern volatile char g_sud_block_const;
extern struct nk_preload_fast_tables g_sud_fast;
extern struct nk_sud_slot g_sud_slots[NK_SUD_SLOTS];
extern volatile int g_sud_work_seq;
extern volatile int g_sud_workers_stop;

void nk_sud_sigsys_handler(int sig, siginfo_t *si, void *uctx);
int  nk_sud_arm(void);

#endif /* NETKRAFT_PLAT_HOST_SUD_INTERNAL_H */

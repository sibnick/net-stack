/* x86-64 SYSCALL_USER_DISPATCH allow-region trampolines [Ticket ed3f9b85f5].
 *
 * Only nk_raw_syscall6 and nk_sud_clone_trampoline live inside the
 * .text.nk_sud_allow section passed to PR_SET_SYSCALL_USER_DISPATCH.
 * Neither function touches glibc, TLS, %fs, or the stack protector. */

.section .text.nk_sud_allow,"ax",@progbits
.p2align 4
.globl __nk_sud_allow_start
.type __nk_sud_allow_start,@function
__nk_sud_allow_start:

/* long nk_raw_syscall6(long nr, long a1, long a2, long a3,
 *                      long a4, long a5, long a6)
 * SysV args: rdi=nr, rsi=a1, rdx=a2, rcx=a3, r8=a4, r9=a5, 8(%rsp)=a6
 * Linux ABI: rax=nr, rdi=a1, rsi=a2, rdx=a3, r10=a4, r8=a5, r9=a6 */
.globl nk_raw_syscall6
.type nk_raw_syscall6,@function
nk_raw_syscall6:
	movq %rdi, %rax
	movq %rsi, %rdi
	movq %rdx, %rsi
	movq %rcx, %rdx
	movq %r8,  %r10
	movq %r9,  %r8
	movq 8(%rsp), %r9
	syscall
	ret
.size nk_raw_syscall6, .-nk_raw_syscall6

/* Offsets must match struct nk_sud_clone_ctx in sud_internal.h:
 *   0..47:   uint64_t args[6] (a1..a6)
 *   48:      rip
 *   56:      rbx
 *   64:      rbp
 *   72:      rdi
 *   80:      rsi
 *   88:      rdx
 *   96:      r8
 *   104:     r9
 *   112:     r10
 *   120:     r12
 *   128:     r13
 *   136:     r14
 *   144:     r15
 *   152:     volatile int done
 *
 * long nk_sud_clone_trampoline(struct nk_sud_clone_ctx *ctx) */
.p2align 4
.globl nk_sud_clone_trampoline
.type nk_sud_clone_trampoline,@function
nk_sud_clone_trampoline:
	/* Save parent callee-saved registers. */
	pushq %rbx
	pushq %rbp
	pushq %r12
	pushq %r13
	pushq %r14
	pushq %r15

	movq %rdi, %r15

	/* Load Linux clone(2) args: rdi=flags, rsi=child_stack, rdx=ptid,
	 * r10=ctid, r8=tls, r9=arg6. */
	movl $56, %eax
	movq 0(%r15),  %rdi
	movq 8(%r15),  %rsi
	movq 16(%r15), %rdx
	movq 24(%r15), %r10
	movq 32(%r15), %r8
	movq 40(%r15), %r9
	syscall

	testq %rax, %rax
	jz .Lclone_child

	/* Parent path (or negative errno): wait until child finishes reading ctx. */
	jle .Lclone_parent_done
.Lclone_wait:
	movl 152(%r15), %ecx
	testl %ecx, %ecx
	jnz .Lclone_parent_done
	pause
	jmp .Lclone_wait

.Lclone_parent_done:
	popq %r15
	popq %r14
	popq %r13
	popq %r12
	popq %rbp
	popq %rbx
	ret

.Lclone_child:
	/* Linux clears PR_SET_SYSCALL_USER_DISPATCH on clone(). Re-arm SUD on
	 * the child thread before returning to guest code (no stack touch). */
	movl $157, %eax        /* SYS_prctl */
	movl $59, %edi         /* PR_SET_SYSCALL_USER_DISPATCH */
	movl $1, %esi          /* PR_SYS_DISPATCH_ON */
	movq 160(%r15), %rdx   /* allow_start */
	movq 168(%r15), %r10   /* allow_len */
	movq 176(%r15), %r8    /* selector_addr */
	syscall

	/* Child runs on untouched child_stack with kernel-applied CLONE_SETTLS %fs.
	 * Restore all saved guest registers, release ctx->done, return 0 in rax,
	 * and jump directly to guest rip (immediately after Go's syscall insn). */
	movq 56(%r15),  %rbx
	movq 64(%r15),  %rbp
	movq 72(%r15),  %rdi
	movq 80(%r15),  %rsi
	movq 88(%r15),  %rdx
	movq 96(%r15),  %r8
	movq 104(%r15), %r9
	movq 112(%r15), %r10
	movq 120(%r15), %r12
	movq 128(%r15), %r13
	movq 136(%r15), %r14
	movq 48(%r15),  %rcx
	leaq 152(%r15), %r11
	movq 144(%r15), %r15
	/* x86-64 plain aligned store has release semantics for parent's spin load. */
	movl $1, (%r11)
	xorl %eax, %eax
	jmp *%rcx
.size nk_sud_clone_trampoline, .-nk_sud_clone_trampoline

.globl nk_sud_sigreturn_restorer
.type nk_sud_sigreturn_restorer,@function
nk_sud_sigreturn_restorer:
	movl $15, %eax /* SYS_rt_sigreturn */
	syscall
	nop /* keep post-syscall RIP strictly inside [allow_start, allow_end) */
.size nk_sud_sigreturn_restorer, .-nk_sud_sigreturn_restorer

.globl __nk_sud_allow_end
.type __nk_sud_allow_end,@function
__nk_sud_allow_end:
	nop
.size __nk_sud_allow_end, .-__nk_sud_allow_end

/* Outside the allow region: jump to static ELF entry with SysV stack.
 * void nk_sud_jump_entry(void *entry, void *target_sp) */
.text
.p2align 4
.globl nk_sud_jump_entry
.type nk_sud_jump_entry,@function
nk_sud_jump_entry:
	movq %rsi, %rsp
	xorl %edx, %edx
	jmp *%rdi
.size nk_sud_jump_entry, .-nk_sud_jump_entry

.section .note.GNU-stack,"",@progbits

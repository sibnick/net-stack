/* netkraft-run: Bare Linux SYSCALL_USER_DISPATCH launcher for unmodified
 * static, static-PIE, and dynamic Go ELF binaries [Ticket ed3f9b85f5].
 *
 * Usage: netkraft-run [--] <target-elf> [args...] */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include "netkraft/plat/host/sud_internal.h"

#define NK_STACK_SIZE  (8UL * 1024UL * 1024UL)
#define NK_GUARD_SIZE  4096UL
#define NK_PAGE_SIZE   4096UL

static inline uint64_t page_down(uint64_t v)
{
	return v & ~(uint64_t)(NK_PAGE_SIZE - 1UL);
}

static inline uint64_t page_up(uint64_t v)
{
	return (v + (uint64_t)(NK_PAGE_SIZE - 1UL)) & ~(uint64_t)(NK_PAGE_SIZE - 1UL);
}

static void usage(const char *prog)
{
	fprintf(stderr, "Usage: %s [--] <target-elf> [args...]\n", prog ? prog : "netkraft-run");
}

static int resolve_target(const char *name, char *out, size_t out_sz)
{
	if (!name || name[0] == '\0')
		return -1;
	if (strchr(name, '/') != NULL) {
		if (realpath(name, out) == NULL) {
			if (strlen(name) >= out_sz)
				return -1;
			strcpy(out, name);
		}
		return (access(out, R_OK | X_OK) == 0) ? 0 : -1;
	}
	const char *path_env = getenv("PATH");
	if (!path_env)
		return -1;
	const char *p = path_env;
	while (*p) {
		const char *sep = strchr(p, ':');
		size_t dlen = sep ? (size_t)(sep - p) : strlen(p);
		if (dlen > 0) {
			int n = snprintf(out, out_sz, "%.*s/%s", (int)dlen, p, name);
			if (n > 0 && (size_t)n < out_sz && access(out, R_OK | X_OK) == 0)
				return 0;
		}
		if (!sep)
			break;
		p = sep + 1;
	}
	return -1;
}

static int find_sud_lib(char *out, size_t out_sz)
{
	const char *env = getenv("NETKRAFT_SUD_LIB");
	if (env && env[0] != '\0') {
		if (strlen(env) >= out_sz)
			return -1;
		strcpy(out, env);
		return (access(out, R_OK) == 0) ? 0 : -1;
	}
	char exe[PATH_MAX];
	ssize_t len = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
	if (len <= 0)
		return -1;
	exe[len] = '\0';
	char *slash = strrchr(exe, '/');
	if (!slash)
		return -1;
	*slash = '\0';
	int n = snprintf(out, out_sz, "%s/libnetkraft_sud.so", exe);
	if (n <= 0 || (size_t)n >= out_sz)
		return -1;
	return (access(out, R_OK) == 0) ? 0 : -1;
}

static int exec_dynamic_target(const char *target, char **target_argv)
{
	char sud_lib[PATH_MAX];
	if (find_sud_lib(sud_lib, sizeof(sud_lib)) != 0) {
		fprintf(stderr, "netkraft-run: cannot find libnetkraft_sud.so\n");
		return 127;
	}
	const char *cur_preload = getenv("LD_PRELOAD");
	if (cur_preload && cur_preload[0] != '\0') {
		size_t need = strlen(sud_lib) + 1 + strlen(cur_preload) + 1;
		char *joined = (char *)malloc(need);
		if (!joined) {
			perror("netkraft-run: malloc");
			return 127;
		}
		snprintf(joined, need, "%s:%s", sud_lib, cur_preload);
		if (setenv("LD_PRELOAD", joined, 1) != 0) {
			perror("netkraft-run: setenv LD_PRELOAD");
			free(joined);
			return 127;
		}
		free(joined);
	} else {
		if (setenv("LD_PRELOAD", sud_lib, 1) != 0) {
			perror("netkraft-run: setenv LD_PRELOAD");
			return 127;
		}
	}
	if (setenv("NETKRAFT_SUD_ACTIVE", "1", 1) != 0) {
		perror("netkraft-run: setenv NETKRAFT_SUD_ACTIVE");
		return 127;
	}
	execv(target, target_argv);
	perror("netkraft-run: execv");
	return 127;
}

static int pread_exact(int fd, void *buf, size_t len, uint64_t off)
{
	uint8_t *p = (uint8_t *)buf;
	size_t done = 0;
	while (done < len) {
		ssize_t r = pread(fd, p + done, len - done, (off_t)(off + done));
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (r == 0)
			return -1;
		done += (size_t)r;
	}
	return 0;
}

static int apply_relative_relocs(uint64_t load_bias, const Elf64_Phdr *phdrs, uint16_t phnum)
{
	const Elf64_Dyn *dyn = NULL;
	for (uint16_t i = 0; i < phnum; i++) {
		if (phdrs[i].p_type == PT_DYNAMIC) {
			dyn = (const Elf64_Dyn *)(uintptr_t)(load_bias + phdrs[i].p_vaddr);
			break;
		}
	}
	if (!dyn)
		return 0;

	uint64_t rela_addr = 0;
	uint64_t rela_sz = 0;
	uint64_t rela_ent = sizeof(Elf64_Rela);
	for (size_t i = 0; dyn[i].d_tag != DT_NULL; i++) {
		switch (dyn[i].d_tag) {
		case DT_RELA:    rela_addr = dyn[i].d_un.d_ptr; break;
		case DT_RELASZ:  rela_sz = dyn[i].d_un.d_val; break;
		case DT_RELAENT: rela_ent = dyn[i].d_un.d_val; break;
		default: break;
		}
	}
	if (!rela_addr || !rela_sz)
		return 0;
	if (rela_ent < sizeof(Elf64_Rela))
		return -1;

	/* DT_RELA on static-PIE binaries is relative to load_bias. */
	uint64_t base = rela_addr + load_bias;
	uint64_t count = rela_sz / rela_ent;
	for (uint64_t i = 0; i < count; i++) {
		const Elf64_Rela *r = (const Elf64_Rela *)(uintptr_t)(base + i * rela_ent);
		if (ELF64_R_TYPE(r->r_info) == R_X86_64_RELATIVE) {
			uint64_t *slot = (uint64_t *)(uintptr_t)(load_bias + r->r_offset);
			*slot = load_bias + (uint64_t)r->r_addend;
		}
	}
	return 0;
}

static int run_static_target(int elf_fd, const Elf64_Ehdr *eh, const Elf64_Phdr *phdrs,
                             const char *target_path, int target_argc, char **target_argv,
                             char **envp)
{
	uint64_t min_vaddr = UINT64_MAX;
	uint64_t max_vaddr = 0;
	int load_cnt = 0;

	for (uint16_t i = 0; i < eh->e_phnum; i++) {
		if (phdrs[i].p_type != PT_LOAD || phdrs[i].p_memsz == 0)
			continue;
		uint64_t s = page_down(phdrs[i].p_vaddr);
		uint64_t e = page_up(phdrs[i].p_vaddr + phdrs[i].p_memsz);
		if (s < min_vaddr)
			min_vaddr = s;
		if (e > max_vaddr)
			max_vaddr = e;
		load_cnt++;
	}
	if (load_cnt == 0 || max_vaddr <= min_vaddr) {
		fprintf(stderr, "netkraft-run: no valid PT_LOAD segments\n");
		return 127;
	}

	uint64_t span = max_vaddr - min_vaddr;
	uint64_t load_bias = 0;
	void *mapped;
	if (eh->e_type == ET_DYN) {
		mapped = mmap(NULL, (size_t)span, PROT_READ | PROT_WRITE,
		              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (mapped == MAP_FAILED) {
			perror("netkraft-run: mmap ET_DYN");
			return 127;
		}
		load_bias = (uint64_t)(uintptr_t)mapped - min_vaddr;
	} else {
		mapped = mmap((void *)(uintptr_t)min_vaddr, (size_t)span, PROT_READ | PROT_WRITE,
		              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
		if (mapped == MAP_FAILED) {
			perror("netkraft-run: mmap ET_EXEC");
			return 127;
		}
		load_bias = 0;
	}

	uint64_t at_phdr = 0;
	for (uint16_t i = 0; i < eh->e_phnum; i++) {
		const Elf64_Phdr *ph = &phdrs[i];
		if (ph->p_type == PT_PHDR) {
			at_phdr = load_bias + ph->p_vaddr;
		} else if (ph->p_type == PT_LOAD && ph->p_filesz > 0) {
			void *dst = (void *)(uintptr_t)(load_bias + ph->p_vaddr);
			if (pread_exact(elf_fd, dst, (size_t)ph->p_filesz, ph->p_offset) != 0) {
				perror("netkraft-run: pread PT_LOAD");
				return 127;
			}
			if (at_phdr == 0 && eh->e_phoff >= ph->p_offset
			    && eh->e_phoff + (uint64_t)eh->e_phnum * eh->e_phentsize
			       <= ph->p_offset + ph->p_filesz) {
				at_phdr = load_bias + ph->p_vaddr + (eh->e_phoff - ph->p_offset);
			}
		}
	}
	if (at_phdr == 0)
		at_phdr = load_bias + min_vaddr + eh->e_phoff;

	if (eh->e_type == ET_DYN) {
		if (apply_relative_relocs(load_bias, phdrs, eh->e_phnum) != 0) {
			fprintf(stderr, "netkraft-run: failed to apply R_X86_64_RELATIVE relocations\n");
			return 127;
		}
	}

	/* Set final segment permissions, ORing perms if two segments share a page. */
	size_t npages = (size_t)(span / NK_PAGE_SIZE);
	uint8_t *page_prot = (uint8_t *)calloc(npages, 1);
	if (!page_prot) {
		perror("netkraft-run: calloc page_prot");
		return 127;
	}
	for (uint16_t i = 0; i < eh->e_phnum; i++) {
		const Elf64_Phdr *ph = &phdrs[i];
		if (ph->p_type != PT_LOAD || ph->p_memsz == 0)
			continue;
		uint8_t pr = 0;
		if (ph->p_flags & PF_R) pr |= PROT_READ;
		if (ph->p_flags & PF_W) pr |= PROT_WRITE;
		if (ph->p_flags & PF_X) pr |= PROT_EXEC;
		uint64_t ps = page_down(ph->p_vaddr);
		uint64_t pe = page_up(ph->p_vaddr + ph->p_memsz);
		for (uint64_t va = ps; va < pe; va += NK_PAGE_SIZE) {
			size_t idx = (size_t)((va - min_vaddr) / NK_PAGE_SIZE);
			if (idx < npages)
				page_prot[idx] |= pr;
		}
	}
	size_t run_start = 0;
	while (run_start < npages) {
		uint8_t pr = page_prot[run_start];
		size_t run_end = run_start + 1;
		while (run_end < npages && page_prot[run_end] == pr)
			run_end++;
		if (pr != (PROT_READ | PROT_WRITE)) {
			void *addr = (void *)(uintptr_t)(load_bias + min_vaddr + run_start * NK_PAGE_SIZE);
			if (mprotect(addr, (run_end - run_start) * NK_PAGE_SIZE, (int)pr) != 0) {
				perror("netkraft-run: mprotect PT_LOAD");
				free(page_prot);
				return 127;
			}
		}
		run_start = run_end;
	}
	free(page_prot);

	/* Allocate 8 MiB stack with bottom guard page. */
	size_t total_stack = NK_GUARD_SIZE + NK_STACK_SIZE;
	uint8_t *stack_mem = (uint8_t *)mmap(NULL, total_stack, PROT_READ | PROT_WRITE,
	                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (stack_mem == MAP_FAILED) {
		perror("netkraft-run: mmap stack");
		return 127;
	}
	(void)mprotect(stack_mem, NK_GUARD_SIZE, PROT_NONE);
	uint8_t *sp = stack_mem + total_stack;

	/* Reserve 16 random bytes for AT_RANDOM at top of stack. */
	sp -= 16;
	uint8_t *at_random_ptr = sp;
	if (getrandom(at_random_ptr, 16, 0) != 16) {
		for (int i = 0; i < 16; i++)
			at_random_ptr[i] = (uint8_t)(i * 17 + 0x5A);
	}

	/* Count envp entries. */
	int envc = 0;
	while (envp && envp[envc])
		envc++;

	/* Build auxv pairs. */
	uint64_t auxv[20][2];
	size_t auxn = 0;
	auxv[auxn][0] = AT_PHDR;        auxv[auxn++][1] = at_phdr;
	auxv[auxn][0] = AT_PHENT;       auxv[auxn++][1] = eh->e_phentsize;
	auxv[auxn][0] = AT_PHNUM;       auxv[auxn++][1] = eh->e_phnum;
	auxv[auxn][0] = AT_PAGESZ;      auxv[auxn++][1] = NK_PAGE_SIZE;
	auxv[auxn][0] = AT_BASE;        auxv[auxn++][1] = 0;
	auxv[auxn][0] = AT_FLAGS;       auxv[auxn++][1] = 0;
	auxv[auxn][0] = AT_ENTRY;       auxv[auxn++][1] = load_bias + eh->e_entry;
	auxv[auxn][0] = AT_UID;         auxv[auxn++][1] = (uint64_t)getuid();
	auxv[auxn][0] = AT_EUID;        auxv[auxn++][1] = (uint64_t)geteuid();
	auxv[auxn][0] = AT_GID;         auxv[auxn++][1] = (uint64_t)getgid();
	auxv[auxn][0] = AT_EGID;        auxv[auxn++][1] = (uint64_t)getegid();
	auxv[auxn][0] = AT_SECURE;      auxv[auxn++][1] = 0;
	auxv[auxn][0] = AT_CLKTCK;      auxv[auxn++][1] = getauxval(AT_CLKTCK);
	auxv[auxn][0] = AT_HWCAP;       auxv[auxn++][1] = getauxval(AT_HWCAP);
	auxv[auxn][0] = AT_HWCAP2;      auxv[auxn++][1] = getauxval(AT_HWCAP2);
	auxv[auxn][0] = AT_RANDOM;      auxv[auxn++][1] = (uint64_t)(uintptr_t)at_random_ptr;
	auxv[auxn][0] = AT_EXECFN;      auxv[auxn++][1] = (uint64_t)(uintptr_t)target_path;
	unsigned long vdso = getauxval(AT_SYSINFO_EHDR);
	if (vdso != 0) {
		auxv[auxn][0] = AT_SYSINFO_EHDR;
		auxv[auxn++][1] = vdso;
	}
	auxv[auxn][0] = AT_NULL;        auxv[auxn++][1] = 0;

	/* Total uint64_t words on the initial SysV stack frame. */
	size_t words = 1 + (size_t)target_argc + 1 + (size_t)envc + 1 + auxn * 2;
	sp = (uint8_t *)((uintptr_t)sp & ~(uintptr_t)15UL);
	if (words & 1)
		sp -= 8; /* keep %rsp 16-byte aligned at argc */
	sp -= words * sizeof(uint64_t);
	uint64_t *slot = (uint64_t *)sp;
	size_t pos = 0;
	slot[pos++] = (uint64_t)target_argc;
	for (int i = 0; i < target_argc; i++)
		slot[pos++] = (uint64_t)(uintptr_t)target_argv[i];
	slot[pos++] = 0;
	for (int i = 0; i < envc; i++)
		slot[pos++] = (uint64_t)(uintptr_t)envp[i];
	slot[pos++] = 0;
	for (size_t i = 0; i < auxn; i++) {
		slot[pos++] = auxv[i][0];
		slot[pos++] = auxv[i][1];
	}

	close(elf_fd);

	if (nk_sud_arm() != 0) {
		fprintf(stderr, "netkraft-run: failed to arm SYSCALL_USER_DISPATCH\n");
		return 127;
	}

	nk_sud_jump_entry((void *)(uintptr_t)(load_bias + eh->e_entry), sp);
	return 127;
}

int main(int argc, char **argv, char **envp)
{
	int argi = 1;
	while (argi < argc) {
		if (strcmp(argv[argi], "--") == 0) {
			argi++;
			break;
		}
		if (strcmp(argv[argi], "-h") == 0 || strcmp(argv[argi], "--help") == 0) {
			usage(argv[0]);
			return 0;
		}
		if (argv[argi][0] == '-') {
			fprintf(stderr, "netkraft-run: unknown option: %s\n", argv[argi]);
			usage(argv[0]);
			return 2;
		}
		break;
	}
	if (argi >= argc) {
		usage(argv[0]);
		return 2;
	}

	char target_path[PATH_MAX];
	if (resolve_target(argv[argi], target_path, sizeof(target_path)) != 0) {
		fprintf(stderr, "netkraft-run: cannot execute target: %s\n", argv[argi]);
		return 127;
	}

	int fd = open(target_path, O_RDONLY);
	if (fd < 0) {
		perror("netkraft-run: open target");
		return 127;
	}

	Elf64_Ehdr eh;
	if (pread_exact(fd, &eh, sizeof(eh), 0) != 0) {
		fprintf(stderr, "netkraft-run: failed to read ELF header\n");
		close(fd);
		return 127;
	}
	if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0
	    || eh.e_ident[EI_CLASS] != ELFCLASS64
	    || eh.e_ident[EI_DATA] != ELFDATA2LSB
	    || eh.e_machine != EM_X86_64
	    || (eh.e_type != ET_EXEC && eh.e_type != ET_DYN)
	    || eh.e_phentsize != sizeof(Elf64_Phdr)
	    || eh.e_phnum == 0) {
		fprintf(stderr, "netkraft-run: unsupported ELF format: %s\n", target_path);
		close(fd);
		return 127;
	}

	size_t ph_bytes = (size_t)eh.e_phnum * sizeof(Elf64_Phdr);
	Elf64_Phdr *phdrs = (Elf64_Phdr *)malloc(ph_bytes);
	if (!phdrs) {
		perror("netkraft-run: malloc phdrs");
		close(fd);
		return 127;
	}
	if (pread_exact(fd, phdrs, ph_bytes, eh.e_phoff) != 0) {
		fprintf(stderr, "netkraft-run: failed to read program headers\n");
		free(phdrs);
		close(fd);
		return 127;
	}

	int has_interp = 0;
	for (uint16_t i = 0; i < eh.e_phnum; i++) {
		if (phdrs[i].p_type == PT_INTERP) {
			has_interp = 1;
			break;
		}
	}

	if (has_interp) {
		free(phdrs);
		close(fd);
		return exec_dynamic_target(target_path, &argv[argi]);
	}

	return run_static_target(fd, &eh, phdrs, target_path, argc - argi, &argv[argi], envp);
}

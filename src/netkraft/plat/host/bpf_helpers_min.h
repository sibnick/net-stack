/* Minimal kernel-UAPI BPF helper macros for NetKraft XDP programs.
 *
 * Avoids requiring libbpf-dev headers at build time. Compiles with
 * clang -O2 -g -target bpf against standard Linux UAPI headers only.
 */
#ifndef NETKRAFT_BPF_HELPERS_MIN_H
#define NETKRAFT_BPF_HELPERS_MIN_H

#include <linux/bpf.h>
#include <linux/types.h>

#ifndef SEC
#define SEC(name) __attribute__((section(name), used))
#endif

#ifndef __uint
#define __uint(name, val) int (*name)[val]
#endif

#ifndef __type
#define __type(name, val) typeof(val) *name
#endif

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

static void *(*const bpf_map_lookup_elem)(void *map, const void *key) =
	(void *) BPF_FUNC_map_lookup_elem;

static long (*const bpf_redirect_map)(void *map, __u64 key, __u64 flags) =
	(void *) BPF_FUNC_redirect_map;

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
static __always_inline __u16 nk_htons(__u16 v) { return __builtin_bswap16(v); }
static __always_inline __u16 nk_ntohs(__u16 v) { return __builtin_bswap16(v); }
#else
static __always_inline __u16 nk_htons(__u16 v) { return v; }
static __always_inline __u16 nk_ntohs(__u16 v) { return v; }
#endif

#endif /* NETKRAFT_BPF_HELPERS_MIN_H */

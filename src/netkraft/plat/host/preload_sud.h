/* Shared lock-free fast-table and lifecycle contract between
 * libnetkraft_preload.so and libnetkraft_sud.so [Ticket ed3f9b85f5]. */
#ifndef NETKRAFT_PLAT_HOST_PRELOAD_SUD_H
#define NETKRAFT_PLAT_HOST_PRELOAD_SUD_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct nk_preload_fast_tables {
	const int     *enabled;
	const uint8_t *is_nk;
	const uint8_t *is_cand;
	const uint8_t *ep_has_nk;
	const int     *max_tracked_fd;
	int            max_fds;
};

int  netkraft_preload_ensure_init(void);
void netkraft_preload_shutdown(void);
void netkraft_preload_get_fast_tables(struct nk_preload_fast_tables *out);

#ifdef __cplusplus
}
#endif

#endif /* NETKRAFT_PLAT_HOST_PRELOAD_SUD_H */

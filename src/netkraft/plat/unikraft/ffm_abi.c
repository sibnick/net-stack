/* Unikraft FFM ABI table registry, publication, and activation bridge.
 *
 * Compiled into libnetkraft when CONFIG_LIBNETKRAFT_FFM=y.
 * Guest applications call netkraft_ffm_register(&ops) and
 * netkraft_ffm_publish_env() during startup, and check netkraft_ffm_is_active()
 * in their POSIX pump loop so the pump parks once FFM takes ownership.
 */
#include <uk/config.h>
#include <uk/print.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "netkraft/ffm/ffm_abi.h"

extern void netkraft_posix_lock(void);
extern void netkraft_posix_unlock(void);

static volatile int g_nk_ffm_active = 0;
static volatile int g_nk_ffm_registered = 0;
static struct netkraft_ffm_abi g_nk_ffm_abi;

static int netkraft_ffm_activate_impl(void)
{
	__atomic_store_n(&g_nk_ffm_active, 1, __ATOMIC_RELEASE);
	/* Synchronize with any in-flight POSIX pump poll before returning. */
	netkraft_posix_lock();
	netkraft_posix_unlock();
	return 0;
}

int netkraft_ffm_is_active(void)
{
	return __atomic_load_n(&g_nk_ffm_active, __ATOMIC_ACQUIRE);
}

int netkraft_ffm_register(const struct netkraft_ffm_abi *ops)
{
	if (!ops)
		return -1;
	memcpy(&g_nk_ffm_abi, ops, sizeof(g_nk_ffm_abi));
	if (g_nk_ffm_abi.magic == 0)
		g_nk_ffm_abi.magic = NK_FFM_MAGIC;
	if (g_nk_ffm_abi.version == 0)
		g_nk_ffm_abi.version = NK_FFM_VERSION;
	if (g_nk_ffm_abi.struct_size == 0)
		g_nk_ffm_abi.struct_size = (uint32_t)sizeof(struct netkraft_ffm_abi);
	if (!g_nk_ffm_abi.activate)
		g_nk_ffm_abi.activate = netkraft_ffm_activate_impl;
	__atomic_store_n(&g_nk_ffm_registered, 1, __ATOMIC_RELEASE);
	return 0;
}

const struct netkraft_ffm_abi *netkraft_ffm_get_abi(void)
{
	if (!__atomic_load_n(&g_nk_ffm_registered, __ATOMIC_ACQUIRE))
		return NULL;
	return &g_nk_ffm_abi;
}

int netkraft_ffm_publish_env(void)
{
	char addr_buf[32];
	int n;

	if (!__atomic_load_n(&g_nk_ffm_registered, __ATOMIC_ACQUIRE))
		return -1;
	n = snprintf(addr_buf, sizeof(addr_buf), "0x%llx",
		     (unsigned long long)(uintptr_t)&g_nk_ffm_abi);
	if (n <= 0 || (size_t)n >= sizeof(addr_buf))
		return -1;
	if (setenv(NK_FFM_ENV_VAR, addr_buf, 1) != 0)
		return -1;
	uk_pr_info("netkraft-ffm: published v%u ABI table (%u bytes) at %s\n",
		   g_nk_ffm_abi.version, g_nk_ffm_abi.struct_size, addr_buf);
	return 0;
}

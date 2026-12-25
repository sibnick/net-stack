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

#define NK_FFM_V1_SIZE (16u + 16u * sizeof(void *))
#define NK_FFM_V2_SIZE (16u + 20u * sizeof(void *))
#define NK_FFM_V3_SIZE (16u + 22u * sizeof(void *))
#define NK_FFM_V4_SIZE (16u + 24u * sizeof(void *))

int netkraft_ffm_register(const struct netkraft_ffm_abi *ops)
{
	size_t copy_size;
	uint32_t eff_version;

	if (!ops)
		return -1;
	if (__atomic_load_n(&g_nk_ffm_registered, __ATOMIC_ACQUIRE))
		return -1;

	if (ops->struct_size == 0) {
		if (ops->version == NK_FFM_VERSION_1) {
			copy_size = NK_FFM_V1_SIZE;
			eff_version = NK_FFM_VERSION_1;
		} else if (ops->version == NK_FFM_VERSION_2) {
			copy_size = NK_FFM_V2_SIZE;
			eff_version = NK_FFM_VERSION_2;
		} else if (ops->version == NK_FFM_VERSION_3) {
			copy_size = NK_FFM_V3_SIZE;
			eff_version = NK_FFM_VERSION_3;
		} else if (ops->version == 0 || ops->version == NK_FFM_VERSION_4) {
			copy_size = NK_FFM_V4_SIZE;
			eff_version = NK_FFM_VERSION_4;
		} else {
			return -1;
		}
	} else {
		if (ops->struct_size > sizeof(g_nk_ffm_abi))
			return -1;
		if (ops->struct_size == NK_FFM_V1_SIZE) {
			eff_version = NK_FFM_VERSION_1;
		} else if (ops->struct_size == NK_FFM_V2_SIZE) {
			eff_version = NK_FFM_VERSION_2;
		} else if (ops->struct_size == NK_FFM_V3_SIZE) {
			eff_version = NK_FFM_VERSION_3;
		} else if (ops->struct_size == NK_FFM_V4_SIZE) {
			eff_version = NK_FFM_VERSION_4;
		} else {
			return -1;
		}
		if (ops->version != 0 && ops->version != eff_version)
			return -1;
		copy_size = ops->struct_size;
	}

	memset(&g_nk_ffm_abi, 0, sizeof(g_nk_ffm_abi));
	memcpy(&g_nk_ffm_abi, ops, copy_size);
	if (g_nk_ffm_abi.magic == 0)
		g_nk_ffm_abi.magic = NK_FFM_MAGIC;
	if (g_nk_ffm_abi.version == 0)
		g_nk_ffm_abi.version = eff_version;
	if (g_nk_ffm_abi.struct_size == 0)
		g_nk_ffm_abi.struct_size = (uint32_t)copy_size;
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

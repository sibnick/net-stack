/* Smoke test for build/libnetkraft.so C headers and FFM v4 registry ABI. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "netkraft/ffm/ffm_abi.h"
#include "netkraft/plat/host/host_abi.h"

static int g_hook_calls = 0;

static void test_activate_hook(void)
{
	g_hook_calls += 1;
}

int main(void)
{
	struct netkraft_ffm_abi ops = {0};
	const struct netkraft_ffm_abi *abi;
	struct netkraft_host_config hcfg = {0};
	char addr_buf[32];
	const char *env_val;
	unsigned long long parsed;
	int addr_len;

	/* Verify binary layout invariants across both C headers. */
	assert(sizeof(struct netkraft_ffm_abi) == 208u);
	assert(NK_HOST_ABI_VERSION == 1u);
	hcfg.struct_size = (uint32_t)sizeof(hcfg);
	hcfg.backend = NK_HOST_BACKEND_LOOPBACK;
	hcfg.queues = 1u;
	assert(hcfg.struct_size >= 48u);

	/* Registry starts empty and inactive. */
	assert(netkraft_ffm_get_abi() == NULL);
	assert(netkraft_ffm_is_active() == 0);

	/* Register a v4 table and verify magic, version, and struct size stamps. */
	netkraft_ffm_set_activate_hook(test_activate_hook);
	assert(netkraft_ffm_register(&ops) == 0);
	assert(netkraft_ffm_register(&ops) == -1);

	abi = netkraft_ffm_get_abi();
	assert(abi != NULL);
	assert(abi->magic == NK_FFM_MAGIC);
	assert(abi->version == NK_FFM_VERSION_4);
	assert(abi->struct_size == 208u);
	assert(abi->activate != NULL);

	/* Format and publish NETKRAFT_FFM_TABLE and verify roundtrip pointer match. */
	addr_len = netkraft_ffm_format_addr(addr_buf, sizeof(addr_buf));
	assert(addr_len > 2);
	assert(netkraft_ffm_publish_env() == 0);
	env_val = getenv(NK_FFM_ENV_VAR);
	assert(env_val != NULL);
	parsed = strtoull(env_val, NULL, 16);
	assert((uintptr_t)parsed == (uintptr_t)abi);

	/* Default activate marks FFM active and invokes the installed hook. */
	assert(abi->activate() == 0);
	assert(netkraft_ffm_is_active() == 1);
	assert(g_hook_calls == 1);

	printf("shared_abi_test: PASS (abi=%s v%u %uB)\n",
	       env_val, abi->version, abi->struct_size);
	return 0;
}

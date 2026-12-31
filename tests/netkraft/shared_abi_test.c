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
	assert(sizeof(struct netkraft_host_config) == 80u);
	assert(NK_HOST_ABI_VERSION == 2u);
	assert(NK_HOST_CONFIG_V1_SIZE == 64u);
	hcfg.struct_size = (uint32_t)sizeof(hcfg);
	hcfg.backend = NK_HOST_BACKEND_LOOPBACK;
	hcfg.queues = 1u;
	assert(hcfg.struct_size == 80u);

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

	/* Clear registry and exercise multi-shard HostShardRuntime across C ABI. */
	netkraft_ffm_unregister();
	assert(netkraft_ffm_get_abi() == NULL);
	assert(netkraft_ffm_is_active() == 0);

	hcfg.queues = 2u;
	hcfg.spin_us = 10u;
	hcfg.ring_bytes = 262144u;
	abi = netkraft_host_init(&hcfg);
	assert(abi != NULL);
	assert(abi->version == NK_FFM_VERSION_4);
	assert(abi->shard_count() == 2);
	assert(abi->fd_stride() == 16448);

	int lfd = abi->socket_tcp();
	assert(lfd >= 0);
	assert(abi->bind(lfd, 0u, 3000) == 0);
	assert(abi->listen(lfd, 64) == 0);
	assert(abi->shard_listen_fd(0) == lfd);
	assert(abi->shard_listen_fd(1) >= abi->fd_stride());

	int ev[16];
	assert(abi->poll_events_shard(0, ev, 8) >= 0);
	assert(abi->poll_events_shard(1, ev, 8) >= 0);
	assert(abi->flush_tx_shard(0) >= 0);
	assert(abi->flush_tx_shard(1) >= 0);
	assert(abi->wakeup_shard(1) == 0);
	assert(abi->wait_shard(1, 5000000LL) == 1);
	assert(netkraft_host_shutdown() == 0);

	/* Verify v1 config struct_size (64 B) stays backward compatible. */
	hcfg.struct_size = NK_HOST_CONFIG_V1_SIZE;
	hcfg.queues = 1u;
	hcfg.ring_bytes = 0u;
	abi = netkraft_host_init(&hcfg);
	assert(abi != NULL);
	assert(abi->shard_count() == 1);
	assert(netkraft_host_shutdown() == 0);

	printf("shared_abi_test: PASS (abi=%s v%u %uB, 2-shard v2+v1 host runtime ok)\n",
	       env_val, NK_FFM_VERSION_4, (unsigned)sizeof(struct netkraft_ffm_abi));
	return 0;
}

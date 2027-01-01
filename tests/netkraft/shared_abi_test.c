/* Smoke test for build/libnetkraft.so C headers and FFM v6 registry ABI. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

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
	assert(sizeof(struct netkraft_ffm_abi) == 248u);
	assert(sizeof(struct netkraft_host_config) == 80u);
	assert(sizeof(struct netkraft_shard_stats) == 80u);
	assert(offsetof(struct netkraft_shard_stats, xdp_tx_invalid_descs) == 72u);
	assert(offsetof(struct netkraft_shard_stats, xdp_rx_ring_full) == 76u);
	assert(sizeof(struct netkraft_host_stats) == 1344u);
	assert(NK_HOST_ABI_VERSION == 2u);
	assert(netkraft_host_abi_version() == NK_HOST_ABI_VERSION);
	assert(NK_HOST_CONFIG_V1_SIZE == 64u);
	hcfg.struct_size = (uint32_t)sizeof(hcfg);
	hcfg.backend = NK_HOST_BACKEND_LOOPBACK;
	hcfg.queues = 1u;
	assert(hcfg.struct_size == 80u);

	/* Registry starts empty and inactive. */
	assert(netkraft_ffm_get_abi() == NULL);
	assert(netkraft_ffm_is_active() == 0);

	/* Register a v6 table and verify magic, version, and struct size stamps. */
	netkraft_ffm_set_activate_hook(test_activate_hook);
	assert(netkraft_ffm_register(&ops) == 0);
	assert(netkraft_ffm_register(&ops) == -1);

	abi = netkraft_ffm_get_abi();
	assert(abi != NULL);
	assert(abi->magic == NK_FFM_MAGIC);
	assert(abi->version == NK_FFM_VERSION_6);
	assert(abi->struct_size == 248u);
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

	/* An older v5 consumer keeps working: its explicit 240-byte stamp
	 * still negotiates, and it does not see the v6 pending_bytes slot. */
	struct netkraft_ffm_abi ops5 = {0};
	ops5.version = NK_FFM_VERSION_5;
	ops5.struct_size = 240u;
	assert(netkraft_ffm_register(&ops5) == 0);
	abi = netkraft_ffm_get_abi();
	assert(abi->version == NK_FFM_VERSION_5);
	assert(abi->struct_size == 240u);
	assert(abi->pending_bytes == NULL);
	netkraft_ffm_unregister();
	assert(netkraft_ffm_get_abi() == NULL);

	hcfg.queues = 2u;
	hcfg.spin_us = 10u;
	hcfg.ring_bytes = 262144u;
	const char *stats_path = "/tmp/nk_shared_abi_stats.bin";
	assert(setenv("NETKRAFT_STATS_PATH", stats_path, 1) == 0);
	abi = netkraft_host_init(&hcfg);
	assert(abi != NULL);
	assert(abi->version == NK_FFM_VERSION_6);
	assert(abi->shard_count() == 2);
	assert(abi->fd_stride() == 16448);

	int lfd = abi->socket_tcp();
	assert(lfd >= 0);
	assert(abi->bind(lfd, 0u, 3000) == 0);
	/* ABI bind contract: ip_be is a big-endian value, MSB = first
	 * octet. 10.88.0.2 is 0x0A580002. The loopback runtime owns it. */
	int efd = abi->socket_tcp();
	assert(efd >= 0);
	assert(abi->bind(efd, 0x0A580002u, 3005) == 0);
	assert(abi->close(efd) == 0);
	assert(abi->listen(lfd, 64) == 0);
	assert(abi->shard_listen_fd(0) == lfd);
	assert(abi->shard_listen_fd(1) >= abi->fd_stride());

	struct netkraft_host_stats st = {0};
	assert(netkraft_host_get_stats(&st) == 0);
	assert(st.magic == NK_HOST_STATS_MAGIC);
	assert(st.version == NK_HOST_STATS_VERSION);
	assert(st.struct_size == sizeof(st));
	assert(st.active_shards == 2u);
	assert(st.ring_bytes == 262144u);
	assert(st.shards[0].active_tcp >= 1u);
	assert(st.shards[1].active_tcp >= 1u);

	FILE *sf = fopen(stats_path, "rb");
	assert(sf != NULL);
	struct netkraft_host_stats shm_st = {0};
	assert(fread(&shm_st, sizeof(shm_st), 1, sf) == 1);
	fclose(sf);
	assert(shm_st.magic == NK_HOST_STATS_MAGIC);
	assert(shm_st.version == NK_HOST_STATS_VERSION);
	assert((shm_st.seq & 1ULL) == 0ULL);
	assert(shm_st.active_shards == 2u);

	int ev[16];
	assert(abi->poll_events_shard(0, ev, 8) >= 0);
	assert(abi->poll_events_shard(1, ev, 8) >= 0);
	assert(abi->flush_tx_shard(0) >= 0);
	assert(abi->flush_tx_shard(1) >= 0);
	assert(abi->wakeup_shard(1) == 0);
	assert(abi->wait_shard(1, 5000000LL) == 1);

	/* FFM v5 slots 24..25 smoke checks: argument and fd validation.
	 * The loopback connect lifecycle lives in tests/netkraft/host_ffm_linux.d. */
	assert(abi->connect(lfd, 0x0A580002u, -1) == -22);
	assert(abi->connect(lfd, 0x0A580002u, 70000) == -22);
	assert(abi->connect(999999, 0x0A580002u, 7000) == -22);
	assert(abi->so_error(999999) == -22);
	assert(abi->so_error(lfd) == 0);
	uint32_t la_ip = 0;
	int la_port = 0;
	assert(abi->local_addr(999999, &la_ip, &la_port) == -22);
	assert(abi->local_addr(lfd, &la_ip, &la_port) == 0);
	assert(la_port == 3000);
	assert(abi->set_reuse(999999, 1) == -22);
	assert(abi->set_reuse(lfd, 1) == 0);

	/* FFM v6 slot 28 smoke checks: argument and fd validation. */
	assert(abi->pending_bytes(999999) == -22);
	assert(abi->pending_bytes(lfd) == 0);

	assert(netkraft_host_shutdown() == 0);
	assert(access(stats_path, F_OK) != 0);
	unsetenv("NETKRAFT_STATS_PATH");

	/* Verify v1 config struct_size (64 B) stays backward compatible and honors ring_bytes. */
	hcfg.struct_size = NK_HOST_CONFIG_V1_SIZE;
	hcfg.queues = 1u;
	hcfg.ring_bytes = 131072u;
	abi = netkraft_host_init(&hcfg);
	assert(abi != NULL);
	assert(abi->shard_count() == 1);
	struct netkraft_host_stats v1st = {0};
	assert(netkraft_host_get_stats(&v1st) == 0);
	assert(v1st.ring_bytes == 131072u);
	assert(netkraft_host_shutdown() == 0);

	printf("shared_abi_test: PASS (abi=%s v%u %uB, 2-shard v2+v1 host runtime ok)\n",
	       env_val, NK_FFM_VERSION_6, (unsigned)sizeof(struct netkraft_ffm_abi));
	return 0;
}

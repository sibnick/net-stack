/* NetKraft Linux host lifecycle C ABI.
 *
 * Declares startup and shutdown entry points for libnetkraft.so on Linux.
 * Stage 4 implements these functions over HostShardRuntime.
 */
#ifndef NETKRAFT_HOST_ABI_H
#define NETKRAFT_HOST_ABI_H

#include <stddef.h>
#include <stdint.h>

#include "netkraft/ffm/ffm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NK_HOST_ABI_VERSION 2u
#define NK_HOST_CONFIG_V1_SIZE 64u
#define NK_HOST_FLAG_ENABLE_IPV6 (1ULL << 0)

enum netkraft_host_backend {
	NK_HOST_BACKEND_LOOPBACK = 0,
	NK_HOST_BACKEND_TAP      = 1,
	NK_HOST_BACKEND_RAW      = 2,
	NK_HOST_BACKEND_AF_XDP   = 3,
};

struct netkraft_host_config {
	uint32_t struct_size;      /* sizeof(struct netkraft_host_config) */
	uint32_t backend;          /* enum netkraft_host_backend */
	const char *dev_name;      /* interface name, or NULL for loopback */
	uint32_t ip_be;            /* IPv4 address in big-endian, 0 = auto */
	uint32_t netmask_be;       /* IPv4 netmask in big-endian, 0 = auto */
	uint32_t gw_be;            /* IPv4 gateway in big-endian, 0 = auto */
	uint8_t mac[6];            /* MAC address when has_mac != 0 */
	uint8_t has_mac;
	uint8_t reserved;
	uint16_t queues;           /* shard/queue count (1..16), 0 = default 1 */
	uint32_t spin_us;          /* adaptive wait_shard busy-spin budget in us */
	const uint16_t *ports;     /* target TCP/UDP ports for XDP steer */
	uint32_t port_count;
	uint32_t ring_bytes;       /* per-socket TX/RX ring bytes (0 = 64 KiB, pow2 4 KiB..4 MiB) */
	uint32_t max_tcp_per_shard;/* informational cap, 0 = default (16384) */
	uint64_t flags;            /* reserved for P1 feature flags, 0 = default */
};

/* Starts the Linux host runtime, registers FFM v4, and returns the ABI table.
 * Returns NULL on error. */
const struct netkraft_ffm_abi *netkraft_host_init(const struct netkraft_host_config *cfg);

/* Reads configuration from environment variables and calls netkraft_host_init.
 * Returns NULL on error. */
const struct netkraft_ffm_abi *netkraft_host_init_from_env(void);

/* Stops all shards, releases buffers, and closes device descriptors.
 * Returns 0 on success. */
int netkraft_host_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif /* NETKRAFT_HOST_ABI_H */

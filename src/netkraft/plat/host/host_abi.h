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

#define NK_HOST_ABI_VERSION 3u
#define NK_HOST_CONFIG_V1_SIZE 64u
#define NK_HOST_CONFIG_V2_SIZE 80u
#define NK_HOST_CONFIG_V3_SIZE 96u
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
	const uint16_t *ports;     /* target TCP ports for XDP steer; UDP uses XdpSteer.addUdpPort */
	uint32_t port_count;
	uint32_t ring_bytes;       /* per-socket TX/RX ring bytes (0 = 64 KiB, pow2 4 KiB..4 MiB) */
	uint32_t max_tcp_per_shard;/* informational cap, 0 = default (16384) */
	uint64_t flags;            /* reserved for P1 feature flags, 0 = default */
	/* v3 (96 bytes): UDP steering and receive arena depth. [Ticket 8ed5a0d3cc] */
	const uint16_t *udp_ports; /* target UDP ports for XDP steer */
	uint32_t udp_port_count;
	uint32_t udp_ring_pkts;    /* UDP RX arena depth (0 = default 256, pow2 16..4096) */
};

/* Returns the compiled NK_HOST_ABI_VERSION value for runtime negotiation. */
uint32_t netkraft_host_abi_version(void);

/* Starts the Linux host runtime, registers FFM v4, and returns the ABI table.
 * Returns NULL on error.
 *
 * Thread affinity: call send, shutdown_wr, close, flush_tx_shard, and
 * poll_events_shard for a given shard only from that shard's owner thread.
 * Underlying AF_XDP TX producer state is non-atomic. */
const struct netkraft_ffm_abi *netkraft_host_init(const struct netkraft_host_config *cfg);

/* Reads configuration from environment variables and calls netkraft_host_init.
 * Returns NULL on error. */
const struct netkraft_ffm_abi *netkraft_host_init_from_env(void);

/* Stops all shards, releases buffers, and closes device descriptors.
 * Returns 0 on success. */
int netkraft_host_shutdown(void);

/* Reports the listener replica that a secondary shard holds for the port
 * of listen_fd. listen_fd must name a LISTEN socket that shard 0 opened
 * through listen. Returns the replica descriptor on shard, or -1 when the
 * runtime is not active, shard is not a secondary shard, listen_fd is not
 * a shard-0 listener, or no LISTEN socket on that shard owns the port.
 * Added for ticket 81b723273a. This host lifecycle export is additive: it
 * does not change struct netkraft_ffm_abi or any FFM slot. */
int netkraft_host_listen_replica(int listen_fd, int shard);

/* Reports the UDP replica that a secondary shard holds for the local port
 * of udp_fd. udp_fd must name a bound UDP socket on shard 0. Returns the
 * replica descriptor on shard, or -1 if none matches. [Ticket 8ed5a0d3cc] */
int netkraft_host_udp_replica(int udp_fd, int shard);

/* Resolved config-file policy view for the preload shim (ticket 014f621ccc).
 * A JSON config file selected by NETKRAFT_CONFIG can carry ports and
 * connect_targets, so the shim reads them here instead of parsing the
 * file itself. Call it after netkraft_host_init_from_env() succeeds. It
 * returns NULL when NETKRAFT_CONFIG was not set or the runtime is not
 * active. The returned pointer and its arrays stay valid until
 * netkraft_host_shutdown(). target4_ip_be holds host-order prefix bases,
 * the same form ntohl gives. target6_ip holds 16 bytes per entry.
 * Added for ticket 014f621ccc. This host lifecycle export is additive:
 * it does not change struct netkraft_ffm_abi or any FFM slot. */
struct netkraft_host_config_policy {
	uint32_t struct_size;     /* sizeof(struct netkraft_host_config_policy) */
	uint32_t backend_active;  /* 1 when the backend is not loopback */
	uint32_t backend;         /* enum netkraft_host_backend */
	uint32_t spin_us;         /* spin budget from env or file, unclamped */
	uint32_t spin_set;        /* 1 when NETKRAFT_SPIN_US or spin_us set it */
	uint32_t port_count;
	const uint16_t *ports;
	uint32_t target4_count;
	const uint32_t *target4_ip_be;   /* host-order IPv4, 1 entry */
	const uint8_t *target4_len;      /* CIDR prefix bits 0..32 */
	uint32_t target6_count;
	const uint8_t *target6_ip;       /* 16 bytes per entry */
	const uint8_t *target6_len;      /* CIDR prefix bits 0..128 */
};

const struct netkraft_host_config_policy *netkraft_host_config_policy(void);

/* Drops the inherited runtime reference in the child of a forked process
 * (ticket 3db3c94128). A fork copies the runtime tables but no thread
 * that services them, so no shutdown may run against the copy. Call
 * this in the child before any other host call. It clears the runtime
 * singleton, the config-file state, and the FFM registry state without
 * touching the inherited memory, so netkraft_host_init_from_env() can
 * build and register a fresh runtime in the child. The export performs
 * module stores only: no lock, no malloc, no syscall. Added for ticket
 * 3db3c94128. This host lifecycle export is additive: it does not
 * change struct netkraft_ffm_abi or any FFM slot. */
void netkraft_host_forget_runtime(void);

/* Runtime telemetry ABI (seqlock-guarded shared-memory compatible). */
#define NK_HOST_STATS_MAGIC      0x4E4B535441543031ULL /* "NKSTAT01" */
#define NK_HOST_STATS_VERSION    1u
#define NK_HOST_STATS_MAX_SHARDS 16u

#define NK_HOST_STATS_FLAG_IPV6              (1u << 0)
#define NK_HOST_STATS_FLAG_XDP_STEER_ATTACHED (1u << 1)
#define NK_HOST_STATS_FLAG_XDP_STEER_NETLINK  (1u << 2)
#define NK_HOST_STATS_FLAG_XDP_STEER_ARM_FAILED (1u << 3)

struct netkraft_shard_stats {
	uint64_t rx_frames;
	uint64_t tx_frames;
	uint64_t rx_missteered;
	uint64_t timer_firings;
	uint64_t wake_events;
	uint32_t active_tcp;
	uint32_t active_udp;
	uint32_t time_wait;
	uint32_t rx_pending;
	uint32_t tx_pending;
	uint32_t free_umem_frames;
	uint32_t zero_copy;
	uint32_t tx_csum_offload;
	/* v1 ABI stores saturating UINT32_MAX snapshots of kernel u64 XDP counters. */
	uint32_t xdp_tx_invalid_descs;
	uint32_t xdp_rx_ring_full;
};

struct netkraft_host_stats {
	uint64_t magic;
	uint32_t version;
	uint32_t struct_size;
	uint64_t seq;              /* even = stable, odd = writer in progress */
	uint64_t pid;
	uint64_t uptime_ms;
	uint32_t backend;
	uint32_t active_shards;
	uint32_t ring_bytes;
	uint32_t mtu;
	uint32_t cc_algo;
	uint32_t flags;
	struct netkraft_shard_stats shards[NK_HOST_STATS_MAX_SHARDS];
};

/* Copies a consistent snapshot of runtime and per-shard counters into *out.
 * Returns 0 on success, -1 when *out is NULL or runtime is not active. */
int netkraft_host_get_stats(struct netkraft_host_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* NETKRAFT_HOST_ABI_H */

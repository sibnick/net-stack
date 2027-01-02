/* NetKraft Foreign Function & Memory (FFM) direct C ABI.
 *
 * Exposes a versioned function-pointer table so JVM (Java 25 FFM) and other
 * language runtimes can call NetKraft sockets directly without POSIX syscalls,
 * epoll, or musl wrappers.
 */
#ifndef NETKRAFT_FFM_ABI_H
#define NETKRAFT_FFM_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NK_FFM_MAGIC           0x4E4B46464D303031ULL /* "NKFFM001" */
#define NK_FFM_VERSION_1       1u
#define NK_FFM_VERSION_2       2u
#define NK_FFM_VERSION_3       3u
#define NK_FFM_VERSION_4       4u
#define NK_FFM_VERSION_5       5u
#define NK_FFM_VERSION_6       6u
#define NK_FFM_VERSION_7       7u
#define NK_FFM_VERSION_8       8u
#define NK_FFM_VERSION_9       9u
#define NK_FFM_VERSION         NK_FFM_VERSION_9
#define NK_FFM_V7_SIZE         304u
#define NK_FFM_V8_SIZE         320u
#define NK_FFM_V9_SIZE         328u

/* nk_udp_meta.flags bits */
#define NK_UDP_META_TRUNC      1u /* out: datagram was longer than the buffer */
#define NK_UDP_META_PEEK       2u /* in (recvfrom_meta): peek without popping */
#define NK_UDP_META_BYPASS_PMTU 4u /* in (sendto_meta): IP_PMTUDISC_PROBE */
#define NK_UDP_META_NOFLUSH    8u /* in (sendto_meta): stage without flushing */

/* setsockopt identifiers accepted by set_sockopt (Linux values) */
#define NK_SOL_SOCKET          1
#define NK_SO_REUSEADDR        2
#define NK_SO_REUSEPORT        15
#define NK_IPPROTO_IPV6        41
#define NK_IPV6_V6ONLY         26
#define NK_IPPROTO_TCP         6  /* set_sockopt level (ticket 2fea09befc) */
#define NK_TCP_FASTOPEN        23 /* Linux TCP_FASTOPEN, int backlog value */
#define NK_TCP_FASTOPEN_CONNECT 30 /* Linux TCP_FASTOPEN_CONNECT, int flag */
#define NK_FFM_ENV_VAR         "NETKRAFT_FFM_TABLE"


#define NK_FFM_READY_READABLE  1
#define NK_FFM_READY_WRITABLE  2
#define NK_FFM_READY_ERROR     4

/* Versioned function-pointer table published via NETKRAFT_FFM_TABLE.
 *
 * v1 (144 bytes): header (16B) + slots 0..15 (128B).
 * v2 (176 bytes): v1 + shard-aware slots 16..19 (32B).
 * v3 (192 bytes): v2 + wait/wakeup slots 20..21 (16B).
 * v4 (208 bytes): v3 + flush_tx_shard/shutdown_wr slots 22..23 (16B).
 * v5 (240 bytes): v4 + connect/so_error/local_addr/set_reuse
 * slots 24..27 (32B).
 * v6 (248 bytes): v5 + pending_bytes slot 28 (8B).
 * v7 (304 bytes): v6 + UDP slots 29..35 (56B).
 * v8 (320 bytes): v7 + connect6/local_addr6 slots 36..37 (16B).
 * v9 (328 bytes): v8 + connect_fastopen slot 38 (8B).
 */

/* Per-datagram UDP metadata, 48 bytes. peer is the remote endpoint,
 * local is the local address the datagram was sent to (recv) or the
 * source to use (send). IPv4 addresses sit in bytes 0..3 of the
 * 16-byte fields. tos carries DSCP (6 bits) and ECN (2 bits) or the
 * IPv6 traffic class. ttl is the IPv4 TTL or IPv6 hop limit. */
struct nk_udp_meta {
	uint8_t is_ipv6;
	uint8_t tos;
	uint8_t ttl;
	uint8_t flags;
	uint16_t peer_port;   /* host order */
	uint16_t local_port;  /* host order */
	uint8_t peer_ip[16];
	uint8_t local_ip[16];
	uint32_t orig_len;    /* datagram length before truncation */
	uint32_t reserved;
};
struct netkraft_ffm_abi {
	uint64_t magic;
	uint32_t version;
	uint32_t struct_size;

	/* Slot 0..2: diagnostics and clock */
	int64_t (*ping)(int64_t a, int64_t b);
	int64_t (*sum_bytes)(const uint8_t *data, size_t len);
	int64_t (*clock_ms)(void);

	/* Slot 3..4: lifecycle and identity */
	int (*activate)(void);
	uint32_t (*local_ip)(void);

	/* Slot 5..12: socket operations */
	int (*socket_tcp)(void);
	int (*bind)(int fd, uint32_t ip_be, int port);
	int (*listen)(int fd, int backlog);
	int (*accept)(int fd, uint32_t *peer_ip_be, int *peer_port);
	int64_t (*recv)(int fd, uint8_t *buf, size_t len);
	int64_t (*send)(int fd, const uint8_t *data, size_t len, int flush_now);
	int (*close)(int fd);
	int (*ready)(int fd);

	/* Slot 13..15: I/O pumping and cooperative yield */
	int (*flush_tx)(void);
	int (*poll_events)(int *out_pairs, int max_events);
	int (*idle_yield)(void);

	/* Slot 16..19 (v2): multi-shard discovery and per-shard polling.
	 * shard_listen_fd names the per-shard listener socket of the first
	 * listener only. The host shard path supports many listeners: each
	 * one replicates to every shard, and replicas of later listeners
	 * report readiness through poll_events_shard wake events. accept
	 * routes each reported fd to its own shard. */
	int (*shard_count)(void);
	int (*fd_stride)(void);
	int (*shard_listen_fd)(int shard);
	int (*poll_events_shard)(int shard, int *out_pairs, int max_events);

	/* Slot 20..21 (v3): NAPI-style adaptive RX wait and cross-thread wakeup */
	int (*wait_shard)(int shard, int64_t timeout_ns);
	int (*wakeup_shard)(int shard);

	/* Slot 22..23 (v4): per-shard TX flush and TCP half-close (SHUT_WR) */
	int (*flush_tx_shard)(int shard);
	int (*shutdown_wr)(int fd);

	/* Slot 24..26 (v5): active open, sticky error report, and local
	 * endpoint lookup. connect maps ip_be like bind: a big-endian
	 * numeric IPv4 address (MSB = first octet). A TCP handshake in
	 * progress reports -EINPROGRESS (-115). so_error reports the
	 * sticky per-fd error as a positive errno (ECONNREFUSED, ETIMEDOUT,
	 * ECONNRESET) or 0. local_addr writes the socket's local endpoint:
	 * big-endian numeric IPv4 and host-order port. */
	int (*connect)(int fd, uint32_t ip_be, int port);
	int (*so_error)(int fd);
	int (*local_addr)(int fd, uint32_t *ip_be, int *port);
	/* set_reuse marks SO_REUSEADDR (v5): a later bind passes a port
	 * whose only holders are TIME_WAIT records. */
	int (*set_reuse)(int fd, int on);
	/* pending_bytes (v6 slot 28) reports the bytes the stack holds
	 * for one fd: the TCP receive-queue length. ioctl(FIONREAD)
	 * answers peek-buffer bytes plus this count, like Linux. A UDP
	 * socket reports 0. An unknown descriptor reports -22
	 * (-EINVAL). The call never consumes data. */
	int64_t (*pending_bytes)(int fd);

	/* Slot 29..35 (v7): UDP. All calls report a negative errno on
	 * failure. Only the host runtime fills these slots. Other
	 * platforms leave them NULL. Check the version and the slot. */
	/* socket_udp: is_ipv6 != 0 makes a dual-stack AF_INET6 socket. */
	int (*socket_udp)(int is_ipv6);
	/* bind_addr: ip points to 16 bytes (IPv4 in bytes 0..3). */
	int (*bind_addr)(int fd, const uint8_t *ip, int is_ipv6, int port);
	/* connect_addr: sets the default peer (IPv4 or IPv6).
	 * Zero ip and port 0 clears the peer (connect AF_UNSPEC). */
	int (*connect_addr)(int fd, const uint8_t *ip, int is_ipv6, int port);
	/* sendto_meta: the destination comes from meta (is_ipv6,
	 * peer_ip, peer_port). Passes tos, ttl, and
	 * NK_UDP_META_BYPASS_PMTU / NK_UDP_META_NOFLUSH. Unknown flag
	 * bits report -95 (-EOPNOTSUPP). A cold ARP or NDP send queues
	 * the datagram and returns the byte count (or -11 when full). */
	int64_t (*sendto_meta)(int fd, const uint8_t *data, size_t len,
			       const struct nk_udp_meta *meta);
	/* recvfrom_meta: returns the bytes copied. meta receives the peer,
	 * the local address, tos, ttl, and orig_len. Pass NK_UDP_META_PEEK
	 * in meta->flags to read without popping. An empty queue reports -11. */
	int64_t (*recvfrom_meta)(int fd, uint8_t *buf, size_t len,
				 struct nk_udp_meta *meta);
	/* set_sockopt: NK_SOL_SOCKET/{NK_SO_REUSEADDR,NK_SO_REUSEPORT},
	 * NK_IPPROTO_IPV6/NK_IPV6_V6ONLY (int value), and
	 * NK_IPPROTO_TCP/NK_TCP_FASTOPEN (int backlog, ticket 2fea09befc:
	 * the slot's contract grows, its layout does not). Other options
	 * report -92 (-ENOPROTOOPT). */

	int (*set_sockopt)(int fd, int level, int opt, const void *val, size_t len);
	/* get_mtu: the IP MTU of the stack in bytes. */
	int (*get_mtu)(int fd);

	/* connect6 (v8 slot 36) dials a true IPv6 peer. The slot itself
	 * carries the family: ip6 names the 16-byte wire-order peer
	 * address. A TCP handshake in progress reports -EINPROGRESS
	 * (-115), and completion or failure arrive through ready,
	 * so_error, and the shard pump, exactly like the v4 connect.
	 * The v4 connect slot keeps its byte-exact contract for v1-v7
	 * consumers. A UDP descriptor reports -22 (-EINVAL). */
	int (*connect6)(int fd, const uint8_t *ip6, int port);
	/* local_addr6 (v8 slot 37) writes the socket's local endpoint
	 * in IPv6 form: the 16-byte wire-order address and the
	 * host-order port. A v4 socket answers its IPv4-mapped address,
	 * resolving a wildcard bind to the stack address in the form
	 * the mapped name implies. A dual-stack socket bound to the
	 * wildcard answers the stack's configured v6 address. An
	 * unknown descriptor reports -22. */
	int (*local_addr6)(int fd, uint8_t *ip6, int *port);

	/* connect_fastopen (v9 slot 38, ticket b11a904f5e): active open
	 * with TCP Fast Open (RFC 7413). ip points to 4 bytes (IPv4 wire
	 * order) or 16 bytes (IPv6 wire order) according to is_ipv6.
	 * On cache hit with len > 0, sends SYN with cookie + early data
	 * and returns accepted bytes (>= 0). On cache miss or len == 0,
	 * sends SYN with empty kind-34 request and returns -115
	 * (-EINPROGRESS). Errors return negative errno. */
	int64_t (*connect_fastopen)(int fd, const uint8_t *ip, int is_ipv6,
				    int port, const uint8_t *data, size_t len);
};

#ifndef __cplusplus
_Static_assert(sizeof(struct nk_udp_meta) == 48, "nk_udp_meta must be 48 bytes");
_Static_assert(sizeof(struct netkraft_ffm_abi) == NK_FFM_V9_SIZE, "v9 table must be 328 bytes");
#endif

/* Registers the caller's FFM callback table inside libnetkraft.
 * Copies *ops into static storage, stamps magic/version/struct_size if zero,
 * and installs the default activate hook when ops->activate is NULL.
 * Returns 0 on success, -1 on invalid arguments. */
int netkraft_ffm_register(const struct netkraft_ffm_abi *ops);

/* Returns the registered static FFM ABI table pointer (or NULL if unregistered). */
const struct netkraft_ffm_abi *netkraft_ffm_get_abi(void);

/* Publishes the registered table address in NETKRAFT_FFM_TABLE. Returns 0 on success. */
int netkraft_ffm_publish_env(void);

/* Optional callback invoked after default activate() marks FFM active.
 * Platform glue installs synchronization hooks here without coupling the
 * core registry to Unikraft locks. */
typedef void (*netkraft_ffm_activate_hook_t)(void);
void netkraft_ffm_set_activate_hook(netkraft_ffm_activate_hook_t fn);

/* Formats the registered table pointer as "0x<hex>" into buf.
 * Returns the written length without the trailing NUL, or -1 on error. */
int netkraft_ffm_format_addr(char *buf, size_t buf_len);

/* Clears the registered table and active flag so a host runtime can re-init. */
void netkraft_ffm_unregister(void);

/* Returns 1 after the runtime has called activate(), else 0. */
int netkraft_ffm_is_active(void);

#ifdef __cplusplus
}
#endif

#endif /* NETKRAFT_FFM_ABI_H */

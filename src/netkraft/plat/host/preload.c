/* libnetkraft_preload.so: LD_PRELOAD POSIX interposition and mixed-FD epoll.
 *
 * Intercepts TCP sockets bound to ports listed in NETKRAFT_PORTS and routes
 * them through HostShardRuntime (AF_XDP, TAP, RAW, or loopback) via
 * libnetkraft.so. Outbound connects reach NetKraft only when the
 * destination matches NETKRAFT_CONNECT_TARGETS. All other sockets, pipes,
 * timers, and files pass through transparently to glibc, including inside
 * the same epoll or poll instance.
 *
 * When NETKRAFT_BACKEND is unset or empty and NETKRAFT_CONFIG is
 * unset, all calls pass straight to glibc.
 *
 * JSON config rule (ticket 014f621ccc): NETKRAFT_CONFIG names one
 * flat JSON file that carries the same knobs as the NETKRAFT_*
 * variables. The runtime parses the file, so on this path the shim
 * starts the runtime at init and reads the resolved ports, targets,
 * and spin budget from netkraft_host_config_policy(). Per key, an
 * environment value wins over a file value. A malformed file fails
 * host init, so every call passes through to glibc with no notice.
 * The TCP-only boundary rule above also applies here: the shim
 * states it once, on a terminal stderr, after init succeeds.
 *
 * IPv6 bind rule (ticket c83b602236): the FFM ABI bind op carries a
 * numeric IPv4 only. An AF_INET6 bind promotes when the address is
 * in6addr_any or IPv4-mapped. The shim passes the embedded IPv4
 * byte-exact, the same way an AF_INET bind does. A specific IPv6
 * address cannot pass through the ABI, so the shim keeps the fd on
 * the glibc path and returns the kernel result. It never widens a
 * specific IPv6 bind to the wildcard inside NetKraft.
 *
 * IPv6 connect rule (tickets 695148a872 and ee381e295a):
 * NETKRAFT_CONNECT_TARGETS accepts IPv6 CIDRs, for example
 * 2001:db8::/32, beside IPv4 ones. An AF_INET6 connect promotes when
 * the address is IPv4-mapped: the shim dials the embedded IPv4
 * through the connect op, exactly like an AF_INET connect. A true
 * IPv6 destination dials through the v8 connect6 slot when the
 * policy matches it and the published table carries the slot. The
 * slot reports the same EINPROGRESS, POLLOUT, and SO_ERROR contract
 * as the v4 connect op. Without the slot, or when the runtime runs
 * without an IPv6 stack, the shim passes that connect to glibc and
 * never promotes the fd.
 *
 * Fork safety (tickets ef83ee7b32, 7b3d5d4676, and 3db3c94128): the
 * shim installs pthread_atfork prepare, parent, and child handlers. The
 * prepare handler tries both shim mutexes. When both lock, no shim call
 * is in flight: the fork is quiescent. The child then keeps the runtime,
 * the fd tables, the epoll tables, and every inherited fd. It drives the
 * stack inline from its own syscalls, so a multi-process server such as
 * an nginx worker keeps the accelerated listener its master promoted.
 * When a trylock fails, the fork raced an in-flight call. The child
 * then drops its reference to the inherited runtime, resets the shim
 * locks, and demotes every inherited fd. Data-path calls on those fds
 * pass to glibc and the kernel backing fd, which the child owns. The
 * child runs no shutdown against the inherited runtime memory. It
 * re-arms activation instead: the next shim call starts a fresh NetKraft
 * runtime in the child, in the caller context, from NETKRAFT_BACKEND or
 * NETKRAFT_CONFIG, and re-reads the resolved policy. The handlers stay
 * malloc-free. A new socket the child opens then promotes exactly like
 * a socket in the parent, so a renderer process forked from a busy
 * browser regains acceleration instead of failing an in-policy call
 * with ENODEV.
 *
 * Ancillary data rule (ticket 390d75d0bc): the shim carries stream
 * bytes only. It has no control-message channel. On a NetKraft fd,
 * sendmsg refuses a well-formed cmsg with ENOTSUP and sends no data
 * bytes, so the caller learns the cmsg did not travel. recvmsg sets
 * MSG_CTRUNC when the caller reserved room for control data, then
 * returns the data bytes as before. A caller with no control room
 * keeps msg_flags clean. Non-NetKraft fds and candidate fds pass
 * through to glibc unchanged.
 *
 * Family activation rule (ticket 4e8e811a13): the shim starts the
 * runtime only for INET work. socket(), bind(), connect(), sendto(),
 * sendmsg(), and sendmmsg() run the full init only when the address
 * family is AF_INET or AF_INET6. Every other call resolves the real
 * entry points and passes through to glibc with zero side effects:
 * no config read, no backend device open, no stats file, no banner.
 * A process that only opens AF_UNIX sockets stays inert until its
 * first INET call, which then activates and promotes like any other
 * INET socket. Before this rule, any socket() ran full init, so a
 * unix-socket helper process (for example Chrome's crashpad handler)
 * opened the exclusive backend device first and blocked the real
 * dialer process from promoting.
 *
 * TCP-only rule (ticket 53ed4ab9d5): the shim accelerates TCP only.
 * It tracks a candidate socket only for SOCK_STREAM. A SOCK_DGRAM
 * socket and any other socket family stay on the glibc path and the
 * kernel. When NETKRAFT_BACKEND is set, the shim reports this
 * boundary once at init with one line on stderr. The notice goes to a
 * terminal stderr only. Daemons and captured streams stay clean. The
 * README and this comment carry the documentation for non-interactive
 * runs.
 */
#define _GNU_SOURCE
#undef _FORTIFY_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "netkraft/ffm/ffm_abi.h"
#include "netkraft/plat/host/host_abi.h"
#include "netkraft/plat/host/preload_sud.h"

#define NK_MAX_FDS     65536
#define NK_MAX_NK_FDS  65536
#define NK_MAX_PORTS   64
#define NK_MAX_TARGETS 64
#define NK_MAX_EPOLLS  128
#define NK_MAX_EP_FDS  4096
#define NK_MAX_CAND_EPS 1024
/* Shard cap matches NK_HOST_STATS_MAX_SHARDS and HOST_MAX_SHARDS. */
#define NK_MAX_SHARDS  16
#define NK_MAX_SPIN_US 10000u
#define NK_PEEK_CAP    4096u
#define NK_UDP_STACK_BUF 4096u
#define NK_UDP_MAX_GSO 65535u
#define NK_KERN_WORDS  (NK_MAX_FDS / 64)

#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#ifndef IP_PMTUDISC_PROBE
#define IP_PMTUDISC_PROBE 3
#endif
#ifndef IPV6_PMTUDISC_PROBE
#define IPV6_PMTUDISC_PROBE 3
#endif
#ifndef IP_PMTUDISC_WANT
#define IP_PMTUDISC_WANT 1
#endif
#ifndef IPV6_PMTUDISC_WANT
#define IPV6_PMTUDISC_WANT 1
#endif
#ifndef TCP_FASTOPEN_CONNECT
#define TCP_FASTOPEN_CONNECT 30
#endif
#ifndef MSG_FASTOPEN
#define MSG_FASTOPEN 0x20000000
#endif

/* connect(2) state of one tracked fd. The shim tracks it so a repeat
 * connect() reports the errno Linux reports for that state
 * (ticket 200c00b5a2). NONE also covers a handshake that already
 * failed: its errno stays readable through getsockopt(SO_ERROR). */
#define NK_CONNECT_NONE      0
#define NK_CONNECT_IN_FLIGHT 1 /* SYN outstanding, handshake not finished */
#define NK_CONNECT_DONE      2 /* handshake finished, socket connected */

/* Real glibc entry points resolved once via dlsym(RTLD_NEXT, ...). */
static int (*real_socket)(int, int, int);
static int (*real_bind)(int, const struct sockaddr *, socklen_t);
static int (*real_connect)(int, const struct sockaddr *, socklen_t);
static int (*real_listen)(int, int);
static int (*real_accept)(int, struct sockaddr *, socklen_t *);
static int (*real_accept4)(int, struct sockaddr *, socklen_t *, int);
static int (*real_close)(int);
static int (*real_dup)(int);
static int (*real_dup2)(int, int);
static int (*real_dup3)(int, int, int);
static int (*real_close_range)(unsigned int, unsigned int, int);
static int (*real_shutdown)(int, int);
static ssize_t (*real_read)(int, void *, size_t);
static ssize_t (*real___read_chk)(int, void *, size_t, size_t);
static ssize_t (*real_recv)(int, void *, size_t, int);
static ssize_t (*real___recv_chk)(int, void *, size_t, size_t, int);
static ssize_t (*real_recvfrom)(int, void *, size_t, int, struct sockaddr *, socklen_t *);
static ssize_t (*real___recvfrom_chk)(int, void *, size_t, size_t, int, struct sockaddr *, socklen_t *);
static ssize_t (*real_readv)(int, const struct iovec *, int);
static ssize_t (*real_write)(int, const void *, size_t);
static ssize_t (*real_send)(int, const void *, size_t, int);
static ssize_t (*real_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
static ssize_t (*real_writev)(int, const struct iovec *, int);
static int (*real_setsockopt)(int, int, int, const void *, socklen_t);
static int (*real_getsockopt)(int, int, int, void *, socklen_t *);
static int (*real_getsockname)(int, struct sockaddr *, socklen_t *);
static int (*real_getpeername)(int, struct sockaddr *, socklen_t *);
static int (*real_fcntl)(int, int, ...);
static int (*real_fcntl64)(int, int, ...);
static int (*real_ioctl)(int, unsigned long, ...);
static int (*real_epoll_create)(int);
static int (*real_epoll_create1)(int);
static int (*real_epoll_ctl)(int, int, int, struct epoll_event *);
static int (*real_epoll_wait)(int, struct epoll_event *, int, int);
static int (*real_epoll_pwait)(int, struct epoll_event *, int, int, const sigset_t *);
static int (*real_poll)(struct pollfd *, nfds_t, int);
static int (*real___poll_chk)(struct pollfd *, nfds_t, int, size_t);
static int (*real_ppoll)(struct pollfd *, nfds_t, const struct timespec *, const sigset_t *);
static int (*real___ppoll_chk)(struct pollfd *, nfds_t, const struct timespec *, const sigset_t *, size_t);
static int (*real_select)(int, fd_set *, fd_set *, fd_set *, struct timeval *);
static int (*real_pselect)(int, fd_set *, fd_set *, fd_set *, const struct timespec *, const sigset_t *);
static ssize_t (*real_recvmsg)(int, struct msghdr *, int);
static ssize_t (*real_sendmsg)(int, const struct msghdr *, int);
static int (*real_sendmmsg)(int, struct mmsghdr *, unsigned int, int);
static int (*real_recvmmsg)(int, struct mmsghdr *, unsigned int, int, struct timespec *);

struct nk_fd_info {
	uint8_t is_candidate;
	uint8_t is_nk;
	uint8_t is_listener;
	uint8_t is_nonblock;
	uint8_t is_ipv6;
	uint8_t rd_shutdown;
	uint8_t conn_state; /* connect(2) state: NK_CONNECT_* */
	uint8_t peer_is_v6; /* peer_ip6 holds a true IPv6 peer address */
	uint8_t local_is_v6; /* local_ip6 holds a true IPv6 local address */
	uint8_t is_udp;
	uint8_t udp_connected;
	uint8_t wr_shutdown;
	uint8_t ipv6_v6only;
	uint8_t ip_pktinfo;
	uint8_t ipv6_recvpktinfo;
	uint8_t ip_recvtos;
	uint8_t ipv6_recvtclass;
	uint8_t ip_recvttl;
	uint8_t ipv6_recvhoplimit;
	uint8_t ip_recverr;
	uint8_t ipv6_recverr;
	uint8_t ip_tos;
	uint8_t ipv6_tclass;
	uint8_t ip_ttl;
	uint8_t rr_shard;
	uint8_t udp_explicit_bind;
	int ipv6_hoplimit;
	int ip_mtu_discover;
	int ipv6_mtu_discover;
	int udp_segment;
	struct timeval rcvtimeo;
	struct timeval sndtimeo;
	int nk_fd;
	/* local_ip_be and peer_ip_be store IPv4 in FFM ABI numeric form:
	 * MSB = first octet. Convert with htonl() before writing a sockaddr. */
	uint32_t local_ip_be;
	uint16_t local_port;
	uint16_t peer_port;
	uint32_t peer_ip_be;
	/* peer_ip6 and local_ip6 store true IPv6 addresses in wire order:
	 * byte 0 first, ready for a sockaddr_in6 (ticket ee381e295a). */
	uint8_t peer_ip6[16];
	uint8_t local_ip6[16];
	int so_error;
	int so_reuseaddr;
	int so_reuseport;
	int tcp_nodelay;
	int tcp_fastopen; /* setsockopt(TCP_FASTOPEN) backlog, ticket 2fea09befc */
	int tcp_fastopen_connect; /* setsockopt(TCP_FASTOPEN_CONNECT), ticket b11a904f5e */
	uint8_t tfo_deferred; /* connect() deferred until first send/recv */
	uint8_t tfo_early_sent; /* active TFO SYN with early data already sent */
	int so_keepalive;
	int so_rcvbuf;
	int so_sndbuf;
	int epoll_refs;
	/* Ticket 81b723273a: replica LISTEN descriptors that the runtime
	 * created on shards 1..N for this listener (ticket ddc7bebc9c).
	 * A multi-queue runtime completes a handshake on the shard whose
	 * RSS bucket received the SYN, so the shim tracks the replicas to
	 * read their readiness and drain their backlogs. NULL for every
	 * non-listener fd. Owned per pfd; dup() copies the list. */
	int *replica_fds;
	uint8_t replica_count;
	uint8_t *peek_buf;
	size_t peek_len;
	size_t peek_off;
};

struct nk_ep_entry {
	int used;
	int fd;
	uint32_t events;
	epoll_data_t data;
	uint32_t last_ready;
	int oneshot_armed;
	uint8_t in_ready;
};

struct nk_ep_table {
	int used;
	int epfd;
	int kernel_fds;
	int nk_fds;
	int max_slot;
	uint32_t kern_poll_skip;
	struct nk_ep_entry *entries;
	int *fd_slot;
	int *ready_q;
	uint64_t *kern_bits;
	int ready_head;
	int ready_tail;
	int ready_count;
};

static pthread_once_t g_init_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_nk_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_ep_mu = PTHREAD_MUTEX_INITIALIZER;
static __thread int g_in_preload = 0;

struct nk_cand_ep {
	int used;
	int epfd;
	int fd;
	uint32_t events;
	epoll_data_t data;
};

static struct nk_cand_ep g_cand_eps[NK_MAX_CAND_EPS];
static int g_cand_ep_count = 0;

static int g_enabled = 0;
static uint32_t g_spin_us = 50;
static uint16_t g_ports[NK_MAX_PORTS];
static size_t g_port_count = 0;
static uint32_t g_target_ip[NK_MAX_TARGETS];   /* host order */
static uint32_t g_target_len[NK_MAX_TARGETS];  /* CIDR prefix bits */
static size_t g_target_count = 0;
static struct in6_addr g_target6[NK_MAX_TARGETS]; /* IPv6 policy entries */
static uint32_t g_target6_len[NK_MAX_TARGETS];    /* CIDR prefix bits */
static size_t g_target6_count = 0;
/* Separate UDP opt-in policy: never shares NETKRAFT_CONNECT_TARGETS. */
static uint16_t g_udp_ports[NK_MAX_PORTS];
static size_t g_udp_port_count = 0;
static uint32_t g_udp_target_ip[NK_MAX_TARGETS];
static uint32_t g_udp_target_len[NK_MAX_TARGETS];
static size_t g_udp_target_count = 0;
static struct in6_addr g_udp_target6[NK_MAX_TARGETS];
static uint32_t g_udp_target6_len[NK_MAX_TARGETS];
static size_t g_udp_target6_count = 0;
static const struct netkraft_ffm_abi *g_abi = NULL;
static int g_null_fd = -1;
/* Shard view of the runtime, cached at init (ABI v2 slots 16..17). */
static int g_nk_shards = 1;
static int g_nk_fd_stride = 1;
/* Replica routing table: g_nk_replica_of[replica nk_fd] stores the
 * primary listener nk_fd + 1, 0 when the fd is no replica. Wake events
 * report a replica fd; the pump rewrites it to the primary so the
 * existing dup-fan-out path updates every app fd of that listener.
 * Written and read under g_nk_mu (ticket 81b723273a). */
static int g_nk_replica_of[NK_MAX_NK_FDS];

static struct nk_fd_info g_fds[NK_MAX_FDS];
static uint8_t g_is_nk[NK_MAX_FDS];
static uint8_t g_is_cand[NK_MAX_FDS];
static uint8_t g_is_udp[NK_MAX_FDS];
static uint8_t g_is_cand_udp[NK_MAX_FDS];
static uint8_t g_ep_has_nk[NK_MAX_FDS];
static int g_cleaned_up = 0;
static int g_nk_to_pfd[NK_MAX_NK_FDS];
static int g_nk_refcnt[NK_MAX_NK_FDS];
static uint8_t g_nk_rd_shutdown[NK_MAX_NK_FDS];
static int g_max_nk_pfd = -1;
static int g_max_tracked_fd = -1;
static struct nk_ep_table g_epolls[NK_MAX_EPOLLS];
static int g_max_ep_idx = -1;

static inline void set_ep_has_nk(int epfd, int nk_fds)
{
	if (epfd >= 0 && epfd < NK_MAX_FDS)
		__atomic_store_n(&g_ep_has_nk[epfd], nk_fds > 0 ? 1 : 0, __ATOMIC_RELEASE);
}

static inline void note_tracked_fd(int fd)
{
	int cur = __atomic_load_n(&g_max_tracked_fd, __ATOMIC_RELAXED);
	while (fd > cur && !__atomic_compare_exchange_n(&g_max_tracked_fd, &cur, fd, 1,
	                                                __ATOMIC_RELEASE, __ATOMIC_RELAXED))
		;
}

static void parse_port_list(const char *s, uint16_t *out, size_t *out_count)
{
	*out_count = 0;
	if (!s || s[0] == '\0')
		return;
	const char *p = s;
	while (*p && *out_count < NK_MAX_PORTS) {
		while (*p == ' ' || *p == '\t' || *p == ',')
			p++;
		if (!*p)
			break;
		char *end = NULL;
		unsigned long v = strtoul(p, &end, 10);
		if (end == p || v == 0 || v > 65535UL)
			break;
		out[(*out_count)++] = (uint16_t)v;
		p = end;
		while (*p == ' ' || *p == '\t')
			p++;
		if (*p == ',')
			p++;
	}
}

static void parse_target_ports(const char *s)
{
	parse_port_list(s, g_ports, &g_port_count);
}

static void parse_udp_ports(const char *s)
{
	parse_port_list(s, g_udp_ports, &g_udp_port_count);
}

static int port_is_target(uint16_t port)
{
	for (size_t i = 0; i < g_port_count; i++) {
		if (g_ports[i] == port)
			return 1;
	}
	return 0;
}

static int udp_port_is_target(uint16_t port)
{
	for (size_t i = 0; i < g_udp_port_count; i++) {
		if (g_udp_ports[i] == port)
			return 1;
	}
	return 0;
}

static int udp_policy_active(void)
{
	return (g_udp_port_count > 0 || g_udp_target_count > 0 || g_udp_target6_count > 0) ? 1 : 0;
}

/* Parse a comma list of IPv4 or IPv6 CIDRs or plain addresses.
 * A malformed entry is skipped. */
static void parse_target_list(const char *s,
                              uint32_t *ip4, uint32_t *len4, size_t *cnt4,
                              struct in6_addr *ip6, uint32_t *len6, size_t *cnt6)
{
	*cnt4 = 0;
	*cnt6 = 0;
	if (!s || s[0] == '\0')
		return;
	const char *p = s;
	while (*p && *cnt4 + *cnt6 < NK_MAX_TARGETS) {
		while (*p == ' ' || *p == '\t' || *p == ',')
			p++;
		if (!*p)
			break;
		char item[64];
		size_t n = 0;
		while (*p && *p != ',' && n + 1 < sizeof(item))
			item[n++] = *p++;
		item[n] = '\0';
		char *slash = strchr(item, '/');
		long len = -1;
		if (slash) {
			*slash = '\0';
			char *end = NULL;
			unsigned long v = strtoul(slash + 1, &end, 10);
			if (end == slash + 1 || *end != '\0')
				continue;
			len = (long)v;
		}
		struct in_addr ia;
		if (inet_pton(AF_INET, item, &ia) == 1) {
			if (len > 32)
				continue;
			ip4[*cnt4] = ntohl(ia.s_addr);
			len4[*cnt4] = (len < 0) ? 32u : (uint32_t)len;
			(*cnt4)++;
			continue;
		}
		struct in6_addr a6;
		if (inet_pton(AF_INET6, item, &a6) == 1) {
			if (len > 128)
				continue;
			ip6[*cnt6] = a6;
			len6[*cnt6] = (len < 0) ? 128u : (uint32_t)len;
			(*cnt6)++;
			continue;
		}
		/* Neither family parses: malformed, skipped. */
	}
}

static void parse_connect_targets(const char *s)
{
	parse_target_list(s, g_target_ip, g_target_len, &g_target_count,
	                  g_target6, g_target6_len, &g_target6_count);
}

static void parse_udp_targets(const char *s)
{
	parse_target_list(s, g_udp_target_ip, g_udp_target_len, &g_udp_target_count,
	                  g_udp_target6, g_udp_target6_len, &g_udp_target6_count);
}

static int target_list_matches_ip(const uint32_t *ips, const uint32_t *lens, size_t cnt,
                                  uint32_t ip_host)
{
	for (size_t i = 0; i < cnt; i++) {
		uint32_t mask = (lens[i] == 0) ? 0u : (0xFFFFFFFFu << (32 - lens[i]));
		if ((ip_host & mask) == (ips[i] & mask))
			return 1;
	}
	return 0;
}

static int target_list_matches_ip6(const struct in6_addr *ips, const uint32_t *lens, size_t cnt,
                                   const struct in6_addr *a6)
{
	for (size_t i = 0; i < cnt; i++) {
		uint32_t len = lens[i];
		size_t full = len / 8;
		if (memcmp(a6->s6_addr, ips[i].s6_addr, full) != 0)
			continue;
		uint32_t rest = len % 8;
		if (rest != 0) {
			uint8_t mask = (uint8_t)(0xFFu << (8 - rest));
			if ((a6->s6_addr[full] & mask) != (ips[i].s6_addr[full] & mask))
				continue;
		}
		return 1;
	}
	return 0;
}

/* True when the host-order IPv4 destination matches a policy entry. */
static int target_matches_ip(uint32_t ip_host)
{
	return target_list_matches_ip(g_target_ip, g_target_len, g_target_count, ip_host);
}

/* True when the IPv6 destination matches a policy IPv6 entry. */
static int target_matches_ip6(const struct in6_addr *a6)
{
	return target_list_matches_ip6(g_target6, g_target6_len, g_target6_count, a6);
}

static int udp_target_matches_ip(uint32_t ip_host)
{
	return target_list_matches_ip(g_udp_target_ip, g_udp_target_len, g_udp_target_count, ip_host);
}

static int udp_target_matches_ip6(const struct in6_addr *a6)
{
	return target_list_matches_ip6(g_udp_target6, g_udp_target6_len, g_udp_target6_count, a6);
}

static void atfork_prepare(void);
static void atfork_parent(void);
static void atfork_child(void);

/* Copies the resolved config-file policy into the shim tables (ticket
 * 014f621ccc). Call after netkraft_host_init_from_env() succeeds with
 * NETKRAFT_CONFIG set. The runtime parsed the file, applied the
 * per-key env-over-file precedence, and keeps the arrays alive until
 * shutdown, so the shim copies the values it needs. g_enabled
 * follows the same rule as the env path: v6 targets never enable. */
static void apply_config_policy(void)
{
	const struct netkraft_host_config_policy *pol = netkraft_host_config_policy();
	if (pol == NULL || pol->struct_size < sizeof(*pol))
		return;
	g_port_count = 0;
	if (pol->ports != NULL) {
		for (uint32_t i = 0; i < pol->port_count && g_port_count < NK_MAX_PORTS; i++)
			g_ports[g_port_count++] = pol->ports[i];
	}
	g_target_count = 0;
	if (pol->target4_ip_be != NULL) {
		for (uint32_t i = 0; i < pol->target4_count && g_target_count < NK_MAX_TARGETS; i++) {
			g_target_ip[g_target_count] = pol->target4_ip_be[i];
			g_target_len[g_target_count] = pol->target4_len[i];
			g_target_count++;
		}
	}
	g_target6_count = 0;
	if (pol->target6_ip != NULL) {
		for (uint32_t i = 0; i < pol->target6_count && g_target6_count < NK_MAX_TARGETS; i++) {
			memcpy(&g_target6[g_target6_count], pol->target6_ip + i * 16u, 16u);
			g_target6_len[g_target6_count] = pol->target6_len[i];
			g_target6_count++;
		}
	}
	if (pol->spin_set) {
		uint32_t sv = (pol->spin_us > NK_MAX_SPIN_US) ? NK_MAX_SPIN_US : pol->spin_us;
		g_spin_us = sv;
	}
	g_enabled = (g_port_count > 0 || g_target_count > 0 || udp_policy_active()) ? 1 : 0;
}

static void resolve_syms(void)
{
	g_in_preload = 1;
#define LOAD_SYM(name) real_##name = dlsym(RTLD_NEXT, #name)
	LOAD_SYM(socket);
	LOAD_SYM(bind);
	LOAD_SYM(connect);
	LOAD_SYM(listen);
	LOAD_SYM(accept);
	LOAD_SYM(accept4);
	LOAD_SYM(close);
	LOAD_SYM(dup);
	LOAD_SYM(dup2);
	LOAD_SYM(dup3);
	LOAD_SYM(close_range);
	LOAD_SYM(shutdown);
	LOAD_SYM(read);
	LOAD_SYM(__read_chk);
	LOAD_SYM(recv);
	LOAD_SYM(__recv_chk);
	LOAD_SYM(recvfrom);
	LOAD_SYM(__recvfrom_chk);
	LOAD_SYM(readv);
	LOAD_SYM(write);
	LOAD_SYM(send);
	LOAD_SYM(sendto);
	LOAD_SYM(writev);
	LOAD_SYM(setsockopt);
	LOAD_SYM(getsockopt);
	LOAD_SYM(getsockname);
	LOAD_SYM(getpeername);
	LOAD_SYM(fcntl);
	LOAD_SYM(fcntl64);
	LOAD_SYM(ioctl);
	LOAD_SYM(epoll_create);
	LOAD_SYM(epoll_create1);
	LOAD_SYM(epoll_ctl);
	LOAD_SYM(epoll_wait);
	LOAD_SYM(epoll_pwait);
	LOAD_SYM(poll);
	LOAD_SYM(__poll_chk);
	LOAD_SYM(ppoll);
	LOAD_SYM(__ppoll_chk);
	LOAD_SYM(select);
	LOAD_SYM(pselect);
	LOAD_SYM(recvmsg);
	LOAD_SYM(sendmsg);
	LOAD_SYM(sendmmsg);
	LOAD_SYM(recvmmsg);
#undef LOAD_SYM

	const char *spin_env = getenv("NETKRAFT_SPIN_US");
	if (spin_env && spin_env[0] != '\0' && spin_env[0] != '-') {
		char *end = NULL;
		errno = 0;
		unsigned long sv = strtoul(spin_env, &end, 10);
		if (errno == 0 && end != spin_env && *end == '\0') {
			if (sv > NK_MAX_SPIN_US)
				sv = NK_MAX_SPIN_US;
			g_spin_us = (uint32_t)sv;
		}
	}

	/* Policy and runtime activation run late, in ensure_activation,
	 * gated on the address family. This body is inside pthread_once:
	 * it must not call a wrapper that runs init, and it opens no
	 * device and reads no config. */
	/* Track fork state in a child forked after this init. Forks
	 * before init carry no shim state to track. */
	pthread_atfork(atfork_prepare, atfork_parent, atfork_child);
	g_in_preload = 0;
}

static pthread_mutex_t g_cfg_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_cfg_done = 0; /* set by ensure_activation, cleared in a contended fork child */

/* Family gate for activation (ticket 4e8e811a13). NetKraft policy
 * covers AF_INET and AF_INET6 only. Runtime init reads
 * NETKRAFT_CONFIG, opens the backend device, and creates the stats
 * file. A process that only opens AF_UNIX sockets must never pay
 * that cost: Chrome's crashpad handler inited first, opened the
 * exclusive tap device, and left NetworkService unable to promote.
 * Non-INET calls resolve the real entry points and pass through to
 * glibc with zero side effects. */
static inline int family_is_inet(int family)
{
	return (family == AF_INET || family == AF_INET6) ? 1 : 0;
}

/* The same gate for a caller-supplied address. A NULL or short
 * address carries no family. */
static inline int sockaddr_is_inet(const struct sockaddr *addr, socklen_t addrlen)
{
	if (addr == NULL || addrlen < (socklen_t)sizeof(sa_family_t))
		return 0;
	return family_is_inet((int)addr->sa_family);
}

/* Resolve the real entry points. Every hook runs this. It never
 * activates the runtime, so a non-INET call stays side-effect-free. */
static inline void ensure_syms(void)
{
	pthread_once(&g_init_once, resolve_syms);
}

/* Late activation (tickets 014f621ccc and 4e8e811a13). The caller
 * runs it only for INET work, only after the once-init finished, and
 * never inside resolve_syms: the runtime open path calls fcntl() and
 * close(), and every shim wrapper resolves symbols first. Reenter-
 * ing pthread_once from the same thread inside its own init blocks
 * forever. g_in_preload keeps the calls made during this init on the
 * glibc path. A failed init leaves the shim in full passthrough,
 * with no notice. NETKRAFT_CONFIG names one flat JSON file. The
 * runtime parses it, so this path starts the runtime and reads the
 * resolved policy from netkraft_host_config_policy(). Per key, an
 * environment value wins over a file value. Without that variable,
 * the NETKRAFT_* environment policy applies here. The backend device
 * then opens lazily at the first promotion through
 * ensure_runtime_locked. Before this ran, the shim is fully inert. */
static void ensure_activation(void)
{
	pthread_mutex_lock(&g_cfg_mu);
	if (g_cfg_done) {
		pthread_mutex_unlock(&g_cfg_mu);
		return;
	}
	g_cfg_done = 1;
	g_in_preload = 1;
	const char *cfg_path = getenv("NETKRAFT_CONFIG");
	if (cfg_path != NULL) {
		g_abi = netkraft_host_init_from_env();
		if (g_abi != NULL) {
			int ns = (g_abi->shard_count != NULL) ? g_abi->shard_count() : 1;
			if (ns < 1)
				ns = 1;
			if (ns > NK_MAX_SHARDS)
				ns = NK_MAX_SHARDS;
			g_nk_shards = ns;
			int st = (g_abi->fd_stride != NULL) ? g_abi->fd_stride() : 0;
			g_nk_fd_stride = (st > 0) ? st : 1;
			parse_udp_ports(getenv("NETKRAFT_UDP_PORTS"));
			parse_udp_targets(getenv("NETKRAFT_UDP_TARGETS"));
			apply_config_policy();
			if (isatty(2)) {
				if (udp_policy_active())
					fputs("netkraft-preload: TCP and UDP acceleration enabled.\n", stderr);
				else
					fputs("netkraft-preload: TCP-only acceleration. UDP and other socket families pass through to the kernel.\n",
					      stderr);
			}
		}
	} else {
		const char *backend = getenv("NETKRAFT_BACKEND");
		if (backend && backend[0] != '\0') {
			parse_target_ports(getenv("NETKRAFT_PORTS"));
			parse_connect_targets(getenv("NETKRAFT_CONNECT_TARGETS"));
			parse_udp_ports(getenv("NETKRAFT_UDP_PORTS"));
			parse_udp_targets(getenv("NETKRAFT_UDP_TARGETS"));
			g_enabled = (g_port_count > 0 || g_target_count > 0 || udp_policy_active()) ? 1 : 0;
			if (isatty(2)) {
				if (udp_policy_active())
					fputs("netkraft-preload: TCP and UDP acceleration enabled.\n", stderr);
				else
					fputs("netkraft-preload: TCP-only acceleration. UDP and other socket families pass through to the kernel.\n",
					      stderr);
			}
		}
	}
	g_in_preload = 0;
	pthread_mutex_unlock(&g_cfg_mu);
}

/* Full activation: symbol resolution plus the one-time policy and
 * runtime start. Call it only behind the family gate above (ticket
 * 4e8e811a13). Bookkeeping paths call ensure_syms() instead. */
static inline void ensure_init(void)
{
	pthread_once(&g_init_once, resolve_syms);
	if (!g_in_preload && !g_cfg_done)
		ensure_activation();
}

static int ensure_runtime_locked(void)
{
	if (g_abi != NULL)
		return 0;
	if (g_null_fd < 0)
		g_null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	g_abi = netkraft_host_init_from_env();
	if (g_abi == NULL)
		return -1;
	/* Cache the shard view. pump_nk_locked loops this count, and the
	 * shutdown path routes its flush through the fd stride. */
	int ns = (g_abi->shard_count != NULL) ? g_abi->shard_count() : 1;
	if (ns < 1)
		ns = 1;
	if (ns > NK_MAX_SHARDS)
		ns = NK_MAX_SHARDS;
	g_nk_shards = ns;
	int st = (g_abi->fd_stride != NULL) ? g_abi->fd_stride() : 0;
	g_nk_fd_stride = (st > 0) ? st : 1;
	return 0;
}

/* pthread_atfork handlers (tickets ef83ee7b32, 7b3d5d4676, and
 * 3db3c94128). fork() copies the shim tables but no NetKraft runtime
 * thread. The prepare handler runs in the forking thread before the
 * copy. It tries both mutexes without blocking, so it can never
 * deadlock against a stuck thread. Both free means no shim call is in
 * flight: the fork is quiescent and the child may keep the state. A
 * failed trylock means the fork raced an in-flight call. Handlers use
 * no malloc. A contended child drops its runtime reference, demotes
 * the inherited fds, and re-arms init: its next shim call builds a
 * fresh runtime in the caller context, so a new socket still promotes. */
static int g_fork_quiet = 0; /* 1 between handlers when both locks were taken */

static void atfork_prepare(void)
{
	int nk = (pthread_mutex_trylock(&g_nk_mu) == 0);
	int ep = 0;
	if (nk) {
		ep = (pthread_mutex_trylock(&g_ep_mu) == 0);
		if (!ep)
			pthread_mutex_unlock(&g_nk_mu);
	}
	g_fork_quiet = (nk && ep) ? 1 : 0;
}

static void atfork_parent(void)
{
	if (g_fork_quiet) {
		pthread_mutex_unlock(&g_nk_mu);
		pthread_mutex_unlock(&g_ep_mu);
	}
	g_fork_quiet = 0;
}

/* Runs in the child alone. */
static void atfork_child(void)
{
	int quiet = g_fork_quiet;
	g_fork_quiet = 0;
	/* Only one thread exists here. Start both mutexes fresh and
	 * unlocked so the child cannot block on a lock from the parent. */
	pthread_mutex_init(&g_nk_mu, NULL);
	pthread_mutex_init(&g_ep_mu, NULL);
	g_in_preload = 0;
	__atomic_store_n(&g_cleaned_up, 0, __ATOMIC_RELEASE);
	if (quiet) {
		/* Quiescent fork: keep g_abi, the fd tables, and the epoll
		 * tables. The runtime memory is intact in this copy. The
		 * child drives the stack inline from its own syscalls, so
		 * an inherited promoted listener keeps accepting, like an
		 * nginx worker on the listener its master promoted. */
		return;
	}
	/* The runtime died with the parent's threads. Do not touch the
	 * inherited runtime memory: a shutdown would drive dead state and
	 * could block on a lock a vanished thread held. Drop every
	 * reference to it instead. That export only stores module globals:
	 * no lock, no malloc, no syscall, so it stays safe here. */
	netkraft_host_forget_runtime();
	g_abi = NULL;
	/* Re-arm activation. The child's first INET shim call re-runs
	 * ensure_activation and re-reads the resolved policy from the
	 * JSON file or the environment, exactly like the parent did at
	 * init. The env path starts the
	 * fresh runtime lazily through ensure_runtime_locked, in the
	 * caller context, where locks and malloc are usable again. */
	pthread_mutex_init(&g_cfg_mu, NULL);
	g_cfg_done = 0;
	/* Demote every inherited fd. Data-path calls then pass to glibc
	 * and the kernel backing fd, which the child owns. An established
	 * inherited connection cannot be resumed blind in the fresh
	 * runtime, so it keeps the kernel path for its whole life. */
	memset(g_is_nk, 0, sizeof(g_is_nk));
	memset(g_is_cand, 0, sizeof(g_is_cand));
	memset(g_is_udp, 0, sizeof(g_is_udp));
	memset(g_is_cand_udp, 0, sizeof(g_is_cand_udp));
	memset(g_ep_has_nk, 0, sizeof(g_ep_has_nk));
	memset(g_nk_to_pfd, 0, sizeof(g_nk_to_pfd));
	memset(g_nk_refcnt, 0, sizeof(g_nk_refcnt));
	memset(g_nk_rd_shutdown, 0, sizeof(g_nk_rd_shutdown));
	memset(g_cand_eps, 0, sizeof(g_cand_eps));
	g_cand_ep_count = 0;
	memset(g_nk_replica_of, 0, sizeof(g_nk_replica_of));
	g_max_nk_pfd = -1;
	int max_fd = __atomic_load_n(&g_max_tracked_fd, __ATOMIC_RELAXED);
	if (max_fd >= NK_MAX_FDS)
		max_fd = NK_MAX_FDS - 1;
	if (max_fd >= 0)
		memset(g_fds, 0, (size_t)(max_fd + 1) * sizeof(g_fds[0]));
	/* Kernel epoll instances survive the fork. Drop only the shim's
	 * NetKraft bookkeeping so waits take the glibc path. */
	for (int i = 0; i <= g_max_ep_idx && i < NK_MAX_EPOLLS; i++) {
		struct nk_ep_table *t = &g_epolls[i];
		if (!t->used)
			continue;
		t->nk_fds = 0;
		t->ready_head = 0;
		t->ready_tail = 0;
		t->ready_count = 0;
	}
}

__attribute__((destructor))
static void preload_cleanup(void)
{
	if (__atomic_exchange_n(&g_cleaned_up, 1, __ATOMIC_ACQ_REL) != 0)
		return;
	g_in_preload = 1;
	pthread_mutex_lock(&g_nk_mu);
	if (g_abi != NULL) {
		netkraft_host_shutdown();
		g_abi = NULL;
	}
	if (g_null_fd >= 0 && real_close != NULL) {
		real_close(g_null_fd);
		g_null_fd = -1;
	}
	memset(g_is_nk, 0, sizeof(g_is_nk));
	memset(g_is_cand, 0, sizeof(g_is_cand));
	memset(g_is_udp, 0, sizeof(g_is_udp));
	memset(g_is_cand_udp, 0, sizeof(g_is_cand_udp));
	memset(g_ep_has_nk, 0, sizeof(g_ep_has_nk));
	memset(g_nk_to_pfd, 0, sizeof(g_nk_to_pfd));
	memset(g_nk_refcnt, 0, sizeof(g_nk_refcnt));
	memset(g_nk_rd_shutdown, 0, sizeof(g_nk_rd_shutdown));
	memset(g_cand_eps, 0, sizeof(g_cand_eps));
	g_cand_ep_count = 0;
	g_max_nk_pfd = -1;
	__atomic_store_n(&g_max_tracked_fd, -1, __ATOMIC_RELEASE);
	pthread_mutex_unlock(&g_nk_mu);
	pthread_mutex_lock(&g_ep_mu);
	for (int i = 0; i < NK_MAX_EPOLLS; i++) {
		free(g_epolls[i].entries);
		free(g_epolls[i].fd_slot);
		free(g_epolls[i].ready_q);
		free(g_epolls[i].kern_bits);
		g_epolls[i].entries = NULL;
		g_epolls[i].fd_slot = NULL;
		g_epolls[i].ready_q = NULL;
		g_epolls[i].kern_bits = NULL;
		g_epolls[i].ready_head = 0;
		g_epolls[i].ready_tail = 0;
		g_epolls[i].ready_count = 0;
		g_epolls[i].used = 0;
	}
	g_max_ep_idx = -1;
	pthread_mutex_unlock(&g_ep_mu);
}

static inline int is_nk_fd(int fd)
{
	return (fd >= 0 && fd < NK_MAX_FDS
	        && __atomic_load_n(&g_is_nk[fd], __ATOMIC_ACQUIRE) != 0);
}

static inline int is_nk_udp_fd(int fd)
{
	return (fd >= 0 && fd < NK_MAX_FDS
	        && __atomic_load_n(&g_is_nk[fd], __ATOMIC_ACQUIRE) != 0
	        && __atomic_load_n(&g_is_udp[fd], __ATOMIC_ACQUIRE) != 0);
}

static inline int is_cand_udp_fd(int fd)
{
	return (fd >= 0 && fd < NK_MAX_FDS
	        && __atomic_load_n(&g_is_nk[fd], __ATOMIC_ACQUIRE) == 0
	        && __atomic_load_n(&g_is_cand_udp[fd], __ATOMIC_ACQUIRE) != 0);
}

static uint64_t now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int sleep_us(long us)
{
	if (us <= 0)
		return 0;
	struct timespec req;
	req.tv_sec = us / 1000000L;
	req.tv_nsec = (us % 1000000L) * 1000L;
	if (nanosleep(&req, NULL) < 0 && errno == EINTR)
		return -1;
	return 0;
}

static uint32_t nk_ready_to_epoll(int r)
{
	uint32_t ev = 0;
	if (r & NK_FFM_READY_READABLE)
		ev |= EPOLLIN;
	if (r & NK_FFM_READY_WRITABLE)
		ev |= EPOLLOUT;
	if (r & NK_FFM_READY_ERROR)
		ev |= EPOLLERR | EPOLLHUP;
	return ev;
}

static short nk_ready_to_poll(int r)
{
	short ev = 0;
	if (r & NK_FFM_READY_READABLE)
		ev |= POLLIN | POLLRDNORM;
	if (r & NK_FFM_READY_WRITABLE)
		ev |= POLLOUT | POLLWRNORM;
	if (r & NK_FFM_READY_ERROR)
		ev |= POLLERR | POLLHUP;
	return ev;
}

/* ABI readiness for one tracked fd, ORed with the readiness of its
 * listener replicas (ticket 81b723273a). On a multi-queue runtime a
 * completed handshake sits in the backlog of the replica that owns the
 * flow's shard, while the shard-0 primary stays empty. The caller
 * holds g_nk_mu. */
static int nk_ready_any_locked(int fd)
{
	int r = g_abi->ready(g_fds[fd].nk_fd);
	for (uint8_t i = 0; i < g_fds[fd].replica_count; i++)
		r |= g_abi->ready(g_fds[fd].replica_fds[i]);
	return r;
}

/* Readiness for a tracked fd, plus connect() state. A handshake in
 * flight reports nothing until it finishes. A latched connect error
 * adds POLLERR so POLLOUT waiters wake and read SO_ERROR. */
static int nk_poll_ready(int fd)
{
	if (g_fds[fd].tfo_deferred) {
		int ev = POLLOUT | POLLWRNORM;
		if (__atomic_load_n(&g_fds[fd].so_error, __ATOMIC_ACQUIRE) != 0)
			ev |= POLLERR | POLLHUP;
		return ev;
	}
	int r = nk_ready_any_locked(fd);
	if (g_fds[fd].conn_state == NK_CONNECT_IN_FLIGHT && r == 0)
		return 0;
	if (g_fds[fd].tfo_early_sent && g_fds[fd].conn_state == NK_CONNECT_IN_FLIGHT
	    && r != 0 && !(r & NK_FFM_READY_ERROR))
		g_fds[fd].conn_state = NK_CONNECT_DONE;
	int ev = nk_ready_to_poll(r);
	if (__atomic_load_n(&g_fds[fd].so_error, __ATOMIC_ACQUIRE) != 0)
		ev |= POLLERR | POLLHUP;
	return ev;
}

/* Epoll view of nk_poll_ready. Same connect() state rules. */
static uint32_t nk_epoll_ready(int fd)
{
	if (g_fds[fd].tfo_deferred) {
		uint32_t ev = EPOLLOUT;
		if (__atomic_load_n(&g_fds[fd].so_error, __ATOMIC_ACQUIRE) != 0)
			ev |= EPOLLERR | EPOLLHUP;
		return ev;
	}
	int r = nk_ready_any_locked(fd);
	if (g_fds[fd].conn_state == NK_CONNECT_IN_FLIGHT && r == 0)
		return 0;
	if (g_fds[fd].tfo_early_sent && g_fds[fd].conn_state == NK_CONNECT_IN_FLIGHT
	    && r != 0 && !(r & NK_FFM_READY_ERROR))
		g_fds[fd].conn_state = NK_CONNECT_DONE;
	uint32_t ev = nk_ready_to_epoll(r);
	if (__atomic_load_n(&g_fds[fd].so_error, __ATOMIC_ACQUIRE) != 0)
		ev |= EPOLLERR | EPOLLHUP;
	return ev;
}

static void ep_push_ready_locked(struct nk_ep_table *t, int slot)
{
	if (!t->ready_q || t->entries[slot].in_ready || t->ready_count >= NK_MAX_EP_FDS)
		return;
	t->entries[slot].in_ready = 1;
	t->ready_q[t->ready_tail] = slot;
	t->ready_tail = (t->ready_tail + 1) % NK_MAX_EP_FDS;
	t->ready_count++;
}

static void ep_update_entry_locked(struct nk_ep_table *t, int slot, uint32_t cur)
{
	struct nk_ep_entry *e = &t->entries[slot];
	if (!e->used)
		return;
	if (e->events & EPOLLET) {
		e->last_ready &= cur;
		if ((!(e->events & EPOLLONESHOT) || e->oneshot_armed)
		    && (((cur & e->events) & ~e->last_ready) != 0)) {
			ep_push_ready_locked(t, slot);
		}
		return;
	}
	if ((!(e->events & EPOLLONESHOT) || e->oneshot_armed)
	    && ((cur & e->events) != 0)) {
		ep_push_ready_locked(t, slot);
	}
}

static void ep_clear_edge_bit(int fd, uint32_t bit)
{
	if (fd < 0 || fd >= NK_MAX_FDS)
		return;
	pthread_mutex_lock(&g_ep_mu);
	for (int i = 0; i <= g_max_ep_idx; i++) {
		struct nk_ep_table *t = &g_epolls[i];
		if (!t->used || !t->fd_slot || !t->entries)
			continue;
		int sp1 = t->fd_slot[fd];
		if (sp1 <= 0)
			continue;
		struct nk_ep_entry *e = &t->entries[sp1 - 1];
		if (e->used && (e->events & EPOLLET))
			e->last_ready &= ~bit;
	}
	pthread_mutex_unlock(&g_ep_mu);
}

static void ep_latch_so_error(int fd, int err)
{
	if (fd < 0 || fd >= NK_MAX_FDS || err <= 0)
		return;
	int expected = 0;
	__atomic_compare_exchange_n(&g_fds[fd].so_error, &expected, err, 0,
	                            __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}

/* Overwrite the latched errno. connect() uses this so a handshake
 * failure reports its real cause instead of the pump's ECONNRESET. */
static void ep_latch_so_error_force(int fd, int err)
{
	if (fd < 0 || fd >= NK_MAX_FDS || err <= 0)
		return;
	__atomic_store_n(&g_fds[fd].so_error, err, __ATOMIC_RELEASE);
}

/* Caller holds g_nk_mu and g_ep_mu. */
static void ep_enqueue_dirty_locked(int nk_fd, int rmask)
{
	if (nk_fd < 0 || nk_fd >= NK_MAX_NK_FDS)
		return;
	uint32_t cur = nk_ready_to_epoll(rmask);
	int refs = g_nk_refcnt[nk_fd];
	if (refs <= 1) {
		int pfd_p1 = g_nk_to_pfd[nk_fd];
		if (pfd_p1 <= 0)
			return;
		int pfd = pfd_p1 - 1;
		if (rmask & NK_FFM_READY_ERROR) {
			int se = (g_abi != NULL && g_abi->so_error != NULL)
			          ? g_abi->so_error(nk_fd) : 0;
			ep_latch_so_error(pfd, se > 0 ? se : ECONNRESET);
		}
		for (int i = 0; i <= g_max_ep_idx; i++) {
			struct nk_ep_table *t = &g_epolls[i];
			if (!t->used || !t->fd_slot || !t->entries)
				continue;
			int sp1 = t->fd_slot[pfd];
			if (sp1 <= 0)
				continue;
			ep_update_entry_locked(t, sp1 - 1, cur);
		}
		return;
	}
	for (int i = 0; i <= g_max_ep_idx; i++) {
		struct nk_ep_table *t = &g_epolls[i];
		if (!t->used || !t->entries)
			continue;
		for (int j = 0; j <= t->max_slot; j++) {
			struct nk_ep_entry *e = &t->entries[j];
			if (!e->used || !is_nk_fd(e->fd) || g_fds[e->fd].nk_fd != nk_fd)
				continue;
			if (rmask & NK_FFM_READY_ERROR) {
				int se = (g_abi != NULL && g_abi->so_error != NULL)
			          ? g_abi->so_error(nk_fd) : 0;
				ep_latch_so_error(e->fd, se > 0 ? se : ECONNRESET);
			}
			ep_update_entry_locked(t, j, cur);
		}
	}
}

/* Caller holds g_nk_mu and must NOT already hold g_ep_mu.
 * Pump every registered shard, not only shard 0 (ticket 81b723273a).
 * On an AF_XDP multi-queue runtime the steer BPF lands a flow on the
 * RSS-chosen queue s, so shard s completes the handshake and raises
 * wake events that shard 0 never sees. Readiness for a replica listener
 * is rewritten to its primary fd, so one fan-out path serves both.
 * Cost pacing: one pass over the shards per pump call. The callers'
 * wait loops keep the 200 us sleep between pumps, so idle CPU grows
 * only by the cheap empty-ring poll per shard, not by new sleep-free
 * rounds. Extra rounds run only while some shard still fills a full
 * batch, which is busy-path traffic. */
static void pump_nk_locked(void)
{
	if (g_abi == NULL)
		return;
	int pairs[256];
	int ns = g_nk_shards;
	for (int round = 0; round < 4; round++) {
		int full = 0;
		for (int s = 0; s < ns; s++) {
			int n = g_abi->poll_events_shard(s, pairs, 128);
			if (n <= 0)
				continue;
			pthread_mutex_lock(&g_ep_mu);
			for (int k = 0; k < n; k++) {
				int efd = pairs[k * 2];
				int routed = efd;
				if (efd >= 0 && efd < NK_MAX_NK_FDS
				    && g_nk_replica_of[efd] > 0)
					routed = g_nk_replica_of[efd] - 1;
				ep_enqueue_dirty_locked(routed, pairs[k * 2 + 1]);
			}
			pthread_mutex_unlock(&g_ep_mu);
			if (n >= 128)
				full = 1;
		}
		if (!full)
			break;
	}
}

/* ------------------------------------------------------------------------- */
/* Epoll tracking table                                                      */
/* ------------------------------------------------------------------------- */

static struct nk_ep_table *ep_find_locked(int epfd, int create)
{
	int free_idx = -1;
	for (int i = 0; i < NK_MAX_EPOLLS; i++) {
		if (g_epolls[i].used && g_epolls[i].epfd == epfd)
			return &g_epolls[i];
		if (!g_epolls[i].used && free_idx < 0)
			free_idx = i;
	}
	if (!create || free_idx < 0)
		return NULL;
	struct nk_ep_table *t = &g_epolls[free_idx];
	t->used = 1;
	t->epfd = epfd;
	t->kernel_fds = 0;
	t->nk_fds = 0;
	t->max_slot = -1;
	t->kern_poll_skip = 0;
	t->entries = NULL;
	t->fd_slot = NULL;
	t->ready_q = NULL;
	t->kern_bits = NULL;
	t->ready_head = 0;
	t->ready_tail = 0;
	t->ready_count = 0;
	if (free_idx > g_max_ep_idx)
		g_max_ep_idx = free_idx;
	return t;
}

static void cand_ep_remove_fd_locked(int fd)
{
	if (g_cand_ep_count == 0)
		return;
	for (int i = 0; i < NK_MAX_CAND_EPS; i++) {
		if (g_cand_eps[i].used && g_cand_eps[i].fd == fd) {
			g_cand_eps[i].used = 0;
			if (g_cand_ep_count > 0)
				g_cand_ep_count--;
		}
	}
}

static void cand_ep_remove_epfd_locked(int epfd)
{
	if (g_cand_ep_count == 0)
		return;
	for (int i = 0; i < NK_MAX_CAND_EPS; i++) {
		if (g_cand_eps[i].used && g_cand_eps[i].epfd == epfd) {
			g_cand_eps[i].used = 0;
			if (g_cand_ep_count > 0)
				g_cand_ep_count--;
		}
	}
}

static void cand_ep_update_locked(int epfd, int op, int fd, const struct epoll_event *ev)
{
	int match = -1;
	int free_idx = -1;
	for (int i = 0; i < NK_MAX_CAND_EPS; i++) {
		if (g_cand_eps[i].used && g_cand_eps[i].epfd == epfd && g_cand_eps[i].fd == fd) {
			match = i;
			break;
		}
		if (!g_cand_eps[i].used && free_idx < 0)
			free_idx = i;
	}
	if (op == EPOLL_CTL_DEL) {
		if (match >= 0) {
			g_cand_eps[match].used = 0;
			if (g_cand_ep_count > 0)
				g_cand_ep_count--;
		}
		return;
	}
	if (!ev)
		return;
	int idx = (match >= 0) ? match : free_idx;
	if (idx < 0)
		return;
	if (match < 0)
		g_cand_ep_count++;
	g_cand_eps[idx].used = 1;
	g_cand_eps[idx].epfd = epfd;
	g_cand_eps[idx].fd = fd;
	g_cand_eps[idx].events = ev->events;
	g_cand_eps[idx].data = ev->data;
}

static void ep_remove_fd_all(int fd)
{
	if (fd < 0 || fd >= NK_MAX_FDS)
		return;
	pthread_mutex_lock(&g_ep_mu);
	cand_ep_remove_fd_locked(fd);
	for (int i = 0; i <= g_max_ep_idx; i++) {
		struct nk_ep_table *t = &g_epolls[i];
		if (!t->used)
			continue;
		if (t->kern_bits) {
			int w = fd / 64;
			uint64_t m = 1ULL << (fd & 63);
			if (t->kern_bits[w] & m) {
				t->kern_bits[w] &= ~m;
				if (t->kernel_fds > 0)
					t->kernel_fds--;
			}
		}
		if (!t->entries || !t->fd_slot)
			continue;
		int sp1 = t->fd_slot[fd];
		if (sp1 > 0) {
			int slot = sp1 - 1;
			t->fd_slot[fd] = 0;
			if (t->entries[slot].used) {
				t->entries[slot].used = 0;
				if (t->nk_fds > 0)
					t->nk_fds--;
				set_ep_has_nk(t->epfd, t->nk_fds);
			}
			while (t->max_slot >= 0 && !t->entries[t->max_slot].used)
				t->max_slot--;
		}
	}
	__atomic_store_n(&g_fds[fd].epoll_refs, 0, __ATOMIC_RELEASE);
	pthread_mutex_unlock(&g_ep_mu);
}

static void ep_drop_epfd(int epfd)
{
	pthread_mutex_lock(&g_ep_mu);
	cand_ep_remove_epfd_locked(epfd);
	for (int i = 0; i <= g_max_ep_idx; i++) {
		if (g_epolls[i].used && g_epolls[i].epfd == epfd) {
			if (g_epolls[i].entries) {
				for (int j = 0; j <= g_epolls[i].max_slot; j++) {
					struct nk_ep_entry *e = &g_epolls[i].entries[j];
					if (e->used && e->fd >= 0 && e->fd < NK_MAX_FDS) {
						if (__atomic_load_n(&g_fds[e->fd].epoll_refs, __ATOMIC_RELAXED) > 0)
							__atomic_fetch_sub(&g_fds[e->fd].epoll_refs, 1, __ATOMIC_RELEASE);
					}
				}
			}
			free(g_epolls[i].entries);
			free(g_epolls[i].fd_slot);
			free(g_epolls[i].ready_q);
			free(g_epolls[i].kern_bits);
			g_epolls[i].entries = NULL;
			g_epolls[i].fd_slot = NULL;
			g_epolls[i].ready_q = NULL;
			g_epolls[i].kern_bits = NULL;
			g_epolls[i].ready_head = 0;
			g_epolls[i].ready_tail = 0;
			g_epolls[i].ready_count = 0;
			g_epolls[i].used = 0;
			set_ep_has_nk(epfd, 0);
			g_epolls[i].epfd = -1;
			g_epolls[i].kernel_fds = 0;
			g_epolls[i].nk_fds = 0;
			g_epolls[i].max_slot = -1;
			g_epolls[i].kern_poll_skip = 0;
		}
	}
	while (g_max_ep_idx >= 0 && !g_epolls[g_max_ep_idx].used)
		g_max_ep_idx--;
	pthread_mutex_unlock(&g_ep_mu);
}

static int ep_ctl_nk(int epfd, int op, int fd, struct epoll_event *ev)
{
	int need_nk = (op == EPOLL_CTL_ADD || op == EPOLL_CTL_MOD);
	if (need_nk)
		pthread_mutex_lock(&g_nk_mu);
	pthread_mutex_lock(&g_ep_mu);
	struct nk_ep_table *t = ep_find_locked(epfd, op == EPOLL_CTL_ADD);
	if (!t) {
		pthread_mutex_unlock(&g_ep_mu);
		if (need_nk)
			pthread_mutex_unlock(&g_nk_mu);
		errno = (op == EPOLL_CTL_ADD) ? ENOMEM : ENOENT;
		return -1;
	}
	if (!t->entries && op == EPOLL_CTL_ADD) {
		struct nk_ep_entry *entries = calloc(NK_MAX_EP_FDS, sizeof(struct nk_ep_entry));
		int *fd_slot = calloc(NK_MAX_FDS, sizeof(int));
		int *ready_q = calloc(NK_MAX_EP_FDS, sizeof(int));
		if (!entries || !fd_slot || !ready_q) {
			free(entries);
			free(fd_slot);
			free(ready_q);
			pthread_mutex_unlock(&g_ep_mu);
			if (need_nk)
				pthread_mutex_unlock(&g_nk_mu);
			errno = ENOMEM;
			return -1;
		}
		t->entries = entries;
		t->fd_slot = fd_slot;
		t->ready_q = ready_q;
		t->ready_head = 0;
		t->ready_tail = 0;
		t->ready_count = 0;
	}
	if (!t->entries || !t->fd_slot) {
		pthread_mutex_unlock(&g_ep_mu);
		if (need_nk)
			pthread_mutex_unlock(&g_nk_mu);
		errno = ENOENT;
		return -1;
	}

	int sp1 = (fd >= 0 && fd < NK_MAX_FDS) ? t->fd_slot[fd] : 0;
	int match = (sp1 > 0) ? (sp1 - 1) : -1;

	if (op == EPOLL_CTL_ADD) {
		if (!ev) {
			pthread_mutex_unlock(&g_ep_mu);
			pthread_mutex_unlock(&g_nk_mu);
			errno = EINVAL;
			return -1;
		}
		if (match >= 0) {
			pthread_mutex_unlock(&g_ep_mu);
			pthread_mutex_unlock(&g_nk_mu);
			errno = EEXIST;
			return -1;
		}
		int free_slot = -1;
		for (int j = 0; j < NK_MAX_EP_FDS; j++) {
			if (!t->entries[j].used) {
				free_slot = j;
				break;
			}
		}
		if (free_slot < 0) {
			pthread_mutex_unlock(&g_ep_mu);
			pthread_mutex_unlock(&g_nk_mu);
			errno = ENOSPC;
			return -1;
		}
		uint8_t was_in_ready = t->entries[free_slot].in_ready;
		t->entries[free_slot].used = 1;
		t->entries[free_slot].fd = fd;
		t->entries[free_slot].events = ev->events | EPOLLERR | EPOLLHUP;
		t->entries[free_slot].data = ev->data;
		t->entries[free_slot].last_ready = 0;
		t->entries[free_slot].oneshot_armed = 1;
		t->entries[free_slot].in_ready = was_in_ready;
		t->fd_slot[fd] = free_slot + 1;
		if (free_slot > t->max_slot)
			t->max_slot = free_slot;
		t->nk_fds++;
		set_ep_has_nk(t->epfd, t->nk_fds);
		__atomic_fetch_add(&g_fds[fd].epoll_refs, 1, __ATOMIC_RELEASE);
		if (g_abi && is_nk_fd(fd)) {
			uint32_t cur = nk_epoll_ready(fd);
			if ((cur & t->entries[free_slot].events) != 0)
				ep_push_ready_locked(t, free_slot);
		}
		pthread_mutex_unlock(&g_ep_mu);
		pthread_mutex_unlock(&g_nk_mu);
		return 0;
	}
	if (op == EPOLL_CTL_MOD) {
		if (!ev) {
			pthread_mutex_unlock(&g_ep_mu);
			pthread_mutex_unlock(&g_nk_mu);
			errno = EINVAL;
			return -1;
		}
		if (match < 0) {
			pthread_mutex_unlock(&g_ep_mu);
			pthread_mutex_unlock(&g_nk_mu);
			errno = ENOENT;
			return -1;
		}
		t->entries[match].events = ev->events | EPOLLERR | EPOLLHUP;
		t->entries[match].data = ev->data;
		t->entries[match].last_ready = 0;
		t->entries[match].oneshot_armed = 1;
		if (g_abi && is_nk_fd(fd)) {
			uint32_t cur = nk_epoll_ready(fd);
			if ((cur & t->entries[match].events) != 0)
				ep_push_ready_locked(t, match);
		}
		pthread_mutex_unlock(&g_ep_mu);
		pthread_mutex_unlock(&g_nk_mu);
		return 0;
	}
	if (op == EPOLL_CTL_DEL) {
		if (match < 0) {
			pthread_mutex_unlock(&g_ep_mu);
			errno = ENOENT;
			return -1;
		}
		t->fd_slot[fd] = 0;
		t->entries[match].used = 0;
		if (t->nk_fds > 0)
			t->nk_fds--;
		set_ep_has_nk(t->epfd, t->nk_fds);
		if (__atomic_load_n(&g_fds[fd].epoll_refs, __ATOMIC_RELAXED) > 0)
			__atomic_fetch_sub(&g_fds[fd].epoll_refs, 1, __ATOMIC_RELEASE);
		while (t->max_slot >= 0 && !t->entries[t->max_slot].used)
			t->max_slot--;
		pthread_mutex_unlock(&g_ep_mu);
		return 0;
	}
	pthread_mutex_unlock(&g_ep_mu);
	if (need_nk)
		pthread_mutex_unlock(&g_nk_mu);
	errno = EINVAL;
	return -1;
}

static int collect_nk_epoll_events(struct nk_ep_table *t, struct epoll_event *out, int maxev)
{
	int count = 0;
	if (!t->entries || maxev <= 0)
		return 0;

	pthread_mutex_lock(&g_nk_mu);
	pump_nk_locked();
	pthread_mutex_lock(&g_ep_mu);
	if (!t->used || !t->entries || !t->ready_q || t->ready_count == 0) {
		pthread_mutex_unlock(&g_ep_mu);
		pthread_mutex_unlock(&g_nk_mu);
		return 0;
	}
	int to_check = t->ready_count;
	while (to_check > 0 && count < maxev && t->ready_count > 0) {
		int slot = t->ready_q[t->ready_head];
		t->ready_head = (t->ready_head + 1) % NK_MAX_EP_FDS;
		t->ready_count--;
		to_check--;
		struct nk_ep_entry *e = &t->entries[slot];
		e->in_ready = 0;
		if (!e->used || !is_nk_fd(e->fd))
			continue;
		if ((e->events & EPOLLONESHOT) && !e->oneshot_armed)
			continue;
		int rmask = nk_ready_any_locked(e->fd);
		if (rmask & NK_FFM_READY_ERROR) {
			/* Prefer the real sticky errno over a generic ECONNRESET. */
			int se = (g_abi->so_error != NULL)
			         ? g_abi->so_error(g_fds[e->fd].nk_fd) : 0;
			ep_latch_so_error(e->fd, se > 0 ? se : ECONNRESET);
		}
		uint32_t cur = nk_epoll_ready(e->fd);
		uint32_t want = e->events;
		uint32_t fire = (want & EPOLLET) ? ((cur & want) & ~e->last_ready) : (cur & want);
		e->last_ready = cur;
		if (fire != 0) {
			out[count].events = fire;
			out[count].data = e->data;
			count++;
			if (want & EPOLLONESHOT)
				e->oneshot_armed = 0;
			else if (!(want & EPOLLET))
				ep_push_ready_locked(t, slot);
		}
	}
	pthread_mutex_unlock(&g_ep_mu);
	pthread_mutex_unlock(&g_nk_mu);
	return count;
}

/* Late epoll migration: caller holds g_nk_mu (NOT g_ep_mu) with
 * g_in_preload == 1. Moves any candidate epoll registrations for fd
 * from the kernel epfd into the shim's nk_ep_table after promotion. */
static void ep_migrate_promoted_fd_locked(int fd)
{
	if (fd < 0 || fd >= NK_MAX_FDS)
		return;
	for (;;) {
		struct nk_cand_ep batch[16];
		int n = 0;
		pthread_mutex_lock(&g_ep_mu);
		if (g_cand_ep_count == 0) {
			pthread_mutex_unlock(&g_ep_mu);
			break;
		}
		for (int i = 0; i < NK_MAX_CAND_EPS && n < 16; i++) {
			if (g_cand_eps[i].used && g_cand_eps[i].fd == fd) {
				batch[n++] = g_cand_eps[i];
				g_cand_eps[i].used = 0;
				if (g_cand_ep_count > 0)
					g_cand_ep_count--;
			}
		}
		if (n == 0) {
			pthread_mutex_unlock(&g_ep_mu);
			break;
		}
		for (int k = 0; k < n; k++) {
			int epfd = batch[k].epfd;
			struct nk_ep_table *t = ep_find_locked(epfd, 1);
			if (!t)
				continue;
			if (t->kern_bits) {
				int w = fd / 64;
				uint64_t m = 1ULL << (fd & 63);
				if (t->kern_bits[w] & m) {
					t->kern_bits[w] &= ~m;
					if (t->kernel_fds > 0)
						t->kernel_fds--;
				}
			}
			(void)real_epoll_ctl(epfd, EPOLL_CTL_DEL, fd, NULL);
			if (!t->entries) {
				struct nk_ep_entry *entries = calloc(NK_MAX_EP_FDS, sizeof(struct nk_ep_entry));
				int *fd_slot = calloc(NK_MAX_FDS, sizeof(int));
				int *ready_q = calloc(NK_MAX_EP_FDS, sizeof(int));
				if (!entries || !fd_slot || !ready_q) {
					free(entries);
					free(fd_slot);
					free(ready_q);
					continue;
				}
				t->entries = entries;
				t->fd_slot = fd_slot;
				t->ready_q = ready_q;
				t->ready_head = 0;
				t->ready_tail = 0;
				t->ready_count = 0;
			}
			if (t->fd_slot[fd] > 0)
				continue;
			int free_slot = -1;
			for (int j = 0; j < NK_MAX_EP_FDS; j++) {
				if (!t->entries[j].used) {
					free_slot = j;
					break;
				}
			}
			if (free_slot < 0)
				continue;
			uint8_t was_in_ready = t->entries[free_slot].in_ready;
			t->entries[free_slot].used = 1;
			t->entries[free_slot].fd = fd;
			t->entries[free_slot].events = batch[k].events | EPOLLERR | EPOLLHUP;
			t->entries[free_slot].data = batch[k].data;
			t->entries[free_slot].last_ready = 0;
			t->entries[free_slot].oneshot_armed = 1;
			t->entries[free_slot].in_ready = was_in_ready;
			t->fd_slot[fd] = free_slot + 1;
			if (free_slot > t->max_slot)
				t->max_slot = free_slot;
			t->nk_fds++;
			set_ep_has_nk(t->epfd, t->nk_fds);
			__atomic_fetch_add(&g_fds[fd].epoll_refs, 1, __ATOMIC_RELEASE);
			if (g_abi && is_nk_fd(fd)) {
				uint32_t cur = nk_epoll_ready(fd);
				if ((cur & t->entries[free_slot].events) != 0)
					ep_push_ready_locked(t, free_slot);
			}
		}
		pthread_mutex_unlock(&g_ep_mu);
		if (n < 16)
			break;
	}
}

/* ------------------------------------------------------------------------- */
/* Socket lifecycle                                                          */
/* ------------------------------------------------------------------------- */

/* Parse AF_INET / AF_INET6 / AF_UNSPEC sockaddr into FFM UDP byte order
 * (wire order in ip16) and host-order numeric IPv4 (ip4_be). */
static int parse_sockaddr_ex(const struct sockaddr *addr, socklen_t addrlen,
                             uint8_t ip16[16], uint32_t *ip4_be, uint16_t *port,
                             int *is_v6, int *is_unspec)
{
	memset(ip16, 0, 16);
	if (ip4_be)
		*ip4_be = 0;
	if (port)
		*port = 0;
	if (is_v6)
		*is_v6 = 0;
	if (is_unspec)
		*is_unspec = 0;
	if (!addr)
		return -1;
	if (addr->sa_family == AF_UNSPEC) {
		if (is_unspec)
			*is_unspec = 1;
		return 0;
	}
	if (addr->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
		const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
		memcpy(ip16, &sin->sin_addr.s_addr, 4);
		if (ip4_be)
			*ip4_be = ntohl(sin->sin_addr.s_addr);
		if (port)
			*port = ntohs(sin->sin_port);
		return 0;
	}
	if (addr->sa_family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
		const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
		const struct in6_addr *a6 = &sin6->sin6_addr;
		if (port)
			*port = ntohs(sin6->sin6_port);
		if (IN6_IS_ADDR_V4MAPPED(a6)) {
			uint32_t v4_net;
			memcpy(&v4_net, a6->s6_addr + 12, 4);
			memcpy(ip16, &v4_net, 4);
			if (ip4_be)
				*ip4_be = ntohl(v4_net);
			return 0;
		}
		memcpy(ip16, a6->s6_addr, 16);
		if (is_v6)
			*is_v6 = 1;
		return 0;
	}
	return -1;
}

static void refresh_udp_local_locked(int fd)
{
	if (g_abi == NULL || g_fds[fd].nk_fd < 0)
		return;
	if (g_fds[fd].is_ipv6 && g_abi->local_addr6 != NULL) {
		uint8_t ip6[16];
		int port = 0;
		if (g_abi->local_addr6(g_fds[fd].nk_fd, ip6, &port) == 0 && port > 0) {
			memcpy(g_fds[fd].local_ip6, ip6, 16);
			g_fds[fd].local_is_v6 = 1;
			g_fds[fd].local_port = (uint16_t)port;
			return;
		}
	}
	if (g_abi->local_addr != NULL) {
		uint32_t ip_be = 0;
		int port = 0;
		if (g_abi->local_addr(g_fds[fd].nk_fd, &ip_be, &port) == 0 && port > 0) {
			g_fds[fd].local_ip_be = ip_be;
			g_fds[fd].local_port = (uint16_t)port;
		}
	}
}

static void register_udp_replicas_locked(int fd)
{
	if (g_nk_shards <= 1 || g_fds[fd].replica_count > 0 || g_fds[fd].nk_fd < 0)
		return;
	if (g_fds[fd].local_port == 0)
		refresh_udp_local_locked(fd);
	if (g_fds[fd].local_port == 0)
		return;
	int *rl = (int *)malloc(sizeof(int) * (size_t)(g_nk_shards - 1));
	if (!rl)
		return;
	int cnt = 0;
	for (int s = 1; s < g_nk_shards; s++) {
		int rfd = netkraft_host_udp_replica(g_fds[fd].nk_fd, s);
		if (rfd < 0 || rfd >= NK_MAX_NK_FDS)
			continue;
		rl[cnt++] = rfd;
		g_nk_replica_of[rfd] = g_fds[fd].nk_fd + 1;
	}
	if (cnt > 0) {
		g_fds[fd].replica_fds = rl;
		g_fds[fd].replica_count = (uint8_t)cnt;
	} else {
		free(rl);
	}
}

/* Promotes a candidate UDP socket into the runtime. Caller holds g_nk_mu
 * with g_in_preload == 1. Returns 0 on success or a negative errno. */
static int promote_udp_fd_locked(int fd, const uint8_t *bind_ip16, int bind_is_v6,
                                 uint16_t bind_port, int do_bind)
{
	if (ensure_runtime_locked() != 0)
		return -ENODEV;
	if (g_abi->socket_udp == NULL || g_abi->bind_addr == NULL
	    || g_abi->sendto_meta == NULL || g_abi->recvfrom_meta == NULL)
		return -EAFNOSUPPORT;
	int nk_is_v6 = g_fds[fd].is_ipv6 ? 1 : 0;
	int nk_fd = g_abi->socket_udp(nk_is_v6);
	if (nk_fd < 0)
		return nk_fd;
	if (g_abi->set_sockopt != NULL) {
		int one = 1;
		if (g_fds[fd].so_reuseaddr)
			g_abi->set_sockopt(nk_fd, NK_SOL_SOCKET, NK_SO_REUSEADDR, &one, sizeof(one));
		if (g_fds[fd].so_reuseport)
			g_abi->set_sockopt(nk_fd, NK_SOL_SOCKET, NK_SO_REUSEPORT, &one, sizeof(one));
		if (nk_is_v6 && g_fds[fd].ipv6_v6only)
			g_abi->set_sockopt(nk_fd, NK_IPPROTO_IPV6, NK_IPV6_V6ONLY, &one, sizeof(one));
	}
	if (do_bind) {
		uint8_t zero16[16];
		memset(zero16, 0, sizeof(zero16));
		const uint8_t *ip_arg = bind_ip16 ? bind_ip16 : zero16;
		int rc = g_abi->bind_addr(nk_fd, ip_arg, bind_is_v6, (int)bind_port);
		if (rc != 0) {
			g_abi->close(nk_fd);
			return rc;
		}
		if (bind_is_v6) {
			memcpy(g_fds[fd].local_ip6, ip_arg, 16);
			g_fds[fd].local_is_v6 = 1;
			g_fds[fd].local_ip_be = 0;
		} else {
			uint32_t net = 0;
			memcpy(&net, ip_arg, 4);
			g_fds[fd].local_ip_be = ntohl(net);
			g_fds[fd].local_is_v6 = 0;
		}
		g_fds[fd].local_port = bind_port;
		g_fds[fd].udp_explicit_bind = 1;
	}
	g_fds[fd].is_nk = 1;
	g_fds[fd].nk_fd = nk_fd;
	if (nk_fd >= 0 && nk_fd < NK_MAX_NK_FDS) {
		g_nk_to_pfd[nk_fd] = fd + 1;
		g_nk_refcnt[nk_fd] = 1;
		__atomic_store_n(&g_nk_rd_shutdown[nk_fd], 0, __ATOMIC_RELEASE);
	}
	if (fd > g_max_nk_pfd)
		g_max_nk_pfd = fd;
	__atomic_store_n(&g_is_udp[fd], 1, __ATOMIC_RELEASE);
	__atomic_store_n(&g_is_cand_udp[fd], 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_is_cand[fd], 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_is_nk[fd], 1, __ATOMIC_RELEASE);
	note_tracked_fd(fd);
	if (do_bind)
		register_udp_replicas_locked(fd);
	ep_migrate_promoted_fd_locked(fd);
	return 0;
}

int socket(int domain, int type, int protocol)
{
	/* Only INET domains may start the runtime (ticket 4e8e811a13).
	 * A unix, netlink, or packet socket passes through untouched. */
	if (family_is_inet(domain))
		ensure_init();
	else
		ensure_syms();
	int fd = real_socket(domain, type, protocol);
	if (fd < 0 || g_in_preload || !g_enabled)
		return fd;
	int stype = type & 0xFF;
	int is_tcp = (stype == SOCK_STREAM) && (protocol == 0 || protocol == IPPROTO_TCP);
	int is_udp = (stype == SOCK_DGRAM) && (protocol == 0 || protocol == IPPROTO_UDP)
	             && udp_policy_active();
	if (fd < NK_MAX_FDS && (domain == AF_INET || domain == AF_INET6) && (is_tcp || is_udp)) {
		pthread_mutex_lock(&g_nk_mu);
		memset(&g_fds[fd], 0, sizeof(g_fds[fd]));
		g_fds[fd].is_candidate = 1;
		g_fds[fd].is_udp = is_udp ? 1 : 0;
		g_fds[fd].is_ipv6 = (domain == AF_INET6) ? 1 : 0;
		g_fds[fd].is_nonblock = (type & SOCK_NONBLOCK) ? 1 : 0;
		g_fds[fd].ipv6_hoplimit = -1;
		g_fds[fd].ip_mtu_discover = IP_PMTUDISC_WANT;
		g_fds[fd].ipv6_mtu_discover = IPV6_PMTUDISC_WANT;
		g_fds[fd].nk_fd = -1;
		__atomic_store_n(&g_is_udp[fd], is_udp ? 1 : 0, __ATOMIC_RELEASE);
		__atomic_store_n(&g_is_cand_udp[fd], is_udp ? 1 : 0, __ATOMIC_RELEASE);
		__atomic_store_n(&g_is_cand[fd], 1, __ATOMIC_RELEASE);
		__atomic_store_n(&g_is_nk[fd], 0, __ATOMIC_RELEASE);
		note_tracked_fd(fd);
		pthread_mutex_unlock(&g_nk_mu);
	}
	return fd;
}

int bind(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
	/* Policy binds are INET binds: gate the runtime start on the
	 * address family (ticket 4e8e811a13). */
	if (sockaddr_is_inet(addr, addrlen))
		ensure_init();
	else
		ensure_syms();
	if (g_in_preload || !g_enabled || fd < 0 || fd >= NK_MAX_FDS || !addr)
		return real_bind(fd, addr, addrlen);
	pthread_mutex_lock(&g_nk_mu);
	int is_cand = g_fds[fd].is_candidate && !g_fds[fd].is_nk;
	int is_udp = g_fds[fd].is_udp;
	int is_nk_udp = g_fds[fd].is_nk && g_fds[fd].is_udp;
	pthread_mutex_unlock(&g_nk_mu);
	if (is_nk_udp) {
		uint8_t ip16[16];
		uint32_t ip_be = 0;
		uint16_t port = 0;
		int is_v6 = 0;
		int is_unspec = 0;
		if (parse_sockaddr_ex(addr, addrlen, ip16, &ip_be, &port, &is_v6, &is_unspec) != 0 || is_unspec) {
			errno = EINVAL;
			return -1;
		}
		g_in_preload = 1;
		pthread_mutex_lock(&g_nk_mu);
		int rc = g_abi->bind_addr(g_fds[fd].nk_fd, ip16, is_v6, (int)port);
		if (rc == 0) {
			if (is_v6) {
				memcpy(g_fds[fd].local_ip6, ip16, 16);
				g_fds[fd].local_is_v6 = 1;
			} else {
				g_fds[fd].local_ip_be = ip_be;
				g_fds[fd].local_is_v6 = 0;
			}
			g_fds[fd].local_port = port;
			g_fds[fd].udp_explicit_bind = 1;
			refresh_udp_local_locked(fd);
			register_udp_replicas_locked(fd);
		}
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		if (rc != 0) {
			errno = -rc;
			return -1;
		}
		return 0;
	}
	if (!is_cand)
		return real_bind(fd, addr, addrlen);

	if (is_udp) {
		uint8_t ip16[16];
		uint32_t ip_be = 0;
		uint16_t port = 0;
		int is_v6 = 0;
		int is_unspec = 0;
		if (parse_sockaddr_ex(addr, addrlen, ip16, &ip_be, &port, &is_v6, &is_unspec) != 0 || is_unspec)
			return real_bind(fd, addr, addrlen);
		if (!udp_port_is_target(port)) {
			if (port != 0) {
				/* Explicit non-target UDP port: demote to kernel. */
				pthread_mutex_lock(&g_nk_mu);
				g_fds[fd].is_candidate = 0;
				__atomic_store_n(&g_is_cand[fd], 0, __ATOMIC_RELEASE);
				__atomic_store_n(&g_is_cand_udp[fd], 0, __ATOMIC_RELEASE);
				__atomic_store_n(&g_is_udp[fd], 0, __ATOMIC_RELEASE);
				pthread_mutex_unlock(&g_nk_mu);
				pthread_mutex_lock(&g_ep_mu);
				cand_ep_remove_fd_locked(fd);
				pthread_mutex_unlock(&g_ep_mu);
			}
			return real_bind(fd, addr, addrlen);
		}
		g_in_preload = 1;
		pthread_mutex_lock(&g_nk_mu);
		int rc = promote_udp_fd_locked(fd, ip16, is_v6, port, 1);
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		if (rc == -EAFNOSUPPORT) {
			pthread_mutex_lock(&g_nk_mu);
			g_fds[fd].is_candidate = 0;
			__atomic_store_n(&g_is_cand[fd], 0, __ATOMIC_RELEASE);
			__atomic_store_n(&g_is_cand_udp[fd], 0, __ATOMIC_RELEASE);
			__atomic_store_n(&g_is_udp[fd], 0, __ATOMIC_RELEASE);
			pthread_mutex_unlock(&g_nk_mu);
			pthread_mutex_lock(&g_ep_mu);
			cand_ep_remove_fd_locked(fd);
			pthread_mutex_unlock(&g_ep_mu);
			return real_bind(fd, addr, addrlen);
		}
		if (rc != 0) {
			errno = -rc;
			return -1;
		}
		return 0;
	}

	uint16_t port = 0;
	uint32_t ip_be = 0;
	if (addr->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
		const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
		port = ntohs(sin->sin_port);
		/* FFM ABI contract: ip_be is a big-endian value, MSB = first octet.
		 * s_addr holds network-order bytes, so convert to that numeric form. */
		ip_be = ntohl(sin->sin_addr.s_addr);
	} else if (addr->sa_family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
		const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
		port = ntohs(sin6->sin6_port);
		const struct in6_addr *a6 = &sin6->sin6_addr;
		if (IN6_IS_ADDR_V4MAPPED(a6)) {
			/* ::ffff:a.b.c.d: pass the embedded IPv4 through the
			 * ABI byte-exact, like the AF_INET branch above. A
			 * mapped wildcard embeds INADDR_ANY, so this covers
			 * ::ffff:0.0.0.0 as a wildcard bind too. */
			uint32_t v4_net;
			memcpy(&v4_net, a6->s6_addr + 12, 4);
			ip_be = ntohl(v4_net);
		} else if (IN6_IS_ADDR_UNSPECIFIED(a6)) {
			/* in6addr_any keeps today's wildcard bind. */
			ip_be = 0;
		} else {
			/* Specific IPv6: the ABI cannot carry a 16-byte bind
			 * address. Demote the fd to candidate-off so every
			 * later call stays on the glibc path, and report the
			 * kernel result instead of widening the bind. */
			pthread_mutex_lock(&g_nk_mu);
			g_fds[fd].is_candidate = 0;
			__atomic_store_n(&g_is_cand[fd], 0, __ATOMIC_RELEASE);
			pthread_mutex_unlock(&g_nk_mu);
			return real_bind(fd, addr, addrlen);
		}
	} else {
		return real_bind(fd, addr, addrlen);
	}

	if (!port_is_target(port)) {
		pthread_mutex_lock(&g_nk_mu);
		g_fds[fd].is_candidate = 0;
		__atomic_store_n(&g_is_cand[fd], 0, __ATOMIC_RELEASE);
		pthread_mutex_unlock(&g_nk_mu);
		return real_bind(fd, addr, addrlen);
	}

	g_in_preload = 1;
	pthread_mutex_lock(&g_nk_mu);
	if (ensure_runtime_locked() != 0) {
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		errno = ENODEV;
		return -1;
	}
	int nk_fd = g_abi->socket_tcp();
	if (nk_fd < 0) {
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		errno = -nk_fd;
		return -1;
	}
	if (g_fds[fd].so_reuseaddr && g_abi->set_reuse != NULL)
		g_abi->set_reuse(nk_fd, 1);
	int rc = g_abi->bind(nk_fd, ip_be, (int)port);
	if (rc != 0) {
		g_abi->close(nk_fd);
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		errno = -rc;
		return -1;
	}
	g_fds[fd].is_nk = 1;
	g_fds[fd].nk_fd = nk_fd;
	g_fds[fd].local_ip_be = ip_be;
	g_fds[fd].local_port = port;
	if (nk_fd >= 0 && nk_fd < NK_MAX_NK_FDS) {
		g_nk_to_pfd[nk_fd] = fd + 1;
		g_nk_refcnt[nk_fd] = 1;
		__atomic_store_n(&g_nk_rd_shutdown[nk_fd], 0, __ATOMIC_RELEASE);
	}
	if (fd > g_max_nk_pfd)
		g_max_nk_pfd = fd;
	__atomic_store_n(&g_is_cand[fd], 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_is_nk[fd], 1, __ATOMIC_RELEASE);
	note_tracked_fd(fd);
	pthread_mutex_unlock(&g_nk_mu);
	g_in_preload = 0;
	return 0;
}

int listen(int fd, int backlog)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_listen(fd, backlog);

	g_in_preload = 1;
	pthread_mutex_lock(&g_nk_mu);
	if (g_fds[fd].is_udp) {
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		errno = EOPNOTSUPP;
		return -1;
	}
	int rc = g_abi->listen(g_fds[fd].nk_fd, backlog);
	if (rc == 0) {
		g_fds[fd].is_listener = 1;
		/* Cache this listener's replica LISTEN fds on shards 1..N
		 * (ticket ddc7bebc9c replication). The pump rewrites a
		 * replica wake event to the primary, the readiness helpers
		 * OR the replica bits, and do_accept drains the replica
		 * backlogs (ticket 81b723273a). A failed allocation keeps
		 * the pre-multi-shard behavior: primary-shard only. */
		if (g_nk_shards > 1 && g_fds[fd].replica_count == 0) {
			int *rl = (int *) malloc(sizeof(int) * (size_t) (g_nk_shards - 1));
			if (rl != NULL) {
				int cnt = 0;
				for (int s = 1; s < g_nk_shards; s++) {
					int rfd = netkraft_host_listen_replica(g_fds[fd].nk_fd, s);
					if (rfd < 0 || rfd >= NK_MAX_NK_FDS)
						continue;
					rl[cnt++] = rfd;
					g_nk_replica_of[rfd] = g_fds[fd].nk_fd + 1;
				}
				if (cnt > 0) {
					g_fds[fd].replica_fds = rl;
					g_fds[fd].replica_count = (uint8_t) cnt;
				} else {
					free(rl);
				}
			}
		}
	}
	pthread_mutex_unlock(&g_nk_mu);
	g_in_preload = 0;
	if (rc != 0) {
		errno = -rc;
		return -1;
	}
	return 0;
}

/* Finish a NetKraft handshake and report its result like connect(2).
 * Caller holds g_nk_mu. first=1 marks the original connect() call, so a
 * still-running handshake reports EINPROGRESS; later calls report
 * EALREADY, matching Linux. Returns 0, or -1 with errno set. */
static int connect_finish_locked(int fd, int blocking, int first);

/* Flushes a deferred TCP_FASTOPEN_CONNECT dial using g_abi->connect_fastopen.
 * Caller holds g_nk_mu and g_in_preload == 1.
 * Returns:
 *   0: handled, *out_n holds the byte count to return.
 *   1: handshake completed synchronously for a blocking socket; caller sends normally.
 *  -1: error with errno set. */
static int tfo_flush_deferred_locked(int fd, const void *buf, size_t len,
                                     int nonblock, ssize_t *out_n)
{
	*out_n = 0;
	if (!g_abi || !g_abi->connect_fastopen) {
		errno = ENOTSUP;
		return -1;
	}
	uint8_t ip_wire[16];
	memset(ip_wire, 0, sizeof(ip_wire));
	int is_v6 = g_fds[fd].peer_is_v6 ? 1 : 0;
	if (is_v6) {
		memcpy(ip_wire, g_fds[fd].peer_ip6, 16);
	} else {
		uint32_t net = htonl(g_fds[fd].peer_ip_be);
		memcpy(ip_wire, &net, 4);
	}
	g_fds[fd].tfo_deferred = 0;
	int64_t r = g_abi->connect_fastopen(g_fds[fd].nk_fd, ip_wire, is_v6,
	                                    (int)g_fds[fd].peer_port,
	                                    (const uint8_t *)buf, len);
	if (r >= 0) {
		g_fds[fd].conn_state = NK_CONNECT_IN_FLIGHT;
		g_fds[fd].tfo_early_sent = 1;
		pump_nk_locked();
		*out_n = (ssize_t)r;
		return 0;
	}
	if (r == -115) {
		g_fds[fd].conn_state = NK_CONNECT_IN_FLIGHT;
		pump_nk_locked();
		if (len == 0) {
			*out_n = 0;
			return 0;
		}
		if (nonblock) {
			errno = EINPROGRESS;
			return -1;
		}
		if (connect_finish_locked(fd, 1, 0) != 0)
			return -1;
		return 1;
	}
	ep_latch_so_error_force(fd, (int)(-r));
	g_fds[fd].conn_state = NK_CONNECT_NONE;
	errno = (int)(-r);
	return -1;
}

static int connect_finish_locked(int fd, int blocking, int first)
{
	for (;;) {
		/* The pump drains the ABI sticky error first and latches the
		 * real errno per fd, so read the preload latch, then the ABI. */
		int latched = __atomic_exchange_n(&g_fds[fd].so_error, 0,
		                                  __ATOMIC_ACQ_REL);
		if (latched != 0) {
			g_fds[fd].conn_state = NK_CONNECT_NONE;
			/* connect() failures keep the errno readable once more
			 * through getsockopt(SO_ERROR), like the kernel. */
			ep_latch_so_error_force(fd, latched);
			errno = latched;
			return -1;
		}
		int err = (g_abi->so_error != NULL) ? g_abi->so_error(g_fds[fd].nk_fd)
		                                    : 0;
		if (err > 0) {
			g_fds[fd].conn_state = NK_CONNECT_NONE;
			ep_latch_so_error_force(fd, err);
			errno = err;
			return -1;
		}
		int r = g_abi->ready(g_fds[fd].nk_fd);
		if (r & NK_FFM_READY_WRITABLE) {
			g_fds[fd].conn_state = NK_CONNECT_DONE;
			return 0;
		}
		if (!blocking) {
			errno = first ? EINPROGRESS : EALREADY;
			return -1;
		}
		pthread_mutex_unlock(&g_nk_mu);
		if (sleep_us(200) < 0) {
			errno = EINTR;
			return -1;
		}
		pthread_mutex_lock(&g_nk_mu);
		if (!g_fds[fd].is_nk) {
			errno = EBADF;
			return -1;
		}
		pump_nk_locked();
	}
}

/* Finish the bookkeeping for a dial this call started, then report the
 * handshake result like connect(2). Caller holds g_nk_mu. fresh_nk marks
 * a NetKraft socket this call created: an fd that bind() promoted keeps
 * the mapping and the reference count it already has. The helper
 * releases g_nk_mu and clears the reentry flag before it returns. */
static int connect_started_locked(int fd, int nk_fd, int fresh_nk,
                                  uint32_t dst_be, uint16_t dst_port, int rc)
{
	int nb = g_fds[fd].is_nonblock;
	g_fds[fd].is_nk = 1;
	g_fds[fd].nk_fd = nk_fd;
	g_fds[fd].peer_ip_be = dst_be;
	g_fds[fd].peer_port = dst_port;
	g_fds[fd].conn_state = (rc == -115) ? NK_CONNECT_IN_FLIGHT : NK_CONNECT_DONE;
	/* A handshake in flight wants EPOLLOUT: writable readiness follows
	 * completion, like a non-blocking kernel socket. */
	if (rc == -115) {
		pthread_mutex_lock(&g_ep_mu);
		for (int i = 0; i <= g_max_ep_idx; i++) {
			struct nk_ep_table *t = &g_epolls[i];
			if (!t->used || !t->fd_slot)
				continue;
			int slot = t->fd_slot[fd] - 1;
			if (slot >= 0 && slot < NK_MAX_EP_FDS && t->entries
			    && t->entries[slot].used)
				t->entries[slot].events |= EPOLLOUT | EPOLLERR | EPOLLHUP;
		}
		pthread_mutex_unlock(&g_ep_mu);
	}
	if (fresh_nk && nk_fd >= 0 && nk_fd < NK_MAX_NK_FDS) {
		g_nk_to_pfd[nk_fd] = fd + 1;
		g_nk_refcnt[nk_fd] = 1;
		__atomic_store_n(&g_nk_rd_shutdown[nk_fd], 0, __ATOMIC_RELEASE);
	}
	if (fd > g_max_nk_pfd)
		g_max_nk_pfd = fd;
	__atomic_store_n(&g_is_cand[fd], 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_is_nk[fd], 1, __ATOMIC_RELEASE);
	note_tracked_fd(fd);
	pump_nk_locked();
	if (rc == -115) {
		int fin = connect_finish_locked(fd, !nb, 1);
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		return fin;
	}
	pthread_mutex_unlock(&g_nk_mu);
	g_in_preload = 0;
	return 0;
}

int connect(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
	/* Policy dials are INET dials: gate the runtime start on the
	 * address family (ticket 4e8e811a13). */
	if (sockaddr_is_inet(addr, addrlen))
		ensure_init();
	else
		ensure_syms();
	if (g_in_preload || !g_enabled || fd < 0 || fd >= NK_MAX_FDS || !addr)
		return real_connect(fd, addr, addrlen);

	pthread_mutex_lock(&g_nk_mu);
	int is_nk = g_fds[fd].is_nk;
	int is_cand = g_fds[fd].is_candidate;
	int is_udp = g_fds[fd].is_udp;
	pthread_mutex_unlock(&g_nk_mu);

	if (is_udp && (is_nk || is_cand)) {
		uint8_t dst16[16];
		uint32_t udp_dst_be = 0;
		uint16_t udp_dst_port = 0;
		int udp_v6 = 0;
		int is_unspec = 0;
		if (parse_sockaddr_ex(addr, addrlen, dst16, &udp_dst_be, &udp_dst_port,
		                      &udp_v6, &is_unspec) != 0)
			return real_connect(fd, addr, addrlen);
		if (is_unspec) {
			if (!is_nk)
				return real_connect(fd, addr, addrlen);
			g_in_preload = 1;
			pthread_mutex_lock(&g_nk_mu);
			uint8_t zero16[16];
			memset(zero16, 0, sizeof(zero16));
			int rc = g_abi->connect_addr(g_fds[fd].nk_fd, zero16,
			                             g_fds[fd].is_ipv6 ? 1 : 0, 0);
			if (rc == 0) {
				g_fds[fd].udp_connected = 0;
				g_fds[fd].conn_state = NK_CONNECT_NONE;
				g_fds[fd].peer_port = 0;
				g_fds[fd].peer_ip_be = 0;
				g_fds[fd].peer_is_v6 = 0;
				memset(g_fds[fd].peer_ip6, 0, 16);
			}
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			if (rc != 0) {
				errno = -rc;
				return -1;
			}
			return 0;
		}
		if (!is_nk) {
			struct in6_addr a6;
			memcpy(a6.s6_addr, dst16, 16);
			int in_udp = udp_v6 ? udp_target_matches_ip6(&a6)
			                    : udp_target_matches_ip(udp_dst_be);
			if (!in_udp)
				return real_connect(fd, addr, addrlen);
			g_in_preload = 1;
			pthread_mutex_lock(&g_nk_mu);
			int prc = promote_udp_fd_locked(fd, NULL, 0, 0, 0);
			if (prc == -EAFNOSUPPORT) {
				pthread_mutex_unlock(&g_nk_mu);
				g_in_preload = 0;
				return real_connect(fd, addr, addrlen);
			}
			if (prc != 0) {
				pthread_mutex_unlock(&g_nk_mu);
				g_in_preload = 0;
				errno = -prc;
				return -1;
			}
		} else {
			g_in_preload = 1;
			pthread_mutex_lock(&g_nk_mu);
		}
		int rc = g_abi->connect_addr(g_fds[fd].nk_fd, dst16, udp_v6, (int)udp_dst_port);
		if (rc == 0) {
			g_fds[fd].udp_connected = 1;
			g_fds[fd].conn_state = NK_CONNECT_DONE;
			g_fds[fd].peer_port = udp_dst_port;
			if (udp_v6) {
				memcpy(g_fds[fd].peer_ip6, dst16, 16);
				g_fds[fd].peer_is_v6 = 1;
				g_fds[fd].peer_ip_be = 0;
			} else {
				g_fds[fd].peer_ip_be = udp_dst_be;
				g_fds[fd].peer_is_v6 = 0;
			}
			refresh_udp_local_locked(fd);
			register_udp_replicas_locked(fd);
		}
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		if (rc != 0) {
			errno = -rc;
			return -1;
		}
		return 0;
	}

	/* Resolve the destination. AF_INET is the ABI's native shape. An
	 * IPv4-mapped AF_INET6 destination carries that same numeric IPv4
	 * and takes the identical dial path. A true IPv6 destination
	 * dials through the v8 connect6 slot when the policy matches it
	 * and the table carries the slot (header, ticket ee381e295a). */
	uint32_t dst_be;
	uint16_t dst_port;
	int v6_true = 0;
	struct in6_addr v6_dst;
	if (addr->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
		const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
		dst_be = ntohl(sin->sin_addr.s_addr);
		dst_port = ntohs(sin->sin_port);
	} else if (addr->sa_family == AF_INET6
	           && addrlen >= sizeof(struct sockaddr_in6)) {
		const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
		dst_port = ntohs(sin6->sin6_port);
		const struct in6_addr *a6 = &sin6->sin6_addr;
		if (IN6_IS_ADDR_V4MAPPED(a6)) {
			/* ::ffff:a.b.c.d: pass the embedded IPv4 through
			 * the ABI byte-exact, like the AF_INET branch. */
			uint32_t v4_net;
			memcpy(&v4_net, a6->s6_addr + 12, 4);
			dst_be = ntohl(v4_net);
		} else {
			v6_true = 1;
			v6_dst = *a6;
			dst_be = 0; /* unused: a true IPv6 dial never happens */
		}
	} else {
		return real_connect(fd, addr, addrlen);
	}

	int stream = is_nk || is_cand;
	if (!stream)
		return real_connect(fd, addr, addrlen);

	int in_policy = v6_true ? target_matches_ip6(&v6_dst)
	                   : target_matches_ip(dst_be);

	/* Policy: only destinations inside NETKRAFT_CONNECT_TARGETS reach
	 * NetKraft. Everything else passes to glibc, like AF_UNIX does.
	 * Initialize the runtime lazily under g_nk_mu before checking ABI
	 * slots so client-only processes (no prior listen() or NETKRAFT_CONFIG)
	 * promote outbound TCP connections instead of falling through. */
	if (!is_nk && !in_policy)
		return real_connect(fd, addr, addrlen);

	g_in_preload = 1;
	pthread_mutex_lock(&g_nk_mu);
	if (!g_fds[fd].is_nk && ensure_runtime_locked() != 0) {
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		errno = ENODEV;
		return -1;
	}
	if (v6_true && (g_abi == NULL || g_abi->connect6 == NULL)) {
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		return real_connect(fd, addr, addrlen);
	}
	if (!g_fds[fd].is_nk && (g_abi == NULL || g_abi->connect == NULL)) {
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		return real_connect(fd, addr, addrlen);
	}

	/* TCP_FASTOPEN_CONNECT (ticket b11a904f5e): defer the SYN until the
	 * first send() so early data can ride the SYN when a cookie is cached. */
	if (g_fds[fd].tcp_fastopen_connect && !g_fds[fd].is_listener
	    && g_abi != NULL && g_abi->connect_fastopen != NULL
	    && (!g_fds[fd].is_nk
	        || (g_fds[fd].conn_state == NK_CONNECT_NONE && !g_fds[fd].tfo_deferred))) {
		if (!g_fds[fd].is_nk) {
			int nk_fd = g_abi->socket_tcp();
			if (nk_fd < 0) {
				pthread_mutex_unlock(&g_nk_mu);
				g_in_preload = 0;
				errno = -nk_fd;
				return -1;
			}
			if (g_fds[fd].local_port != 0) {
				if (g_fds[fd].so_reuseaddr && g_abi->set_reuse != NULL)
					g_abi->set_reuse(nk_fd, 1);
				int brc = g_abi->bind(nk_fd, g_fds[fd].local_ip_be,
				                      (int)g_fds[fd].local_port);
				if (brc != 0) {
					g_abi->close(nk_fd);
					pthread_mutex_unlock(&g_nk_mu);
					g_in_preload = 0;
					errno = -brc;
					return -1;
				}
			}
			if (g_abi->set_sockopt != NULL) {
				int one = 1;
				(void)g_abi->set_sockopt(nk_fd, IPPROTO_TCP,
				                         TCP_FASTOPEN_CONNECT, &one, sizeof(one));
			}
			g_fds[fd].is_nk = 1;
			g_fds[fd].nk_fd = nk_fd;
			if (nk_fd >= 0 && nk_fd < NK_MAX_NK_FDS) {
				g_nk_to_pfd[nk_fd] = fd + 1;
				g_nk_refcnt[nk_fd] = 1;
				__atomic_store_n(&g_nk_rd_shutdown[nk_fd], 0, __ATOMIC_RELEASE);
			}
			if (fd > g_max_nk_pfd)
				g_max_nk_pfd = fd;
			__atomic_store_n(&g_is_cand[fd], 0, __ATOMIC_RELEASE);
			__atomic_store_n(&g_is_nk[fd], 1, __ATOMIC_RELEASE);
			note_tracked_fd(fd);
			ep_migrate_promoted_fd_locked(fd);
		}
		g_fds[fd].peer_port = dst_port;
		if (v6_true) {
			memcpy(g_fds[fd].peer_ip6, v6_dst.s6_addr, 16);
			g_fds[fd].peer_is_v6 = 1;
			g_fds[fd].peer_ip_be = 0;
		} else {
			g_fds[fd].peer_ip_be = dst_be;
			g_fds[fd].peer_is_v6 = 0;
		}
		g_fds[fd].tfo_deferred = 1;
		g_fds[fd].tfo_early_sent = 0;
		g_fds[fd].conn_state = NK_CONNECT_NONE;
		__atomic_store_n(&g_fds[fd].so_error, 0, __ATOMIC_RELEASE);
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		return 0;
	}

	if (g_fds[fd].is_nk) {
		if (g_fds[fd].peer_port != 0
		    && (g_fds[fd].peer_is_v6 != (uint8_t)v6_true
		        || (v6_true
		            ? memcmp(g_fds[fd].peer_ip6, v6_dst.s6_addr, 16) != 0
		            : g_fds[fd].peer_ip_be != dst_be)
		        || g_fds[fd].peer_port != dst_port)) {
			/* Linux refuses a second connect() on a connected or
			 * in-progress socket, even to a new endpoint. */
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			errno = EADDRNOTAVAIL;
			return -1;
		}
		int nb = g_fds[fd].is_nonblock;
		if (g_fds[fd].conn_state == NK_CONNECT_DONE) {
			/* Already connected: Linux reports EISCONN on a blocking
			 * fd and EALREADY on a non-blocking one. */
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			errno = nb ? EALREADY : EISCONN;
			return -1;
		}
		int inflight = g_fds[fd].conn_state == NK_CONNECT_IN_FLIGHT;
		if (!g_fds[fd].is_listener && !inflight && g_fds[fd].nk_fd >= 0
		    && g_abi != NULL
		    && (v6_true ? g_abi->connect6 != NULL : g_abi->connect != NULL)) {
			/* bind() on a target port promotes the fd before it has a
			 * peer (ticket d54f7295cf). A client that binds first dials
			 * on that promoted fd, so the handshake starts here. A
			 * repeat call on a finished dial restarts the handshake
			 * here too, like Linux (ticket a442a57094): drop the old
			 * latched errno first, so the fresh dial reports its own
			 * outcome instead of the consumed one. */
			__atomic_store_n(&g_fds[fd].so_error, 0, __ATOMIC_RELEASE);
			int rc = v6_true
			         ? g_abi->connect6(g_fds[fd].nk_fd, v6_dst.s6_addr,
			                           (int)dst_port)
			         : g_abi->connect(g_fds[fd].nk_fd, dst_be, (int)dst_port);
			if (rc != 0 && rc != -115) {
				pthread_mutex_unlock(&g_nk_mu);
				g_in_preload = 0;
				errno = -rc;
				return -1;
			}
			if (v6_true) {
				memcpy(g_fds[fd].peer_ip6, v6_dst.s6_addr, 16);
				g_fds[fd].peer_is_v6 = 1;
			} else {
				g_fds[fd].peer_is_v6 = 0;
			}
			return connect_started_locked(fd, g_fds[fd].nk_fd, 0, dst_be,
			                              dst_port, rc);
		}
		/* A repeat call never owns the handshake, so it never reports
		 * EINPROGRESS: a running handshake is EALREADY here. */
		int rc = connect_finish_locked(fd, inflight && !nb, 0);
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		return rc;
	}
	if (ensure_runtime_locked() != 0) {
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		errno = ENODEV;
		return -1;
	}
	int nk_fd = g_abi->socket_tcp();
	if (nk_fd < 0) {
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		errno = -nk_fd;
		return -1;
	}
	if (g_fds[fd].local_port != 0) {
		if (g_fds[fd].so_reuseaddr && g_abi->set_reuse != NULL)
			g_abi->set_reuse(nk_fd, 1);
		int rc = g_abi->bind(nk_fd, g_fds[fd].local_ip_be,
		                     (int)g_fds[fd].local_port);
		if (rc != 0) {
			g_abi->close(nk_fd);
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			errno = -rc;
			return -1;
		}
	}
	int rc = v6_true
	       ? g_abi->connect6(nk_fd, v6_dst.s6_addr, (int)dst_port)
	       : g_abi->connect(nk_fd, dst_be, (int)dst_port);
	if (rc != 0 && rc != -115) { /* -EINPROGRESS is the normal answer */
		if (v6_true && rc == -22) {
			/* The slot lacks the IPv6 family: this runtime has
			 * no v6 stack. Hand the dial to the kernel rather
			 * than fail an app the v4 policy never restricted. */
			g_abi->close(nk_fd);
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			return real_connect(fd, addr, addrlen);
		}
		g_abi->close(nk_fd);
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		errno = -rc;
		return -1;
	}
	if (v6_true) {
		memcpy(g_fds[fd].peer_ip6, v6_dst.s6_addr, 16);
		g_fds[fd].peer_is_v6 = 1;
	} else {
		g_fds[fd].peer_is_v6 = 0;
	}
	return connect_started_locked(fd, nk_fd, 1, dst_be, dst_port, rc);
}

static int do_accept(int fd, struct sockaddr *addr, socklen_t *addrlen, int flags)
{
	pthread_mutex_lock(&g_nk_mu);
	if (!g_fds[fd].is_nk) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = EBADF;
		return -1;
	}
	if (g_fds[fd].is_udp) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = EOPNOTSUPP;
		return -1;
	}
	int listener_nb = g_fds[fd].is_nonblock;
	int ep_nb = listener_nb
		&& (__atomic_load_n(&g_fds[fd].epoll_refs, __ATOMIC_ACQUIRE) > 0);
	pthread_mutex_unlock(&g_nk_mu);
	g_in_preload = 1;
	for (;;) {
		uint32_t pip = 0;
		int pport = 0;
		pthread_mutex_lock(&g_nk_mu);
		if (!g_fds[fd].is_nk) {
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			errno = EBADF;
			return -1;
		}
		if (!ep_nb)
			pump_nk_locked();
		int nk_cfd = g_abi->accept(g_fds[fd].nk_fd, &pip, &pport);
		if (nk_cfd == -EAGAIN && g_fds[fd].replica_count > 0) {
			/* Ticket 81b723273a: RSS can land a flow on queue s, and
			 * shard s completes the handshake into its replica's
			 * backlog. The primary answers -EAGAIN, so drain the
			 * replicas too. The accepted child fd carries the shard
			 * index, so every later per-fd call routes to shard s. */
			for (uint8_t i = 0; i < g_fds[fd].replica_count; i++) {
				nk_cfd = g_abi->accept(g_fds[fd].replica_fds[i],
				                       &pip, &pport);
				if (nk_cfd >= 0 || nk_cfd != -EAGAIN)
					break;
			}
		}
		if (nk_cfd >= 0) {
			if (g_null_fd < 0)
				g_null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
			int pfd = (g_null_fd >= 0) ? real_dup(g_null_fd) : open("/dev/null", O_RDONLY | O_CLOEXEC);
			if (pfd < 0 || pfd >= NK_MAX_FDS) {
				g_abi->close(nk_cfd);
				pthread_mutex_unlock(&g_nk_mu);
				if (pfd >= 0)
					real_close(pfd);
				g_in_preload = 0;
				errno = EMFILE;
				return -1;
			}
			if (flags & SOCK_CLOEXEC)
				real_fcntl(pfd, F_SETFD, FD_CLOEXEC);
			int listener_v6 = g_fds[fd].is_ipv6;
			memset(&g_fds[pfd], 0, sizeof(g_fds[pfd]));
			g_fds[pfd].is_nk = 1;
			g_fds[pfd].nk_fd = nk_cfd;
			g_fds[pfd].is_nonblock = (flags & SOCK_NONBLOCK) ? 1 : 0;
			g_fds[pfd].is_ipv6 = (uint8_t)listener_v6;
			g_fds[pfd].local_ip_be = g_fds[fd].local_ip_be;
			g_fds[pfd].local_port = g_fds[fd].local_port;
			/* Kernel semantics: accepted sockets inherit SO_REUSEADDR. */
			g_fds[pfd].so_reuseaddr = g_fds[fd].so_reuseaddr;
			g_fds[pfd].peer_ip_be = pip;
			g_fds[pfd].peer_port = (uint16_t)pport;
			/* The child arrives connected: a connect() on it reports
			 * EISCONN or EALREADY, like a kernel accepted socket. */
			g_fds[pfd].conn_state = NK_CONNECT_DONE;
			if (nk_cfd >= 0 && nk_cfd < NK_MAX_NK_FDS) {
				g_nk_to_pfd[nk_cfd] = pfd + 1;
				g_nk_refcnt[nk_cfd] = 1;
				__atomic_store_n(&g_nk_rd_shutdown[nk_cfd], 0, __ATOMIC_RELEASE);
			}
			if (pfd > g_max_nk_pfd)
				g_max_nk_pfd = pfd;
			__atomic_store_n(&g_is_nk[pfd], 1, __ATOMIC_RELEASE);
			note_tracked_fd(pfd);
			pthread_mutex_unlock(&g_nk_mu);

			if (addr && addrlen) {
				uint32_t pip_net = htonl(pip);
				if (listener_v6 && *addrlen >= sizeof(struct sockaddr_in6)) {
					struct sockaddr_in6 sin6;
					memset(&sin6, 0, sizeof(sin6));
					sin6.sin6_family = AF_INET6;
					sin6.sin6_port = htons((uint16_t)pport);
					sin6.sin6_addr.s6_addr[10] = 0xFF;
					sin6.sin6_addr.s6_addr[11] = 0xFF;
					memcpy(&sin6.sin6_addr.s6_addr[12], &pip_net, 4);
					memcpy(addr, &sin6, sizeof(sin6));
					*addrlen = sizeof(sin6);
				} else if (*addrlen >= sizeof(struct sockaddr_in)) {
					struct sockaddr_in sin;
					memset(&sin, 0, sizeof(sin));
					sin.sin_family = AF_INET;
					sin.sin_port = htons((uint16_t)pport);
					sin.sin_addr.s_addr = pip_net;
					memcpy(addr, &sin, sizeof(sin));
					*addrlen = sizeof(sin);
				}
			}
			g_in_preload = 0;
			return pfd;
		}
		pthread_mutex_unlock(&g_nk_mu);
		if (nk_cfd != -EAGAIN) {
			ep_latch_so_error(fd, -nk_cfd);
			g_in_preload = 0;
			errno = -nk_cfd;
			return -1;
		}
		ep_clear_edge_bit(fd, EPOLLIN);
		if (listener_nb) {
			g_in_preload = 0;
			errno = EAGAIN;
			return -1;
		}
		if (sleep_us(200) < 0) {
			g_in_preload = 0;
			errno = EINTR;
			return -1;
		}
	}
}

int accept(int fd, struct sockaddr *addr, socklen_t *addrlen)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_accept(fd, addr, addrlen);
	return do_accept(fd, addr, addrlen, 0);
}

int accept4(int fd, struct sockaddr *addr, socklen_t *addrlen, int flags)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_accept4(fd, addr, addrlen, flags);
	if ((flags & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0) {
		errno = EINVAL;
		return -1;
	}
	return do_accept(fd, addr, addrlen, flags);
}

static void nk_close_fd_slot(int fd)
{
	if (fd < 0 || fd >= NK_MAX_FDS)
		return;
	ep_remove_fd_all(fd);
	pthread_mutex_lock(&g_nk_mu);
	free(g_fds[fd].peek_buf);
	int old_nk = g_fds[fd].nk_fd;
	int *old_reps = g_fds[fd].replica_fds;
	uint8_t old_rep_cnt = g_fds[fd].replica_count;
	memset(&g_fds[fd], 0, sizeof(g_fds[fd]));
	__atomic_store_n(&g_is_nk[fd], 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_is_cand[fd], 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_is_udp[fd], 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_is_cand_udp[fd], 0, __ATOMIC_RELEASE);
	if (old_nk >= 0 && old_nk < NK_MAX_NK_FDS) {
		if (g_nk_refcnt[old_nk] > 0)
			g_nk_refcnt[old_nk]--;
		if (g_nk_refcnt[old_nk] == 0) {
			g_nk_to_pfd[old_nk] = 0;
			__atomic_store_n(&g_nk_rd_shutdown[old_nk], 0, __ATOMIC_RELEASE);
			if (g_abi != NULL)
				g_abi->close(old_nk);
			/* Last holder gone: drop the replica routing entries. The
			 * replica sockets themselves closed with the primary in
			 * the runtime (ticket f51d0f4df6); the shim only drops
			 * its routing table entries. */
			for (uint8_t i = 0; i < old_rep_cnt; i++) {
				int r = old_reps[i];
				if (r >= 0 && r < NK_MAX_NK_FDS
				    && g_nk_replica_of[r] == old_nk + 1)
					g_nk_replica_of[r] = 0;
			}
		} else if (g_nk_to_pfd[old_nk] == fd + 1) {
			g_nk_to_pfd[old_nk] = 0;
			int hi = g_max_nk_pfd;
			if (hi >= NK_MAX_FDS)
				hi = NK_MAX_FDS - 1;
			for (int k = 0; k <= hi; k++) {
				if (g_fds[k].is_nk && g_fds[k].nk_fd == old_nk) {
					g_nk_to_pfd[old_nk] = k + 1;
					break;
				}
			}
		}
	}
	free(old_reps);
	while (g_max_nk_pfd >= 0 && !g_fds[g_max_nk_pfd].is_nk)
		g_max_nk_pfd--;
	pthread_mutex_unlock(&g_nk_mu);
}

static void nk_register_dup(int oldfd, int newfd)
{
	if (oldfd < 0 || oldfd >= NK_MAX_FDS || newfd < 0 || newfd >= NK_MAX_FDS || oldfd == newfd)
		return;
	if (!is_nk_fd(oldfd)) {
		if (is_nk_fd(newfd))
			nk_close_fd_slot(newfd);
		else {
			memset(&g_fds[newfd], 0, sizeof(g_fds[newfd]));
			__atomic_store_n(&g_is_cand[newfd], 0, __ATOMIC_RELEASE);
			__atomic_store_n(&g_is_udp[newfd], 0, __ATOMIC_RELEASE);
			__atomic_store_n(&g_is_cand_udp[newfd], 0, __ATOMIC_RELEASE);
		}
		return;
	}
	if (is_nk_fd(newfd))
		nk_close_fd_slot(newfd);
	pthread_mutex_lock(&g_nk_mu);
	g_fds[newfd] = g_fds[oldfd];
	g_fds[newfd].epoll_refs = 0;
	g_fds[newfd].peek_buf = NULL;
	g_fds[newfd].peek_len = 0;
	g_fds[newfd].peek_off = 0;
	/* The replica list is owned per pfd, so each holder keeps a copy
	 * it can free on close (ticket 81b723273a). On allocation failure
	 * the dup keeps primary-only behavior; the shared routing entries
	 * stay valid for the other holder. */
	g_fds[newfd].replica_fds = NULL;
	g_fds[newfd].replica_count = 0;
	if (g_fds[oldfd].replica_fds != NULL && g_fds[oldfd].replica_count > 0) {
		int *cp = (int *) malloc(sizeof(int) * (size_t) g_fds[oldfd].replica_count);
		if (cp != NULL) {
			memcpy(cp, g_fds[oldfd].replica_fds,
			       sizeof(int) * (size_t) g_fds[oldfd].replica_count);
			g_fds[newfd].replica_fds = cp;
			g_fds[newfd].replica_count = g_fds[oldfd].replica_count;
		}
	}
	int nk_fd = g_fds[newfd].nk_fd;
	if (nk_fd >= 0 && nk_fd < NK_MAX_NK_FDS)
		g_nk_refcnt[nk_fd]++;
	if (newfd > g_max_nk_pfd)
		g_max_nk_pfd = newfd;
	__atomic_store_n(&g_is_udp[newfd], g_fds[newfd].is_udp, __ATOMIC_RELEASE);
	__atomic_store_n(&g_is_cand_udp[newfd], 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_is_cand[newfd], 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_is_nk[newfd], 1, __ATOMIC_RELEASE);
	note_tracked_fd(newfd);
	pthread_mutex_unlock(&g_nk_mu);
}

int dup(int oldfd)
{
	ensure_syms();
	int nfd = real_dup(oldfd);
	if (nfd >= 0 && !g_in_preload && g_enabled)
		nk_register_dup(oldfd, nfd);
	return nfd;
}

int dup2(int oldfd, int newfd)
{
	ensure_syms();
	if (g_in_preload || !g_enabled)
		return real_dup2(oldfd, newfd);
	if (oldfd == newfd)
		return real_dup2(oldfd, newfd);
	if (real_fcntl(oldfd, F_GETFD) < 0)
		return -1;
	if (newfd >= 0 && newfd < NK_MAX_FDS) {
		ep_drop_epfd(newfd);
		if (is_nk_fd(newfd))
			nk_close_fd_slot(newfd);
		else
			ep_remove_fd_all(newfd);
	}
	int rc = real_dup2(oldfd, newfd);
	if (rc >= 0)
		nk_register_dup(oldfd, rc);
	return rc;
}

int dup3(int oldfd, int newfd, int flags)
{
	ensure_syms();
	if (g_in_preload || !g_enabled)
		return real_dup3(oldfd, newfd, flags);
	if (oldfd == newfd) {
		errno = EINVAL;
		return -1;
	}
	if ((flags & ~O_CLOEXEC) != 0) {
		errno = EINVAL;
		return -1;
	}
	if (real_fcntl(oldfd, F_GETFD) < 0)
		return -1;
	if (newfd >= 0 && newfd < NK_MAX_FDS) {
		ep_drop_epfd(newfd);
		if (is_nk_fd(newfd))
			nk_close_fd_slot(newfd);
		else
			ep_remove_fd_all(newfd);
	}
	int rc = real_dup3(oldfd, newfd, flags);
	if (rc >= 0)
		nk_register_dup(oldfd, rc);
	return rc;
}

int close(int fd)
{
	ensure_syms();
	if (g_in_preload)
		return real_close(fd);
	if (g_enabled) {
		ep_drop_epfd(fd);
		if (is_nk_fd(fd)) {
			g_in_preload = 1;
			nk_close_fd_slot(fd);
			int rc = real_close(fd);
			g_in_preload = 0;
			return rc;
		}
		if (fd >= 0 && fd < NK_MAX_FDS) {
			ep_remove_fd_all(fd);
			pthread_mutex_lock(&g_nk_mu);
			if (!g_fds[fd].is_nk) {
				memset(&g_fds[fd], 0, sizeof(g_fds[fd]));
				__atomic_store_n(&g_is_cand[fd], 0, __ATOMIC_RELEASE);
				__atomic_store_n(&g_is_udp[fd], 0, __ATOMIC_RELEASE);
				__atomic_store_n(&g_is_cand_udp[fd], 0, __ATOMIC_RELEASE);
			}
			pthread_mutex_unlock(&g_nk_mu);
		}
	}
	return real_close(fd);
}

#ifndef CLOSE_RANGE_UNSHARE
#define CLOSE_RANGE_UNSHARE (1U << 1)
#endif
#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC (1U << 2)
#endif

int close_range(unsigned int first, unsigned int last, int flags)
{
	ensure_syms();
	if (!real_close_range) {
		errno = ENOSYS;
		return -1;
	}
	if (g_in_preload || !g_enabled || first > last
	    || (flags & (int)CLOSE_RANGE_CLOEXEC)
	    || (flags & ~(int)(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC)) != 0)
		return real_close_range(first, last, flags);

	g_in_preload = 1;
	int ep_list[NK_MAX_EPOLLS];
	int ep_cnt = 0;
	pthread_mutex_lock(&g_ep_mu);
	for (int i = 0; i <= g_max_ep_idx; i++) {
		if (g_epolls[i].used && g_epolls[i].epfd >= 0
		    && (unsigned int)g_epolls[i].epfd >= first
		    && (unsigned int)g_epolls[i].epfd <= last)
			ep_list[ep_cnt++] = g_epolls[i].epfd;
	}
	pthread_mutex_unlock(&g_ep_mu);
	for (int i = 0; i < ep_cnt; i++)
		ep_drop_epfd(ep_list[i]);

	unsigned int kern_ulim = (last < (unsigned int)(NK_MAX_FDS - 1))
		? last : (unsigned int)(NK_MAX_FDS - 1);
	unsigned int w_lo = first / 64U;
	unsigned int w_hi = kern_ulim / 64U;
	pthread_mutex_lock(&g_ep_mu);
	for (int i = 0; i <= g_max_ep_idx; i++) {
		struct nk_ep_table *t = &g_epolls[i];
		if (!t->used || !t->kern_bits)
			continue;
		for (unsigned int w = w_lo; w <= w_hi; w++) {
			unsigned int lo_bit = (w == w_lo) ? (first & 63U) : 0U;
			unsigned int hi_bit = (w == w_hi) ? (kern_ulim & 63U) : 63U;
			uint64_t m = (~0ULL << lo_bit) & (~0ULL >> (63U - hi_bit));
			uint64_t cleared = t->kern_bits[w] & m;
			if (cleared != 0) {
				t->kern_bits[w] &= ~m;
				int c = __builtin_popcountll(cleared);
				t->kernel_fds = (t->kernel_fds > c) ? (t->kernel_fds - c) : 0;
			}
		}
	}
	pthread_mutex_unlock(&g_ep_mu);

	pthread_mutex_lock(&g_nk_mu);
	int hi = g_max_nk_pfd;
	int t_hi = __atomic_load_n(&g_max_tracked_fd, __ATOMIC_ACQUIRE);
	pthread_mutex_unlock(&g_nk_mu);
	if (t_hi > hi)
		hi = t_hi;
	if (hi >= 0) {
		unsigned int ulim = (last < (unsigned int)hi) ? last : (unsigned int)hi;
		if (ulim >= NK_MAX_FDS)
			ulim = NK_MAX_FDS - 1;
		for (unsigned int fd = first; fd <= ulim; fd++) {
			if (is_nk_fd((int)fd)) {
				nk_close_fd_slot((int)fd);
			} else {
				pthread_mutex_lock(&g_nk_mu);
				if (!g_fds[fd].is_nk) {
					memset(&g_fds[fd], 0, sizeof(g_fds[fd]));
					__atomic_store_n(&g_is_cand[fd], 0, __ATOMIC_RELEASE);
					__atomic_store_n(&g_is_udp[fd], 0, __ATOMIC_RELEASE);
					__atomic_store_n(&g_is_cand_udp[fd], 0, __ATOMIC_RELEASE);
				}
				pthread_mutex_unlock(&g_nk_mu);
			}
		}
	}
	int rc = real_close_range(first, last, flags);
	g_in_preload = 0;
	return rc;
}

int shutdown(int fd, int how)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_shutdown(fd, how);
	g_in_preload = 1;
	int rc = 0;
	pthread_mutex_lock(&g_nk_mu);
	if (!g_fds[fd].is_nk) {
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		errno = EBADF;
		return -1;
	}
	if (g_fds[fd].is_udp) {
		if (!g_fds[fd].udp_connected) {
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			errno = ENOTCONN;
			return -1;
		}
		if (how == SHUT_RD || how == SHUT_RDWR)
			__atomic_store_n(&g_fds[fd].rd_shutdown, 1, __ATOMIC_RELEASE);
		if (how == SHUT_WR || how == SHUT_RDWR)
			__atomic_store_n(&g_fds[fd].wr_shutdown, 1, __ATOMIC_RELEASE);
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		return 0;
	}
	if (g_fds[fd].tfo_deferred) {
		ssize_t tmp = 0;
		(void)tfo_flush_deferred_locked(fd, NULL, 0, 1, &tmp);
	}
	int nk_fd = g_fds[fd].nk_fd;
	if (how == SHUT_RD || how == SHUT_RDWR) {
		__atomic_store_n(&g_fds[fd].rd_shutdown, 1, __ATOMIC_RELEASE);
		if (nk_fd >= 0 && nk_fd < NK_MAX_NK_FDS)
			__atomic_store_n(&g_nk_rd_shutdown[nk_fd], 1, __ATOMIC_RELEASE);
	}
	if (how == SHUT_WR || how == SHUT_RDWR) {
		rc = g_abi->shutdown_wr(nk_fd);
		/* Route the flush to the fd's shard. On a multi-queue
		 * runtime the FIN stages on that shard's TX queue, not on
		 * shard 0 (ticket 81b723273a). */
		int sh = 0;
		if (nk_fd >= 0 && g_nk_fd_stride > 0) {
			sh = nk_fd / g_nk_fd_stride;
			if (sh < 0 || sh >= g_nk_shards)
				sh = 0;
		}
		g_abi->flush_tx_shard(sh);
	}
	pthread_mutex_unlock(&g_nk_mu);
	g_in_preload = 0;
	if (rc != 0) {
		errno = -rc;
		return -1;
	}
	return 0;
}

/* ------------------------------------------------------------------------- */
/* Data transfer                                                             */
/* ------------------------------------------------------------------------- */

static ssize_t do_recv(int fd, void *buf, size_t len, int flags)
{
	int peek = (flags & MSG_PEEK) != 0;

	pthread_mutex_lock(&g_nk_mu);
	if (!g_fds[fd].is_nk) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = EBADF;
		return -1;
	}
	int nonblock = g_fds[fd].is_nonblock || (flags & MSG_DONTWAIT);
	int ep_nb = nonblock && (__atomic_load_n(&g_fds[fd].epoll_refs, __ATOMIC_ACQUIRE) > 0);
	if (g_fds[fd].peek_buf && g_fds[fd].peek_off < g_fds[fd].peek_len) {
		size_t avail = g_fds[fd].peek_len - g_fds[fd].peek_off;
		size_t take = (len < avail) ? len : avail;
		if (take > 0 && buf)
			memcpy(buf, g_fds[fd].peek_buf + g_fds[fd].peek_off, take);
		if (!peek) {
			g_fds[fd].peek_off += take;
			if (g_fds[fd].peek_off >= g_fds[fd].peek_len) {
				g_fds[fd].peek_off = 0;
				g_fds[fd].peek_len = 0;
			}
		}
		pthread_mutex_unlock(&g_nk_mu);
		return (ssize_t)take;
	}
	int rd_shut = __atomic_load_n(&g_fds[fd].rd_shutdown, __ATOMIC_ACQUIRE);
	int nk_id = g_fds[fd].nk_fd;
	if (!rd_shut && nk_id >= 0 && nk_id < NK_MAX_NK_FDS)
		rd_shut = __atomic_load_n(&g_nk_rd_shutdown[nk_id], __ATOMIC_ACQUIRE);
	if (rd_shut) {
		pthread_mutex_unlock(&g_nk_mu);
		return 0;
	}
	if (g_fds[fd].tfo_deferred) {
		g_in_preload = 1;
		ssize_t tmp = 0;
		int frc = tfo_flush_deferred_locked(fd, NULL, 0, nonblock, &tmp);
		g_in_preload = 0;
		if (frc < 0) {
			pthread_mutex_unlock(&g_nk_mu);
			return -1;
		}
	}
	pthread_mutex_unlock(&g_nk_mu);

	g_in_preload = 1;
	for (;;) {
		pthread_mutex_lock(&g_nk_mu);
		if (!g_fds[fd].is_nk) {
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			errno = EBADF;
			return -1;
		}
		if (g_fds[fd].peek_buf && g_fds[fd].peek_off < g_fds[fd].peek_len) {
			size_t avail = g_fds[fd].peek_len - g_fds[fd].peek_off;
			size_t take = (len < avail) ? len : avail;
			if (take > 0 && buf)
				memcpy(buf, g_fds[fd].peek_buf + g_fds[fd].peek_off, take);
			if (!peek) {
				g_fds[fd].peek_off += take;
				if (g_fds[fd].peek_off >= g_fds[fd].peek_len) {
					g_fds[fd].peek_off = 0;
					g_fds[fd].peek_len = 0;
				}
			}
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			return (ssize_t)take;
		}
		void *dst = buf;
		size_t want = len;
		if (peek) {
			if (!g_fds[fd].peek_buf) {
				g_fds[fd].peek_buf = malloc(NK_PEEK_CAP);
				if (!g_fds[fd].peek_buf) {
					pthread_mutex_unlock(&g_nk_mu);
					g_in_preload = 0;
					errno = ENOMEM;
					return -1;
				}
			}
			dst = g_fds[fd].peek_buf;
			want = (len < NK_PEEK_CAP) ? len : NK_PEEK_CAP;
		}
		int64_t n = g_abi->recv(g_fds[fd].nk_fd, (uint8_t *)dst, want);
		if (n == -EAGAIN && !ep_nb) {
			pump_nk_locked();
			n = g_abi->recv(g_fds[fd].nk_fd, (uint8_t *)dst, want);
		}
		if (n >= 0) {
			if (peek) {
				g_fds[fd].peek_off = 0;
				g_fds[fd].peek_len = (size_t)n;
				if (n > 0 && buf)
					memcpy(buf, g_fds[fd].peek_buf, (size_t)n);
			}
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			return (ssize_t)n;
		}
		pthread_mutex_unlock(&g_nk_mu);
		if (n != -EAGAIN) {
			ep_latch_so_error(fd, (int)(-n));
			g_in_preload = 0;
			errno = (int)(-n);
			return -1;
		}
		ep_clear_edge_bit(fd, EPOLLIN);
		if (nonblock) {
			g_in_preload = 0;
			errno = EAGAIN;
			return -1;
		}
		if (sleep_us(200) < 0) {
			g_in_preload = 0;
			errno = EINTR;
			return -1;
		}
	}
}

static ssize_t do_send(int fd, const void *buf, size_t len, int flags)
{
	pthread_mutex_lock(&g_nk_mu);
	if (!g_fds[fd].is_nk) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = EBADF;
		return -1;
	}
	int nonblock = g_fds[fd].is_nonblock || (flags & MSG_DONTWAIT);
	int flush_now = (nonblock && (__atomic_load_n(&g_fds[fd].epoll_refs, __ATOMIC_ACQUIRE) > 0)) ? 0 : 1;
	if (g_fds[fd].tfo_deferred) {
		g_in_preload = 1;
		ssize_t out_n = 0;
		int frc = tfo_flush_deferred_locked(fd, buf, len, nonblock, &out_n);
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		if (frc == 0)
			return out_n;
		if (frc < 0)
			return -1;
		/* frc == 1: blocking handshake finished; fall through to normal send. */
	} else {
		pthread_mutex_unlock(&g_nk_mu);
	}
	g_in_preload = 1;
	for (;;) {
		pthread_mutex_lock(&g_nk_mu);
		if (!g_fds[fd].is_nk) {
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			errno = EBADF;
			return -1;
		}
		if (g_fds[fd].tfo_early_sent && g_fds[fd].conn_state == NK_CONNECT_IN_FLIGHT) {
			int r = g_abi->ready(g_fds[fd].nk_fd);
			if (r != 0 && !(r & NK_FFM_READY_ERROR))
				g_fds[fd].conn_state = NK_CONNECT_DONE;
		}
		int64_t n = g_abi->send(g_fds[fd].nk_fd, (const uint8_t *)buf, len, flush_now);
		if (n == -EAGAIN) {
			pump_nk_locked();
			n = g_abi->send(g_fds[fd].nk_fd, (const uint8_t *)buf, len, flush_now);
		}
		pthread_mutex_unlock(&g_nk_mu);
		if (n >= 0) {
			g_in_preload = 0;
			return (ssize_t)n;
		}
		if (n != -EAGAIN) {
			ep_latch_so_error(fd, (int)(-n));
			g_in_preload = 0;
			errno = (int)(-n);
			return -1;
		}
		ep_clear_edge_bit(fd, EPOLLOUT);
		if (nonblock) {
			g_in_preload = 0;
			errno = EAGAIN;
			return -1;
		}
		if (sleep_us(200) < 0) {
			g_in_preload = 0;
			errno = EINTR;
			return -1;
		}
	}
}

static int fill_sockaddr(const struct nk_fd_info *info, int peer, struct sockaddr *addr, socklen_t *addrlen);

static void fill_udp_sockaddr(const struct nk_fd_info *info, const struct nk_udp_meta *meta,
                              struct sockaddr *addr, socklen_t *addrlen)
{
	if (!addr || !addrlen)
		return;
	if (info->is_ipv6 && *addrlen >= sizeof(struct sockaddr_in6)) {
		struct sockaddr_in6 sin6;
		memset(&sin6, 0, sizeof(sin6));
		sin6.sin6_family = AF_INET6;
		sin6.sin6_port = htons(meta->peer_port);
		if (meta->is_ipv6) {
			memcpy(sin6.sin6_addr.s6_addr, meta->peer_ip, 16);
		} else {
			sin6.sin6_addr.s6_addr[10] = 0xFF;
			sin6.sin6_addr.s6_addr[11] = 0xFF;
			memcpy(&sin6.sin6_addr.s6_addr[12], meta->peer_ip, 4);
		}
		memcpy(addr, &sin6, sizeof(sin6));
		*addrlen = sizeof(sin6);
		return;
	}
	if (!meta->is_ipv6 && *addrlen >= sizeof(struct sockaddr_in)) {
		struct sockaddr_in sin;
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_port = htons(meta->peer_port);
		memcpy(&sin.sin_addr.s_addr, meta->peer_ip, 4);
		memcpy(addr, &sin, sizeof(sin));
		*addrlen = sizeof(sin);
		return;
	}
	/* Truncated name buffer: copy what fits, report full size. */
	if (meta->is_ipv6) {
		struct sockaddr_in6 sin6;
		memset(&sin6, 0, sizeof(sin6));
		sin6.sin6_family = AF_INET6;
		sin6.sin6_port = htons(meta->peer_port);
		memcpy(sin6.sin6_addr.s6_addr, meta->peer_ip, 16);
		memcpy(addr, &sin6, *addrlen);
		*addrlen = sizeof(sin6);
	} else {
		struct sockaddr_in sin;
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_port = htons(meta->peer_port);
		memcpy(&sin.sin_addr.s_addr, meta->peer_ip, 4);
		memcpy(addr, &sin, *addrlen);
		*addrlen = sizeof(sin);
	}
}

static uint64_t timeval_deadline_ns(const struct timeval *tv)
{
	if (!tv || (tv->tv_sec == 0 && tv->tv_usec == 0))
		return 0;
	if (tv->tv_sec < 0 || tv->tv_usec < 0)
		return 0;
	return now_ns() + (uint64_t)tv->tv_sec * 1000000000ULL
	       + (uint64_t)tv->tv_usec * 1000ULL;
}

static int udp_try_promote_for_dest(int fd, const struct sockaddr *dst, socklen_t dstlen)
{
	if (!dst || dstlen == 0)
		return 0;
	uint8_t ip16[16];
	uint32_t ip4_be = 0;
	uint16_t port = 0;
	int is_v6 = 0;
	int is_unspec = 0;
	if (parse_sockaddr_ex(dst, dstlen, ip16, &ip4_be, &port, &is_v6, &is_unspec) != 0 || is_unspec)
		return 0;
	struct in6_addr a6;
	memcpy(a6.s6_addr, ip16, 16);
	int match = is_v6 ? udp_target_matches_ip6(&a6) : udp_target_matches_ip(ip4_be);
	if (!match)
		return 0;
	g_in_preload = 1;
	pthread_mutex_lock(&g_nk_mu);
	int rc = 0;
	if (!g_fds[fd].is_nk)
		rc = promote_udp_fd_locked(fd, NULL, 0, 0, 0);
	pthread_mutex_unlock(&g_nk_mu);
	g_in_preload = 0;
	if (rc == -EAFNOSUPPORT)
		return 0;
	if (rc != 0)
		return rc;
	return 1;
}

static ssize_t udp_send_one(int fd, const void *buf, size_t len,
                            const struct nk_udp_meta *meta, int flags)
{
	pthread_mutex_lock(&g_nk_mu);
	if (!g_fds[fd].is_nk) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = EBADF;
		return -1;
	}
	if (g_fds[fd].wr_shutdown) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = EPIPE;
		return -1;
	}
	int nonblock = g_fds[fd].is_nonblock || (flags & MSG_DONTWAIT);
	uint64_t deadline = nonblock ? 0 : timeval_deadline_ns(&g_fds[fd].sndtimeo);
	pthread_mutex_unlock(&g_nk_mu);

	g_in_preload = 1;
	for (;;) {
		pthread_mutex_lock(&g_nk_mu);
		if (!g_fds[fd].is_nk) {
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			errno = EBADF;
			return -1;
		}
		int64_t n = g_abi->sendto_meta(g_fds[fd].nk_fd, (const uint8_t *)buf, len, meta);
		if (n == -EAGAIN) {
			pump_nk_locked();
			n = g_abi->sendto_meta(g_fds[fd].nk_fd, (const uint8_t *)buf, len, meta);
		}
		if (n >= 0) {
			if (g_fds[fd].local_port == 0) {
				refresh_udp_local_locked(fd);
				register_udp_replicas_locked(fd);
			}
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			return (ssize_t)n;
		}
		pthread_mutex_unlock(&g_nk_mu);
		if (n != -EAGAIN) {
			ep_latch_so_error(fd, (int)(-n));
			g_in_preload = 0;
			errno = (int)(-n);
			return -1;
		}
		ep_clear_edge_bit(fd, EPOLLOUT);
		if (nonblock || (deadline != 0 && now_ns() >= deadline)) {
			g_in_preload = 0;
			errno = EAGAIN;
			return -1;
		}
		if (sleep_us(200) < 0) {
			g_in_preload = 0;
			errno = EINTR;
			return -1;
		}
	}
}

static ssize_t udp_send_buf(int fd, const void *buf, size_t len, int flags,
                            const struct sockaddr *dst, socklen_t dstlen,
                            const struct nk_udp_meta *override_meta,
                            uint16_t seg_size, int defer_flush)
{
	struct nk_udp_meta meta;
	if (override_meta) {
		meta = *override_meta;
	} else {
		memset(&meta, 0, sizeof(meta));
	}

	pthread_mutex_lock(&g_nk_mu);
	if (!g_fds[fd].is_nk) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = EBADF;
		return -1;
	}
	int have_dst = 0;
	if (dst && dstlen > 0) {
		uint8_t ip16[16];
		uint32_t ip4_be = 0;
		uint16_t port = 0;
		int is_v6 = 0;
		int is_unspec = 0;
		if (parse_sockaddr_ex(dst, dstlen, ip16, &ip4_be, &port, &is_v6, &is_unspec) != 0 || is_unspec) {
			pthread_mutex_unlock(&g_nk_mu);
			errno = EINVAL;
			return -1;
		}
		meta.is_ipv6 = is_v6 ? 1 : 0;
		memcpy(meta.peer_ip, ip16, 16);
		meta.peer_port = port;
		have_dst = 1;
	} else if (g_fds[fd].udp_connected) {
		meta.is_ipv6 = g_fds[fd].peer_is_v6 ? 1 : 0;
		if (meta.is_ipv6) {
			memcpy(meta.peer_ip, g_fds[fd].peer_ip6, 16);
		} else {
			uint32_t net = htonl(g_fds[fd].peer_ip_be);
			memcpy(meta.peer_ip, &net, 4);
		}
		meta.peer_port = g_fds[fd].peer_port;
		have_dst = 1;
	}
	if (!have_dst) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = EDESTADDRREQ;
		return -1;
	}
	if (!override_meta || meta.tos == 0)
		meta.tos = meta.is_ipv6 ? g_fds[fd].ipv6_tclass : g_fds[fd].ip_tos;
	if (!override_meta || meta.ttl == 0) {
		if (meta.is_ipv6)
			meta.ttl = (g_fds[fd].ipv6_hoplimit > 0) ? (uint8_t)g_fds[fd].ipv6_hoplimit : 0;
		else
			meta.ttl = g_fds[fd].ip_ttl;
	}
	int pmtu = meta.is_ipv6 ? g_fds[fd].ipv6_mtu_discover : g_fds[fd].ip_mtu_discover;
	if (pmtu == (meta.is_ipv6 ? IPV6_PMTUDISC_PROBE : IP_PMTUDISC_PROBE))
		meta.flags |= NK_UDP_META_BYPASS_PMTU;
	if (seg_size == 0 && g_fds[fd].udp_segment > 0)
		seg_size = (uint16_t)g_fds[fd].udp_segment;
	pthread_mutex_unlock(&g_nk_mu);

	/* Software GSO segmentation for QUIC UDP_SEGMENT batches. */
	if (seg_size > 0 && len > (size_t)seg_size) {
		const uint8_t *ptr = (const uint8_t *)buf;
		size_t off = 0;
		while (off < len) {
			size_t chunk = len - off;
			if (chunk > (size_t)seg_size)
				chunk = (size_t)seg_size;
			struct nk_udp_meta cm = meta;
			int is_last = (off + chunk >= len);
			if (!is_last || defer_flush)
				cm.flags |= NK_UDP_META_NOFLUSH;
			else
				cm.flags &= (uint8_t)~NK_UDP_META_NOFLUSH;
			ssize_t n = udp_send_one(fd, ptr + off, chunk, &cm,
			                         off > 0 ? (flags | MSG_DONTWAIT) : flags);
			if (n < 0) {
				if (off > 0 && errno == EAGAIN)
					return (ssize_t)off;
				return -1;
			}
			off += (size_t)n;
			if ((size_t)n < chunk)
				break;
		}
		return (ssize_t)off;
	}

	if (defer_flush)
		meta.flags |= NK_UDP_META_NOFLUSH;
	else
		meta.flags &= (uint8_t)~NK_UDP_META_NOFLUSH;
	return udp_send_one(fd, buf, len, &meta, flags);
}

static ssize_t udp_recv_meta(int fd, void *buf, size_t len, int flags,
                             struct nk_udp_meta *meta_out, uint64_t ext_deadline_ns)
{
	if (flags & MSG_ERRQUEUE) {
		errno = EAGAIN;
		return -1;
	}
	if (flags & MSG_OOB) {
		errno = EOPNOTSUPP;
		return -1;
	}
	int peek = (flags & MSG_PEEK) != 0;

	pthread_mutex_lock(&g_nk_mu);
	if (!g_fds[fd].is_nk) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = EBADF;
		return -1;
	}
	if (__atomic_load_n(&g_fds[fd].rd_shutdown, __ATOMIC_ACQUIRE)) {
		pthread_mutex_unlock(&g_nk_mu);
		return 0;
	}
	int nonblock = g_fds[fd].is_nonblock || (flags & MSG_DONTWAIT);
	uint64_t deadline = ext_deadline_ns;
	if (!nonblock && deadline == 0)
		deadline = timeval_deadline_ns(&g_fds[fd].rcvtimeo);
	pthread_mutex_unlock(&g_nk_mu);

	g_in_preload = 1;
	for (;;) {
		pthread_mutex_lock(&g_nk_mu);
		if (!g_fds[fd].is_nk) {
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			errno = EBADF;
			return -1;
		}
		int total_slots = 1 + (int)g_fds[fd].replica_count;
		int start = (int)g_fds[fd].rr_shard % total_slots;
		int64_t n = -EAGAIN;
		struct nk_udp_meta m;
		memset(&m, 0, sizeof(m));
		int got_slot = -1;
		for (int attempt = 0; attempt < 2; attempt++) {
			for (int k = 0; k < total_slots; k++) {
				int idx = (start + k) % total_slots;
				int nk_id = (idx == 0) ? g_fds[fd].nk_fd : g_fds[fd].replica_fds[idx - 1];
				memset(&m, 0, sizeof(m));
				if (peek)
					m.flags = NK_UDP_META_PEEK;
				n = g_abi->recvfrom_meta(nk_id, (uint8_t *)buf, len, &m);
				if (n != -EAGAIN) {
					got_slot = idx;
					break;
				}
			}
			if (n != -EAGAIN)
				break;
			if (attempt == 0)
				pump_nk_locked();
		}
		if (n >= 0) {
			if (!peek && got_slot >= 0 && total_slots > 1)
				g_fds[fd].rr_shard = (uint8_t)((got_slot + 1) % total_slots);
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			if (meta_out)
				*meta_out = m;
			return (ssize_t)n;
		}
		pthread_mutex_unlock(&g_nk_mu);
		if (n != -EAGAIN) {
			ep_latch_so_error(fd, (int)(-n));
			g_in_preload = 0;
			errno = (int)(-n);
			return -1;
		}
		ep_clear_edge_bit(fd, EPOLLIN);
		if (nonblock || (deadline != 0 && now_ns() >= deadline)) {
			g_in_preload = 0;
			errno = EAGAIN;
			return -1;
		}
		if (sleep_us(200) < 0) {
			g_in_preload = 0;
			errno = EINTR;
			return -1;
		}
	}
}

static void append_cmsg(struct msghdr *msg, size_t *used, int *trunc,
                        int level, int type, const void *data, size_t data_len)
{
	size_t need = CMSG_SPACE(data_len);
	if (*used + need > msg->msg_controllen) {
		*trunc = 1;
		return;
	}
	struct cmsghdr *cm = (struct cmsghdr *)((uint8_t *)msg->msg_control + *used);
	memset(cm, 0, need);
	cm->cmsg_level = level;
	cm->cmsg_type = type;
	cm->cmsg_len = CMSG_LEN(data_len);
	if (data_len > 0 && data)
		memcpy(CMSG_DATA(cm), data, data_len);
	*used += need;
}

static ssize_t udp_recvmsg_impl(int fd, struct msghdr *msg, int flags, uint64_t ext_deadline_ns)
{
	if (!msg) {
		errno = EFAULT;
		return -1;
	}
	if (msg->msg_iovlen > 0 && !msg->msg_iov) {
		errno = EFAULT;
		return -1;
	}
	size_t total_cap = 0;
	for (size_t i = 0; i < msg->msg_iovlen; i++)
		total_cap += msg->msg_iov[i].iov_len;

	uint8_t stack_buf[NK_UDP_STACK_BUF];
	uint8_t *rx_buf = NULL;
	uint8_t *heap_buf = NULL;
	if (msg->msg_iovlen == 1) {
		rx_buf = (uint8_t *)msg->msg_iov[0].iov_base;
	} else if (total_cap > 0) {
		if (total_cap <= sizeof(stack_buf)) {
			rx_buf = stack_buf;
		} else {
			size_t alloc_sz = (total_cap > NK_UDP_MAX_GSO) ? NK_UDP_MAX_GSO : total_cap;
			heap_buf = (uint8_t *)malloc(alloc_sz);
			if (!heap_buf) {
				errno = ENOMEM;
				return -1;
			}
			rx_buf = heap_buf;
			total_cap = alloc_sz;
		}
	}

	struct nk_udp_meta meta;
	memset(&meta, 0, sizeof(meta));
	ssize_t n = udp_recv_meta(fd, rx_buf, total_cap, flags, &meta, ext_deadline_ns);
	if (n < 0) {
		free(heap_buf);
		return -1;
	}
	if (msg->msg_iovlen > 1 && n > 0) {
		size_t left = (size_t)n;
		size_t off = 0;
		for (size_t i = 0; i < msg->msg_iovlen && left > 0; i++) {
			size_t ilen = msg->msg_iov[i].iov_len;
			if (ilen == 0)
				continue;
			size_t take = (left < ilen) ? left : ilen;
			memcpy(msg->msg_iov[i].iov_base, rx_buf + off, take);
			off += take;
			left -= take;
		}
	}
	free(heap_buf);

	msg->msg_flags = 0;
	if (meta.flags & NK_UDP_META_TRUNC)
		msg->msg_flags |= MSG_TRUNC;
	if (msg->msg_name && msg->msg_namelen > 0) {
		pthread_mutex_lock(&g_nk_mu);
		struct nk_fd_info view = g_fds[fd];
		pthread_mutex_unlock(&g_nk_mu);
		socklen_t nlen = msg->msg_namelen;
		fill_udp_sockaddr(&view, &meta, (struct sockaddr *)msg->msg_name, &nlen);
		msg->msg_namelen = nlen;
	}

	size_t cused = 0;
	int ctrunc = 0;
	if (msg->msg_control && msg->msg_controllen > 0) {
		pthread_mutex_lock(&g_nk_mu);
		uint8_t want_pktinfo = g_fds[fd].ip_pktinfo;
		uint8_t want_tos = g_fds[fd].ip_recvtos;
		uint8_t want_ttl = g_fds[fd].ip_recvttl;
		uint8_t want_pktinfo6 = g_fds[fd].ipv6_recvpktinfo;
		uint8_t want_tclass = g_fds[fd].ipv6_recvtclass;
		uint8_t want_hl = g_fds[fd].ipv6_recvhoplimit;
		pthread_mutex_unlock(&g_nk_mu);

		if (meta.is_ipv6) {
			if (want_pktinfo6) {
				struct in6_pktinfo pi6;
				memset(&pi6, 0, sizeof(pi6));
				memcpy(pi6.ipi6_addr.s6_addr, meta.local_ip, 16);
				pi6.ipi6_ifindex = 1;
				append_cmsg(msg, &cused, &ctrunc, IPPROTO_IPV6, IPV6_PKTINFO, &pi6, sizeof(pi6));
			}
			if (want_tclass) {
				int tc = (int)meta.tos;
				append_cmsg(msg, &cused, &ctrunc, IPPROTO_IPV6, IPV6_TCLASS, &tc, sizeof(tc));
			}
			if (want_hl) {
				int hl = (int)meta.ttl;
				append_cmsg(msg, &cused, &ctrunc, IPPROTO_IPV6, IPV6_HOPLIMIT, &hl, sizeof(hl));
			}
		} else {
			if (want_pktinfo) {
				struct in_pktinfo pi;
				memset(&pi, 0, sizeof(pi));
				pi.ipi_ifindex = 1;
				memcpy(&pi.ipi_spec_dst.s_addr, meta.local_ip, 4);
				memcpy(&pi.ipi_addr.s_addr, meta.local_ip, 4);
				append_cmsg(msg, &cused, &ctrunc, IPPROTO_IP, IP_PKTINFO, &pi, sizeof(pi));
			}
			if (want_tos) {
				uint8_t tos = meta.tos;
				append_cmsg(msg, &cused, &ctrunc, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
			}
			if (want_ttl) {
				int ttl = (int)meta.ttl;
				append_cmsg(msg, &cused, &ctrunc, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
			}
		}
		if (ctrunc)
			msg->msg_flags |= MSG_CTRUNC;
	}
	msg->msg_controllen = cused;

	if ((flags & MSG_TRUNC) && (meta.flags & NK_UDP_META_TRUNC))
		return (ssize_t)meta.orig_len;
	return n;
}

static ssize_t udp_sendmsg_impl(int fd, const struct msghdr *msg, int flags, int defer_flush)
{
	if (!msg) {
		errno = EFAULT;
		return -1;
	}
	if (msg->msg_iovlen > 0 && !msg->msg_iov) {
		errno = EFAULT;
		return -1;
	}
	struct nk_udp_meta meta;
	memset(&meta, 0, sizeof(meta));
	int has_meta = 0;
	uint16_t seg_size = 0;
	if (msg->msg_control != NULL && msg->msg_controllen > 0) {
		for (struct cmsghdr *cm = CMSG_FIRSTHDR(msg); cm != NULL;
		     cm = CMSG_NXTHDR((struct msghdr *)msg, cm)) {
			if (cm->cmsg_len < CMSG_LEN(0))
				continue;
			size_t dlen = cm->cmsg_len - CMSG_LEN(0);
			if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO) {
				if (dlen < sizeof(struct in_pktinfo)) {
					errno = EINVAL;
					return -1;
				}
				const struct in_pktinfo *pi = (const struct in_pktinfo *)CMSG_DATA(cm);
				if (pi->ipi_spec_dst.s_addr != 0)
					memcpy(meta.local_ip, &pi->ipi_spec_dst.s_addr, 4);
				has_meta = 1;
			} else if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_TOS) {
				if (dlen >= sizeof(int)) {
					int v = 0;
					memcpy(&v, CMSG_DATA(cm), sizeof(v));
					meta.tos = (uint8_t)v;
				} else if (dlen >= 1) {
					meta.tos = *(const uint8_t *)CMSG_DATA(cm);
				} else {
					errno = EINVAL;
					return -1;
				}
				has_meta = 1;
			} else if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_TTL) {
				if (dlen < sizeof(int)) {
					errno = EINVAL;
					return -1;
				}
				int v = 0;
				memcpy(&v, CMSG_DATA(cm), sizeof(v));
				if (v > 0 && v <= 255)
					meta.ttl = (uint8_t)v;
				has_meta = 1;
			} else if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_PKTINFO) {
				if (dlen < sizeof(struct in6_pktinfo)) {
					errno = EINVAL;
					return -1;
				}
				const struct in6_pktinfo *pi6 = (const struct in6_pktinfo *)CMSG_DATA(cm);
				memcpy(meta.local_ip, pi6->ipi6_addr.s6_addr, 16);
				has_meta = 1;
			} else if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_TCLASS) {
				if (dlen < sizeof(int)) {
					errno = EINVAL;
					return -1;
				}
				int v = 0;
				memcpy(&v, CMSG_DATA(cm), sizeof(v));
				meta.tos = (uint8_t)v;
				has_meta = 1;
			} else if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_HOPLIMIT) {
				if (dlen < sizeof(int)) {
					errno = EINVAL;
					return -1;
				}
				int v = 0;
				memcpy(&v, CMSG_DATA(cm), sizeof(v));
				if (v > 0 && v <= 255)
					meta.ttl = (uint8_t)v;
				has_meta = 1;
			} else if (cm->cmsg_level == SOL_UDP && cm->cmsg_type == UDP_SEGMENT) {
				if (dlen < sizeof(uint16_t)) {
					errno = EINVAL;
					return -1;
				}
				memcpy(&seg_size, CMSG_DATA(cm), sizeof(seg_size));
				if (seg_size == 0) {
					errno = EINVAL;
					return -1;
				}
			} else {
				errno = ENOTSUP;
				return -1;
			}
		}
	}

	size_t total = 0;
	for (size_t i = 0; i < msg->msg_iovlen; i++)
		total += msg->msg_iov[i].iov_len;

	if (msg->msg_iovlen == 1) {
		return udp_send_buf(fd, msg->msg_iov[0].iov_base, msg->msg_iov[0].iov_len,
		                    flags, (const struct sockaddr *)msg->msg_name, msg->msg_namelen,
		                    has_meta ? &meta : NULL, seg_size, defer_flush);
	}
	uint8_t stack_buf[NK_UDP_STACK_BUF];
	uint8_t *tx_buf = NULL;
	uint8_t *heap_buf = NULL;
	if (total > 0) {
		if (total > NK_UDP_MAX_GSO) {
			errno = EMSGSIZE;
			return -1;
		}
		if (total <= sizeof(stack_buf)) {
			tx_buf = stack_buf;
		} else {
			heap_buf = (uint8_t *)malloc(total);
			if (!heap_buf) {
				errno = ENOMEM;
				return -1;
			}
			tx_buf = heap_buf;
		}
		size_t off = 0;
		for (size_t i = 0; i < msg->msg_iovlen; i++) {
			if (msg->msg_iov[i].iov_len == 0)
				continue;
			memcpy(tx_buf + off, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
			off += msg->msg_iov[i].iov_len;
		}
	}
	ssize_t ret = udp_send_buf(fd, tx_buf, total, flags,
	                           (const struct sockaddr *)msg->msg_name, msg->msg_namelen,
	                           has_meta ? &meta : NULL, seg_size, defer_flush);
	free(heap_buf);
	return ret;
}

ssize_t read(int fd, void *buf, size_t count)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_read(fd, buf, count);
	if (is_nk_udp_fd(fd))
		return udp_recv_meta(fd, buf, count, 0, NULL, 0);
	return do_recv(fd, buf, count, 0);
}

ssize_t __read_chk(int fd, void *buf, size_t nbytes, size_t buflen)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd)) {
		if (real___read_chk)
			return real___read_chk(fd, buf, nbytes, buflen);
		if (nbytes > buflen)
			abort();
		return real_read(fd, buf, nbytes);
	}
	if (nbytes > buflen)
		abort();
	if (is_nk_udp_fd(fd))
		return udp_recv_meta(fd, buf, nbytes, 0, NULL, 0);
	return do_recv(fd, buf, nbytes, 0);
}

ssize_t recv(int fd, void *buf, size_t len, int flags)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_recv(fd, buf, len, flags);
	if (is_nk_udp_fd(fd)) {
		struct nk_udp_meta meta;
		memset(&meta, 0, sizeof(meta));
		ssize_t n = udp_recv_meta(fd, buf, len, flags, &meta, 0);
		if (n >= 0 && (flags & MSG_TRUNC) && (meta.flags & NK_UDP_META_TRUNC))
			return (ssize_t)meta.orig_len;
		return n;
	}
	return do_recv(fd, buf, len, flags);
}

ssize_t __recv_chk(int fd, void *buf, size_t n, size_t buflen, int flags)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd)) {
		if (real___recv_chk)
			return real___recv_chk(fd, buf, n, buflen, flags);
		if (n > buflen)
			abort();
		return real_recv(fd, buf, n, flags);
	}
	if (n > buflen)
		abort();
	return recv(fd, buf, n, flags);
}

ssize_t recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *src, socklen_t *srclen)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_recvfrom(fd, buf, len, flags, src, srclen);
	if (is_nk_udp_fd(fd)) {
		struct nk_udp_meta meta;
		memset(&meta, 0, sizeof(meta));
		ssize_t n = udp_recv_meta(fd, buf, len, flags, &meta, 0);
		if (n >= 0 && src && srclen) {
			pthread_mutex_lock(&g_nk_mu);
			struct nk_fd_info view = g_fds[fd];
			pthread_mutex_unlock(&g_nk_mu);
			fill_udp_sockaddr(&view, &meta, src, srclen);
		}
		if (n >= 0 && (flags & MSG_TRUNC) && (meta.flags & NK_UDP_META_TRUNC))
			return (ssize_t)meta.orig_len;
		return n;
	}
	ssize_t n = do_recv(fd, buf, len, flags);
	if (n >= 0 && src && srclen && *srclen >= sizeof(struct sockaddr_in)) {
		struct sockaddr_in sin;
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_port = htons(g_fds[fd].peer_port);
		sin.sin_addr.s_addr = htonl(g_fds[fd].peer_ip_be);
		memcpy(src, &sin, sizeof(sin));
		*srclen = sizeof(sin);
	}
	return n;
}

ssize_t __recvfrom_chk(int fd, void *buf, size_t n, size_t buflen, int flags,
                       struct sockaddr *src, socklen_t *srclen)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd)) {
		if (real___recvfrom_chk)
			return real___recvfrom_chk(fd, buf, n, buflen, flags, src, srclen);
		if (n > buflen)
			abort();
		return real_recvfrom(fd, buf, n, flags, src, srclen);
	}
	if (n > buflen)
		abort();
	return recvfrom(fd, buf, n, flags, src, srclen);
}

ssize_t readv(int fd, const struct iovec *iov, int iovcnt)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_readv(fd, iov, iovcnt);
	if (is_nk_udp_fd(fd)) {
		struct msghdr mh;
		memset(&mh, 0, sizeof(mh));
		mh.msg_iov = (struct iovec *)iov;
		mh.msg_iovlen = (size_t)(iovcnt > 0 ? iovcnt : 0);
		return udp_recvmsg_impl(fd, &mh, 0, 0);
	}
	ssize_t total = 0;
	for (int i = 0; i < iovcnt; i++) {
		if (iov[i].iov_len == 0)
			continue;
		ssize_t n = do_recv(fd, iov[i].iov_base, iov[i].iov_len, total > 0 ? MSG_DONTWAIT : 0);
		if (n < 0) {
			if (total > 0 && errno == EAGAIN)
				return total;
			return -1;
		}
		total += n;
		if ((size_t)n < iov[i].iov_len)
			break;
	}
	return total;
}

ssize_t write(int fd, const void *buf, size_t count)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_write(fd, buf, count);
	if (is_nk_udp_fd(fd))
		return udp_send_buf(fd, buf, count, 0, NULL, 0, NULL, 0, 0);
	return do_send(fd, buf, count, 0);
}

static ssize_t tfo_msg_fastopen_connect(int fd, const void *buf, size_t len, int flags,
                                        const struct sockaddr *dst, socklen_t dstlen)
{
	if (fd < 0 || fd >= NK_MAX_FDS) {
		errno = EBADF;
		return -1;
	}
	int nonblock = (flags & MSG_DONTWAIT) != 0;
	pthread_mutex_lock(&g_nk_mu);
	if (g_fds[fd].is_udp) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = EOPNOTSUPP;
		return -1;
	}
	if (g_fds[fd].is_listener) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = EOPNOTSUPP;
		return -1;
	}
	if (g_fds[fd].is_nonblock)
		nonblock = 1;
	if (g_fds[fd].is_nk && g_fds[fd].conn_state == NK_CONNECT_DONE) {
		pthread_mutex_unlock(&g_nk_mu);
		return do_send(fd, buf, len, flags & ~MSG_FASTOPEN);
	}
	if (g_fds[fd].is_nk && g_fds[fd].tfo_deferred) {
		g_in_preload = 1;
		ssize_t out_n = 0;
		int frc = tfo_flush_deferred_locked(fd, buf, len, nonblock, &out_n);
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		if (frc == 0)
			return out_n;
		if (frc < 0)
			return -1;
		return do_send(fd, buf, len, flags & ~MSG_FASTOPEN);
	}
	if (g_fds[fd].is_nk && g_fds[fd].conn_state == NK_CONNECT_IN_FLIGHT) {
		pthread_mutex_unlock(&g_nk_mu);
		return do_send(fd, buf, len, flags & ~MSG_FASTOPEN);
	}
	int was_cand = g_fds[fd].is_candidate;
	int was_nk = g_fds[fd].is_nk;
	pthread_mutex_unlock(&g_nk_mu);

	if (!was_cand && !was_nk)
		return real_sendto(fd, buf, len, flags, dst, dstlen);
	if (!dst || dstlen == 0) {
		errno = ENOTCONN;
		return -1;
	}
	uint8_t ip_wire[16];
	memset(ip_wire, 0, sizeof(ip_wire));
	uint32_t dst_be = 0;
	uint16_t dst_port = 0;
	int is_v6 = 0;
	if (dst->sa_family == AF_INET && dstlen >= sizeof(struct sockaddr_in)) {
		const struct sockaddr_in *sin = (const struct sockaddr_in *)dst;
		dst_be = ntohl(sin->sin_addr.s_addr);
		dst_port = ntohs(sin->sin_port);
		memcpy(ip_wire, &sin->sin_addr.s_addr, 4);
	} else if (dst->sa_family == AF_INET6 && dstlen >= sizeof(struct sockaddr_in6)) {
		const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)dst;
		dst_port = ntohs(sin6->sin6_port);
		if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
			uint32_t v4_net;
			memcpy(&v4_net, sin6->sin6_addr.s6_addr + 12, 4);
			dst_be = ntohl(v4_net);
			memcpy(ip_wire, &v4_net, 4);
		} else {
			is_v6 = 1;
			memcpy(ip_wire, sin6->sin6_addr.s6_addr, 16);
		}
	} else {
		return real_sendto(fd, buf, len, flags, dst, dstlen);
	}
	struct in6_addr a6;
	memcpy(a6.s6_addr, ip_wire, 16);
	int in_policy = is_v6 ? target_matches_ip6(&a6) : target_matches_ip(dst_be);
	if (!was_nk && (!in_policy || g_abi == NULL || g_abi->connect_fastopen == NULL))
		return real_sendto(fd, buf, len, flags, dst, dstlen);

	g_in_preload = 1;
	pthread_mutex_lock(&g_nk_mu);
	if (!g_fds[fd].is_nk) {
		if (ensure_runtime_locked() != 0 || g_abi->connect_fastopen == NULL) {
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			errno = g_abi == NULL ? ENODEV : ENOTSUP;
			return -1;
		}
		int nk_fd = g_abi->socket_tcp();
		if (nk_fd < 0) {
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			errno = -nk_fd;
			return -1;
		}
		if (g_fds[fd].local_port != 0) {
			if (g_fds[fd].so_reuseaddr && g_abi->set_reuse != NULL)
				g_abi->set_reuse(nk_fd, 1);
			int brc = g_abi->bind(nk_fd, g_fds[fd].local_ip_be,
			                      (int)g_fds[fd].local_port);
			if (brc != 0) {
				g_abi->close(nk_fd);
				pthread_mutex_unlock(&g_nk_mu);
				g_in_preload = 0;
				errno = -brc;
				return -1;
			}
		}
		g_fds[fd].is_nk = 1;
		g_fds[fd].nk_fd = nk_fd;
		if (nk_fd >= 0 && nk_fd < NK_MAX_NK_FDS) {
			g_nk_to_pfd[nk_fd] = fd + 1;
			g_nk_refcnt[nk_fd] = 1;
			__atomic_store_n(&g_nk_rd_shutdown[nk_fd], 0, __ATOMIC_RELEASE);
		}
		if (fd > g_max_nk_pfd)
			g_max_nk_pfd = fd;
		__atomic_store_n(&g_is_cand[fd], 0, __ATOMIC_RELEASE);
		__atomic_store_n(&g_is_nk[fd], 1, __ATOMIC_RELEASE);
		note_tracked_fd(fd);
		ep_migrate_promoted_fd_locked(fd);
	}
	g_fds[fd].peer_port = dst_port;
	if (is_v6) {
		memcpy(g_fds[fd].peer_ip6, ip_wire, 16);
		g_fds[fd].peer_is_v6 = 1;
		g_fds[fd].peer_ip_be = 0;
	} else {
		g_fds[fd].peer_ip_be = dst_be;
		g_fds[fd].peer_is_v6 = 0;
	}
	__atomic_store_n(&g_fds[fd].so_error, 0, __ATOMIC_RELEASE);
	int64_t r = g_abi->connect_fastopen(g_fds[fd].nk_fd, ip_wire, is_v6,
	                                    (int)dst_port, (const uint8_t *)buf, len);
	if (r >= 0) {
		g_fds[fd].conn_state = NK_CONNECT_IN_FLIGHT;
		g_fds[fd].tfo_early_sent = 1;
		pump_nk_locked();
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		return (ssize_t)r;
	}
	if (r == -115) {
		g_fds[fd].conn_state = NK_CONNECT_IN_FLIGHT;
		pump_nk_locked();
		if (nonblock) {
			pthread_mutex_unlock(&g_nk_mu);
			g_in_preload = 0;
			errno = EINPROGRESS;
			return -1;
		}
		int fin = connect_finish_locked(fd, 1, 0);
		pthread_mutex_unlock(&g_nk_mu);
		g_in_preload = 0;
		if (fin != 0)
			return -1;
		return do_send(fd, buf, len, flags & ~MSG_FASTOPEN);
	}
	ep_latch_so_error_force(fd, (int)(-r));
	g_fds[fd].conn_state = NK_CONNECT_NONE;
	pthread_mutex_unlock(&g_nk_mu);
	g_in_preload = 0;
	errno = (int)(-r);
	return -1;
}

ssize_t send(int fd, const void *buf, size_t len, int flags)
{
	ensure_syms();
	if (g_in_preload || !g_enabled)
		return real_send(fd, buf, len, flags);
	if (!is_nk_fd(fd)) {
		if (flags & MSG_FASTOPEN) {
			if (is_cand_udp_fd(fd)) {
				errno = EOPNOTSUPP;
				return -1;
			}
			return real_send(fd, buf, len, flags);
		}
		return real_send(fd, buf, len, flags);
	}
	if (is_nk_udp_fd(fd)) {
		if (flags & MSG_FASTOPEN) {
			errno = EOPNOTSUPP;
			return -1;
		}
		return udp_send_buf(fd, buf, len, flags, NULL, 0, NULL, 0, 0);
	}
	if (flags & MSG_FASTOPEN) {
		pthread_mutex_lock(&g_nk_mu);
		int has_conn = g_fds[fd].tfo_deferred || g_fds[fd].conn_state != NK_CONNECT_NONE;
		pthread_mutex_unlock(&g_nk_mu);
		if (!has_conn) {
			errno = ENOTCONN;
			return -1;
		}
		flags &= ~MSG_FASTOPEN;
	}
	return do_send(fd, buf, len, flags);
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *dst, socklen_t dstlen)
{
	/* A UDP destination may drive promotion: gate the runtime
	 * start on the destination family (ticket 4e8e811a13). */
	if (sockaddr_is_inet(dst, dstlen))
		ensure_init();
	else
		ensure_syms();
	if (g_in_preload || !g_enabled)
		return real_sendto(fd, buf, len, flags, dst, dstlen);
	if ((flags & MSG_FASTOPEN) != 0) {
		if (is_nk_udp_fd(fd) || is_cand_udp_fd(fd)) {
			errno = EOPNOTSUPP;
			return -1;
		}
		return tfo_msg_fastopen_connect(fd, buf, len, flags, dst, dstlen);
	}
	if (!is_nk_fd(fd)) {
		if (is_cand_udp_fd(fd)) {
			int pr = udp_try_promote_for_dest(fd, dst, dstlen);
			if (pr < 0) {
				errno = -pr;
				return -1;
			}
			if (pr > 0)
				return udp_send_buf(fd, buf, len, flags, dst, dstlen, NULL, 0, 0);
		}
		return real_sendto(fd, buf, len, flags, dst, dstlen);
	}
	if (is_nk_udp_fd(fd))
		return udp_send_buf(fd, buf, len, flags, dst, dstlen, NULL, 0, 0);
	return do_send(fd, buf, len, flags);
}

ssize_t writev(int fd, const struct iovec *iov, int iovcnt)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_writev(fd, iov, iovcnt);
	if (is_nk_udp_fd(fd)) {
		struct msghdr mh;
		memset(&mh, 0, sizeof(mh));
		mh.msg_iov = (struct iovec *)iov;
		mh.msg_iovlen = (size_t)(iovcnt > 0 ? iovcnt : 0);
		return udp_sendmsg_impl(fd, &mh, 0, 0);
	}
	ssize_t total = 0;
	for (int i = 0; i < iovcnt; i++) {
		if (iov[i].iov_len == 0)
			continue;
		ssize_t n = do_send(fd, iov[i].iov_base, iov[i].iov_len, total > 0 ? MSG_DONTWAIT : 0);
		if (n < 0) {
			if (total > 0 && errno == EAGAIN)
				return total;
			return -1;
		}
		total += n;
		if ((size_t)n < iov[i].iov_len)
			break;
	}
	return total;
}

ssize_t recvmsg(int fd, struct msghdr *msg, int flags)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_recvmsg(fd, msg, flags);
	if (is_nk_udp_fd(fd))
		return udp_recvmsg_impl(fd, msg, flags, 0);
	if (!msg) {
		errno = EFAULT;
		return -1;
	}
	if (msg->msg_iovlen > 0 && !msg->msg_iov) {
		errno = EFAULT;
		return -1;
	}
	/* The caller may have reserved room for control data. NetKraft
	 * carries none, so a data read flags the drop with MSG_CTRUNC
	 * instead of hiding it behind a silent zero (ticket 390d75d0bc). */
	int wants_ctl = (msg->msg_control != NULL && msg->msg_controllen > 0);
	msg->msg_flags = 0;
	msg->msg_controllen = 0;

	int nonblock = g_fds[fd].is_nonblock || (flags & MSG_DONTWAIT);
	size_t total_req = 0;
	for (size_t i = 0; i < msg->msg_iovlen; i++)
		total_req += msg->msg_iov[i].iov_len;

	pthread_mutex_lock(&g_nk_mu);
	if (!g_fds[fd].is_nk) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = EBADF;
		return -1;
	}
	if (g_fds[fd].is_listener) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = ENOTCONN;
		return -1;
	}
	if (flags & MSG_OOB) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = EOPNOTSUPP;
		return -1;
	}
	if (total_req == 0) {
		int r = (g_abi != NULL) ? g_abi->ready(g_fds[fd].nk_fd) : 0;
		pthread_mutex_unlock(&g_nk_mu);
		if (!(r & NK_FFM_READY_READABLE) && nonblock) {
			errno = EAGAIN;
			return -1;
		}
		return 0;
	}
	pthread_mutex_unlock(&g_nk_mu);

	int waitall = ((flags & MSG_WAITALL) && !nonblock && !(flags & MSG_PEEK)) ? 1 : 0;
	ssize_t total = 0;
	if ((flags & MSG_PEEK) != 0 && msg->msg_iovlen > 1) {
		uint8_t peek_tmp[NK_PEEK_CAP];
		size_t cap = (total_req < NK_PEEK_CAP) ? total_req : NK_PEEK_CAP;
		ssize_t n = do_recv(fd, peek_tmp, cap, flags);
		if (n < 0)
			return -1;
		size_t left = (size_t)n;
		size_t off = 0;
		for (size_t i = 0; i < msg->msg_iovlen && left > 0; i++) {
			size_t ilen = msg->msg_iov[i].iov_len;
			if (ilen == 0)
				continue;
			size_t take = (left < ilen) ? left : ilen;
			memcpy(msg->msg_iov[i].iov_base, peek_tmp + off, take);
			off += take;
			left -= take;
		}
		total = n;
		goto done;
	}
	for (size_t i = 0; i < msg->msg_iovlen; i++) {
		if (msg->msg_iov[i].iov_len == 0)
			continue;
		uint8_t *ptr = (uint8_t *)msg->msg_iov[i].iov_base;
		size_t rem = msg->msg_iov[i].iov_len;
		while (rem > 0) {
			int cur_flags = (total > 0 && !waitall) ? (flags | MSG_DONTWAIT) : flags;
			ssize_t n = do_recv(fd, ptr, rem, cur_flags);
			if (n < 0) {
				if (total > 0 && errno == EAGAIN)
					goto done;
				return -1;
			}
			if (n == 0)
				goto done;
			total += n;
			ptr += n;
			rem -= (size_t)n;
			if (!waitall && (size_t)n < msg->msg_iov[i].iov_len)
				goto done;
			if (!waitall)
				break;
		}
	}
done:
	if (wants_ctl)
		msg->msg_flags |= MSG_CTRUNC;
	if (total > 0 && msg->msg_name && msg->msg_namelen > 0 && g_fds[fd].peer_port != 0) {
		socklen_t nlen = msg->msg_namelen;
		if (fill_sockaddr(&g_fds[fd], 1, (struct sockaddr *)msg->msg_name, &nlen) == 0)
			msg->msg_namelen = nlen;
	}
	return total;
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
	/* The same gate as sendto: msg_name is the destination
	 * (ticket 4e8e811a13). */
	if (msg != NULL && sockaddr_is_inet((const struct sockaddr *)msg->msg_name,
	                                    msg->msg_namelen))
		ensure_init();
	else
		ensure_syms();
	if (g_in_preload || !g_enabled)
		return real_sendmsg(fd, msg, flags);
	if (!is_nk_fd(fd)) {
		if (flags & MSG_FASTOPEN) {
			if (is_cand_udp_fd(fd)) {
				errno = EOPNOTSUPP;
				return -1;
			}
			if (fd >= 0 && fd < NK_MAX_FDS && g_fds[fd].is_candidate && !g_fds[fd].is_udp) {
				if (!msg || (msg->msg_iovlen > 0 && !msg->msg_iov)) {
					errno = EFAULT;
					return -1;
				}
				if (msg->msg_control != NULL && msg->msg_controllen > 0) {
					struct cmsghdr *cm = CMSG_FIRSTHDR(msg);
					if (cm != NULL && cm->cmsg_len >= CMSG_LEN(0)) {
						errno = ENOTSUP;
						return -1;
					}
				}
				size_t total_len = 0;
				for (size_t i = 0; i < msg->msg_iovlen; i++)
					total_len += msg->msg_iov[i].iov_len;
				uint8_t stack_buf[4096] = {0};
				uint8_t *gbuf = (total_len <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc(total_len);
				if (!gbuf) {
					errno = ENOMEM;
					return -1;
				}
				size_t off = 0;
				for (size_t i = 0; i < msg->msg_iovlen; i++) {
					if (msg->msg_iov[i].iov_len > 0) {
						memcpy(gbuf + off, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
						off += msg->msg_iov[i].iov_len;
					}
				}
				ssize_t rn = tfo_msg_fastopen_connect(
					fd, gbuf, total_len, flags,
					(const struct sockaddr *)msg->msg_name, msg->msg_namelen);
				if (gbuf != stack_buf)
					free(gbuf);
				return rn;
			}
			return real_sendmsg(fd, msg, flags);
		}
		if (is_cand_udp_fd(fd) && msg && msg->msg_name && msg->msg_namelen > 0) {
			int pr = udp_try_promote_for_dest(fd, (const struct sockaddr *)msg->msg_name,
			                                  msg->msg_namelen);
			if (pr < 0) {
				errno = -pr;
				return -1;
			}
			if (pr > 0)
				return udp_sendmsg_impl(fd, msg, flags, 0);
		}
		return real_sendmsg(fd, msg, flags);
	}
	if (is_nk_udp_fd(fd)) {
		if (flags & MSG_FASTOPEN) {
			errno = EOPNOTSUPP;
			return -1;
		}
		return udp_sendmsg_impl(fd, msg, flags, 0);
	}
	if (!msg) {
		errno = EFAULT;
		return -1;
	}
	if (msg->msg_iovlen > 0 && !msg->msg_iov) {
		errno = EFAULT;
		return -1;
	}
	if (msg->msg_control != NULL && msg->msg_controllen > 0) {
		struct cmsghdr *cm = CMSG_FIRSTHDR(msg);
		if (cm != NULL && cm->cmsg_len >= CMSG_LEN(0)) {
			/* The cmsg needs a channel the shim does not
			 * carry. Refuse the whole call rather than send
			 * its data alone and hide the drop (ticket
			 * 390d75d0bc). */
			errno = ENOTSUP;
			return -1;
		}
	}
	if (flags & MSG_FASTOPEN) {
		size_t total_len = 0;
		for (size_t i = 0; i < msg->msg_iovlen; i++)
			total_len += msg->msg_iov[i].iov_len;
		uint8_t stack_buf[4096] = {0};
		uint8_t *gbuf = (total_len <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc(total_len);
		if (!gbuf) {
			errno = ENOMEM;
			return -1;
		}
		size_t off = 0;
		for (size_t i = 0; i < msg->msg_iovlen; i++) {
			if (msg->msg_iov[i].iov_len > 0) {
				memcpy(gbuf + off, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
				off += msg->msg_iov[i].iov_len;
			}
		}
		ssize_t rn = tfo_msg_fastopen_connect(
			fd, gbuf, total_len, flags,
			(const struct sockaddr *)msg->msg_name, msg->msg_namelen);
		if (gbuf != stack_buf)
			free(gbuf);
		return rn;
	}
	ssize_t total = 0;
	for (size_t i = 0; i < msg->msg_iovlen; i++) {
		if (!msg->msg_iov || msg->msg_iov[i].iov_len == 0)
			continue;
		int cur_flags = (total > 0) ? (flags | MSG_DONTWAIT) : flags;
		ssize_t n = do_send(fd, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len, cur_flags);
		if (n < 0) {
			if (total > 0 && errno == EAGAIN)
				return total;
			return -1;
		}
		total += n;
		if ((size_t)n < msg->msg_iov[i].iov_len)
			break;
	}
	return total;
}

int sendmmsg(int fd, struct mmsghdr *msgvec, unsigned int vlen, int flags)
{
	/* The same gate as sendmsg, read from the first message
	 * (ticket 4e8e811a13). */
	if (msgvec != NULL && vlen > 0
	    && sockaddr_is_inet((const struct sockaddr *)msgvec[0].msg_hdr.msg_name,
	                        msgvec[0].msg_hdr.msg_namelen))
		ensure_init();
	else
		ensure_syms();
	if (g_in_preload || !g_enabled || !msgvec || vlen == 0)
		return real_sendmmsg(fd, msgvec, vlen, flags);
	if (!is_nk_fd(fd)) {
		if (is_cand_udp_fd(fd) && msgvec[0].msg_hdr.msg_name
		    && msgvec[0].msg_hdr.msg_namelen > 0) {
			int pr = udp_try_promote_for_dest(
				fd, (const struct sockaddr *)msgvec[0].msg_hdr.msg_name,
				msgvec[0].msg_hdr.msg_namelen);
			if (pr < 0) {
				errno = -pr;
				return -1;
			}
			if (pr == 0)
				return real_sendmmsg(fd, msgvec, vlen, flags);
		} else {
			return real_sendmmsg(fd, msgvec, vlen, flags);
		}
	}
	unsigned int sent = 0;
	for (unsigned int i = 0; i < vlen; i++) {
		int cur_flags = (i > 0) ? (flags | MSG_DONTWAIT) : flags;
		ssize_t n;
		if (is_nk_udp_fd(fd))
			n = udp_sendmsg_impl(fd, &msgvec[i].msg_hdr, cur_flags,
			                     (i + 1 < vlen) ? 1 : 0);
		else
			n = sendmsg(fd, &msgvec[i].msg_hdr, cur_flags);
		if (n < 0) {
			if (sent > 0)
				return (int)sent;
			return -1;
		}
		msgvec[i].msg_len = (unsigned int)n;
		sent++;
	}
	return (int)sent;
}

int recvmmsg(int fd, struct mmsghdr *msgvec, unsigned int vlen, int flags,
             struct timespec *timeout)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_recvmmsg(fd, msgvec, vlen, flags, timeout);
	if (!msgvec || vlen == 0)
		return 0;
	uint64_t deadline = 0;
	if (timeout) {
		if (timeout->tv_sec < 0 || timeout->tv_nsec < 0
		    || timeout->tv_nsec >= 1000000000L) {
			errno = EINVAL;
			return -1;
		}
		deadline = now_ns() + (uint64_t)timeout->tv_sec * 1000000000ULL
		           + (uint64_t)timeout->tv_nsec;
	}
	unsigned int got = 0;
	for (unsigned int i = 0; i < vlen; i++) {
		int cur_flags = flags;
		if (i > 0 && (flags & MSG_WAITFORONE))
			cur_flags |= MSG_DONTWAIT;
		ssize_t n;
		if (is_nk_udp_fd(fd))
			n = udp_recvmsg_impl(fd, &msgvec[i].msg_hdr, cur_flags, deadline);
		else
			n = recvmsg(fd, &msgvec[i].msg_hdr, cur_flags);
		if (n < 0) {
			if (got > 0)
				return (int)got;
			return -1;
		}
		msgvec[i].msg_len = (unsigned int)n;
		got++;
	}
	return (int)got;
}

/* ------------------------------------------------------------------------- */
/* Socket metadata and options                                               */
/* ------------------------------------------------------------------------- */

/* TCP Fast Open (ticket 2fea09befc). glibc names this option since 2.7.
 * The fallback keeps old build hosts compiling. */
#ifndef TCP_FASTOPEN
#define TCP_FASTOPEN 23
#endif

int setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || fd < 0 || fd >= NK_MAX_FDS)
		return real_setsockopt(fd, level, optname, optval, optlen);
	int val = (optval && optlen >= sizeof(int)) ? *(const int *)optval : 0;
	pthread_mutex_lock(&g_nk_mu);
	if (g_fds[fd].is_candidate || g_fds[fd].is_nk) {
		if (g_fds[fd].is_udp) {
			int handled = 0;
			int refused = 0;
			int fwd_abi = 0;
			if (level == SOL_SOCKET) {
				if (optname == SO_REUSEADDR) { g_fds[fd].so_reuseaddr = val; handled = 1; fwd_abi = 1; }
				else if (optname == SO_REUSEPORT) { g_fds[fd].so_reuseport = val; handled = 1; fwd_abi = 1; }
				else if (optname == SO_RCVBUF || optname == SO_RCVBUFFORCE) { g_fds[fd].so_rcvbuf = val; handled = 1; }
				else if (optname == SO_SNDBUF || optname == SO_SNDBUFFORCE) { g_fds[fd].so_sndbuf = val; handled = 1; }
				else if (optname == SO_RCVTIMEO && optval && optlen >= sizeof(struct timeval)) {
					memcpy(&g_fds[fd].rcvtimeo, optval, sizeof(struct timeval));
					handled = 1;
				} else if (optname == SO_SNDTIMEO && optval && optlen >= sizeof(struct timeval)) {
					memcpy(&g_fds[fd].sndtimeo, optval, sizeof(struct timeval));
					handled = 1;
				} else if (g_fds[fd].is_nk) refused = 1;
			} else if (level == IPPROTO_IP) {
				if (optname == IP_PKTINFO) { g_fds[fd].ip_pktinfo = val ? 1 : 0; handled = 1; }
				else if (optname == IP_RECVTOS) { g_fds[fd].ip_recvtos = val ? 1 : 0; handled = 1; }
				else if (optname == IP_TOS) { g_fds[fd].ip_tos = (uint8_t)val; handled = 1; }
				else if (optname == IP_RECVTTL) { g_fds[fd].ip_recvttl = val ? 1 : 0; handled = 1; }
				else if (optname == IP_TTL) { g_fds[fd].ip_ttl = (uint8_t)(val > 0 && val <= 255 ? val : 0); handled = 1; }
				else if (optname == IP_MTU_DISCOVER) { g_fds[fd].ip_mtu_discover = val; handled = 1; }
				else if (optname == IP_RECVERR) { g_fds[fd].ip_recverr = val ? 1 : 0; handled = 1; }
				else if (g_fds[fd].is_nk) refused = 1;
			} else if (level == IPPROTO_IPV6) {
				if (optname == IPV6_V6ONLY) { g_fds[fd].ipv6_v6only = val ? 1 : 0; handled = 1; fwd_abi = 1; }
				else if (optname == IPV6_RECVPKTINFO) { g_fds[fd].ipv6_recvpktinfo = val ? 1 : 0; handled = 1; }
				else if (optname == IPV6_RECVTCLASS) { g_fds[fd].ipv6_recvtclass = val ? 1 : 0; handled = 1; }
				else if (optname == IPV6_TCLASS) { g_fds[fd].ipv6_tclass = (uint8_t)val; handled = 1; }
				else if (optname == IPV6_RECVHOPLIMIT) { g_fds[fd].ipv6_recvhoplimit = val ? 1 : 0; handled = 1; }
				else if (optname == IPV6_HOPLIMIT) { g_fds[fd].ipv6_hoplimit = (val >= 0 && val <= 255) ? val : -1; handled = 1; }
				else if (optname == IPV6_MTU_DISCOVER) { g_fds[fd].ipv6_mtu_discover = val; handled = 1; }
				else if (optname == IPV6_RECVERR) { g_fds[fd].ipv6_recverr = val ? 1 : 0; handled = 1; }
				else if (g_fds[fd].is_nk) refused = 1;
			} else if (level == SOL_UDP) {
				if (optname == UDP_SEGMENT) {
					if (val < 0 || val > 65535) {
						pthread_mutex_unlock(&g_nk_mu);
						errno = EINVAL;
						return -1;
					}
					g_fds[fd].udp_segment = val;
					handled = 1;
				} else if (optname == UDP_GRO) {
					pthread_mutex_unlock(&g_nk_mu);
					errno = ENOPROTOOPT;
					return -1;
				} else if (g_fds[fd].is_nk) {
					refused = 1;
				}
			} else if (g_fds[fd].is_nk) {
				refused = 1;
			}
			if (refused) {
				pthread_mutex_unlock(&g_nk_mu);
				errno = ENOPROTOOPT;
				return -1;
			}
			if (g_fds[fd].is_nk) {
				int rc = 0;
				if (fwd_abi && g_abi != NULL && g_abi->set_sockopt != NULL)
					rc = g_abi->set_sockopt(g_fds[fd].nk_fd, level, optname,
					                        optval, (size_t)optlen);
				pthread_mutex_unlock(&g_nk_mu);
				if (rc != 0) {
					errno = -rc;
					return -1;
				}
				return 0;
			}
			(void)handled;
			pthread_mutex_unlock(&g_nk_mu);
			return real_setsockopt(fd, level, optname, optval, optlen);
		}
		/* On a promoted fd the stack owns the socket. Options the shim
		 * does not track cannot take effect there, so refuse them with
		 * ENOPROTOOPT instead of hiding them behind a false success
		 * (ticket 4d13fe9e52). Candidate fds stay kernel-backed and
		 * keep their pass-through answer. */
		int refused = 0;
		if (level == SOL_SOCKET) {
			if (optname == SO_REUSEADDR) g_fds[fd].so_reuseaddr = val;
			else if (optname == SO_REUSEPORT) g_fds[fd].so_reuseport = val;
			else if (optname == SO_KEEPALIVE) g_fds[fd].so_keepalive = val;
			else if (optname == SO_RCVBUF) g_fds[fd].so_rcvbuf = val;
			else if (optname == SO_SNDBUF) g_fds[fd].so_sndbuf = val;
			else if (g_fds[fd].is_nk) refused = 1;
		} else if (level == IPPROTO_TCP) {
			if (optname == TCP_NODELAY) g_fds[fd].tcp_nodelay = val;
			else if (optname == TCP_FASTOPEN) {
				/* TCP Fast Open: hand the backlog to the stack
				 * through the v7 set_sockopt slot, then cache it
				 * so getsockopt answers without a slot.
				 * [Ticket 2fea09befc] */
				g_fds[fd].tcp_fastopen = val;
				if (g_fds[fd].is_nk && g_abi != NULL && g_abi->set_sockopt != NULL) {
					int rc = g_abi->set_sockopt(g_fds[fd].nk_fd, IPPROTO_TCP,
					            TCP_FASTOPEN, &val, sizeof(val));
					if (rc != 0) {
						pthread_mutex_unlock(&g_nk_mu);
						errno = rc < 0 ? -rc : EINVAL;
						return -1;
					}
				}
			}
			else if (optname == TCP_FASTOPEN_CONNECT) {
				if (g_fds[fd].is_listener) {
					pthread_mutex_unlock(&g_nk_mu);
					errno = EOPNOTSUPP;
					return -1;
				}
				g_fds[fd].tcp_fastopen_connect = val ? 1 : 0;
				if (g_fds[fd].is_nk && g_abi != NULL && g_abi->set_sockopt != NULL) {
					int on = val ? 1 : 0;
					int rc = g_abi->set_sockopt(g_fds[fd].nk_fd, IPPROTO_TCP,
					            TCP_FASTOPEN_CONNECT, &on, sizeof(on));
					if (rc != 0) {
						pthread_mutex_unlock(&g_nk_mu);
						errno = rc < 0 ? -rc : EINVAL;
						return -1;
					}
				}
			}
			else if (g_fds[fd].is_nk) refused = 1;
		} else if (level == IPPROTO_IPV6 && g_fds[fd].is_nk) {
			refused = 1;
		}
		if (refused) {
			pthread_mutex_unlock(&g_nk_mu);
			errno = ENOPROTOOPT;
			return -1;
		}
		if (g_fds[fd].is_nk) {
			pthread_mutex_unlock(&g_nk_mu);
			return 0;
		}
	}
	pthread_mutex_unlock(&g_nk_mu);
	return real_setsockopt(fd, level, optname, optval, optlen);
}

int getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_getsockopt(fd, level, optname, optval, optlen);
	if (!optval || !optlen) {
		errno = EINVAL;
		return -1;
	}
	if (is_nk_udp_fd(fd) && level == SOL_SOCKET
	    && (optname == SO_RCVTIMEO || optname == SO_SNDTIMEO)) {
		if (*optlen < sizeof(struct timeval)) {
			errno = EINVAL;
			return -1;
		}
		pthread_mutex_lock(&g_nk_mu);
		struct timeval tv = (optname == SO_RCVTIMEO)
		                    ? g_fds[fd].rcvtimeo : g_fds[fd].sndtimeo;
		pthread_mutex_unlock(&g_nk_mu);
		memcpy(optval, &tv, sizeof(tv));
		*optlen = sizeof(tv);
		return 0;
	}
#ifdef SO_COOKIE
	if (is_nk_udp_fd(fd) && level == SOL_SOCKET && optname == SO_COOKIE) {
		if (*optlen < sizeof(uint64_t)) {
			errno = EINVAL;
			return -1;
		}
		uint64_t cookie = (uint64_t)fd + 1ULL;
		memcpy(optval, &cookie, sizeof(cookie));
		*optlen = sizeof(cookie);
		return 0;
	}
#endif
	if (*optlen < sizeof(int)) {
		errno = EINVAL;
		return -1;
	}
	int out = 0;
	int handled = 0;
	if (is_nk_udp_fd(fd)) {
		pthread_mutex_lock(&g_nk_mu);
		if (level == SOL_SOCKET) {
			if (optname == SO_ERROR) {
				out = __atomic_exchange_n(&g_fds[fd].so_error, 0, __ATOMIC_ACQ_REL);
				handled = 1;
			} else if (optname == SO_TYPE) { out = SOCK_DGRAM; handled = 1; }
			else if (optname == SO_REUSEADDR) { out = g_fds[fd].so_reuseaddr; handled = 1; }
			else if (optname == SO_REUSEPORT) { out = g_fds[fd].so_reuseport; handled = 1; }
			else if (optname == SO_RCVBUF) { out = g_fds[fd].so_rcvbuf ? g_fds[fd].so_rcvbuf : 65536; handled = 1; }
			else if (optname == SO_SNDBUF) { out = g_fds[fd].so_sndbuf ? g_fds[fd].so_sndbuf : 65536; handled = 1; }
#ifdef SO_DOMAIN
			else if (optname == SO_DOMAIN) { out = g_fds[fd].is_ipv6 ? AF_INET6 : AF_INET; handled = 1; }
#endif
#ifdef SO_PROTOCOL
			else if (optname == SO_PROTOCOL) { out = IPPROTO_UDP; handled = 1; }
#endif
#ifdef SO_ACCEPTCONN
			else if (optname == SO_ACCEPTCONN) { out = 0; handled = 1; }
#endif
		} else if (level == IPPROTO_IP) {
			if (optname == IP_PKTINFO) { out = g_fds[fd].ip_pktinfo; handled = 1; }
			else if (optname == IP_RECVTOS) { out = g_fds[fd].ip_recvtos; handled = 1; }
			else if (optname == IP_TOS) { out = g_fds[fd].ip_tos; handled = 1; }
			else if (optname == IP_RECVTTL) { out = g_fds[fd].ip_recvttl; handled = 1; }
			else if (optname == IP_TTL) { out = g_fds[fd].ip_ttl ? g_fds[fd].ip_ttl : 64; handled = 1; }
			else if (optname == IP_MTU_DISCOVER) { out = g_fds[fd].ip_mtu_discover; handled = 1; }
			else if (optname == IP_MTU) {
				int mtu = (g_abi && g_abi->get_mtu) ? g_abi->get_mtu(g_fds[fd].nk_fd) : 1500;
				out = (mtu > 0) ? mtu : 1500;
				handled = 1;
			} else if (optname == IP_RECVERR) { out = g_fds[fd].ip_recverr; handled = 1; }
		} else if (level == IPPROTO_IPV6) {
			if (optname == IPV6_V6ONLY) { out = g_fds[fd].ipv6_v6only; handled = 1; }
			else if (optname == IPV6_RECVPKTINFO) { out = g_fds[fd].ipv6_recvpktinfo; handled = 1; }
			else if (optname == IPV6_RECVTCLASS) { out = g_fds[fd].ipv6_recvtclass; handled = 1; }
			else if (optname == IPV6_TCLASS) { out = g_fds[fd].ipv6_tclass; handled = 1; }
			else if (optname == IPV6_RECVHOPLIMIT) { out = g_fds[fd].ipv6_recvhoplimit; handled = 1; }
			else if (optname == IPV6_HOPLIMIT) { out = (g_fds[fd].ipv6_hoplimit >= 0) ? g_fds[fd].ipv6_hoplimit : 64; handled = 1; }
			else if (optname == IPV6_MTU_DISCOVER) { out = g_fds[fd].ipv6_mtu_discover; handled = 1; }
			else if (optname == IPV6_MTU) {
				int mtu = (g_abi && g_abi->get_mtu) ? g_abi->get_mtu(g_fds[fd].nk_fd) : 1500;
				out = (mtu > 0) ? mtu : 1500;
				handled = 1;
			} else if (optname == IPV6_RECVERR) { out = g_fds[fd].ipv6_recverr; handled = 1; }
		} else if (level == SOL_UDP && optname == UDP_SEGMENT) {
			out = g_fds[fd].udp_segment;
			handled = 1;
		}
		pthread_mutex_unlock(&g_nk_mu);
		if (!handled) {
			errno = ENOPROTOOPT;
			return -1;
		}
		memcpy(optval, &out, sizeof(int));
		*optlen = sizeof(int);
		return 0;
	}
	if (level == SOL_SOCKET) {
		if (optname == SO_ERROR) {
			out = __atomic_exchange_n(&g_fds[fd].so_error, 0, __ATOMIC_ACQ_REL);
			handled = 1;
		} else if (optname == SO_TYPE) {
			out = SOCK_STREAM;
			handled = 1;
		} else if (optname == SO_REUSEADDR) {
			out = g_fds[fd].so_reuseaddr;
			handled = 1;
		} else if (optname == SO_REUSEPORT) {
			out = g_fds[fd].so_reuseport;
			handled = 1;
		} else if (optname == SO_KEEPALIVE) {
			out = g_fds[fd].so_keepalive;
			handled = 1;
		} else if (optname == SO_RCVBUF) {
			out = g_fds[fd].so_rcvbuf ? g_fds[fd].so_rcvbuf : 65536;
			handled = 1;
		} else if (optname == SO_SNDBUF) {
			out = g_fds[fd].so_sndbuf ? g_fds[fd].so_sndbuf : 65536;
			handled = 1;
#ifdef SO_DOMAIN
		} else if (optname == SO_DOMAIN) {
			out = g_fds[fd].is_ipv6 ? AF_INET6 : AF_INET;
			handled = 1;
#endif
#ifdef SO_PROTOCOL
		} else if (optname == SO_PROTOCOL) {
			out = IPPROTO_TCP;
			handled = 1;
#endif
#ifdef SO_ACCEPTCONN
		} else if (optname == SO_ACCEPTCONN) {
			out = g_fds[fd].is_listener ? 1 : 0;
			handled = 1;
#endif
		}
	} else if (level == IPPROTO_TCP && optname == TCP_NODELAY) {
		out = g_fds[fd].tcp_nodelay;
		handled = 1;
	} else if (level == IPPROTO_TCP && optname == TCP_FASTOPEN) {
		/* The backlog cached at setsockopt time (ticket 2fea09befc). */
		out = g_fds[fd].tcp_fastopen;
		handled = 1;
	} else if (level == IPPROTO_TCP && optname == TCP_FASTOPEN_CONNECT) {
		out = g_fds[fd].tcp_fastopen_connect;
		handled = 1;
	}
	if (!handled) {
		errno = ENOPROTOOPT;
		return -1;
	}
	memcpy(optval, &out, sizeof(int));
	*optlen = sizeof(int);
	return 0;
}

static int fill_sockaddr(const struct nk_fd_info *info, int peer, struct sockaddr *addr, socklen_t *addrlen)
{
	if (!addr || !addrlen) {
		errno = EFAULT;
		return -1;
	}
	uint32_t ip_be = peer ? info->peer_ip_be : info->local_ip_be;
	uint16_t port = peer ? info->peer_port : info->local_port;
	uint32_t ip_net = htonl(ip_be);
	if (info->is_ipv6 && *addrlen >= sizeof(struct sockaddr_in6)) {
		const uint8_t *ip6 = peer ? info->peer_ip6 : info->local_ip6;
		int true_v6 = peer ? info->peer_is_v6 : info->local_is_v6;
		struct sockaddr_in6 sin6;
		memset(&sin6, 0, sizeof(sin6));
		sin6.sin6_family = AF_INET6;
		sin6.sin6_port = htons(port);
		if (true_v6)
			memcpy(sin6.sin6_addr.s6_addr, ip6, 16);
		else if (ip_be != 0) {
			sin6.sin6_addr.s6_addr[10] = 0xFF;
			sin6.sin6_addr.s6_addr[11] = 0xFF;
			memcpy(&sin6.sin6_addr.s6_addr[12], &ip_net, 4);
		}
		memcpy(addr, &sin6, sizeof(sin6));
		*addrlen = sizeof(sin6);
		return 0;
	}
	if (*addrlen >= sizeof(struct sockaddr_in)) {
		struct sockaddr_in sin;
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_port = htons(port);
		sin.sin_addr.s_addr = ip_net;
		memcpy(addr, &sin, sizeof(sin));
		*addrlen = sizeof(sin);
		return 0;
	}
	errno = EINVAL;
	return -1;
}

int getsockname(int fd, struct sockaddr *addr, socklen_t *addrlen)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_getsockname(fd, addr, addrlen);
	pthread_mutex_lock(&g_nk_mu);
	if (g_fds[fd].is_ipv6 && g_abi != NULL && g_abi->local_addr6 != NULL) {
		/* v8 slot 37 answers in family: the socket's v6 or
		 * IPv4-mapped endpoint, so an AF_INET6 socket sees an
		 * AF_INET6 name (ticket ee381e295a). On an ABI error,
		 * fall back to the cached view below. */
		uint8_t ip6[16];
		int port = 0;
		if (g_abi->local_addr6(g_fds[fd].nk_fd, ip6, &port) == 0) {
			memcpy(g_fds[fd].local_ip6, ip6, 16);
			g_fds[fd].local_is_v6 = 1;
			g_fds[fd].local_port = (uint16_t)port;
			pthread_mutex_unlock(&g_nk_mu);
			return fill_sockaddr(&g_fds[fd], 0, addr, addrlen);
		}
	}
	uint32_t ip_be = 0;
	int port = 0;
	int rc = (g_abi && g_abi->local_addr)
	         ? g_abi->local_addr(g_fds[fd].nk_fd, &ip_be, &port) : -22;
	if (rc == 0) {
		/* Refresh the cache: an implicit connect bind lands here. */
		g_fds[fd].local_ip_be = ip_be;
		g_fds[fd].local_port = (uint16_t)port;
	}
	uint32_t shown_ip = g_fds[fd].local_ip_be;
	if (shown_ip == 0 && g_abi != NULL) {
		/* A wildcard bind reports the stack address, like the kernel
		 * reports the chosen source address of a connected socket. */
		shown_ip = g_abi->local_ip();
		if (shown_ip != 0)
			g_fds[fd].local_ip_be = shown_ip;
	}
	uint16_t shown_port = g_fds[fd].local_port;
	pthread_mutex_unlock(&g_nk_mu);
	struct nk_fd_info view = g_fds[fd];
	view.local_ip_be = shown_ip;
	view.local_port = shown_port;
	return fill_sockaddr(&view, 0, addr, addrlen);
}

int getpeername(int fd, struct sockaddr *addr, socklen_t *addrlen)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !is_nk_fd(fd))
		return real_getpeername(fd, addr, addrlen);
	pthread_mutex_lock(&g_nk_mu);
	if (g_fds[fd].is_udp && !g_fds[fd].udp_connected) {
		pthread_mutex_unlock(&g_nk_mu);
		errno = ENOTCONN;
		return -1;
	}
	struct nk_fd_info view = g_fds[fd];
	pthread_mutex_unlock(&g_nk_mu);
	return fill_sockaddr(&view, 1, addr, addrlen);
}

static int do_fcntl(int fd, int cmd, unsigned long arg, int (*real_fn)(int, int, ...))
{
	if (g_in_preload || !g_enabled || fd < 0 || fd >= NK_MAX_FDS)
		return real_fn(fd, cmd, arg);

	if (!is_nk_fd(fd)) {
		if (g_fds[fd].is_candidate && cmd == F_SETFL)
			g_fds[fd].is_nonblock = (arg & O_NONBLOCK) ? 1 : 0;
		return real_fn(fd, cmd, arg);
	}

	if (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) {
		int nfd = real_fn(fd, cmd, arg);
		if (nfd >= 0)
			nk_register_dup(fd, nfd);
		return nfd;
	}
	if (cmd == F_GETFL)
		return g_fds[fd].is_nonblock ? (O_RDWR | O_NONBLOCK) : O_RDWR;
	if (cmd == F_SETFL) {
		g_fds[fd].is_nonblock = (arg & O_NONBLOCK) ? 1 : 0;
		return 0;
	}
	return real_fn(fd, cmd, arg);
}

int fcntl(int fd, int cmd, ...)
{
	ensure_syms();
	va_list ap;
	va_start(ap, cmd);
	unsigned long arg = va_arg(ap, unsigned long);
	va_end(ap);
	return do_fcntl(fd, cmd, arg, real_fcntl);
}

int fcntl64(int fd, int cmd, ...)
{
	ensure_syms();
	va_list ap;
	va_start(ap, cmd);
	unsigned long arg = va_arg(ap, unsigned long);
	va_end(ap);
	return do_fcntl(fd, cmd, arg, real_fcntl64 ? real_fcntl64 : real_fcntl);
}

int ioctl(int fd, unsigned long request, ...)
{
	ensure_syms();
	va_list ap;
	va_start(ap, request);
	void *argp = va_arg(ap, void *);
	va_end(ap);

	if (g_in_preload || !g_enabled || fd < 0 || fd >= NK_MAX_FDS)
		return real_ioctl(fd, request, argp);

	if (!is_nk_fd(fd)) {
		if (g_fds[fd].is_candidate && request == FIONBIO && argp != NULL)
			g_fds[fd].is_nonblock = (*(int *)argp != 0) ? 1 : 0;
		return real_ioctl(fd, request, argp);
	}

	if (request == FIONBIO) {
		if (!argp) {
			errno = EFAULT;
			return -1;
		}
		g_fds[fd].is_nonblock = (*(int *)argp != 0) ? 1 : 0;
		return 0;
	}
	if (request == FIONREAD) {
		if (!argp) {
			errno = EFAULT;
			return -1;
		}
		pthread_mutex_lock(&g_nk_mu);
		if (!g_fds[fd].is_nk) {
			pthread_mutex_unlock(&g_nk_mu);
			errno = EBADF;
			return -1;
		}
		if (g_fds[fd].is_udp && g_abi != NULL && g_abi->recvfrom_meta != NULL) {
			struct nk_udp_meta m;
			memset(&m, 0, sizeof(m));
			m.flags = NK_UDP_META_PEEK;
			int64_t rc = g_abi->recvfrom_meta(g_fds[fd].nk_fd, NULL, 0, &m);
			if (rc == -EAGAIN && g_fds[fd].replica_count > 0) {
				for (uint8_t i = 0; i < g_fds[fd].replica_count; i++) {
					memset(&m, 0, sizeof(m));
					m.flags = NK_UDP_META_PEEK;
					rc = g_abi->recvfrom_meta(g_fds[fd].replica_fds[i], NULL, 0, &m);
					if (rc != -EAGAIN)
						break;
				}
			}
			pthread_mutex_unlock(&g_nk_mu);
			*(int *)argp = (rc >= 0) ? (int)m.orig_len : 0;
			return 0;
		}
		size_t peek_avail = 0;
		if (g_fds[fd].peek_buf && g_fds[fd].peek_off < g_fds[fd].peek_len)
			peek_avail = g_fds[fd].peek_len - g_fds[fd].peek_off;
		if (g_abi != NULL && g_abi->pending_bytes != NULL) {
			/* v6: answer the exact readable byte count, like Linux:
			 * peeked bytes in the shim plus queued bytes in the
			 * stack. A negative queue report carries no bytes. */
			int64_t q = g_abi->pending_bytes(g_fds[fd].nk_fd);
			pthread_mutex_unlock(&g_nk_mu);
			int64_t total = (q > 0) ? (int64_t)peek_avail + q
			                        : (int64_t)peek_avail;
			*(int *)argp = (total > 0x7FFFFFFF) ? 0x7FFFFFFF : (int)total;
			return 0;
		}
		if (peek_avail > 0) {
			pthread_mutex_unlock(&g_nk_mu);
			*(int *)argp = (peek_avail > 0x7FFFFFFFU) ? 0x7FFFFFFF : (int)peek_avail;
			return 0;
		}
		/* Older table without pending_bytes: fall back to the flag
		 * answer. Readable reports 1, else 0. */
		int r = (g_abi != NULL) ? g_abi->ready(g_fds[fd].nk_fd) : 0;
		pthread_mutex_unlock(&g_nk_mu);
		*(int *)argp = (r & NK_FFM_READY_READABLE) ? 1 : 0;
		return 0;
	}
	errno = ENOTTY;
	return -1;
}

/* ------------------------------------------------------------------------- */
/* Mixed-FD epoll and poll multiplexer                                       */
/* ------------------------------------------------------------------------- */

int epoll_create(int size)
{
	ensure_syms();
	return real_epoll_create(size);
}

int epoll_create1(int flags)
{
	ensure_syms();
	return real_epoll_create1(flags);
}

int epoll_ctl(int epfd, int op, int fd, struct epoll_event *event)
{
	ensure_syms();
	if (g_in_preload || !g_enabled)
		return real_epoll_ctl(epfd, op, fd, event);
	if (is_nk_fd(fd))
		return ep_ctl_nk(epfd, op, fd, event);

	int rc = real_epoll_ctl(epfd, op, fd, event);
	if (rc == 0 && fd >= 0 && fd < NK_MAX_FDS) {
		pthread_mutex_lock(&g_nk_mu);
		int is_cand = (!g_fds[fd].is_nk && g_fds[fd].is_candidate) ? 1 : 0;
		pthread_mutex_lock(&g_ep_mu);
		if (is_cand)
			cand_ep_update_locked(epfd, op, fd, event);
		struct nk_ep_table *t = ep_find_locked(epfd, op == EPOLL_CTL_ADD);
		if (t) {
			int w = fd / 64;
			uint64_t m = 1ULL << (fd & 63);
			if (op == EPOLL_CTL_ADD) {
				if (!t->kern_bits)
					t->kern_bits = calloc(NK_KERN_WORDS, sizeof(uint64_t));
				if (t->kern_bits && !(t->kern_bits[w] & m)) {
					t->kern_bits[w] |= m;
					t->kernel_fds++;
				}
			} else if (op == EPOLL_CTL_DEL && t->kern_bits && (t->kern_bits[w] & m)) {
				t->kern_bits[w] &= ~m;
				if (t->kernel_fds > 0)
					t->kernel_fds--;
			}
		}
		pthread_mutex_unlock(&g_ep_mu);
		pthread_mutex_unlock(&g_nk_mu);
	}
	return rc;
}

static int do_epoll_wait(int epfd, struct epoll_event *events, int maxevents,
                         int timeout, const sigset_t *sigmask, int use_pwait)
{
	pthread_mutex_lock(&g_ep_mu);
	struct nk_ep_table *t = ep_find_locked(epfd, 0);
	int nk_cnt = t ? t->nk_fds : 0;
	int kern_cnt = t ? t->kernel_fds : 0;
	pthread_mutex_unlock(&g_ep_mu);

	if (!t || nk_cnt == 0) {
		return use_pwait
			? real_epoll_pwait(epfd, events, maxevents, timeout, sigmask)
			: real_epoll_wait(epfd, events, maxevents, timeout);
	}

	g_in_preload = 1;
	int total = collect_nk_epoll_events(t, events, maxevents);
	if (total > 0) {
		if (kern_cnt > 0 && total < maxevents
		    && (timeout == 0 || __atomic_add_fetch(&t->kern_poll_skip, 1, __ATOMIC_RELAXED) >= 32)) {
			__atomic_store_n(&t->kern_poll_skip, 0, __ATOMIC_RELAXED);
			int kn = use_pwait
				? real_epoll_pwait(epfd, events + total, maxevents - total, 0, sigmask)
				: real_epoll_wait(epfd, events + total, maxevents - total, 0);
			if (kn > 0)
				total += kn;
		}
		g_in_preload = 0;
		return total;
	}
	if (kern_cnt > 0) {
		__atomic_store_n(&t->kern_poll_skip, 0, __ATOMIC_RELAXED);
		int kn = use_pwait
			? real_epoll_pwait(epfd, events, maxevents, 0, sigmask)
			: real_epoll_wait(epfd, events, maxevents, 0);
		if (kn != 0) {
			g_in_preload = 0;
			return kn;
		}
	}
	if (timeout == 0) {
		if (use_pwait && sigmask != NULL && kern_cnt == 0) {
			int kn = real_epoll_pwait(epfd, events, maxevents, 0, sigmask);
			g_in_preload = 0;
			return kn;
		}
		g_in_preload = 0;
		return 0;
	}

	uint64_t now = now_ns();
	uint64_t deadline = (timeout > 0) ? now + (uint64_t)timeout * 1000000ULL : 0;
	uint64_t spin_until = (g_spin_us > 0) ? now + (uint64_t)g_spin_us * 1000ULL : 0;
	for (;;) {
		while (spin_until != 0 && now < spin_until) {
			total = collect_nk_epoll_events(t, events, maxevents);
			if (total > 0) {
				g_in_preload = 0;
				return total;
			}
			now = now_ns();
			if (timeout > 0 && now >= deadline) {
				g_in_preload = 0;
				return 0;
			}
		}
		spin_until = 0;
		if (timeout > 0 && now >= deadline) {
			g_in_preload = 0;
			return 0;
		}
		int kn = use_pwait
			? real_epoll_pwait(epfd, events, maxevents, 1, sigmask)
			: real_epoll_wait(epfd, events, maxevents, 1);
		if (kn > 0) {
			g_in_preload = 0;
			return kn;
		}
		if (kn < 0) {
			g_in_preload = 0;
			return -1;
		}
		total = collect_nk_epoll_events(t, events, maxevents);
		if (total > 0) {
			g_in_preload = 0;
			return total;
		}
		now = now_ns();
		if (timeout > 0 && now >= deadline) {
			g_in_preload = 0;
			return 0;
		}
	}
}

int epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout)
{
	ensure_syms();
	if (g_in_preload || !g_enabled)
		return real_epoll_wait(epfd, events, maxevents, timeout);
	return do_epoll_wait(epfd, events, maxevents, timeout, NULL, 0);
}

int epoll_pwait(int epfd, struct epoll_event *events, int maxevents, int timeout, const sigset_t *sigmask)
{
	ensure_syms();
	if (g_in_preload || !g_enabled)
		return real_epoll_pwait(epfd, events, maxevents, timeout, sigmask);
	return do_epoll_wait(epfd, events, maxevents, timeout, sigmask, 1);
}

static int do_poll_ns(struct pollfd *fds, nfds_t nfds, int64_t timeout_ns,
                      const sigset_t *sigmask)
{
	if (!fds || nfds == 0) {
		if (sigmask && real_ppoll) {
			struct timespec ts;
			const struct timespec *pts = NULL;
			if (timeout_ns >= 0) {
				ts.tv_sec = timeout_ns / 1000000000LL;
				ts.tv_nsec = timeout_ns % 1000000000LL;
				pts = &ts;
			}
			return real_ppoll(fds, nfds, pts, sigmask);
		}
		int ms = (timeout_ns < 0) ? -1 : (int)((timeout_ns + 999999LL) / 1000000LL);
		return real_poll(fds, nfds, ms);
	}

	int has_nk = 0;
	int has_kern = 0;
	for (nfds_t i = 0; i < nfds; i++) {
		if (is_nk_fd(fds[i].fd))
			has_nk = 1;
		else if (fds[i].fd >= 0)
			has_kern = 1;
	}
	if (!has_nk) {
		if ((sigmask || (timeout_ns > 0 && timeout_ns < 1000000LL)) && real_ppoll) {
			struct timespec ts;
			const struct timespec *pts = NULL;
			if (timeout_ns >= 0) {
				ts.tv_sec = timeout_ns / 1000000000LL;
				ts.tv_nsec = timeout_ns % 1000000000LL;
				pts = &ts;
			}
			return real_ppoll(fds, nfds, pts, sigmask);
		}
		int ms = (timeout_ns < 0) ? -1 : (int)((timeout_ns + 999999LL) / 1000000LL);
		return real_poll(fds, nfds, ms);
	}

	g_in_preload = 1;
	struct pollfd stack_k[64];
	struct pollfd *kbuf = NULL;
	nfds_t kn = 0;
	if (has_kern) {
		kbuf = (nfds <= 64) ? stack_k : calloc(nfds, sizeof(struct pollfd));
		if (!kbuf) {
			g_in_preload = 0;
			errno = ENOMEM;
			return -1;
		}
		for (nfds_t i = 0; i < nfds; i++) {
			if (!is_nk_fd(fds[i].fd) && fds[i].fd >= 0) {
				kbuf[kn].fd = fds[i].fd;
				kbuf[kn].events = fds[i].events;
				kbuf[kn].revents = 0;
				kn++;
			}
		}
	}

	uint64_t deadline = (timeout_ns > 0) ? now_ns() + (uint64_t)timeout_ns : 0;
	for (;;) {
		int ready = 0;
		pthread_mutex_lock(&g_nk_mu);
		pump_nk_locked();
		for (nfds_t i = 0; i < nfds; i++) {
			fds[i].revents = 0;
			if (is_nk_fd(fds[i].fd)) {
				short cur = (short) nk_poll_ready(fds[i].fd);
				short ev = (short)(cur & (fds[i].events | POLLERR | POLLHUP));
				fds[i].revents = ev;
				if (ev != 0)
					ready++;
			}
		}
		pthread_mutex_unlock(&g_nk_mu);

		if (ready > 0) {
			if (has_kern && kn > 0) {
				int kr;
				if (real_ppoll) {
					struct timespec zero_ts = {0, 0};
					kr = real_ppoll(kbuf, kn, &zero_ts, sigmask);
				} else {
					kr = real_poll(kbuf, kn, 0);
				}
				if (kr < 0) {
					int err = errno;
					if (kbuf && kbuf != stack_k)
						free(kbuf);
					g_in_preload = 0;
					errno = err;
					return -1;
				}
				if (kr > 0) {
					nfds_t ki = 0;
					for (nfds_t i = 0; i < nfds; i++) {
						if (!is_nk_fd(fds[i].fd) && fds[i].fd >= 0) {
							fds[i].revents = kbuf[ki].revents;
							if (kbuf[ki].revents != 0)
								ready++;
							ki++;
						}
					}
				}
			} else if (sigmask && real_ppoll) {
				struct timespec zero_ts = {0, 0};
				if (real_ppoll(NULL, 0, &zero_ts, sigmask) < 0) {
					int err = errno;
					if (kbuf && kbuf != stack_k)
						free(kbuf);
					g_in_preload = 0;
					errno = err;
					return -1;
				}
			}
			if (kbuf && kbuf != stack_k)
				free(kbuf);
			g_in_preload = 0;
			return ready;
		}

		if (timeout_ns == 0) {
			if (has_kern && kn > 0) {
				int kr;
				if (real_ppoll) {
					struct timespec zero_ts = {0, 0};
					kr = real_ppoll(kbuf, kn, &zero_ts, sigmask);
				} else {
					kr = real_poll(kbuf, kn, 0);
				}
				if (kr < 0) {
					int err = errno;
					if (kbuf != stack_k)
						free(kbuf);
					g_in_preload = 0;
					errno = err;
					return -1;
				}
				if (kr > 0) {
					nfds_t ki = 0;
					for (nfds_t i = 0; i < nfds; i++) {
						if (!is_nk_fd(fds[i].fd) && fds[i].fd >= 0) {
							fds[i].revents = kbuf[ki].revents;
							if (kbuf[ki].revents != 0)
								ready++;
							ki++;
						}
					}
				}
			} else if (sigmask && real_ppoll) {
				struct timespec zero_ts = {0, 0};
				if (real_ppoll(NULL, 0, &zero_ts, sigmask) < 0) {
					int err = errno;
					if (kbuf && kbuf != stack_k)
						free(kbuf);
					g_in_preload = 0;
					errno = err;
					return -1;
				}
			}
			if (kbuf && kbuf != stack_k)
				free(kbuf);
			g_in_preload = 0;
			return ready;
		}

		int64_t slice_ns = 1000000LL;
		if (timeout_ns > 0) {
			uint64_t now = now_ns();
			if (now >= deadline) {
				if (kbuf && kbuf != stack_k)
					free(kbuf);
				g_in_preload = 0;
				return 0;
			}
			uint64_t rem = deadline - now;
			if (rem < (uint64_t)slice_ns)
				slice_ns = (int64_t)rem;
		}
		int kr;
		if (real_ppoll) {
			struct timespec ts;
			ts.tv_sec = slice_ns / 1000000000LL;
			ts.tv_nsec = slice_ns % 1000000000LL;
			kr = real_ppoll((has_kern && kn > 0) ? kbuf : NULL,
			                (has_kern && kn > 0) ? kn : 0, &ts, sigmask);
		} else {
			int ms = (int)((slice_ns + 999999LL) / 1000000LL);
			kr = real_poll((has_kern && kn > 0) ? kbuf : NULL,
			               (has_kern && kn > 0) ? kn : 0, ms);
		}
		if (kr < 0) {
			int err = errno;
			if (kbuf && kbuf != stack_k)
				free(kbuf);
			g_in_preload = 0;
			errno = err;
			return -1;
		}
		if (kr > 0 && has_kern && kn > 0) {
			nfds_t ki = 0;
			for (nfds_t i = 0; i < nfds; i++) {
				if (!is_nk_fd(fds[i].fd) && fds[i].fd >= 0) {
					fds[i].revents = kbuf[ki].revents;
					if (kbuf[ki].revents != 0)
						ready++;
					ki++;
				}
			}
			if (kbuf != stack_k)
				free(kbuf);
			g_in_preload = 0;
			return ready;
		}
	}
}

int poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !fds || nfds == 0)
		return real_poll(fds, nfds, timeout);
	int64_t tns = (timeout < 0) ? -1 : (int64_t)timeout * 1000000LL;
	return do_poll_ns(fds, nfds, tns, NULL);
}

int __poll_chk(struct pollfd *fds, nfds_t nfds, int timeout, size_t fdslen)
{
	ensure_syms();
	if (g_in_preload || !g_enabled) {
		if (real___poll_chk)
			return real___poll_chk(fds, nfds, timeout, fdslen);
		if (nfds > fdslen / sizeof(struct pollfd))
			abort();
		return real_poll(fds, nfds, timeout);
	}
	if (nfds > fdslen / sizeof(struct pollfd))
		abort();
	return poll(fds, nfds, timeout);
}

static int64_t timespec_to_ns(time_t sec, long nsec)
{
	if (sec >= INT64_MAX / 1000000000LL)
		return INT64_MAX;
	return (int64_t)sec * 1000000000LL + (int64_t)nsec;
}

static int64_t timeval_to_ns(time_t sec, suseconds_t usec)
{
	if (sec >= INT64_MAX / 1000000000LL)
		return INT64_MAX;
	return (int64_t)sec * 1000000000LL + (int64_t)usec * 1000LL;
}

int ppoll(struct pollfd *fds, nfds_t nfds, const struct timespec *tmo_p, const sigset_t *sigmask)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || !fds || nfds == 0)
		return real_ppoll(fds, nfds, tmo_p, sigmask);
	int64_t tns = -1;
	if (tmo_p) {
		if (tmo_p->tv_sec < 0 || tmo_p->tv_nsec < 0 || tmo_p->tv_nsec >= 1000000000L) {
			errno = EINVAL;
			return -1;
		}
		tns = timespec_to_ns(tmo_p->tv_sec, tmo_p->tv_nsec);
	}
	return do_poll_ns(fds, nfds, tns, sigmask);
}

int __ppoll_chk(struct pollfd *fds, nfds_t nfds, const struct timespec *tmo_p,
                const sigset_t *sigmask, size_t fdslen)
{
	ensure_syms();
	if (g_in_preload || !g_enabled) {
		if (real___ppoll_chk)
			return real___ppoll_chk(fds, nfds, tmo_p, sigmask, fdslen);
		if (nfds > fdslen / sizeof(struct pollfd))
			abort();
		return real_ppoll(fds, nfds, tmo_p, sigmask);
	}
	if (nfds > fdslen / sizeof(struct pollfd))
		abort();
	return ppoll(fds, nfds, tmo_p, sigmask);
}

static int do_select_ns(int nfds, fd_set *rfds, fd_set *wfds, fd_set *efds,
                        int64_t timeout_ns, const sigset_t *sigmask)
{
	if (nfds < 0) {
		errno = EINVAL;
		return -1;
	}
	int lim = (nfds > FD_SETSIZE) ? FD_SETSIZE : nfds;
	struct pollfd stack_p[64];
	nfds_t count = 0;
	for (int fd = 0; fd < lim; fd++) {
		int want = (rfds && FD_ISSET(fd, rfds))
			|| (wfds && FD_ISSET(fd, wfds))
			|| (efds && FD_ISSET(fd, efds));
		if (want)
			count++;
	}
	struct pollfd *pbuf = (count <= 64) ? stack_p : calloc(count, sizeof(struct pollfd));
	if (!pbuf) {
		errno = ENOMEM;
		return -1;
	}
	nfds_t idx = 0;
	for (int fd = 0; fd < lim; fd++) {
		short ev = 0;
		if (rfds && FD_ISSET(fd, rfds))
			ev |= POLLIN;
		if (wfds && FD_ISSET(fd, wfds))
			ev |= POLLOUT;
		if (efds && FD_ISSET(fd, efds))
			ev |= POLLPRI;
		if (ev != 0) {
			pbuf[idx].fd = fd;
			pbuf[idx].events = ev;
			pbuf[idx].revents = 0;
			idx++;
		}
	}
	int rc = do_poll_ns(pbuf, count, timeout_ns, sigmask);
	if (rc < 0) {
		if (pbuf != stack_p)
			free(pbuf);
		return -1;
	}
	if (rfds)
		FD_ZERO(rfds);
	if (wfds)
		FD_ZERO(wfds);
	if (efds)
		FD_ZERO(efds);
	int bits = 0;
	for (nfds_t i = 0; i < count; i++) {
		int fd = pbuf[i].fd;
		short rev = pbuf[i].revents;
		if (rfds && (rev & (POLLIN | POLLHUP | POLLERR))) {
			FD_SET(fd, rfds);
			bits++;
		}
		if (wfds && (rev & (POLLOUT | POLLERR))) {
			FD_SET(fd, wfds);
			bits++;
		}
		if (efds && (rev & POLLPRI)) {
			FD_SET(fd, efds);
			bits++;
		}
	}
	if (pbuf != stack_p)
		free(pbuf);
	return bits;
}

static int select_has_nk(int nfds, const fd_set *rfds, const fd_set *wfds, const fd_set *efds)
{
	int lim = (nfds > FD_SETSIZE) ? FD_SETSIZE : nfds;
	for (int fd = 0; fd < lim; fd++) {
		if (((rfds && FD_ISSET(fd, rfds))
		     || (wfds && FD_ISSET(fd, wfds))
		     || (efds && FD_ISSET(fd, efds)))
		    && is_nk_fd(fd))
			return 1;
	}
	return 0;
}

int select(int nfds, fd_set *rfds, fd_set *wfds, fd_set *efds, struct timeval *tv)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || nfds <= 0 || !select_has_nk(nfds, rfds, wfds, efds))
		return real_select(nfds, rfds, wfds, efds, tv);
	int64_t tns = -1;
	if (tv) {
		if (tv->tv_sec < 0 || tv->tv_usec < 0 || tv->tv_usec >= 1000000L) {
			errno = EINVAL;
			return -1;
		}
		tns = timeval_to_ns(tv->tv_sec, tv->tv_usec);
	}
	return do_select_ns(nfds, rfds, wfds, efds, tns, NULL);
}

int pselect(int nfds, fd_set *rfds, fd_set *wfds, fd_set *efds,
            const struct timespec *ts, const sigset_t *sigmask)
{
	ensure_syms();
	if (g_in_preload || !g_enabled || nfds <= 0 || !select_has_nk(nfds, rfds, wfds, efds))
		return real_pselect(nfds, rfds, wfds, efds, ts, sigmask);
	int64_t tns = -1;
	if (ts) {
		if (ts->tv_sec < 0 || ts->tv_nsec < 0 || ts->tv_nsec >= 1000000000L) {
			errno = EINVAL;
			return -1;
		}
		tns = timespec_to_ns(ts->tv_sec, ts->tv_nsec);
	}
	return do_select_ns(nfds, rfds, wfds, efds, tns, sigmask);
}

/* Diagnostic exports for the multi-queue pin in preload_test.c (ticket
 * 81b723273a). They read shim tables only; they do not call the runtime.
 * A test reaches them with dlsym(), so preload_test.c keeps its zero
 * NetKraft-header rule. */

/* Shard count the shim pumps, 0 before the runtime starts. */
int netkraft_preload_shard_count(void)
{
	if (!g_enabled || g_abi == NULL)
		return 0;
	return g_nk_shards;
}

/* NetKraft fd behind a tracked socket fd, or -1. */
int netkraft_preload_nk_fd(int fd)
{
	if (fd < 0 || fd >= NK_MAX_FDS)
		return -1;
	if (!g_enabled || g_abi == NULL || !is_nk_fd(fd))
		return -1;
	pthread_mutex_lock(&g_nk_mu);
	int nk = g_fds[fd].nk_fd;
	pthread_mutex_unlock(&g_nk_mu);
	return nk;
}

/* Replica LISTEN fd that the shim registered for shard index+1 of the
 * listener behind fd, or -1 when fd is not a listener, index is out of
 * range, or registration is absent. */
int netkraft_preload_listen_replica(int fd, int index)
{
	if (fd < 0 || fd >= NK_MAX_FDS || index < 0)
		return -1;
	if (!g_enabled || g_abi == NULL || !is_nk_fd(fd))
		return -1;
	pthread_mutex_lock(&g_nk_mu);
	int r = -1;
	if (g_fds[fd].is_listener && g_fds[fd].replica_fds != NULL
	    && (uint8_t) index < g_fds[fd].replica_count)
		r = g_fds[fd].replica_fds[index];
	pthread_mutex_unlock(&g_nk_mu);
	return r;
}

/* Replica UDP fd that the shim registered for shard index+1 of the
 * bound UDP socket behind fd, or -1 if absent. [Ticket b8ae182400] */
int netkraft_preload_udp_replica(int fd, int index)
{
	if (fd < 0 || fd >= NK_MAX_FDS || index < 0)
		return -1;
	if (!g_enabled || g_abi == NULL || !is_nk_fd(fd))
		return -1;
	pthread_mutex_lock(&g_nk_mu);
	int r = -1;
	if (g_fds[fd].is_udp && g_fds[fd].replica_fds != NULL
	    && (uint8_t)index < g_fds[fd].replica_count)
		r = g_fds[fd].replica_fds[index];
	pthread_mutex_unlock(&g_nk_mu);
	return r;
}

/* Resolved config state for the JSON config stage in preload_test.c
 * (ticket 014f621ccc). Reports the active flag, the promoted port
 * count, the IPv4 target count, and the effective spin budget. A
 * caller passes NULL for any field it does not read. */
void netkraft_preload_config_diag(int *enabled, int *port_count, int *target_count,
                                  unsigned *spin_us)
{
	if (enabled)
		*enabled = g_enabled;
	if (port_count)
		*port_count = (int) g_port_count;
	if (target_count)
		*target_count = (int) g_target_count;
	if (spin_us)
		*spin_us = g_spin_us;
}

/* SUD lifecycle and lock-free fast-table exports [Ticket ed3f9b85f5]. */
int netkraft_preload_ensure_init(void)
{
	ensure_init();
	return g_enabled;
}

void netkraft_preload_shutdown(void)
{
	preload_cleanup();
}

void netkraft_preload_get_fast_tables(struct nk_preload_fast_tables *out)
{
	if (!out)
		return;
	out->enabled = &g_enabled;
	out->is_nk = g_is_nk;
	out->is_cand = g_is_cand;
	out->ep_has_nk = g_ep_has_nk;
	out->max_tracked_fd = &g_max_tracked_fd;
	out->max_fds = NK_MAX_FDS;
}


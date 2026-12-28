/* Built-in auto-starting NetKraft runtime constructor and einfo IPv4 helper.
 *
 * Compiled into libnetkraft only when CONFIG_LIBNETKRAFT_AUTO_RUNTIME=y
 * [Ticket 03edfa3058]. Runs as a C constructor inside ukboot's do_main(),
 * after all Unikraft initcalls (uknetdev, posix-process, posix-socket,
 * posix-environ, musl TLS, VFS) finish and before main() starts.
 */
#include <uk/config.h>
#include <uk/netdev.h>
#include <uk/print.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(CONFIG_LIBNETKRAFT_MODE_FFM_MQ)
#include <pthread.h>
#include <sched.h>
#include <unistd.h>

#include "netkraft/ffm/ffm_abi.h"

extern int uk_posix_pthread_set_worker(void) __attribute__((weak));

extern int64_t netkraft_ffm_ping(int64_t a, int64_t b);
extern int64_t netkraft_ffm_sum_bytes(const uint8_t *data, size_t len);
extern int64_t netkraft_ffm_clock_ms(void);
extern uint32_t netkraft_ffm_local_ip(void);
extern int netkraft_ffm_socket_tcp(void);
extern int netkraft_ffm_bind(int fd, uint32_t ip_be, int port);
extern int netkraft_ffm_listen(int fd, int backlog);
extern int netkraft_ffm_accept(int fd, uint32_t *peer_ip_be, int *peer_port);
extern int64_t netkraft_ffm_recv(int fd, uint8_t *buf, size_t len);
extern int64_t netkraft_ffm_send(int fd, const uint8_t *data, size_t len, int flush_now);
extern int netkraft_ffm_close(int fd);
extern int netkraft_ffm_ready(int fd);
extern int netkraft_ffm_flush_tx(void);
extern int netkraft_ffm_poll_events(int *out_pairs, int max_events);
extern int netkraft_ffm_idle_yield(void);
extern int netkraft_ffm_shard_count(void);
extern int netkraft_ffm_fd_stride(void);
extern int netkraft_ffm_shard_listen_fd(int shard);
extern int netkraft_ffm_poll_events_shard(int shard, int *out_pairs, int max_events);
extern int netkraft_ffm_wait_shard(int shard, int64_t timeout_ns);
extern int netkraft_ffm_wakeup_shard(int shard);
extern int netkraft_ffm_flush_tx_shard(int shard);
extern int netkraft_ffm_shutdown_wr(int fd);

#define NK_PUMP_IDLE_US 100
#define NK_PUMP_ERR_US 1000
#define NK_PUMP_FFM_PARK_US 50000
#define NK_PUMP_STACK_BYTES (4 * 1024 * 1024)
#else /* !CONFIG_LIBNETKRAFT_MODE_FFM_MQ */
#include <stdbool.h>
#include <sys/epoll.h>
#include <unistd.h>
#include <uk/sched.h>

extern int netkraft_posix_inline_poll_seen(void);
extern int netkraft_posix_set_poll_hook(int shard,
		void (*fn)(int, void *), void *ctx);
extern void netkraft_runtime_set_defer_tx_flush(int enable);

#define NK_FALLBACK_IDLE_SPINS 32
#define NK_FALLBACK_IDLE_NS 100000ULL
#define NK_FALLBACK_ERR_NS 1000000ULL
#endif /* CONFIG_LIBNETKRAFT_MODE_FFM_MQ */

extern int netkraft_runtime_init(void);
extern int netkraft_runtime_poll(void);

#ifndef CONFIG_LIBNETKRAFT_DEFAULT_IPV4
#define CONFIG_LIBNETKRAFT_DEFAULT_IPV4 "10.0.2.15"
#endif
#ifndef CONFIG_LIBNETKRAFT_DEFAULT_NETMASK
#define CONFIG_LIBNETKRAFT_DEFAULT_NETMASK "255.255.255.0"
#endif
#ifndef CONFIG_LIBNETKRAFT_DEFAULT_GATEWAY
#define CONFIG_LIBNETKRAFT_DEFAULT_GATEWAY "10.0.2.2"
#endif
#ifndef CONFIG_LIBNETKRAFT_DEFAULT_PEER_IPV4
#define CONFIG_LIBNETKRAFT_DEFAULT_PEER_IPV4 "10.150.0.11"
#endif

static int nk_parse_ipv4(const char *s, uint8_t out[4])
{
	unsigned int val = 0;
	int oct = 0;
	int digits = 0;

	if (!s || !*s)
		return -1;
	for (const char *p = s; *p; p++) {
		if (*p >= '0' && *p <= '9') {
			val = val * 10u + (unsigned int)(*p - '0');
			if (val > 255u)
				return -1;
			digits++;
		} else if (*p == '.') {
			if (digits == 0 || oct >= 3)
				return -1;
			out[oct++] = (uint8_t)val;
			val = 0;
			digits = 0;
		} else {
			return -1;
		}
	}
	if (digits == 0 || oct != 3)
		return -1;
	out[3] = (uint8_t)val;
	return 0;
}

static int nk_parse_cidr(const char *s, uint8_t ip[4], uint8_t mask[4])
{
	const char *slash = s ? strchr(s, '/') : NULL;
	char ip_buf[16];
	unsigned int prefix = 0;
	size_t ip_len;
	uint32_t m;

	if (!slash)
		return -1;
	ip_len = (size_t)(slash - s);
	if (ip_len == 0 || ip_len >= sizeof(ip_buf))
		return -1;
	memcpy(ip_buf, s, ip_len);
	ip_buf[ip_len] = '\0';
	if (nk_parse_ipv4(ip_buf, ip) != 0)
		return -1;
	if (*(slash + 1) == '\0')
		return -1;
	for (const char *p = slash + 1; *p; p++) {
		if (*p < '0' || *p > '9')
			return -1;
		prefix = prefix * 10u + (unsigned int)(*p - '0');
		if (prefix > 32u)
			return -1;
	}
	m = (prefix == 0u) ? 0u : (~0u << (32u - prefix));
	mask[0] = (uint8_t)((m >> 24) & 0xffu);
	mask[1] = (uint8_t)((m >> 16) & 0xffu);
	mask[2] = (uint8_t)((m >> 8) & 0xffu);
	mask[3] = (uint8_t)(m & 0xffu);
	return 0;
}

void netkraft_runtime_einfo_ipv4(uint8_t ip[4], uint8_t mask[4],
				 uint8_t gw[4], uint8_t peer[4])
{
	struct uk_netdev *dev;
	int ip_overridden = 0;
	uint8_t parsed_ip[4];
	uint8_t parsed_mask[4];
	uint8_t parsed_gw[4];

	if (nk_parse_ipv4(CONFIG_LIBNETKRAFT_DEFAULT_IPV4, ip) != 0) {
		ip[0] = 10; ip[1] = 0; ip[2] = 2; ip[3] = 15;
	}
	if (nk_parse_ipv4(CONFIG_LIBNETKRAFT_DEFAULT_NETMASK, mask) != 0) {
		mask[0] = 255; mask[1] = 255; mask[2] = 255; mask[3] = 0;
	}
	if (nk_parse_ipv4(CONFIG_LIBNETKRAFT_DEFAULT_GATEWAY, gw) != 0) {
		gw[0] = 10; gw[1] = 0; gw[2] = 2; gw[3] = 2;
	}
	if (nk_parse_ipv4(CONFIG_LIBNETKRAFT_DEFAULT_PEER_IPV4, peer) != 0) {
		peer[0] = 10; peer[1] = 150; peer[2] = 0; peer[3] = 11;
	}

	dev = uk_netdev_get(0);
	if (dev) {
		const char *cidr = uk_netdev_einfo_get(dev, UK_NETDEV_IPV4_CIDR);
		if (cidr && nk_parse_cidr(cidr, parsed_ip, parsed_mask) == 0) {
			memcpy(ip, parsed_ip, 4);
			memcpy(mask, parsed_mask, 4);
			ip_overridden = 1;
		} else {
			const char *addr = uk_netdev_einfo_get(dev, UK_NETDEV_IPV4_ADDR);
			const char *nmask = uk_netdev_einfo_get(dev, UK_NETDEV_IPV4_MASK);
			if (addr && nk_parse_ipv4(addr, parsed_ip) == 0) {
				memcpy(ip, parsed_ip, 4);
				ip_overridden = 1;
			}
			if (nmask && nk_parse_ipv4(nmask, parsed_mask) == 0)
				memcpy(mask, parsed_mask, 4);
		}
		const char *gw_str = uk_netdev_einfo_get(dev, UK_NETDEV_IPV4_GW);
		if (gw_str && nk_parse_ipv4(gw_str, parsed_gw) == 0) {
			memcpy(gw, parsed_gw, 4);
		} else if (ip_overridden) {
			gw[0] = ip[0]; gw[1] = ip[1]; gw[2] = ip[2]; gw[3] = 1;
		}
	}
}

#if defined(CONFIG_LIBNETKRAFT_MODE_FFM_MQ)
static void *nk_pump_main(void *arg __attribute__((unused)))
{
	if (uk_posix_pthread_set_worker && uk_posix_pthread_set_worker() != 0)
		uk_pr_warn("netkraft-runtime: worker marking failed\n");

	while (1) {
		if (netkraft_ffm_is_active()) {
			usleep(NK_PUMP_FFM_PARK_US);
			continue;
		}
		int rv = netkraft_runtime_poll();
		if (rv < 0)
			usleep(NK_PUMP_ERR_US);
		else if (rv == 0)
			usleep(NK_PUMP_IDLE_US);
		else
			sched_yield();
	}
	return NULL;
}
#else /* !CONFIG_LIBNETKRAFT_MODE_FFM_MQ */
static void nk_inline_fallback_pump(void)
{
	int idle_spins = 0;

	while (1) {
		int rv = netkraft_runtime_poll();
		if (rv < 0) {
			idle_spins = 0;
			uk_sched_thread_sleep(NK_FALLBACK_ERR_NS);
		} else if (rv > 0) {
			idle_spins = 0;
			uk_sched_yield();
		} else if (idle_spins < NK_FALLBACK_IDLE_SPINS) {
			idle_spins++;
			uk_sched_yield();
		} else {
			uk_sched_thread_sleep(NK_FALLBACK_IDLE_NS);
		}
	}
}
#endif /* CONFIG_LIBNETKRAFT_MODE_FFM_MQ */

static void __attribute__((constructor)) netkraft_auto_runtime_ctor(void)
{
	int rc = netkraft_runtime_init();
	if (rc != 0) {
		uk_pr_err("netkraft-runtime: stack init failed (%d)\n", rc);
		exit(1);
	}

#if defined(CONFIG_LIBNETKRAFT_MODE_FFM_MQ)
	pthread_t pump_thread;
	pthread_attr_t pump_attr;

	if (pthread_attr_init(&pump_attr) != 0) {
		uk_pr_err("netkraft-runtime: pthread_attr_init failed\n");
		exit(1);
	}
	if (pthread_attr_setstacksize(&pump_attr, NK_PUMP_STACK_BYTES) != 0) {
		pthread_attr_destroy(&pump_attr);
		uk_pr_err("netkraft-runtime: pthread_attr_setstacksize failed\n");
		exit(1);
	}
	if (pthread_create(&pump_thread, &pump_attr, nk_pump_main, NULL) != 0) {
		pthread_attr_destroy(&pump_attr);
		uk_pr_err("netkraft-runtime: pump thread start failed\n");
		exit(1);
	}
	pthread_attr_destroy(&pump_attr);
	pthread_detach(pump_thread);
	sched_yield();

	const struct netkraft_ffm_abi ops = {
		.ping = netkraft_ffm_ping,
		.sum_bytes = netkraft_ffm_sum_bytes,
		.clock_ms = netkraft_ffm_clock_ms,
		.local_ip = netkraft_ffm_local_ip,
		.socket_tcp = netkraft_ffm_socket_tcp,
		.bind = netkraft_ffm_bind,
		.listen = netkraft_ffm_listen,
		.accept = netkraft_ffm_accept,
		.recv = netkraft_ffm_recv,
		.send = netkraft_ffm_send,
		.close = netkraft_ffm_close,
		.ready = netkraft_ffm_ready,
		.flush_tx = netkraft_ffm_flush_tx,
		.poll_events = netkraft_ffm_poll_events,
		.idle_yield = netkraft_ffm_idle_yield,
		.shard_count = netkraft_ffm_shard_count,
		.fd_stride = netkraft_ffm_fd_stride,
		.shard_listen_fd = netkraft_ffm_shard_listen_fd,
		.poll_events_shard = netkraft_ffm_poll_events_shard,
		.wait_shard = netkraft_ffm_wait_shard,
		.wakeup_shard = netkraft_ffm_wakeup_shard,
		.flush_tx_shard = netkraft_ffm_flush_tx_shard,
		.shutdown_wr = netkraft_ffm_shutdown_wr,
	};
	if (netkraft_ffm_register(&ops) != 0 || netkraft_ffm_publish_env() != 0) {
		uk_pr_err("netkraft-runtime: failed to publish FFM table\n");
		exit(1);
	}
	uk_pr_info("netkraft-runtime: multi-shard FFM v4 ready\n");
#else
	if (!netkraft_posix_inline_poll_seen()) {
		int epfd = epoll_create1(0);
		if (epfd >= 0) {
			struct epoll_event ev;
			(void) epoll_wait(epfd, &ev, 1, 1);
			close(epfd);
		}
	}
	if (netkraft_posix_inline_poll_seen()) {
		uk_pr_info("netkraft-runtime: stack up, drain runs inline from epoll_wait\n");
	} else {
		struct uk_thread *pump;

		(void) netkraft_posix_set_poll_hook(0, NULL, NULL);
		netkraft_runtime_set_defer_tx_flush(0);
		pump = uk_sched_thread_create_fn0(uk_sched_current(),
						   nk_inline_fallback_pump,
						   0, 0, false, false,
						   "nk-pump", NULL, NULL);
		if (!pump) {
			uk_pr_err("netkraft-runtime: fallback pump thread start failed\n");
			exit(1);
		}
		uk_sched_yield();
		uk_pr_info("netkraft-runtime: core lacks inline epoll hook, started fallback pump thread\n");
	}
#endif
}

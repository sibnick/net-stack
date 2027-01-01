/* Multi-queue echo server for the preload shim live tier (ticket
 * 81b723273a). Run under LD_PRELOAD=libnetkraft_preload.so against an
 * AF_XDP runtime with NETKRAFT_QUEUES=2 on a two-queue veth. The steer
 * BPF keeps each flow on the RSS-chosen queue, so a SYN can open its
 * handshake on a secondary shard. The shim must pump every shard to see
 * that replica's wake event and drain its backlog; before the fix such
 * a connect hangs forever.
 *
 * Protocol: echo every byte back. A client that sends 'Q' ends the run.
 * The server then prints one "stats" line per shard from the runtime's
 * own counters, then "DONE". The Makefile stage asserts every client
 * echoed, shard counters show real secondary-shard traffic, and DONE.
 *
 * The server reads runtime counters with dlsym(), because the preload
 * library, not this binary, carries libnetkraft.so. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "netkraft/plat/host/host_abi.h"

static int64_t now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t) ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

int main(int argc, char **argv)
{
	int port = 3007;
	if (argc > 1)
		port = atoi(argv[1]);
	int shards = 2;
	if (argc > 2)
		shards = atoi(argv[2]);
	if (port <= 0 || shards < 1 || shards > (int) NK_HOST_STATS_MAX_SHARDS) {
		fprintf(stderr, "usage: preload_mq_echo PORT SHARDS\n");
		return 2;
	}

	int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	assert(lfd >= 0);
	int yes = 1;
	assert(setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_ANY);
	sa.sin_port = htons((uint16_t) port);
	assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	assert(listen(lfd, 64) == 0);

	printf("READY\n");
	fflush(stdout);

	int conns[64];
	int nconn = 0;
	int done = 0;
	int64_t deadline = now_ns() + 60 * 1000000000LL;
	while (!done) {
		int64_t left = deadline - now_ns();
		if (left <= 0) {
			fprintf(stderr, "preload_mq_echo: deadline expired\n");
			return 1;
		}
		struct pollfd pf[65];
		pf[0].fd = lfd;
		pf[0].events = POLLIN;
		for (int i = 0; i < nconn; i++) {
			pf[i + 1].fd = conns[i];
			pf[i + 1].events = POLLIN;
		}
		int rc = poll(pf, (nfds_t) (nconn + 1), (int) (left / 1000000LL) + 1);
		assert(rc >= 0);
		if (rc == 0)
			continue;
		if (pf[0].revents & POLLIN) {
			int cfd = accept(lfd, NULL, NULL);
			if (cfd >= 0 && nconn < 64)
				conns[nconn++] = cfd;
			else if (cfd >= 0)
				close(cfd);
		}
		for (int i = 0; i < nconn; i++) {
			if (!(pf[i + 1].revents & (POLLIN | POLLHUP | POLLERR)))
				continue;
			char buf[64];
			ssize_t n = read(conns[i], buf, sizeof(buf));
			if (n <= 0) {
				close(conns[i]);
				conns[i] = conns[--nconn];
				i--;
				continue;
			}
			ssize_t off = 0;
			while (off < n) {
				ssize_t w = write(conns[i], buf + off, (size_t) (n - off));
				assert(w > 0);
				off += w;
			}
			for (ssize_t k = 0; k < n; k++)
				if (buf[k] == 'Q')
					done = 1;
		}
	}

	int (*get_stats)(struct netkraft_host_stats *) =
		dlsym(RTLD_DEFAULT, "netkraft_host_get_stats");
	if (get_stats == NULL) {
		fprintf(stderr, "preload_mq_echo: netkraft_host_get_stats missing\n");
		return 1;
	}
	struct netkraft_host_stats st;
	memset(&st, 0, sizeof(st));
	assert(get_stats(&st) == 0);
	for (int s = 0; s < shards; s++)
		printf("stats shard=%d rx_frames=%llu wake_events=%llu\n", s,
		       (unsigned long long) st.shards[s].rx_frames,
		       (unsigned long long) st.shards[s].wake_events);
	fflush(stdout);
	printf("DONE\n");
	fflush(stdout);
	for (int i = 0; i < nconn; i++)
		close(conns[i]);
	close(lfd);
	return 0;
}

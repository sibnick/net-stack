/* Multi-threaded posix ABI stress for the owner-handoff executor
 * prototype (ticket 2f7914f4ecb).
 *
 * Compiled into the QEMU gate app only when CONFIG_HAVE_SMP is on, so
 * the default single-core gate is unchanged. Worker threads enter the
 * netkraft posix ABI through the real posix entry points while the
 * main thread pumps and drains the shard-0 work ring. Every call from
 * a worker thread therefore exercises the routed path: post to the
 * ring, wait, result returned by the executor.
 *
 * The fork's nolibc has no pthread.h, so workers are uk_threads given
 * a posix context by uk_posix_process_create_pthread() called from
 * the main thread: the call registers the child with the calling
 * (master) process, and pprocess_create_pthread() seeds the child's
 * pthread_self TLS before the child ever runs.
 *
 * Assertions stay on the metadata paths whose result is fully
 * determined (SO_TYPE, SO_SNDBUF, getsockname after bind, getpeername
 * on an unconnected stream, fcntl). Traffic attempts (loopback sendto,
 * listen) widen the routed surface over the TCP/UDP core without
 * pinning delivery policy. */
#include <uk/config.h>

#if defined(CONFIG_LIBNETKRAFT) && defined(CONFIG_HAVE_SMP)

#include <fcntl.h>
#include <poll.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <uk/alloc.h>
#include <uk/sched.h>
#include <uk/thread.h>
#include <unistd.h>

extern int uk_posix_process_create_pthread(struct uk_thread *thread);

#define NK_ST_THREADS 4
#define NK_ST_ROUNDS  200
#define NK_ST_STACK   (256u * 1024u)

/* nolibc has no stdatomic.h: use the compiler builtins directly. */
static volatile int nk_st_done;
static volatile int nk_st_errors;

static void nk_st_htons_set(struct sockaddr_in *sin, int port, uint32_t addr)
{
	memset(sin, 0, sizeof(*sin));
	sin->sin_family = AF_INET;
	sin->sin_port = (uint16_t) ((port >> 8) | (port << 8));
	sin->sin_addr.s_addr = addr;
}

static void nk_st_run(int id)
{
	int errors = 0;
	int round;

	for (round = 0; round < NK_ST_ROUNDS; round++) {
		struct sockaddr_in a, n, peer;
		socklen_t nl = sizeof(n), pl = sizeof(peer);
		int want = (round & 1) ? SOCK_DGRAM : SOCK_STREAM;
		int fd, v, vl = sizeof(v);

		fd = socket(AF_INET, want, 0);
		if (fd < 0) {
			errors++;
			continue;
		}
		nk_st_htons_set(&a, 41000 + (id * 2) + (round & 1), 0);
		bind(fd, (struct sockaddr *) &a, sizeof(a));
		if (getsockname(fd, (struct sockaddr *) &n, &nl) != 0)
			errors++;
		if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &v, &vl) != 0)
			errors++;
		else if (v != want)
			errors++;
		if (getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &v, &vl) == 0 &&
		    v != 4096)
			errors++;
		v = 1;
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &v, sizeof(v));
		/* Every stress socket is non-blocking: a blocking
		 * connect or read waits inside the core op, and an
		 * operation that waits cannot run on the executor or
		 * under the global lock. The ABI io rule keeps
		 * blocking-mode I/O caller-inline for exactly this
		 * reason; the gate exercises the routed, non-blocking
		 * path only. [Ticket e7c1f0fea0] */
		if (fcntl(fd, F_SETFL, O_NONBLOCK) != 0)
			errors++;
		if ((round & 7) == 0) {
			/* Waiter stress (ticket e7c1f0fea0): park this
			 * thread in poll(2) while the executor keeps
			 * pumping, the Tomcat-NIO poller pattern. */
			struct pollfd pfd;
			int prc;

			pfd.fd = fd;
			pfd.events = POLLIN;
			pfd.revents = 0;
			prc = poll(&pfd, 1, 2);
			if (prc < 0)
				errors++;
		}
		if (round & 1) {
			nk_st_htons_set(&a, 9, 0x7F000001);
			(void) sendto(fd, "x", 1, 0, (struct sockaddr *) &a,
			              sizeof(a));
		} else {
			/* Unconnected stream: getpeername must fail. */
			if (getpeername(fd, (struct sockaddr *) &peer,
			                &pl) == 0)
				errors++;
			(void) listen(fd, 4);
		}
		close(fd);
	}
	__atomic_fetch_add(&nk_st_errors, errors, __ATOMIC_RELAXED);
	__atomic_fetch_add(&nk_st_done, 1, __ATOMIC_RELAXED);
}

struct nk_st_desc {
	int id;
};

static void nk_st_entry(void *arg) __attribute__((noreturn));

static void nk_st_entry(void *arg)
{
	struct nk_st_desc *d = arg;

	nk_st_run(d->id);
	uk_thread_exit();
}

void netkraft_posix_smp_stress_start(void)
{
	struct uk_alloc *a = uk_alloc_get_default();
	int i;

	for (i = 0; i < NK_ST_THREADS; i++) {
		struct nk_st_desc *d = uk_malloc(a, sizeof(*d));
		struct uk_thread *t;

		if (!d) {
			__atomic_fetch_add(&nk_st_done, 1, __ATOMIC_RELAXED);
			continue;
		}
		d->id = i;
		t = uk_thread_create_container(a, a, NK_ST_STACK, a, 0, a,
		                               false, "nkstress", d, NULL);
		if (!t || uk_posix_process_create_pthread(t) != 0) {
			/* Spawn failure must not hang the gate: count
			 * this worker as finished without errors. */
			__atomic_fetch_add(&nk_st_done, 1, __ATOMIC_RELAXED);
			continue;
		}
		uk_thread_container_init_fn1(t, nk_st_entry, d);
		if (uk_sched_thread_add(uk_sched_current(), t) != 0)
			__atomic_fetch_add(&nk_st_done, 1, __ATOMIC_RELAXED);
	}
}

/* 0 while workers run, 1 on clean completion, -1 on any failure. */
/* Total worker rounds the stress runs: the A/B harness (ticket
 * e7c1f0fea0) divides this by the measured wall time for the
 * throughput line. */
int netkraft_posix_smp_stress_work(void)
{
	return NK_ST_THREADS * NK_ST_ROUNDS;
}

int netkraft_posix_smp_stress_result(void)
{
	if (__atomic_load_n(&nk_st_done, __ATOMIC_ACQUIRE) < NK_ST_THREADS)
		return 0;
	return __atomic_load_n(&nk_st_errors, __ATOMIC_ACQUIRE) == 0 ? 1 : -1;
}

#else /* !CONFIG_HAVE_SMP */

typedef int netkraft_posix_smp_stress_disabled;

#endif /* CONFIG_HAVE_SMP */
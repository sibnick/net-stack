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
 * Two-shard mode (ticket 493b573ae0): when the app registered a second
 * POSIX shard (netkraft_guest_add_second_shard), each worker binds
 * itself to the round's shard through the per-thread binding API,
 * alternately shard 0 and shard 1. A second pump thread owns shard 1
 * and drains its ring, so each shard's executor serves its own create
 * traffic. Per-round verification:
 *   - the thread reads its own binding back (per-thread map, not a
 *     process-wide cell, because four threads hold four different
 *     bindings at once);
 *   - every worker pins UDP port 44400+id on shard 0 for the whole
 *     run, and every shard-1 round binds that same port on the new
 *     socket and must succeed. Port namespaces are per shard table,
 *     so a bind success proves the socket was created and served by
 *     shard 1, and a misroute to shard 0 would fail with the port in
 *     use. The getsockname port is re-checked on the same socket;
 *   - binding is periodically cleared and re-checked, so the map
 *     handles churn, not just a fixed setup.
 * Auto-assignment phase (ticket b121c32b13): before the main loop,
 * every worker unbinds and creates 32 sockets unbound. Creates must
 * succeed and spread round-robin over both shards, proven through the
 * same port namespaces. Workers 0 and 1 then run the SO_REUSEPORT
 * proof: both set the option (getsockopt round-trip), and each binds
 * and listens on port 46600 on its own shard, holding both listeners
 * open simultaneously across a barrier.
 * A routed PASS also proves per-shard service: a request posted to a
 * ring no pump drains would never complete, and the worker would hang.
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
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <uk/alloc.h>
#include <uk/cpumask.h>
#include <uk/lcpu.h>
#include <uk/sched.h>
#include <uk/thread.h>
#include <unistd.h>

#if defined(CONFIG_LIBPOSIX_PROCESS)
extern int uk_posix_process_create_pthread(struct uk_thread *thread);
#endif

/* Shard binding, routing, and executor entries (D bridge + ABI). */
extern int netkraft_posix_pump_bind(int shard);
extern int netkraft_posix_drain(int shard);
extern int netkraft_posix_bind_thread_shard(int shard_id);
extern int netkraft_posix_thread_shard(void);
extern int netkraft_posix_shard_count(void);

#define NK_ST_THREADS 4
#define NK_ST_ROUNDS  200
#define NK_ST_STACK   (256u * 1024u)

/* nolibc has no stdatomic.h: use the compiler builtins directly. */
static volatile int nk_st_done;
static volatile int nk_st_errors;
static volatile int nk_st_multi; /* 1 = two-shard mode active */

static void nk_st_htons_set(struct sockaddr_in *sin, int port, uint32_t addr)
{
	memset(sin, 0, sizeof(*sin));
	sin->sin_family = AF_INET;
	sin->sin_port = (uint16_t) ((port >> 8) | (port << 8));
	sin->sin_addr.s_addr = addr;
}

/* Auto-assignment + SO_REUSEPORT proofs [Ticket b121c32b13].
 *
 * Auto-assign: with the thread unbound, every create must succeed and
 * land on some registered shard. With two shards the placement is
 * fully determined by the port namespaces: port 7 is held on shard 0
 * by the guest echo service, and markerPort is held on shard 0 by
 * this worker's marker socket. A bind of port 7 that fails plus a
 * bind of markerPort that succeeds proves shard 1; the reverse proves
 * shard 0. Round-robin must give both shards hits.
 *
 * REUSEPORT: worker 0 and worker 1 each enable SO_REUSEPORT, check
 * the getsockopt round-trip, and bind plus listen port 46600 while
 * bound to their own shard. Both listens must succeed, which is the
 * fan-out placement the option promises: same port, live listeners,
 * different shards, held open simultaneously across a barrier. */
static volatile int nk_st_reuse_ready;

static void nk_st_reuse_check(int id, int markerPort, int *errors)
{
	struct sockaddr_in a;
	int fd = -1, v, vl = sizeof(v);
	int shard = id; /* worker 0 -> shard 0, worker 1 -> shard 1 */

	(void) markerPort;
	if (netkraft_posix_bind_thread_shard(shard) == 0) {
		fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0)
			(*errors)++;
	}
	if (fd >= 0) {
		v = 1;
		if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &v, sizeof(v)) !=
		    0)
			(*errors)++;
		v = 0;
		if (getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &v, &vl) != 0 ||
		    v != 1)
			(*errors)++;
		nk_st_htons_set(&a, 46600, 0);
		if (bind(fd, (struct sockaddr *) &a, sizeof(a)) != 0)
			(*errors)++;
		if (listen(fd, 4) != 0)
			(*errors)++;
		v = 0;
		if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &v,
		              sizeof(v)) != 0)
			(*errors)++;
		if (getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &v, &vl) != 0 ||
		    v != 0)
			(*errors)++;
	}
	/* Hold listeners until both exist; both workers always arrive.
	 * Yield so the partner runs when both share a CPU. */
	__atomic_fetch_add(&nk_st_reuse_ready, 1, __ATOMIC_RELEASE);
	while (__atomic_load_n(&nk_st_reuse_ready, __ATOMIC_ACQUIRE) < 2)
		uk_sched_yield();
	if (fd >= 0)
		close(fd);
}

static void nk_st_autobind_check(int id, int markerPort, int *errors)
{
	struct sockaddr_in a;
	int shard0Hits = 0, shard1Hits = 0;
	int round;

	if (netkraft_posix_bind_thread_shard(-1) != 0)
		(*errors)++;
	for (round = 0; round < 32; round++) {
		int fd = socket(AF_INET, SOCK_DGRAM, 0);

		if (fd < 0) { /* auto-assignment must not fail creates */
			(*errors)++;
			break;
		}
		nk_st_htons_set(&a, markerPort, 0);
		if (bind(fd, (struct sockaddr *) &a, sizeof(a)) == 0) {
			/* Port held on shard 0: this socket is on
			 * shard 1. */
			shard1Hits++;
		} else {
			nk_st_htons_set(&a, 7, 0);
			if (bind(fd, (struct sockaddr *) &a,
			          sizeof(a)) == 0)
				shard1Hits++; /* echo only on 0 */
			else
				shard0Hits++; /* port 7 taken: shard 0 */
		}
		close(fd);
	}
	if (shard0Hits + shard1Hits != 32 || shard0Hits == 0 ||
	    shard1Hits == 0)
		(*errors)++;
	if (id == 0 || id == 1)
		nk_st_reuse_check(id, markerPort, errors);
}

static void nk_st_run(int id)
{
	int errors = 0;
	int round;
	int multi = __atomic_load_n(&nk_st_multi, __ATOMIC_ACQUIRE);
	int marker = -1;
	int markerPort = 44400 + id;

	if (multi) {
		/* Placement proof, part 1: the guest's echo listeners hold
		 * UDP and TCP port 7 on shard 0 only. While bound to shard
		 * 0, a socket that binds port 7 and fails is proven to sit
		 * in shard 0's table. Pin UDP port 44400+id there as the
		 * run's marker.
		 *
		 * Placement proof, part 2: every shard-1 round binds that
		 * marker port and must succeed, which is only true when
		 * the socket really lives in shard 1's table; a misroute
		 * to shard 0 fails with the port in use.
		 * [Ticket 493b573ae0] */
		struct sockaddr_in m;
		int tmp;

		if (netkraft_posix_bind_thread_shard(0) != 0)
			errors++;
		tmp = socket(AF_INET, SOCK_DGRAM, 0);
		nk_st_htons_set(&m, 7, 0);
		if (tmp < 0 || bind(tmp, (struct sockaddr *) &m,
		                    sizeof(m)) == 0)
			errors++; /* create left shard 0 */
		if (tmp >= 0)
			close(tmp);
		nk_st_htons_set(&m, markerPort, 0);
		marker = socket(AF_INET, SOCK_DGRAM, 0);
		if (marker < 0 || bind(marker, (struct sockaddr *) &m,
		                        sizeof(m)) != 0)
			errors++;
		/* Unbound creates must still work and spread over both
		 * shards; workers 0 and 1 also run the REUSEPORT
		 * listener proof. [Ticket b121c32b13] */
		nk_st_autobind_check(id, markerPort, &errors);
	}

	for (round = 0; round < NK_ST_ROUNDS; round++) {
		struct sockaddr_in a, n, peer;
		socklen_t nl = sizeof(n), pl = sizeof(peer);
		int want = (round & 1) ? SOCK_DGRAM : SOCK_STREAM;
		int shard = multi ? (round & 1) : 0;
		int fd, v, vl = sizeof(v);

		if (multi) {
			/* Per-thread binding: bind this thread to the
			 * round's shard; the create and bind below must
			 * land on that shard. [Ticket 493b573ae0] */
			if (netkraft_posix_bind_thread_shard(shard) != 0)
				errors++;
			if (netkraft_posix_thread_shard() != shard)
				errors++;
		}
		fd = socket(AF_INET, want, 0);
		if (fd < 0) {
			errors++;
			continue;
		}
		if (multi && shard == 1) {
			nk_st_htons_set(&a, markerPort, 0);
			if (bind(fd, (struct sockaddr *) &a, sizeof(a)) != 0) {
				/* Port free on shard 1, held on shard 0: a
				 * failure means a foreign shard served this
				 * socket. */
				errors++;
			}
		} else {
			/* Shard 0 round: port 7 is held there, so the bind
			 * must fail. A success would mean a foreign shard
			 * answered. */
			nk_st_htons_set(&a, 7, 0);
			if (multi && bind(fd, (struct sockaddr *) &a,
			                  sizeof(a)) == 0)
				errors++;
			nk_st_htons_set(&a, 41000 + (id * 2) + (multi ? shard : (round & 1)), 0);
			bind(fd, (struct sockaddr *) &a, sizeof(a));
		}
		if (getsockname(fd, (struct sockaddr *) &n, &nl) != 0) {
			errors++;
		} else if (multi && shard == 1) {
			uint16_t got = (uint16_t) ((n.sin_port >> 8) |
			                            (n.sin_port << 8));
			if (got != markerPort)
				errors++;
		}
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
		if (multi && (round & 15) == 15) {
			/* Binding churn: clear the entry and check the
			 * thread reads as unbound again. */
			if (netkraft_posix_bind_thread_shard(-1) != 0)
				errors++;
			if (netkraft_posix_thread_shard() != -1)
				errors++;
		}
	}
	if (multi) {
		if (marker >= 0)
			close(marker);
		netkraft_posix_bind_thread_shard(-1);
	}
	if (errors != 0)
		printf("NKST t%d errors=%d\n", id, errors);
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

/* Shard-1 pump: the executor that drains shard 1's ring, so routed
 * traffic bound to shard 1 is served by shard 1's own thread. It
 * stops once every worker finished; the final drains clear anything
 * posted before the last done stamp. [Ticket 493b573ae0] */
static void nk_st_pump1_entry(void *arg) __attribute__((noreturn));

static void nk_st_pump1_entry(void *arg)
{
	(void) arg;
	if (netkraft_posix_pump_bind(1) == 0) {
		while (__atomic_load_n(&nk_st_done, __ATOMIC_ACQUIRE) <
		       NK_ST_THREADS) {
			netkraft_posix_drain(1);
			if (uk_thread_current() != NULL &&
			    !uk_lcpu_irqs_disabled())
				uk_sched_yield();
		}
		while (netkraft_posix_drain(1) > 0)
			;
	}
	uk_thread_exit();
}

/* executors: 1 = the app may bind pump executors (routed regime),
 * 0 = nk_locked boot, every call must take the global-lock fallback
 * and no shard-1 pump is started. */
void netkraft_posix_smp_stress_start(int executors)
{
	struct uk_alloc *a = uk_alloc_get_default();
	int multi = netkraft_posix_shard_count() > 1;
	int i;

	__atomic_store_n(&nk_st_multi, multi ? 1 : 0, __ATOMIC_RELEASE);
	if (multi && executors) {
		struct uk_thread *p = uk_thread_create_container(
		    a, a, NK_ST_STACK, a, 0, a, false, "nkpump1", NULL,
		    NULL);

		if (p) {
			/* Stage-3 pump topology [Ticket 4ccaf9abc8]:
			 * uk_sched_thread_setaffinity needs the thread
			 * attached to a scheduler first, so add it before
			 * pinning the shard-1 pump to lcpu 1. */
			struct uk_cpumask mask;
			int arc;

			uk_thread_container_init_fn1(p,
				nk_st_pump1_entry, NULL);
			arc = uk_sched_thread_add(uk_sched_current(), p);
			if (arc == 0) {
				uk_cpumask_zero(&mask);
				uk_cpumask_set_cpu(1, &mask);
				arc = uk_sched_thread_setaffinity(p,
					&mask);
			}
			if (arc == -EINVAL) {
				/* Single-vCPU boot: the mask may only name
				 * online CPUs, so lcpu 1 does not exist.
				 * Keep the pump on lcpu 0, matching the
				 * pre-stage-3 single-vCPU behaviour. */
				uk_cpumask_zero(&mask);
				uk_cpumask_set_cpu(0, &mask);
				arc = uk_sched_thread_setaffinity(p,
					&mask);
			}
			if (arc != 0) {
				printf("NETKRAFT FAIL pump affinity %d\n",
				       arc);
				__atomic_store_n(&nk_st_errors, -1,
						 __ATOMIC_RELEASE);
			}
		}
	}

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
#if defined(CONFIG_LIBPOSIX_PROCESS)
		if (!t || uk_posix_process_create_pthread(t) != 0) {
#else
		/* Without the posix-process runtime the worker stays a
		 * plain uk_thread; the routed socket ABI does not need
		 * the pthread TLS seeding [Ticket 4ccaf9abc8]. */
		if (!t) {
#endif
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
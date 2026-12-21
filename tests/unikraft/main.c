#include <stdio.h>
#include <string.h>
#include <time.h>
#include <uk/config.h>
#if defined(CONFIG_HAVE_SMP)
#include <errno.h>
#include <uk/cpumask.h>
#include <uk/lcpu.h>
#include <uk/sched.h>
#include <uk/thread.h>
#endif

extern int netkraft_guest_init(void);
extern int netkraft_guest_poll(void);

/* Owner-handoff executor (ticket 2f7914f4ecb): this thread owns the
 * shard-0 D-core entry. Bind before any other thread can post work,
 * then drain the ring every round before touching the core. */
extern int netkraft_posix_pump_bind(int shard);
extern int netkraft_posix_drain(int shard);

#if defined(CONFIG_HAVE_SMP)
/* Two-shard mode for the per-thread binding gate [Ticket 493b573ae0]. */
extern int netkraft_guest_add_second_shard(void);
void netkraft_posix_smp_stress_start(int executors);
int netkraft_posix_smp_stress_result(void);
int netkraft_posix_smp_stress_work(void);
#endif

static long long nk_now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int main(int argc, char *argv[])
{
	int locked = 0;
	int i;
	long long t0 = 0;

	for (i = 1; i < argc; i++) {
		/* Boot arg "nk_locked": do not bind an executor, so
		 * every ABI call takes the global lock fallback.
		 * A/B harness for ticket e7c1f0fea0: boot the same
		 * kernel with and without this word and compare the
		 * stress throughput lines. */
		if (strcmp(argv[i], "nk_locked") == 0)
			locked = 1;
	}

	int rc = netkraft_guest_init();

	if (rc) {
		printf("NETKRAFT FAIL init %d\n", rc);
		return 1;
	}
	if (locked) {
		printf("NETKRAFT REGIME locked\n");
	} else if (netkraft_posix_pump_bind(0) != 0) {
		printf("NETKRAFT FAIL pump bind\n");
		return 1;
	} else {
		printf("NETKRAFT REGIME routed\n");
	}
#if defined(CONFIG_HAVE_SMP)
	/* Stage-3 pump topology [Ticket 4ccaf9abc8]: the shard-0 pump
	 * (this thread) stays on lcpu 0; posix_smp_stress pins the
	 * shard-1 pump to lcpu 1. */
	if (!locked) {
		struct uk_cpumask mask;
		struct uk_thread *self = uk_thread_current();

		uk_cpumask_zero(&mask);
		uk_cpumask_set_cpu(0, &mask);
		if (self == NULL ||
		    uk_sched_thread_setaffinity(self, &mask) != 0) {
			printf("NETKRAFT FAIL pump affinity\n");
			return 1;
		}
	}
#endif
#if defined(CONFIG_HAVE_SMP)
	/* Two-shard mode: the stress binds workers to different shards
	 * and verifies each shard's pump serves its own traffic.
	 * [Ticket 493b573ae0] */
	if (netkraft_guest_add_second_shard() != 0) {
		printf("NETKRAFT FAIL second shard\n");
		return 1;
	}
	t0 = nk_now_ms();
	netkraft_posix_smp_stress_start(locked ? 0 : 1);
#endif
	printf("NETKRAFT READY\n");
	printf("NETKRAFT ECHO udp:7 tcp:7\n");
#if defined(CONFIG_HAVE_SMP)
	/* Report the stress result once, then keep serving: returning
	 * from main resets the guest, which kills the QEMU gate's
	 * frame exchange [Ticket 4ccaf9abc8]. */
	static int stress_reported;
#endif
	for (;;) {
		netkraft_posix_drain(0);
#if defined(CONFIG_HAVE_SMP)
		rc = netkraft_posix_smp_stress_result();
		if (rc != 0 && !stress_reported) {
			long long ms = nk_now_ms() - t0;
			int rounds = netkraft_posix_smp_stress_work();

			stress_reported = 1;
			if (rc < 0) {
				printf("NETKRAFT FAIL smp stress\n");
				return 1;
			}
			printf("NETKRAFT SMP STRESS PASS\n");
			if (ms > 0)
				printf("NETKRAFT STRESS %s rounds=%d ms=%lld r/s=%lld\n",
				       locked ? "locked" : "routed",
				       rounds, ms,
				       ms ? (long long) rounds * 1000 / ms
				          : 0);
		}
		/* Cooperative scheduling: the stress workers share the
		 * scheduler with this loop. Hand them the CPU whenever
		 * this round did no core work and holds no IRQs. */
		if (uk_thread_current() != NULL && !uk_lcpu_irqs_disabled())
			uk_sched_yield();
#endif
		rc = netkraft_guest_poll();
		if (rc) {
			printf("NETKRAFT FAIL poll %d\n", rc);
			return 1;
		}
	}
}
#include <stdio.h>
#include <uk/config.h>
#if defined(CONFIG_HAVE_SMP)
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
void netkraft_posix_smp_stress_start(void);
int netkraft_posix_smp_stress_result(void);
#endif

int main(void)
{
	int rc = netkraft_guest_init();

	if (rc) {
		printf("NETKRAFT FAIL init %d\n", rc);
		return 1;
	}
	if (netkraft_posix_pump_bind(0) != 0) {
		printf("NETKRAFT FAIL pump bind\n");
		return 1;
	}
#if defined(CONFIG_HAVE_SMP)
	netkraft_posix_smp_stress_start();
#endif
	printf("NETKRAFT READY\n");
	printf("NETKRAFT ECHO udp:7 tcp:7\n");
	for (;;) {
		netkraft_posix_drain(0);
#if defined(CONFIG_HAVE_SMP)
		rc = netkraft_posix_smp_stress_result();
		if (rc != 0) {
			printf("NETKRAFT SMP STRESS %s\n",
			       rc > 0 ? "PASS" : "FAIL");
			return rc > 0 ? 0 : 1;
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
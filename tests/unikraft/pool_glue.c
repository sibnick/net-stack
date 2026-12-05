/* Per-queue 2 MiB-backed ukallocpool glue for the QEMU-gate echo guest.
 * [Ticket 30f5e4b2de]
 *
 * The guest pins its poller (the single netkraft thread, and therefore
 * the sole pool taker) to CPU 0 before the pools are created, so each
 * pool's owner is CPU 0. Releases arriving from any other CPU travel
 * the pool's cross-CPU ingress path; steady-state traffic runs on the
 * owner and takes no locks at all.
 */
#include <stddef.h>
#include <uk/alloc.h>
#include <uk/print.h>
#include <uk/lockstat.h>
#include <uk/allocpool.h>
#include <uk/config.h>
#include <uk/cpumask.h>
#include <uk/plat/time.h>
#include <uk/sched.h>
#include <uk/thread.h>

/* Apply CPU-0 affinity to the calling thread and wait for the move to
 * land before returning: pool ownership is stamped from the creating
 * CPU, and affinity application may lag the setaffinity call.
 */
int netkraft_pin_poller_cpu0(void)
{
	struct uk_cpumask m;
	int rc;

	uk_cpumask_zero(&m);
	uk_cpumask_set_cpu(0, &m);
	rc = uk_sched_thread_setaffinity(uk_thread_current(), &m);
	if (rc)
		return rc;
	while (uk_sched_current_cpu() != 0) {
		/* Spin until the move lands: boot-time only. */
		ukplat_monotonic_clock();
	}
	return 0;
}

/* Create a per-queue netbuf pool with a 2 MiB-aligned arena backed by
 * the default allocator and return its uk_alloc interface.
 */
struct uk_alloc *netkraft_netbuf_pool_create(unsigned int obj_count,
					     size_t obj_len,
					     size_t obj_align)
{
	struct uk_alloc *parent = uk_alloc_get_default();
	struct uk_allocpool *p;

	p = uk_allocpool_alloc_aligned(parent, obj_count, obj_len, obj_align,
				       UK_ALLOCPOOL_ARENA_ALIGN_2MB);
	if (!p)
		return NULL;
	uk_allocpool_set_owner(p, 0);
	uk_pr_info("allocpool: 2 MiB-backed netbuf pool %p ready "
		   "(owner cpu0, objects %u, len %zu, align %zu)\n",
		   (void *)p, obj_count, obj_len, obj_align);
	return uk_allocpool2ukalloc(p);
}

/* The uklockstat auto-dump thread never runs in this busy-poll guest:
 * the main thread never yields, so under schedcoop no other thread on
 * its CPU can start. Drive the dump from the poll loop instead, at the
 * same configured delay. [Ticket 30f5e4b2de]
 */
void netkraft_lockstat_tick(unsigned long long now_ms)
{
#if CONFIG_LIBUKLOCKSTAT_DUMP
	static int dumped;

	if (!dumped && now_ms >=
	    (unsigned long long)CONFIG_LIBUKLOCKSTAT_DUMP_DELAY_SEC * 1000) {
		dumped = 1;
		uk_lockstat_dump();
	}
#else
	(void)now_ms;
#endif
}

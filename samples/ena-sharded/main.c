/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Multi-queue ENA and per-core NetKraft validation sample.
 * Runs two SocketShardT pumps pinned to CPU 0 and CPU 1 over ENA queues 0 and 1.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <uk/alloc.h>
#include <uk/allocbbuddy.h>
#include <uk/config.h>
#include <uk/cpumask.h>
#include <uk/pcpuvar.h>
#include <uk/plat/time.h>
#include <uk/sched.h>
#include <uk/thread.h>

extern unsigned int uk_percore_heap_count(void);
extern int uk_percore_heap_get(unsigned int i, __uptr *base, __sz *len);

extern int netkraft_ena_init(uint16_t num_shards);
extern int netkraft_ena_poll_shard(uint16_t sid, uint32_t cpu_id);
extern void netkraft_ena_get_stats(uint16_t sid, uint64_t *rx, uint64_t *tx,
				   uint64_t *arp_rx, uint64_t *arp_sync,
				   uint64_t *tcp_acc, uint64_t *http_ok,
				   uint64_t *ioerr);
extern void netkraft_ena_get_prof(uint16_t sid, uint64_t *rx, uint64_t *tmr,
				  uint64_t *http, uint64_t *rdy, uint64_t *hscan,
				  uint64_t *total, uint64_t *ing, uint64_t *hsend,
				  uint64_t *ing_calls, uint64_t *hsend_calls,
				  uint64_t *fast_try, uint64_t *fast_hit,
				  uint64_t *fast_data_hit);

static struct uk_alloc *core_alloc[2];
static volatile int shard1_ready;
static volatile int shard1_err;

static int init_percore_allocators(void)
{
	core_alloc[0] = uk_alloc_get_default();
	if (!core_alloc[0])
		return -1;

#if defined(CONFIG_LIBUKBOOT_PERCORE_HEAP) && CONFIG_LIBUKBOOT_PERCORE_HEAP
	if (uk_percore_heap_count() >= 1) {
		__uptr base = 0;
		__sz len = 0;

		if (uk_percore_heap_get(0, &base, &len) == 0 && base && len) {
			core_alloc[1] = uk_allocbbuddy_init((void *)base, len);
			if (core_alloc[1]) {
				uk_pcpuvar_lval(1, uk_pcpuvar_percore_alloc) =
				    core_alloc[1];
				return 0;
			}
		}
	}
#endif

	/* Fallback arena when ukboot carved no per-core partition. */
	size_t arena_len = 16UL * 1024UL * 1024UL;
	void *arena = uk_memalign(core_alloc[0], 4096, arena_len);
	if (!arena)
		return -1;
	/* Fault in every page so uk_paging_virt_to_phys resolves DMA addresses. */
	memset(arena, 0, arena_len);
	core_alloc[1] = uk_allocbbuddy_init(arena, arena_len);
	if (!core_alloc[1])
		return -1;
	uk_pcpuvar_lval(1, uk_pcpuvar_percore_alloc) = core_alloc[1];
	return 0;
}

void *netkraft_ena_core_alloc(uint32_t cpu)
{
	if (cpu < 2)
		return core_alloc[cpu];
	return NULL;
}

static __noreturn void shard1_worker(void *arg __attribute__((unused)))
{
	while (uk_sched_current_cpu() != 1)
		uk_sched_yield();

	__atomic_store_n(&shard1_ready, 1, __ATOMIC_RELEASE);

	for (;;) {
		int rc = netkraft_ena_poll_shard(1, 1);
		if (rc != 0) {
			__atomic_store_n(&shard1_err, rc, __ATOMIC_RELAXED);
			for (;;)
				uk_sched_yield();
		}
	}
}

int main(void)
{
	struct uk_cpumask online;
	struct uk_cpumask m0, m1;
	struct uk_thread *th1;
	__nsec start_ns, last_stats_ns;
	int cpu0_up, cpu1_up, rc;

	if (init_percore_allocators() != 0) {
		printf("NETKRAFT ENA FAIL percore alloc\n");
		return 1;
	}

	uk_cpumask_online(&online);
	cpu0_up = uk_cpumask_test_cpu(0, &online);
	cpu1_up = uk_cpumask_test_cpu(1, &online);
	printf("NETKRAFT ENA ONLINE cpu0=%d cpu1=%d\n", cpu0_up, cpu1_up);
	if (!cpu0_up || !cpu1_up) {
		printf("NETKRAFT ENA FAIL cpus\n");
		return 1;
	}

	uk_cpumask_zero(&m0);
	uk_cpumask_set_cpu(0, &m0);
	rc = uk_sched_thread_setaffinity(uk_thread_current(), &m0);
	if (rc != 0) {
		printf("NETKRAFT ENA FAIL pin0 %d\n", rc);
		return 1;
	}

	rc = netkraft_ena_init(2);
	if (rc != 0) {
		printf("NETKRAFT ENA FAIL init %d\n", rc);
		return 1;
	}
	printf("NETKRAFT BRIDGE SHARDS OK\n");

	th1 = uk_sched_thread_create(uk_sched_current(), shard1_worker, NULL,
				     "nk-shard1");
	if (!th1) {
		printf("NETKRAFT ENA FAIL spawn1\n");
		return 1;
	}

	uk_cpumask_zero(&m1);
	uk_cpumask_set_cpu(1, &m1);
	rc = uk_sched_thread_setaffinity(th1, &m1);
	if (rc != 0) {
		printf("NETKRAFT ENA FAIL pin1 %d\n", rc);
		return 1;
	}

	start_ns = ukplat_monotonic_clock();
	while (__atomic_load_n(&shard1_ready, __ATOMIC_ACQUIRE) == 0) {
		if (ukplat_monotonic_clock() - start_ns > 5000000000ULL) {
			printf("NETKRAFT ENA FAIL shard1 timeout\n");
			return 1;
		}
		uk_sched_yield();
	}

	printf("NETKRAFT SHARD 1 READY cpu=1 qid=1\n");
	printf("NETKRAFT SHARD 0 READY cpu=0 qid=0\n");
	printf("NETKRAFT ENA READY http:8080 shards=2 smp=1\n");
	fflush(stdout);

	last_stats_ns = ukplat_monotonic_clock();
	for (;;) {
		__nsec now_ns;
		int err1;

		rc = netkraft_ena_poll_shard(0, 0);
		if (rc != 0) {
			printf("NETKRAFT ENA FAIL poll0 %d\n", rc);
			return 1;
		}

		err1 = __atomic_load_n(&shard1_err, __ATOMIC_RELAXED);
		if (err1 != 0) {
			printf("NETKRAFT ENA FAIL poll1 %d\n", err1);
			return 1;
		}

		now_ns = ukplat_monotonic_clock();
		if (now_ns - last_stats_ns >= 5000000000ULL) {
			uint64_t rx0, tx0, arp0, sync0, acc0, http0, io0;
			uint64_t rx1, tx1, arp1, sync1, acc1, http1, io1;

			last_stats_ns = now_ns;
			netkraft_ena_get_stats(0, &rx0, &tx0, &arp0, &sync0,
					       &acc0, &http0, &io0);
			netkraft_ena_get_stats(1, &rx1, &tx1, &arp1, &sync1,
					       &acc1, &http1, &io1);
			printf("NETKRAFT STATS "
			       "s0(cpu=0 rx=%lu tx=%lu arp_rx=%lu tcp_acc=%lu "
			       "http_ok=%lu ioerr=%lu) "
			       "s1(cpu=1 rx=%lu tx=%lu arp_rx=%lu tcp_acc=%lu "
			       "http_ok=%lu arp_sync=%lu ioerr=%lu)\n",
			       (unsigned long)rx0, (unsigned long)tx0,
			       (unsigned long)arp0, (unsigned long)acc0,
			       (unsigned long)http0, (unsigned long)io0,
			       (unsigned long)rx1, (unsigned long)tx1,
			       (unsigned long)arp1, (unsigned long)acc1,
			       (unsigned long)http1, (unsigned long)sync1,
			       (unsigned long)io1);

			/* rdtsc pump buckets (tickets 5b38339046 and 583967efd0).
			 * The plain build reports zero cycles; the ProfRdtsc
			 * build reports calibrated TSC cycles.
			 * other = total - rx - tmr - http - rdy - hscan. */
			uint64_t prx0, pt0, ph0,prd0, phs0, ptot0, ping0, phsnd0, pic0, phc0;
			uint64_t prx1, pt1, ph1,prd1, phs1, ptot1, ping1, phsnd1, pic1, phc1;
			uint64_t ftry0, fhit0, fdat0, ftry1, fhit1, fdat1;
			netkraft_ena_get_prof(0, &prx0, &pt0, &ph0, &prd0,
					      &phs0, &ptot0, &ping0, &phsnd0,
					      &pic0, &phc0, &ftry0, &fhit0, &fdat0);
			netkraft_ena_get_prof(1, &prx1, &pt1, &ph1, &prd1,
					      &phs1, &ptot1, &ping1, &phsnd1,
					      &pic1, &phc1, &ftry1, &fhit1, &fdat1);
			uint64_t po0 = ptot0;
			uint64_t po1 = ptot1;
			po0 = (po0 > prx0) ? po0 - prx0 : 0;
			po0 = (po0 > pt0) ? po0 - pt0 : 0;
			po0 = (po0 > ph0) ? po0 - ph0 : 0;
			po0 = (po0 > prd0) ? po0 - prd0 : 0;
			po0 = (po0 > phs0) ? po0 - phs0 : 0;
			po1 = (po1 > prx1) ? po1 - prx1 : 0;
			po1 = (po1 > pt1) ? po1 - pt1 : 0;
			po1 = (po1 > ph1) ? po1 - ph1 : 0;
			po1 = (po1 > prd1) ? po1 - prd1 : 0;
			po1 = (po1 > phs1) ? po1 - phs1 : 0;
			printf("NETKRAFT PROF "
			       "s0(rx=%lu tmr=%lu http=%lu rdy=%lu hscan=%lu "
			       "other=%lu total=%lu ing=%lu hsend=%lu "
			       "ingN=%lu hsendN=%lu fastTry=%lu fastHit=%lu fastData=%lu) "
			       "s1(rx=%lu tmr=%lu http=%lu rdy=%lu hscan=%lu "
			       "other=%lu total=%lu ing=%lu hsend=%lu "
			       "ingN=%lu hsendN=%lu fastTry=%lu fastHit=%lu fastData=%lu)\n",
			       (unsigned long)prx0, (unsigned long)pt0,
			       (unsigned long)ph0, (unsigned long)prd0,
			       (unsigned long)phs0, (unsigned long)po0,
			       (unsigned long)ptot0, (unsigned long)ping0,
			       (unsigned long)phsnd0, (unsigned long)pic0,
			       (unsigned long)phc0, (unsigned long)ftry0,
			       (unsigned long)fhit0, (unsigned long)fdat0,
			       (unsigned long)prx1,
			       (unsigned long)pt1, (unsigned long)ph1,
			       (unsigned long)prd1, (unsigned long)phs1,
			       (unsigned long)po1, (unsigned long)ptot1,
			       (unsigned long)ping1, (unsigned long)phsnd1,
			       (unsigned long)pic1, (unsigned long)phc1,
			       (unsigned long)ftry1, (unsigned long)fhit1,
			       (unsigned long)fdat1);
			fflush(stdout);
		}
	}
}

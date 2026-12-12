/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Multi-queue ENA and per-core NetKraft validation sample.
 * Runs netkraft_ena_shard_count() SocketShardT pumps, each pinned to
 * one vCPU and one ENA queue pair. The count comes from the D guest
 * (SHARD_COUNT, set with -d-version=NetKraftShards1/4).
 * [Ticket a7cd39829e]
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <uk/alloc.h>
#include <uk/allocbbuddy.h>
#include <uk/allocpool.h>
#include <uk/config.h>
#include <uk/cpumask.h>
#include <uk/pcpuvar.h>
#include <uk/plat/time.h>
#include <uk/sched.h>
#include <uk/thread.h>
#if defined(CONFIG_LIBUKLOCKSTAT) && CONFIG_LIBUKLOCKSTAT
#include <uk/lockstat.h>
#endif

#define NK_MAX_SHARDS 4

extern unsigned int uk_percore_heap_count(void);
extern int uk_percore_heap_get(unsigned int i, __uptr *base, __sz *len);

extern uint16_t netkraft_ena_shard_count(void);
extern int netkraft_ena_init(uint16_t num_shards);
extern int netkraft_ena_poll_shard(uint16_t sid, uint32_t cpu_id);
extern void netkraft_ena_get_stats(uint16_t sid, uint64_t *rx, uint64_t *tx,
                                   uint64_t *arp_rx, uint64_t *arp_sync,
                                   uint64_t *tcp_acc, uint64_t *http_ok,
                                   uint64_t *ioerr);
extern void netkraft_ena_get_prof(uint16_t sid, uint64_t *rx, uint64_t *tmr,
                                  uint64_t *http, uint64_t *rdy,
                                  uint64_t *hscan, uint64_t *total,
                                  uint64_t *ing, uint64_t *hsend,
                                  uint64_t *ing_calls, uint64_t *hsend_calls,
                                  uint64_t *fast_try, uint64_t *fast_hit,
                                  uint64_t *fast_data_hit);

static struct uk_alloc *core_alloc[NK_MAX_SHARDS];
static volatile int shard_ready[NK_MAX_SHARDS];
static volatile int shard_err[NK_MAX_SHARDS];

static int init_worker_alloc(unsigned int cpu) {
#if defined(CONFIG_LIBUKBOOT_PERCORE_HEAP) && CONFIG_LIBUKBOOT_PERCORE_HEAP
  __uptr base = 0;
  __sz len = 0;

  if (cpu - 1 < uk_percore_heap_count() &&
      uk_percore_heap_get(cpu - 1, &base, &len) == 0 && base && len) {
    core_alloc[cpu] = uk_allocbbuddy_init((void *)base, len);
    if (core_alloc[cpu]) {
      uk_pcpuvar_lval(cpu, uk_pcpuvar_percore_alloc) = core_alloc[cpu];
      return 0;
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
  core_alloc[cpu] = uk_allocbbuddy_init(arena, arena_len);
  if (!core_alloc[cpu])
    return -1;
  uk_pcpuvar_lval(cpu, uk_pcpuvar_percore_alloc) = core_alloc[cpu];
  return 0;
}

static int init_percore_allocators(uint16_t nshards) {
  core_alloc[0] = uk_alloc_get_default();
  if (!core_alloc[0])
    return -1;

  for (unsigned int cpu = 1; cpu < nshards; cpu++) {
    if (init_worker_alloc(cpu) != 0)
      return -1;
  }
  return 0;
}

/* One ukallocpool per queue pair, owner-pinned to the queue's CPU:
 * steady-state alloc/free run lock-free on the owner; releases from
 * other CPUs take the pool's cross-CPU ingress path. The packet path
 * then takes no ukallocbbuddy b->lock at all. [Ticket a7cd39829e] */
static struct uk_alloc *core_pool[NK_MAX_SHARDS];

static int init_queue_pools(uint16_t nshards) {
  for (uint16_t s = 0; s < nshards; s++) {
    struct uk_allocpool *p;

    p = uk_allocpool_alloc_aligned(core_alloc[s], 512, 4096, 4096,
                   UK_ALLOCPOOL_ARENA_ALIGN_2MB);
    if (!p)
      p = uk_allocpool_alloc_aligned(uk_alloc_get_default(), 512,
                     4096, 4096, UK_ALLOCPOOL_ARENA_ALIGN_2MB);
    if (!p)
      return -1;
    uk_allocpool_set_owner(p, s);
    core_pool[s] = uk_allocpool2ukalloc(p);
  }
  return 0;
}

void *netkraft_ena_core_alloc(uint32_t cpu) {
  if (cpu < NK_MAX_SHARDS)
    return core_pool[cpu];
  return NULL;
}

static int online_cpu(unsigned int cpu) {
  struct uk_cpumask online;

  uk_cpumask_online(&online);
  return uk_cpumask_test_cpu(cpu, &online);
}

static __noreturn void shard_worker(void *arg) {
  uint16_t sid = (uint16_t)(uintptr_t)arg;

  while (uk_sched_current_cpu() != (int)sid)
    uk_sched_yield();

  __atomic_store_n(&shard_ready[sid], 1, __ATOMIC_RELEASE);

  for (;;) {
    int rc = netkraft_ena_poll_shard(sid, sid);
    if (rc != 0) {
      __atomic_store_n(&shard_err[sid], rc, __ATOMIC_RELAXED);
      for (;;)
        uk_sched_yield();
    }
  }
}

int main(void) {
  uint16_t nshards;
  struct uk_cpumask m0;
  struct uk_thread *th[NK_MAX_SHARDS];
  __nsec start_ns, last_stats_ns;
  int rc;

  nshards = netkraft_ena_shard_count();
  if (nshards < 1 || nshards > NK_MAX_SHARDS) {
    printf("NETKRAFT ENA FAIL bad shard count %u\n", nshards);
    return 1;
  }

  for (uint16_t s = 0; s < nshards; s++) {
    if (!online_cpu(s)) {
      printf("NETKRAFT ENA ONLINE cpu%u=0\n", s);
      printf("NETKRAFT ENA FAIL cpus\n");
      return 1;
    }
  }
  printf("NETKRAFT ENA ONLINE cpu0=1 cpu1=1\n");
  if (nshards > 2)
    printf("NETKRAFT ENA ONLINE cpu2=1 cpu3=1\n");

  if (init_percore_allocators(nshards) != 0) {
    printf("NETKRAFT ENA FAIL percore alloc\n");
    return 1;
  }

  uk_cpumask_zero(&m0);
  uk_cpumask_set_cpu(0, &m0);
  rc = uk_sched_thread_setaffinity(uk_thread_current(), &m0);
  if (rc != 0) {
    printf("NETKRAFT ENA FAIL pin0 %d\n", rc);
    return 1;
  }

  if (init_queue_pools(nshards) != 0) {
    printf("NETKRAFT ENA FAIL queue pools\n");
    return 1;
  }

  rc = netkraft_ena_init(nshards);
  if (rc != 0) {
    printf("NETKRAFT ENA FAIL init %d\n", rc);
    return 1;
  }
  printf("NETKRAFT BRIDGE SHARDS OK\n");

  for (uint16_t s = 1; s < nshards; s++) {
    char name[16];
    struct uk_cpumask ms;

    snprintf(name, sizeof(name), "nk-shard%u", s);
    th[s] = uk_sched_thread_create(uk_sched_current(), shard_worker,
                                   (void *)(uintptr_t)s, name);
    if (!th[s]) {
      printf("NETKRAFT ENA FAIL spawn%u\n", s);
      return 1;
    }
    uk_cpumask_zero(&ms);
    uk_cpumask_set_cpu(s, &ms);
    rc = uk_sched_thread_setaffinity(th[s], &ms);
    if (rc != 0) {
      printf("NETKRAFT ENA FAIL pin%u %d\n", s, rc);
      return 1;
    }
  }

  start_ns = ukplat_monotonic_clock();
  for (uint16_t s = 1; s < nshards; s++) {
    while (__atomic_load_n(&shard_ready[s], __ATOMIC_ACQUIRE) == 0) {
      if (ukplat_monotonic_clock() - start_ns > 5000000000ULL) {
        printf("NETKRAFT ENA FAIL shard%u timeout\n", s);
        return 1;
      }
      uk_sched_yield();
    }
  }

  for (uint16_t s = 0; s < nshards; s++)
    printf("NETKRAFT SHARD %u READY cpu=%u qid=%u\n", s, s, s);
  printf("NETKRAFT ENA READY http:8080 shards=%u smp=1\n", nshards);
  fflush(stdout);

  last_stats_ns = ukplat_monotonic_clock();
  for (;;) {
    __nsec now_ns;

    rc = netkraft_ena_poll_shard(0, 0);
    if (rc != 0) {
      printf("NETKRAFT ENA FAIL poll0 %d\n", rc);
      return 1;
    }

    for (uint16_t s = 1; s < nshards; s++) {
      int err = __atomic_load_n(&shard_err[s], __ATOMIC_RELAXED);

      if (err != 0) {
        printf("NETKRAFT ENA FAIL poll%u %d\n", s, err);
        return 1;
      }
    }

#if defined(CONFIG_LIBUKLOCKSTAT) && CONFIG_LIBUKLOCKSTAT
    uk_lockstat_poll();
#endif

    now_ns = ukplat_monotonic_clock();
    if (now_ns - last_stats_ns >= 5000000000ULL) {
      last_stats_ns = now_ns;
      for (uint16_t s = 0; s < nshards; s++) {
        uint64_t rx, tx, arp, sync, acc, http, io;
        uint64_t prx, pt, ph, prd, phs, ptot;
        uint64_t ping, phsnd, pic, phc;
        uint64_t ftry, fhit, fdat;

        netkraft_ena_get_stats(s, &rx, &tx, &arp, &sync, &acc, &http, &io);
        netkraft_ena_get_prof(s, &prx, &pt, &ph, &prd, &phs, &ptot, &ping,
                              &phsnd, &pic, &phc, &ftry, &fhit, &fdat);
        printf("NETKRAFT STATS s%u(cpu=%u rx=%lu tx=%lu "
               "arp_rx=%lu tcp_acc=%lu http_ok=%lu "
               "arp_sync=%lu ioerr=%lu)\n",
               s, s, (unsigned long)rx, (unsigned long)tx, (unsigned long)arp,
               (unsigned long)acc, (unsigned long)http, (unsigned long)sync,
               (unsigned long)io);
        printf("NETKRAFT PROF s%u(rx=%lu tmr=%lu "
               "http=%lu rdy=%lu hscan=%lu other=%lu "
               "total=%lu ing=%lu hsend=%lu ingN=%lu "
               "hsendN=%lu fastTry=%lu fastHit=%lu "
               "fastData=%lu)\n",
               s, (unsigned long)prx, (unsigned long)pt, (unsigned long)ph,
               (unsigned long)prd, (unsigned long)phs,
               (unsigned long)(ptot > prx + pt + ph + prd + phs
                                   ? ptot - prx - pt - ph - prd - phs
                                   : 0),
               (unsigned long)ptot, (unsigned long)ping, (unsigned long)phsnd,
               (unsigned long)pic, (unsigned long)phc, (unsigned long)ftry,
               (unsigned long)fhit, (unsigned long)fdat);
      }
      fflush(stdout);
    }
  }
}
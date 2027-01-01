/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * This sample serves the Tech Fighters Benchmark routes on NetKraft.
 * [Ticket a7d9814650]
 *
 * Each worker owns one CPU, queue shard, listener, and epoll set. The C
 * handler parses HTTP requests and queues responses in request order.
 * It retries queued output when epoll reports EPOLLOUT.
 *
 * The D pump publishes readiness after each shard pass. This lets the
 * epoll set report when a socket can accept more output. [Ticket d1d7572392]
 */

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <uk/alloc.h>
#include <uk/allocbbuddy.h>
#include <uk/allocpool.h>
#include <uk/arch/time.h>
#include <uk/config.h>
#include <uk/cpumask.h>
#include <uk/pcpuvar.h>
#include <uk/plat/time.h>
#include <uk/sched.h>
#include <uk/thread.h>

#include "tfb_http.h"

#if CONFIG_APPTFBENA_CONSOLE_STATS
/* The response queue records the time when it queues each response. */
struct tfb_resp;
static void tfb_prof_node_drained(struct tfb_resp *r);
#define TFB_RESPQ_PROF 1
#define TFB_RESPQ_NOW() ukplat_monotonic_clock()
#define TFB_RESPQ_NODE_DRAINED(r) tfb_prof_node_drained(r)
#endif

#include "tfb_respq.h"

#define TFB_MAX_WORKERS 4
#ifndef CONFIG_LIBPOSIX_FDTAB_MAXFDS
#define CONFIG_LIBPOSIX_FDTAB_MAXFDS 4096
#endif
#define TFB_MAX_FDS CONFIG_LIBPOSIX_FDTAB_MAXFDS
#define TFB_RECVBUF_SIZE 4096
#define TFB_CONN_CARRY 4096
#define TFB_MAX_EVENTS 256
#define TFB_STATS_INTERVAL_US 2000000UL
#define TFB_BACKLOG 1024

#ifndef CONFIG_APPTFBENA_LISTEN_PORT
#define CONFIG_APPTFBENA_LISTEN_PORT 8080
#endif
#define TFB_LISTEN_PORT CONFIG_APPTFBENA_LISTEN_PORT

#if CONFIG_APPTFBENA_CONSOLE_STATS
#define TFB_PROF 1
#else
#define TFB_PROF 0
#endif

extern uint16_t netkraft_tfb_shard_count(void);
extern int netkraft_tfb_init(uint16_t num_shards);
extern int netkraft_tfb_poll_shard(uint16_t sid, uint32_t cpu_id);
extern void netkraft_tfb_get_stats(uint16_t sid, uint64_t *rx, uint64_t *tx,
                                   uint64_t *missteer, uint64_t *timers,
                                   uint64_t *wakes, uint64_t *ioerr);
extern void netkraft_tfb_set_ip(const uint8_t *ip, const uint8_t *mask,
                                const uint8_t *gw);

/* Socket-shard binding. With more than one shard, socket() from an
 * unbound thread reports EINVAL, so a worker calls this before its
 * first socket. [Ticket a7d9814650] */
extern int netkraft_posix_bind_thread_shard(int shard_id);

extern unsigned int uk_percore_heap_count(void);
extern int uk_percore_heap_get(unsigned int i, __uptr *base, __sz *len);

/* Connection state uses the Unikraft descriptor number as its index. */
struct tfb_conn {
  uint8_t epout;       /* EPOLLOUT is registered for this fd */
  uint8_t close_after; /* the request asked to close after the queue */
  uint16_t carry_len;  /* bytes carried from the last read */
  char carry[TFB_CONN_CARRY];
  struct tfb_respq q;
};

#if TFB_PROF
struct tfb_prof {
  uint64_t iters;     /* loop passes since the last print */
  uint64_t t_pump;    /* ns in netkraft_tfb_poll_shard */
  uint64_t t_epoll;   /* ns in epoll_wait */
  uint64_t t_events;  /* ns in the event pass */
  uint64_t epout_mod; /* epoll_ctl MOD calls that changed state */
  uint64_t epout_evt; /* EPOLLOUT events that ran a retry */
  uint64_t life_n;    /* responses fully sent */
  uint64_t life_sum_us;
  uint64_t life_max_us;
  uint64_t life_drop;    /* connections dropped with bytes queued */
  uint64_t life_hist[9]; /* buckets <=1..>5000us */
};
#endif

struct tfb_worker {
  int id;
  int epoll_fd;
  int listener_fd;
  struct tfb_conn *conns;
  struct tfb_resp *slots;
  struct tfb_resp_pool pool;
  char recv_buf[TFB_RECVBUF_SIZE];
  char date[TFB_DATE_LEN + 1];
  uint64_t date_last_ns;
  unsigned long req_count;
  unsigned long byte_count;
  unsigned long conn_count;
  unsigned long drop_count;
  unsigned long pump_err; /* netkraft_tfb_poll_shard failures */
  int pump_last_err;      /* last such code, for the heartbeat */
#if TFB_PROF
  struct tfb_prof prof;
#endif
};

static struct tfb_worker tfb_workers[TFB_MAX_WORKERS];
static unsigned int nworkers;
static volatile int worker_ready[TFB_MAX_WORKERS];
static volatile int worker_failed[TFB_MAX_WORKERS];

/* Per-core allocators and one owner-pinned packet pool per queue. The
 * D module takes the pool through netkraft_tfb_core_alloc. [Ticket
 * a7cd39829e] */
static struct uk_alloc *core_alloc[TFB_MAX_WORKERS];
static struct uk_alloc *core_pool[TFB_MAX_WORKERS];

#if TFB_PROF
/*
 * Lifetime bucket, microseconds. Edges 1/5/20/50/100/500/1000/5000,
 * then an open top bucket. [Ticket d1d7572392]
 */
static int tfb_prof_bucket(uint64_t us) {
  static const uint64_t edges[8] = {1, 5, 20, 50, 100, 500, 1000, 5000};
  int i;

  for (i = 0; i < 8; i++)
    if (us <= edges[i])
      return i;
  return 8;
}

/*
 * Drain hook from tfb_respq.h. It runs on the core that owns the pool,
 * so the histogram needs no lock. A lifetime far above the loop period
 * marks an app-side stall: the response waited on our side. [Ticket
 * d1d7572392]
 */
static void tfb_prof_node_drained(struct tfb_resp *r) {
  unsigned long cpu = uk_pcpuvar_current_get(uk_pcpuvar_cpu_idx);
  struct tfb_worker *w;
  uint64_t us;

  /* A guest with more vCPUs than workers runs this hook on a CPU with
   * no worker slot. tfb_worker_main only warns about that drift, so
   * drop the sample here. Writing tfb_workers[cpu] past the array
   * would land in worker_ready, worker_failed, core_alloc and
   * core_pool. [Ticket f20b7138d2]
   */
  if (cpu >= TFB_MAX_WORKERS)
    return;
  w = &tfb_workers[cpu];
  us = (uint64_t)ukarch_time_nsec_to_usec(ukplat_monotonic_clock() - r->t_prof);

  w->prof.life_n++;
  w->prof.life_sum_us += us;
  if (us > w->prof.life_max_us)
    w->prof.life_max_us = us;
  w->prof.life_hist[tfb_prof_bucket(us)]++;
}

static unsigned int tfb_pct(uint64_t part, uint64_t total) {
  return total ? (unsigned int)((part * 100 + total / 2) / total) : 0;
}

#endif

static int tfb_init_core_alloc(unsigned int cpu) {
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
  /* Fault in every page so the driver can take DMA addresses. */
  memset(arena, 0, arena_len);
  core_alloc[cpu] = uk_allocbbuddy_init(arena, arena_len);
  if (!core_alloc[cpu])
    return -1;
  uk_pcpuvar_lval(cpu, uk_pcpuvar_percore_alloc) = core_alloc[cpu];
  return 0;
}

static int tfb_init_allocators(uint16_t nshards) {
  core_alloc[0] = uk_alloc_get_default();
  if (!core_alloc[0])
    return -1;

  for (unsigned int cpu = 1; cpu < nshards; cpu++)
    if (tfb_init_core_alloc(cpu) != 0)
      return -1;
  return 0;
}

/*
 * One ukallocpool per queue pair, owner-pinned to that queue's CPU.
 * Steady-state alloc and free run lock-free on the owner. [Ticket
 * a7cd39829e]
 */
static int tfb_init_queue_pools(uint16_t nshards) {
  for (uint16_t s = 0; s < nshards; s++) {
    struct uk_allocpool *p;

    p = uk_allocpool_alloc_aligned(core_alloc[s], 512, 4096, 4096,
                                   UK_ALLOCPOOL_ARENA_ALIGN_2MB);
    if (!p)
      p = uk_allocpool_alloc_aligned(uk_alloc_get_default(), 512, 4096, 4096,
                                     UK_ALLOCPOOL_ARENA_ALIGN_2MB);
    if (!p)
      return -1;
    uk_allocpool_set_owner(p, s);
    core_pool[s] = uk_allocpool2ukalloc(p);
  }
  return 0;
}

void *netkraft_tfb_core_alloc(uint32_t cpu) {
  if (cpu < TFB_MAX_WORKERS)
    return core_pool[cpu];
  return NULL;
}

/*
 * Turn EPOLLOUT on or off for one fd. Change the registration only
 * when the queue state changes. [Ticket d1d7572392]
 */
static int tfb_epout_set(struct tfb_worker *w, int fd, bool want) {
  struct tfb_conn *c;
  struct epoll_event ev;
  int idx = fd;

  if (idx < 0 || idx >= (int)TFB_MAX_FDS)
    return 0;
  c = &w->conns[idx];
  if (c->epout == (want ? 1 : 0))
    return 0;
  ev.events = EPOLLIN | EPOLLRDHUP | (want ? EPOLLOUT : 0);
  ev.data.fd = fd;
  if (epoll_ctl(w->epoll_fd, EPOLL_CTL_MOD, fd, &ev) < 0)
    return -1;
  c->epout = want ? 1 : 0;
#if TFB_PROF
  w->prof.epout_mod++;
#endif
  return 0;
}

/* Re-register output that remains queued after EPOLLOUT. The POSIX
 * bridge reports readiness changes, so MOD asks epoll to sample the
 * current writable level before the next retry. */
static int tfb_epout_rearm(struct tfb_worker *w, int fd) {
  struct tfb_conn *c;
  struct epoll_event ev;

  if (fd < 0 || fd >= (int)TFB_MAX_FDS)
    return 0;
  c = &w->conns[fd];
  if (!c->epout || !c->q.head)
    return 0;
  ev.events = EPOLLIN | EPOLLRDHUP | EPOLLOUT;
  ev.data.fd = fd;
  if (epoll_ctl(w->epoll_fd, EPOLL_CTL_MOD, fd, &ev) < 0)
    return -1;
#if TFB_PROF
  w->prof.epout_mod++;
#endif
  return 0;
}

/* RFC 1123 Date value, re-rendered once per second per worker. The
 * harness rule allows this rate, and the 3 s verifier probe passes. */
static const char *tfb_get_date(struct tfb_worker *w) {
  uint64_t now = ukplat_monotonic_clock();

  if (w->date[0] == '\0' ||
      now - w->date_last_ns >= ukarch_time_sec_to_nsec(1)) {
    w->date_last_ns = now;
    tfb_render_date(w->date, sizeof(w->date), (long long)time(NULL));
  }
  return w->date;
}

/*
 * Send the responses queued on one connection, in queue order. The
 * queue is the only pending-output state here, so one path serves
 * every route. Returns 0 when the queue drained, 1 when the socket is
 * full, and -1 on a send fault.
 *
 * No stack drive is passed: a NetKraft send already pushes its frame
 * to the queue, and a full socket ring reports EAGAIN. The retry then
 * waits on EPOLLOUT, which the pump publishes. [Ticket d1d7572392]
 */
static int tfb_send_conn(struct tfb_worker *w, int fd) {
  struct tfb_conn *c = &w->conns[fd];
  int rc;

  rc = tfb_respq_send(&c->q, &w->pool, fd);
  if (rc >= 0 && tfb_epout_set(w, fd, c->q.head != NULL) < 0)
    return -1;
  return rc;
}

/*
 * Compose the response for one routed request, queue it, and try to
 * send it. Nodes come from the worker pool, so no malloc runs on this
 * path. Returns -1 when the connection must drop; 0 or 1 otherwise.
 */
static int tfb_queue_response(struct tfb_worker *w, int fd, int idx,
                              const struct tfb_request *req) {
  char tmp[TFB_MAX_RESP];
  struct tfb_conn *c = &w->conns[idx];
  const char *date = tfb_get_date(w);
  int len;

  switch (req->route) {
  case TFB_ROUTE_PLAIN:
    len = tfb_compose_plain(tmp, sizeof(tmp), date);
    break;
  case TFB_ROUTE_JSON:
    len = tfb_compose_json(tmp, sizeof(tmp), date);
    break;
  case TFB_ROUTE_LEGACY:
    len = tfb_compose_legacy(tmp, sizeof(tmp));
    break;
  default:
    len = tfb_compose_404(tmp, sizeof(tmp), date);
    break;
  }
  if (len < 0)
    return -1;

  /* tfb_handle_readable checked for room before it parsed, so a
   * failure here cannot happen. Drop the connection if it does. */
  if (tfb_respq_push(&c->q, &w->pool, tmp, len) != 0)
    return -1;
  w->byte_count += (unsigned long)len;

  if (!req->keep_alive)
    c->close_after = 1;

  return tfb_send_conn(w, fd);
}

/*
 * Read one socket. NetKraft reports readiness as edge deltas from
 * the pump pass, so one wake must drain the socket: read, parse every
 * whole request, queue one response each in order, and read again
 * until the socket reports it holds nothing. A partial tail carries to
 * the next wake. A full queue stops the read: the unread requests wait
 * in the socket, and the EPOLLOUT retry resumes the drain once the
 * queue frees. [Ticket 0f377016a9, Ticket a7d9814650]
 */
static int tfb_handle_readable(struct tfb_worker *w, int fd) {
  int idx = fd;
  struct tfb_conn *c;
  char *buf = w->recv_buf;
  size_t len = 0, off = 0;

  if (idx < 0 || idx >= (int)TFB_MAX_FDS)
    return -1;
  c = &w->conns[idx];

  /* A close that waited for a queued response can fire now. */
  if (c->close_after && c->q.head == NULL)
    return -1;

  if (c->carry_len) {
    memcpy(buf, c->carry, c->carry_len);
    len = c->carry_len;
    c->carry_len = 0;
  }

  for (;;) {
    struct tfb_request req;
    int consumed;
    ssize_t r;

    for (;;) {
      /* Stop before a request that has no queue room. The bytes
       * stay in the socket and parse once the queue drains. */
      if (!tfb_respq_room(&c->q, &w->pool))
        goto stash_tail;
      if (off >= len)
        break; /* need more bytes */

      consumed = tfb_parse_request(buf + off, len - off, &req);
      if (consumed == 0)
        break; /* partial request: fetch the rest */
      if (consumed < 0)
        return -1;

      w->req_count++;
      off += (size_t)consumed;

      if (tfb_queue_response(w, fd, idx, &req) < 0)
        return -1;
      if (c->close_after)
        goto stash_tail;
    }

    /* Compact: keep the unparsed tail at the buffer head. */
    if (off == len) {
      len = 0;
      off = 0;
    } else {
      memmove(buf, buf + off, len - off);
      len -= off;
      off = 0;
    }

    if (len >= TFB_RECVBUF_SIZE - 1)
      goto stash_tail; /* a partial request that large is invalid */

    r = recv(fd, buf + len, TFB_RECVBUF_SIZE - 1 - len, 0);
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      /* Socket drained. A partial request waits in the carry. */
      goto stash_tail;
    }
    if (r <= 0)
      return -1; /* peer close or a read fault */
    len += (size_t)r;
  }

stash_tail:
  if (c->close_after) {
    c->carry_len = 0;
    return c->q.head == NULL ? -1 : 0;
  }
  if (off < len) {
    /* A partial request or a flow-controlled tail. */
    size_t tail = len - off;

    if (tail > TFB_CONN_CARRY)
      return -1;
    memcpy(c->carry, buf + off, tail);
    c->carry_len = (uint16_t)tail;
    return 0;
  }
  if (c->close_after && c->q.head == NULL)
    return -1;
  return 0;
}

/* Release one connection: its queue, its carry, and its registration. */
static void tfb_drop_conn(struct tfb_worker *w, int fd) {
  int idx = fd;
  struct tfb_conn *c;

  if (idx < 0 || idx >= (int)TFB_MAX_FDS)
    goto out;
  c = &w->conns[idx];
#if TFB_PROF
  if (c->q.head != NULL)
    w->prof.life_drop += c->q.count;
#endif
  tfb_respq_reset(&c->q, &w->pool);
  c->carry_len = 0;
  c->close_after = 0;
  c->epout = 0;
  w->conn_count--;
out:
  close(fd);
  w->drop_count++;
}

/*
 * Retry the output one fd owes. Only a registered EPOLLOUT readiness
 * calls this. Returns true when the retry did socket work. [Ticket
 * d1d7572392]
 */
static bool tfb_retry_fd(struct tfb_worker *w, int fd) {
  int idx = fd;
  struct tfb_conn *c;
  int rc;

  if (idx < 0 || idx >= (int)TFB_MAX_FDS)
    return false;
  c = &w->conns[idx];
  if (c->q.head == NULL)
    return false;

  rc = tfb_send_conn(w, fd);
  if (rc < 0) {
    tfb_drop_conn(w, fd);
    return true;
  }
  if (rc > 0 && tfb_epout_rearm(w, fd) < 0) {
    tfb_drop_conn(w, fd);
    return true;
  }
  if (rc == 0 && c->close_after) {
    tfb_drop_conn(w, fd);
    return true;
  }
  /*
   * The queue drained. The read guard skips reads while output
   * is owed, and the event for data that arrived meanwhile may
   * not repeat, so drain the socket now. [Ticket 1152cbcaca]
   */
  if (rc == 0 && tfb_handle_readable(w, fd) < 0)
    tfb_drop_conn(w, fd);
  return true;
}

#if TFB_PROF
/* Heartbeat: loop-phase share plus the response-lifetime lens. The
 * run drops this for measured latency work: each console write stalls
 * the run-to-completion worker. [Ticket d1d7572392] */
static void tfb_heartbeat(struct tfb_worker *w, uint64_t win_ns,
                          uint64_t win_iters) {
  int i;

  printf("tfb-ena: core %d loopprof iters=%lu pump=%u%% epoll=%u%% "
         "events=%u%% req=%lu conn=%lu drop=%lu\n",
         w->id, (unsigned long)win_iters, tfb_pct(w->prof.t_pump, win_ns),
         tfb_pct(w->prof.t_epoll, win_ns), tfb_pct(w->prof.t_events, win_ns),
         w->req_count, w->conn_count, w->drop_count);
  printf(
      "tfb-ena: core %d resplife n=%lu drop=%lu mod=%lu outev=%lu "
      "loopT=%luns avg=%luus max=%luus "
      "buckets <=1/5/20/50/100/500/1000/5000/>5000us "
      "%lu/%lu/%lu/%lu/%lu/%lu/%lu/%lu/%lu\n",
      w->id, (unsigned long)w->prof.life_n, (unsigned long)w->prof.life_drop,
      (unsigned long)w->prof.epout_mod, (unsigned long)w->prof.epout_evt,
      (unsigned long)(win_iters ? TFB_STATS_INTERVAL_US * 1000UL / win_iters
                                : 0),
      (unsigned long)(w->prof.life_n ? w->prof.life_sum_us / w->prof.life_n
                                     : 0),
      (unsigned long)w->prof.life_max_us, (unsigned long)w->prof.life_hist[0],
      (unsigned long)w->prof.life_hist[1], (unsigned long)w->prof.life_hist[2],
      (unsigned long)w->prof.life_hist[3], (unsigned long)w->prof.life_hist[4],
      (unsigned long)w->prof.life_hist[5], (unsigned long)w->prof.life_hist[6],
      (unsigned long)w->prof.life_hist[7], (unsigned long)w->prof.life_hist[8]);

  /* Datapath counters from the shard stats: did frames arrive and
   * leave, did steering drop any, did the readiness publish fire? The
   * wakes count is the Phase 3 retry-path signal. A zero rx with live
   * connections points at the queue, not the app. [Ticket d1d7572392] */
  {
    uint64_t rx = 0, tx = 0, missteer = 0, timers = 0, wakes = 0, ioerr = 0;

    netkraft_tfb_get_stats((uint16_t)w->id, &rx, &tx, &missteer, &timers,
                           &wakes, &ioerr);
    printf("tfb-ena: core %d datapath rx=%lu tx=%lu missteer=%lu timers=%lu "
           "wakes=%lu ioerr=%lu pumperr=%lu last=%d\n",
           w->id, (unsigned long)rx, (unsigned long)tx, (unsigned long)missteer,
           (unsigned long)timers, (unsigned long)wakes, (unsigned long)ioerr,
           w->pump_err, w->pump_last_err);
  }
  w->prof.iters = 0;
  w->prof.t_pump = 0;
  w->prof.t_epoll = 0;
  w->prof.t_events = 0;
  w->prof.epout_mod = 0;
  w->prof.epout_evt = 0;
  w->prof.life_n = 0;
  w->prof.life_sum_us = 0;
  w->prof.life_max_us = 0;
  w->prof.life_drop = 0;
  for (i = 0; i < 9; i++)
    w->prof.life_hist[i] = 0;
}
#endif

/* One listener per shard on the same port. Each shard holds its own
 * socket table, so no descriptor reuse rule applies across them. */
static int tfb_create_listener(struct tfb_worker *w) {
  struct sockaddr_in addr;
  int fd, one = 1;

  /* SOCK_NONBLOCK is not cosmetic here. The posix socket core parks
   the caller on a wait queue until the driver completes an accept.
   NetKraft posts nothing on that queue, so a blocking listener dies
   on the first EPOLLIN that arrives before the handshake completes.
   The accepted sockets get the flag from accept4 above. */
  fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
  if (fd < 0)
    return -1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(TFB_LISTEN_PORT);
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    close(fd);
    return -1;
  }
  if (listen(fd, TFB_BACKLOG) < 0) {
    close(fd);
    return -1;
  }
  w->listener_fd = fd;
  return 0;
}

static void tfb_accept(struct tfb_worker *w) {
  struct epoll_event ev;

  for (;;) {
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    int cfd, idx;

    cfd = accept4(w->listener_fd, (struct sockaddr *)&peer, &peer_len,
                  SOCK_NONBLOCK);
    if (cfd < 0)
      return;
    idx = cfd;
    if (idx < 0 || idx >= (int)TFB_MAX_FDS) {
      close(cfd);
      continue;
    }
    memset(&w->conns[idx], 0, sizeof(w->conns[idx]));
    ev.events = EPOLLIN | EPOLLRDHUP;
    ev.data.fd = cfd;
    if (epoll_ctl(w->epoll_fd, EPOLL_CTL_ADD, cfd, &ev) < 0) {
      close(cfd);
      continue;
    }
    w->conn_count++;
  }
}

/*
 * The worker engine. It owns shard id, queue id, and CPU id, which are
 * all the same number. Each pass drives the stack once and then serves
 * the ready descriptors. The worker never blocks: a blocked worker
 * stops its queue, and its flows depend on that queue being polled.
 */
static __noreturn void tfb_worker_main(int core_id) {
  struct tfb_worker *w = &tfb_workers[core_id];
  struct epoll_event events[TFB_MAX_EVENTS];
  struct epoll_event ev;
#if TFB_PROF
  uint64_t win_start_ns, win_ns, win_iters;
#endif
  unsigned long cpu = uk_pcpuvar_current_get(uk_pcpuvar_cpu_idx);
  int n, i;

  if (cpu != (unsigned long)core_id)
    printf("tfb-ena: [ERR] worker %d runs on CPU %lu: queue %d "
           "is not single-owner\n",
           core_id, cpu, core_id);

  if (netkraft_posix_bind_thread_shard(core_id) != 0) {
    printf("tfb-ena: [ERR] core %d cannot bind its shard\n", core_id);
    goto fail;
  }

  w->conns =
      uk_malloc(core_alloc[core_id], TFB_MAX_FDS * sizeof(struct tfb_conn));
  w->slots =
      uk_malloc(core_alloc[core_id], TFB_RESPQ_SLOTS * sizeof(struct tfb_resp));
  if (!w->conns || !w->slots) {
    printf("tfb-ena: [ERR] core %d out of memory\n", core_id);
    goto fail;
  }
  memset(w->conns, 0, TFB_MAX_FDS * sizeof(struct tfb_conn));
  tfb_pool_init(&w->pool, w->slots, TFB_RESPQ_SLOTS);

  w->epoll_fd = epoll_create1(0);
  if (w->epoll_fd < 0) {
    printf("tfb-ena: [ERR] core %d epoll_create1 failed\n", core_id);
    goto fail;
  }
  if (tfb_create_listener(w) < 0) {
    printf("tfb-ena: [ERR] core %d listener failed errno %d\n", core_id, errno);
    goto fail;
  }
  ev.events = EPOLLIN;
  ev.data.fd = w->listener_fd;
  if (epoll_ctl(w->epoll_fd, EPOLL_CTL_ADD, w->listener_fd, &ev) < 0) {
    printf("tfb-ena: [ERR] core %d listener add failed errno %d\n", core_id,
           errno);
    goto fail;
  }

  printf("tfb-ena: [INFO] core %d listening on port %d shard %d fd=%d\n",
         core_id, TFB_LISTEN_PORT, core_id, w->listener_fd);

  __atomic_store_n(&worker_ready[core_id], 1, __ATOMIC_RELEASE);

#if TFB_PROF
  win_start_ns = ukplat_monotonic_clock();
  win_ns = 0;
  win_iters = 0;
#endif

  for (;;) {
#if TFB_PROF
    uint64_t t = ukplat_monotonic_clock();
#endif
    int prc = netkraft_tfb_poll_shard((uint16_t)core_id, (uint32_t)cpu);

    if (prc != 0) {
      w->pump_err++;
      w->pump_last_err = prc;
    }
#if TFB_PROF
    {
      uint64_t now = ukplat_monotonic_clock();

      w->prof.t_pump += now - t;
      w->prof.iters++;
      t = now;
    }
#endif

    n = epoll_wait(w->epoll_fd, events, TFB_MAX_EVENTS, 0);
#if TFB_PROF
    {
      uint64_t now = ukplat_monotonic_clock();

      w->prof.t_epoll += now - t;
      t = now;
    }
#endif
    if (n < 0) {
      if (errno == EINTR)
        continue;
      printf("tfb-ena: [ERR] core %d epoll_wait errno %d\n", core_id, errno);
      continue;
    }

    for (i = 0; i < n; i++) {
      int fd = events[i].data.fd;

      if (fd == w->listener_fd) {
        tfb_accept(w);
        continue;
      }
      if (events[i].events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) {
        tfb_drop_conn(w, fd);
        continue;
      }
      /* Retry queued output on EPOLLOUT. Keep reading while queue room
       * remains. The FIFO preserves response order. */
      if (fd >= 0 && fd < (int)TFB_MAX_FDS &&
          w->conns[fd].q.head != NULL) {
        if (events[i].events & EPOLLOUT) {
#if TFB_PROF
          w->prof.epout_evt++;
#endif
          tfb_retry_fd(w, fd);
          continue;
        }
        if (events[i].events & (EPOLLIN | EPOLLRDNORM)) {
          if (tfb_handle_readable(w, fd) < 0)
            tfb_drop_conn(w, fd);
        }
        continue;
      }
      if (events[i].events & (EPOLLIN | EPOLLRDNORM)) {
        if (tfb_handle_readable(w, fd) < 0)
          tfb_drop_conn(w, fd);
      }
    }
#if TFB_PROF
    {
      uint64_t now = ukplat_monotonic_clock();

      w->prof.t_events += now - t;
      win_iters++;
      win_ns = now - win_start_ns;
      if (win_ns >= ukarch_time_sec_to_nsec(2)) {
        tfb_heartbeat(w, win_ns, win_iters);
        win_start_ns = now;
        win_ns = 0;
        win_iters = 0;
      }
    }
#endif
  }

fail:
  __atomic_store_n(&worker_failed[core_id], 1, __ATOMIC_RELEASE);
  __atomic_store_n(&worker_ready[core_id], 1, __ATOMIC_RELEASE);
  for (;;)
    uk_sched_yield();
}

static __noreturn void tfb_worker_thread(void *arg) {
  tfb_worker_main((int)(uintptr_t)arg);
}

static int tfb_online_cpu(unsigned int cpu) {
  struct uk_cpumask online;

  uk_cpumask_zero(&online);
  uk_cpumask_online(&online);
  return uk_cpumask_test_cpu(cpu, &online);
}

static int tfb_pin_current(unsigned int cpu) {
  struct uk_cpumask m;
  int rc;

  uk_cpumask_zero(&m);
  uk_cpumask_set_cpu(cpu, &m);
  rc = uk_sched_thread_setaffinity(uk_thread_current(), &m);
  if (rc)
    return rc;
  /* Wait for the move to land: pool ownership reads the CPU. */
  while (uk_sched_current_cpu() != (int)cpu)
    uk_sched_yield();
  return 0;
}

static int tfb_parse_dotted(const char *s, uint8_t out[4]) {
  unsigned long v[4];
  int n = 0;
  const char *p = s;

  while (n < 4) {
    char *end;

    v[n] = strtoul(p, &end, 10);
    if (end == p || v[n] > 255)
      return -1;
    n++;
    p = end;
    if (*p == '.') {
      p++;
    } else if (*p == '\0') {
      break;
    } else {
      return -1;
    }
  }
  if (n != 4 || *p != '\0')
    return -1;
  for (int i = 0; i < 4; i++)
    out[i] = (uint8_t)v[i];
  return 0;
}

int main(int argc, char *argv[]) {
  uint8_t ip[4], mask[4], gw[4];
  int ip_set = 0, mask_set = 0, gw_set = 0;
  uint16_t nshards;
  int i, rc;

  for (i = 1; i < argc; i++) {
    if (!strncmp(argv[i], "ip=", 3) && tfb_parse_dotted(argv[i] + 3, ip) == 0)
      ip_set = 1;
    else if (!strncmp(argv[i], "mask=", 5) &&
             tfb_parse_dotted(argv[i] + 5, mask) == 0)
      mask_set = 1;
    else if (!strncmp(argv[i], "gw=", 3) &&
             tfb_parse_dotted(argv[i] + 3, gw) == 0)
      gw_set = 1;
    else
      printf("tfb-ena: [WARN] ignored boot word %s\n", argv[i]);
  }

  nshards = netkraft_tfb_shard_count();
  if (nshards < 1 || nshards > TFB_MAX_WORKERS) {
    printf("tfb-ena: [FAIL] bad shard count %u\n", nshards);
    return 1;
  }
  for (uint16_t s = 0; s < nshards; s++) {
    if (!tfb_online_cpu(s)) {
      printf("tfb-ena: [FAIL] cpu %u is offline\n", s);
      return 1;
    }
  }

  if (tfb_init_allocators(nshards) != 0) {
    printf("tfb-ena: [FAIL] per-core allocators\n");
    return 1;
  }
  if (tfb_pin_current(0) != 0) {
    printf("tfb-ena: [FAIL] pin cpu0\n");
    return 1;
  }
  if (tfb_init_queue_pools(nshards) != 0) {
    printf("tfb-ena: [FAIL] queue pools\n");
    return 1;
  }

  if (ip_set || mask_set || gw_set)
    netkraft_tfb_set_ip(ip_set ? ip : NULL, mask_set ? mask : NULL,
                        gw_set ? gw : NULL);

  rc = netkraft_tfb_init(nshards);
  if (rc != 0) {
    printf("tfb-ena: [FAIL] stack init rc %d\n", rc);
    return 1;
  }

  nworkers = nshards;
  for (uint16_t s = 1; s < nshards; s++) {
    char name[16];
    struct uk_cpumask m;
    struct uk_thread *th;

    snprintf(name, sizeof(name), "tfb-w%u", s);
    th = uk_sched_thread_create(uk_sched_current(), tfb_worker_thread,
                                (void *)(uintptr_t)s, name);
    if (!th) {
      printf("tfb-ena: [FAIL] spawn worker %u\n", s);
      return 1;
    }
    uk_cpumask_zero(&m);
    uk_cpumask_set_cpu(s, &m);
    if (uk_sched_thread_setaffinity(th, &m) != 0) {
      printf("tfb-ena: [FAIL] pin worker %u\n", s);
      return 1;
    }
  }

  /* Wait for every worker to reach its listener. [Ticket
   * a7cd39829e] */
  for (uint16_t s = 1; s < nshards; s++) {
    uint64_t start = ukplat_monotonic_clock();

    while (__atomic_load_n(&worker_ready[s], __ATOMIC_ACQUIRE) == 0) {
      if (ukplat_monotonic_clock() - start > ukarch_time_sec_to_nsec(10)) {
        printf("tfb-ena: [FAIL] worker %u timeout\n", s);
        return 1;
      }
      uk_sched_yield();
    }
    if (__atomic_load_n(&worker_failed[s], __ATOMIC_ACQUIRE)) {
      printf("tfb-ena: [FAIL] worker %u failed\n", s);
      return 1;
    }
  }

  printf("tfb-ena: READY port=%d shards=%u\n", TFB_LISTEN_PORT, nshards);
  fflush(stdout);

  tfb_worker_main(0);
  return 0;
}
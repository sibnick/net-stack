/* Header-backed adapters for the Unikraft uknetdev and uk_netbuf APIs. */
#include <errno.h>
#include <stdint.h>
#include <uk/alloc.h>
#include <uk/netbuf.h>
#include <uk/netdev.h>
#include <uk/plat/time.h>
#include <uk/wait.h>
#include <uk/wait_types.h>
#include <uk/sched.h>
#include <uk/thread.h>

struct netkraft_rx_context {
  struct uk_alloc *allocator;
  uint16_t headroom;
  uint16_t alignment;
  uint16_t length;
};

static uint16_t netkraft_alloc_rxpkts(void *arg, struct uk_netbuf *pkts[],
                                      uint16_t count) {
  struct netkraft_rx_context *ctx = arg;
  uint16_t i;

  for (i = 0; i < count; i++) {
    pkts[i] = uk_netbuf_alloc_buf(ctx->allocator, ctx->length + ctx->headroom,
                                  ctx->alignment, ctx->headroom, 0, NULL);
    if (!pkts[i])
      break;
    pkts[i]->len = ctx->length;
  }
  return i;
}

void *netkraft_uk_netdev_get(unsigned int id) { return uk_netdev_get(id); }

int netkraft_uk_netdev_probe(void *dev) {
  if (uk_netdev_state_get(dev) == UK_NETDEV_UNCONFIGURED)
    return 0;
  if (uk_netdev_state_get(dev) != UK_NETDEV_UNPROBED)
    return -EINVAL;
  return uk_netdev_probe(dev);
}

void netkraft_uk_netdev_info_get(void *dev, uint16_t *max_rx_queues,
                                 uint16_t *max_tx_queues, uint16_t *max_mtu,
                                 uint16_t *nb_encap_tx, uint16_t *nb_encap_rx,
                                 uint16_t *ioalign, uint32_t *features) {
  struct uk_netdev_info info = {0};

  if (uk_netdev_state_get(dev) == UK_NETDEV_UNPROBED)
    (void)uk_netdev_probe(dev);
  uk_netdev_info_get(dev, &info);
  *max_rx_queues = info.max_rx_queues;
  *max_tx_queues = info.max_tx_queues;
  *max_mtu = info.max_mtu;
  *nb_encap_tx = info.nb_encap_tx;
  *nb_encap_rx = info.nb_encap_rx;
  *ioalign = info.ioalign;
  *features = info.features;
}

#define NK_MAX_RX_WAITQ 16
static struct uk_netdev *g_nk_netdev = NULL;
static uint16_t g_nk_nb_rx = 0;
static struct uk_waitq g_nk_rx_wq[NK_MAX_RX_WAITQ];
static volatile int g_nk_rx_event[NK_MAX_RX_WAITQ];

static void netkraft_rx_irq_cb(struct uk_netdev *dev, uint16_t qid, void *argp) {
  (void)dev;
  (void)argp;
  if (qid < NK_MAX_RX_WAITQ) {
    __atomic_store_n(&g_nk_rx_event[qid], 1, __ATOMIC_RELEASE);
    uk_waitq_wake_up(&g_nk_rx_wq[qid]);
  }
}

int netkraft_ffm_wait_shard(int shard, int64_t timeout_ns) {
  int rc;
  __nsec deadline;
  int woken;

  if (!g_nk_netdev || shard < 0 || shard >= (int)g_nk_nb_rx ||
      shard >= NK_MAX_RX_WAITQ)
    return -1;
  if (timeout_ns <= 0)
    return 0;

  if (__atomic_exchange_n(&g_nk_rx_event[shard], 0, __ATOMIC_SEQ_CST) != 0)
    return 1;
  rc = uk_netdev_rxq_intr_enable(g_nk_netdev, (uint16_t)shard);
  if (rc == 1) {
    uk_netdev_rxq_intr_disable(g_nk_netdev, (uint16_t)shard);
    return 1;
  }
  if (rc < 0)
    return -1;

  __nsec now = ukplat_monotonic_clock();
  deadline = ((__nsec)timeout_ns > UINT64_MAX - now)
                 ? UINT64_MAX
                 : now + (__nsec)timeout_ns;
  uk_waitq_wait_event_deadline(
      &g_nk_rx_wq[shard],
      __atomic_load_n(&g_nk_rx_event[shard], __ATOMIC_ACQUIRE) != 0,
      deadline);
  woken = __atomic_exchange_n(&g_nk_rx_event[shard], 0, __ATOMIC_ACQ_REL);
  uk_netdev_rxq_intr_disable(g_nk_netdev, (uint16_t)shard);
  return woken ? 1 : 0;
}

int netkraft_ffm_wakeup_shard(int shard) {
  if (shard < 0 || shard >= NK_MAX_RX_WAITQ)
    return -1;
  __atomic_store_n(&g_nk_rx_event[shard], 1, __ATOMIC_RELEASE);
  uk_waitq_wake_up(&g_nk_rx_wq[shard]);
  return 0;
}

int netkraft_uk_netdev_configure(void *dev, uint16_t rx_queues,
                                 uint16_t tx_queues, uint8_t lro) {
  const struct uk_netdev_conf conf = {
      .nb_rx_queues = rx_queues,
      .nb_tx_queues = tx_queues,
      .lro = lro,
  };

  int rc = uk_netdev_configure(dev, &conf);
  if (rc == 0) {
    g_nk_netdev = dev;
    g_nk_nb_rx = rx_queues;
  }
  return rc;
}

int netkraft_uk_netdev_rxq_configure(void *dev, uint16_t qid, uint16_t nb_desc,
                                     void *allocator) {
  struct uk_netdev_info info = {0};
  struct netkraft_rx_context *ctx;
  struct uk_netdev_rxqueue_conf conf = {0};
  struct uk_alloc *heap;
  int rc;

  if (!allocator)
    return -EINVAL;
  uk_netdev_info_get(dev, &info);
  /* The context is a small driver-setup structure, not a packet
   * buffer, so it belongs on the default heap. The pool bound to the
   * queue is a fixed-object DMA arena sized for whole netbufs: one
   * 24-byte request burns a full buffer slot per queue and can fail
   * outright when the pool has no free object. [Ticket 0ebbf564fa]
   */
  heap = uk_alloc_get_default();
  ctx = uk_malloc(heap, sizeof(*ctx));
  if (!ctx)
    return -ENOMEM;
  /* The pool bound to this queue supplies the refill netbufs.
   * The driver's own queue structures (vrings, queue state) stay
   * on the default heap: a fixed-object pool cannot carry their
   * large one-off allocations, and queue setup is a startup-path
   * allocation that legitimately leaves the pool. [Ticket 30f5e4b2de]
   */
  ctx->allocator = allocator;
  conf.a = heap;
  ctx->headroom = info.nb_encap_rx;
  ctx->alignment = info.ioalign ? info.ioalign : sizeof(void *);
  if (uk_netdev_mtu_get(dev) > UINT16_MAX - 18) {
    uk_free(heap, ctx);
    return -EINVAL;
  }
  ctx->length = uk_netdev_mtu_get(dev) + 18;
  conf.alloc_rxpkts = netkraft_alloc_rxpkts;
  conf.alloc_rxpkts_argp = ctx;
  if (qid < NK_MAX_RX_WAITQ) {
    uk_waitq_init(&g_nk_rx_wq[qid]);
    __atomic_store_n(&g_nk_rx_event[qid], 0, __ATOMIC_RELAXED);
    conf.callback = netkraft_rx_irq_cb;
    conf.callback_cookie = (void *)(uintptr_t)qid;
  }
  rc = uk_netdev_rxq_configure(dev, qid, nb_desc, &conf);
  if (rc < 0)
    uk_free(heap, ctx);
  /* The queue keeps ctx for its lifetime. */
  return rc;
}

int netkraft_uk_netdev_txq_configure(void *dev, uint16_t qid, uint16_t nb_desc,
                                     void *allocator) {
  struct uk_netdev_txqueue_conf conf = {
      /* Driver-internal queue memory stays on the default
       * heap: see the rxq_configure comment.
       * [Ticket 30f5e4b2de]
       */
      .a = uk_alloc_get_default(),
  };

  (void)allocator;

  return uk_netdev_txq_configure(dev, qid, nb_desc, &conf);
}

int netkraft_uk_netdev_start(void *dev) {
  int rc = uk_netdev_start(dev);
  if (rc == 0 && g_nk_netdev == dev) {
    for (uint16_t q = 0; q < g_nk_nb_rx && q < NK_MAX_RX_WAITQ; q++)
      uk_netdev_rxq_intr_disable(dev, q);
  }
  return rc;
}

int netkraft_uk_netdev_hwaddr_get(void *dev, uint8_t *address) {
  const struct uk_hwaddr *hwaddr = uk_netdev_hwaddr_get(dev);
  unsigned int i;

  if (!hwaddr)
    return 0;

  for (i = 0; i < UK_NETDEV_HWADDR_LEN; i++)
    address[i] = hwaddr->addr_bytes[i];
  return 1;
}

uint16_t netkraft_uk_netdev_mtu_get(void *dev) {
  return uk_netdev_mtu_get(dev);
}

int netkraft_uk_netdev_rx_one(void *dev, uint16_t qid, void **pkt) {
  struct uk_netbuf *netbuf = NULL;
  int rc = uk_netdev_rx_one(dev, qid, &netbuf);

  *pkt = netbuf;
  return rc;
}

int netkraft_uk_netdev_tx_one(void *dev, uint16_t qid, void *pkt) {
  return uk_netdev_tx_one(dev, qid, pkt);
}

/* Deferred TX doorbell [Ticket 9708d7c1cd]. The pinned core rings the
 * virtio queue inside every tx_one submit. The sample-applied
 * deferred-kick patch (samples/go-httpbin/patches/) moves that
 * doorbell out of submit into virtio_netdev_tx_flush(), so a batch of
 * submitted frames costs one notify. The declaration is weak: on a
 * core without the patch the symbol is null at link time, this
 * wrapper answers -ENOSYS once, and the shim keeps per-frame
 * notifies. Contract on a patched core: every TX submitter must call
 * this after its last accepted submit; the NetKraft shims do. */
void virtio_netdev_tx_flush(struct uk_netdev *dev)
    __attribute__((weak));

int netkraft_uk_netdev_tx_kick(void *dev) {
  if (virtio_netdev_tx_flush == NULL)
    return -ENOSYS;
  virtio_netdev_tx_flush((struct uk_netdev *) dev);
  return 0;
}

/* Yield for the D TX-gate spin [Ticket d9e9369b56]. uk_sched_yield()
 * is a C static inline, so the D netdev shim cannot call it directly;
 * this thin wrapper exposes it. On a cooperative scheduler it hands
 * the CPU to the queue's other owner, the pump or the syscall thread,
 * so a contended flush cannot spin a peer off its core. A no-op before
 * the scheduler binds the calling thread. */
void netkraft_uk_sched_yield(void) {
  if (uk_thread_current() != NULL)
    uk_sched_yield();
}

/* One frame pulled by the burst poll: the buffer, its data pointer,
 * length, and the offload flags the stack reads. [Ticket 8544104a75]
 */
struct netkraft_rx_slot {
  void *pkt;
  void *data;
  uint16_t len;
  uint8_t flags;
};

/* Why the burst loop stopped and what the caller must act on. pkt is
 * a buffer to free or NULL; rc is the raw status of the stopping
 * call; bad is 1 when the loop stopped on a failed pop; underrun is
 * 1 when any delivered frame carried the underrun status bit.
 */
struct netkraft_rx_end {
  void *pkt;
  int rc;
  int bad;
  int underrun;
};

/*
 * Pops up to max frames in one call. The per-frame driver calls
 * (rx_one, data, len, flags) run in C and stay inlined there, so the
 * stack pays one ABI crossing per burst instead of four per frame.
 * Slots hold live buffers: the caller frees each one after use.
 * The stop and status rules match the per-packet path exactly:
 * a clean stop is the missing MORE bit or an empty queue; a frame
 * with the underrun bit is delivered and flagged; a failed pop ends
 * the burst and hands its buffer back for free.
 * cap is the real capacity of slots. The burst stops at the smaller
 * of max and cap, so a caller that miscounts its own array cannot
 * write past it across the C/D boundary. A negative bound stops the
 * burst with no slot written. [Ticket 8544104a75, f20b7138d2]
 */
int netkraft_uk_netdev_rx_burst(void *dev, uint16_t qid,
                                struct netkraft_rx_slot *slots, int max,
                                int cap, struct netkraft_rx_end *end) {
  int n = 0;
  int limit = max < cap ? max : cap;

  end->pkt = NULL;
  end->rc = 0;
  end->bad = 0;
  end->underrun = 0;
  while (n < limit) {
    struct uk_netbuf *nb = NULL;
    int rc = uk_netdev_rx_one(dev, qid, &nb);

    if (rc < 0 || !(rc & UK_NETDEV_STATUS_SUCCESS) || !nb) {
      end->pkt = nb;
      end->rc = rc;
      end->bad = 1;
      return n;
    }
    if (rc & UK_NETDEV_STATUS_UNDERRUN)
      end->underrun = 1;
    slots[n].pkt = nb;
    slots[n].data = nb->data;
    slots[n].len = nb->len;
    slots[n].flags = nb->flags &
                     (UK_NETBUF_F_DATA_VALID | UK_NETBUF_F_PARTIAL_CSUM);
    n++;
    if (!(rc & UK_NETDEV_STATUS_MORE))
      return n;
  }
  return n;
}

void *netkraft_uk_netbuf_alloc(void *allocator, size_t len, uint16_t headroom,
                               uint16_t alignment) {
  size_t bufalign = alignment ? alignment : sizeof(void *);

  if (len > SIZE_MAX - headroom)
    return NULL;
  return uk_netbuf_alloc_buf(allocator, len + headroom, bufalign, headroom, 0,
                             NULL);
}

void *netkraft_uk_netbuf_data(void *pkt) {
  return ((struct uk_netbuf *)pkt)->data;
}

uint16_t netkraft_uk_netbuf_len(void *pkt) {
  return ((struct uk_netbuf *)pkt)->len;
}

void netkraft_uk_netbuf_set_len(void *pkt, uint16_t len) {
  ((struct uk_netbuf *)pkt)->len = len;
}

/* Driver offload bits (DATA_VALID, PARTIAL_CSUM) of one RX buffer.
 * The stack only consumes those two; mask keeps GSO bits out.
 * [Ticket f68a61f8b4]
 */
uint8_t netkraft_uk_netbuf_flags(void *pkt) {
  return ((struct uk_netbuf *)pkt)->flags &
         (UK_NETBUF_F_DATA_VALID | UK_NETBUF_F_PARTIAL_CSUM);
}

/* Seed TX partial-checksum metadata: mark the buffer partial and
 * point the device at the transport header start and its checksum
 * field. The stack already wrote the seed value into that field.
 * [Ticket f68a61f8b4]
 */
void netkraft_uk_netbuf_set_partial_csum(void *pkt, uint16_t csum_start,
                                         uint16_t csum_offset) {
  struct uk_netbuf *nb = pkt;

  nb->flags |= UK_NETBUF_F_PARTIAL_CSUM;
  nb->csum_start = csum_start;
  nb->csum_offset = csum_offset;
}

/* Mark a TX buffer for TCP/IPv4 segmentation offload: the device
 * copies header_len bytes into each cut segment and keeps each
 * segment's payload at most gso_size bytes. The stack builds one full
 * header and the whole payload; the device rebuilds the per-segment
 * sequence number, lengths, and checksums. [Ticket 81e97e63fb]
 */
void netkraft_uk_netbuf_set_gso(void *pkt, uint16_t header_len,
                                uint16_t gso_size) {
  struct uk_netbuf *nb = pkt;

  nb->flags |= UK_NETBUF_F_GSO_TCPV4;
  nb->header_len = header_len;
  nb->gso_size = gso_size;
}

void netkraft_uk_netbuf_free(void *pkt) { uk_netbuf_free_single(pkt); }

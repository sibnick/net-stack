/* Header-backed posix_netsock binding for the netkraft SocketTable.
 *
 * This adapter registers netkraft as an AF_INET socket-family driver
 * with the Unikraft posix-socket layer. Each operation parses the
 * POSIX sockaddr and calls a thin extern(C) entry point that the D
 * SocketTable bridge exports (see src/netkraft/posix/socket.d and
 * src/netkraft/posix/epoll.d). The poll, epoll, and fcntl entry points
 * come from the same D bridge, so the socket, poll, and epoll views of
 * a descriptor agree.
 *
 * The driver data of a posix socket packs the netkraft descriptor
 * number plus one, shifted left by one bit, with the SOCK_DGRAM flag
 * in the low bit. The shift keeps descriptor 0, the first UDP slot, a
 * non-NULL pointer: the posix layer reads a NULL sock_data as a
 * creation failure. The send path reads the flag to size its message
 * rules (ticket 75e0f99a3a). */
#include <uk/config.h>
#include <uk/thread.h>

/* Current caller thread pointer for the D bridge's per-thread shard
 * binding map [Ticket 493b573ae0]. uk_thread_current() is a static
 * inline over a per-CPU variable, so D cannot reference it directly;
 * this wrapper gives the D side the same value. */
void *netkraft_posix_current_thread(void)
{
	return uk_thread_current();
}

#if defined(CONFIG_LIBPOSIX_SOCKET)

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <uk/file.h>
#include <uk/socket_driver.h>
#include <uk/errptr.h>
#include <uk/lcpu.h>
#include <uk/sched.h>
#include <uk/thread.h>

/* The unikraft libc here has no netinet/tcp.h. The value is the
 * Linux x86-64 ABI constant that guest applications expect. */
#ifndef TCP_NODELAY
#define TCP_NODELAY 1
#endif
#ifndef TCP_FASTOPEN
#define TCP_FASTOPEN 23 /* Linux constant; ticket 2fea09befc */
#endif

/* Host-endian to network byte order for a 16-bit port. The unikraft
 * libc here has no arpa/inet.h, and the guest is little-endian. */
static inline uint16_t nk_swap16(uint16_t v)
{
	return (uint16_t) ((v >> 8) | (v << 8));
}

#define nk_htons(v) nk_swap16(v)
#define nk_ntohs(v) nk_swap16(v)

/* Largest message this shim gathers into one send. It matches
 * UDP_MAX_DATAGRAM in src/netkraft/net/udp/endpoint.d: a datagram
 * larger than this never reaches the wire, so gathering above it buys
 * nothing. Keep the two values equal. */
#define NK_UDP_MAX_DATAGRAM 1472

/* D bridge entry points. */
extern int netkraft_posix_create(int type);
extern int netkraft_posix_create_on_shard(int shard_id, int type);
extern int netkraft_posix_create6(int type);
extern int netkraft_posix_create6_on_shard(int shard_id, int type);
extern int netkraft_posix_bind6(int fd, const unsigned char *ip6, int port);
extern int netkraft_posix_accept6(int fd, unsigned char *peer_ip6, int *peer_port);
extern long netkraft_posix_sendto6(int fd, const unsigned char *ip6, int port,
                                   const unsigned char *data, size_t len);
extern long netkraft_posix_recvfrom6(int fd, unsigned char *buf, size_t len,
                                     unsigned char *src_ip6, int *src_port);
extern int netkraft_posix_getsockname6(int fd, unsigned char *ip6, int *port);
extern int netkraft_posix_getpeername6(int fd, unsigned char *ip6, int *port);
extern int netkraft_posix_set_v6only(int fd, int v6only);
extern int netkraft_posix_get_v6only(int fd);
extern int netkraft_posix_set_fastopen(int fd, int backlog);
extern int netkraft_posix_get_fastopen(int fd);
extern int netkraft_posix_autobind_shard(void);

/* SO_REUSEPORT support [Ticket b121c32b13].
 *
 * NetKraft delivers every inbound flow to one shard through the RSS
 * hash, so listener fan-out is placement: unbound creates round-robin
 * over the registered shards, and each shard table has its own port
 * namespace. N workers that set SO_REUSEPORT and bind the same port
 * land on N shards, and each listener receives the traffic its shard
 * owns. This table records the option so setsockopt and getsockopt
 * round-trip, and remembers each listener's port and state for
 * inspection. Every entry stays caller-side bookkeeping under the
 * global lock: no shard table is touched here.
 *
 * Two SO_REUSEPORT listeners for one port inside one shard table are
 * not supported: the bind table holds one owner per port, so the
 * second bind reports EADDRINUSE like Linux without SO_REUSEPORT. */
#define NK_REUSE_MAX 32

struct nk_reuse_entry {
	int nkfd; /* netkraft descriptor, -1 = free slot */
	int port; /* bound port, 0 = bound not seen yet */
	int stream; /* protocol flavor recorded at set time */
	int listening; /* set after a successful listen(2) */
};

static struct nk_reuse_entry nk_reuse[NK_REUSE_MAX];
static int nk_reuse_ready; /* table zero-init guard */

static struct nk_reuse_entry *nk_reuse_find(int nkfd)
{
	unsigned i;

	if (!nk_reuse_ready || nkfd < 0)
		return NULL;
	for (i = 0; i < NK_REUSE_MAX; i++)
		if (nk_reuse[i].nkfd == nkfd)
			return &nk_reuse[i];
	return NULL;
}

/* Returns the entry for nkfd. Creates one when create is nonzero and
 * the option turns on. Caller holds the shim-table lock (see
 * nk_meta_lock_acquire). */
static struct nk_reuse_entry *nk_reuse_get(int nkfd, int create, int stream)
{
	struct nk_reuse_entry *e = nk_reuse_find(nkfd);
	unsigned i;

	if (!nk_reuse_ready) {
		for (i = 0; i < NK_REUSE_MAX; i++)
			nk_reuse[i].nkfd = -1;
		nk_reuse_ready = 1;
	}
	if (e)
		return e;
	if (!create)
		return NULL;
	for (i = 0; i < NK_REUSE_MAX; i++) {
		if (nk_reuse[i].nkfd < 0) {
			nk_reuse[i] = (struct nk_reuse_entry) {
				nkfd, 0, stream, 0
			};
			return &nk_reuse[i];
		}
	}
	return NULL;
}

static void nk_reuse_drop(int nkfd)
{
	struct nk_reuse_entry *e = nk_reuse_find(nkfd);

	if (e)
		e->nkfd = -1;
}

/* Wake helper exported to the guest pump (see samples/nginx): raises
 * or clears readiness events on the posix socket file so a thread
 * blocked in select(2)/poll(2) returns when the stack state changes.
 * The polled driver hook reports fresh levels on every query, so the
 * event bits only need to break the wait; the hook is the truth. */
void netkraft_posix_wake(int fd, int evset, int evclr);
extern int netkraft_posix_bind(int fd, const unsigned char *ip, int port);
extern int netkraft_posix_listen(int fd, int backlog);
extern int netkraft_posix_accept(int fd, unsigned char *peer_ip, int *peer_port);
extern int netkraft_posix_connect(int fd, const unsigned char *ip, int port);
extern long netkraft_posix_sendto(int fd, const unsigned char *ip, int port,
                                  const unsigned char *data, size_t len);
extern long netkraft_posix_recvfrom(int fd, unsigned char *buf, size_t len,
                                    unsigned char *src_ip, int *src_port);
extern int netkraft_posix_shutdown(int fd, int how);
extern int netkraft_posix_close(int fd);
extern int netkraft_posix_getsockname(int fd, unsigned char *ip, int *port);
extern int netkraft_posix_getpeername(int fd, unsigned char *ip, int *port);
extern int netkraft_posix_getsockopt_error(int fd);
extern void netkraft_posix_set_sock_handle(int fd, void *handle);
extern void *netkraft_posix_get_sock_handle(int fd);
extern int netkraft_posix_fd_shard(int fd);
extern int netkraft_posix_shard_count(void);
extern int netkraft_posix_thread_shard(void);
extern void *netkraft_posix_get_sock_handle_on_shard(int shard_id, int fd);
void netkraft_posix_wake_shard(int shard_id, int fd, int evset, int evclr);
void netkraft_posix_lock(void);
void netkraft_posix_unlock(void);
void *netkraft_posix_wake_acquire(int fd);
void netkraft_posix_wake_commit(void *handle, int evset, int evclr);

/* Shard sizing. The owner-handoff executor section below reuses it. */
#define NK_MAX_SHARDS 8

/* Fallback regime: while no executor is bound for a shard, that
 * shard's entry points stay serialized by its lock (the regime apps
 * that do not wire a pump executor still run today). One lock per
 * shard [Ticket a4a4939931]: threads serving distinct shards never
 * touch the same cache line, so a multi-shard POSIX guest no longer
 * serializes on one global word. The D core state an op under one
 * shard lock touches is shard-private (disjoint descriptor ranges,
 * per-shard tables); the process-wide bridge globals are atomics or
 * boot-time registrations, so per-shard locks cover this regime. */
struct nk_shard_lock {
	volatile int v;
	char pad[64 - sizeof(int)]; /* one lock per cache line */
} __attribute__((aligned(64)));
static struct nk_shard_lock nk_locks[NK_MAX_SHARDS];

/* LOCK-ORDER INVARIANT [Ticket 1562c5c180, sharded by a4a4939931]: the
 * shim lock (nk_locks[shard]) is terminal. No publisher path may hold a
 * shim lock while it acquires a ukfile poll-queue proplock, and no
 * proplock holder may enter a shim lock except at the one allowed point,
 * the poll hook nk_poll (proplock -> nk_locks[shard]). Keep it that way:
 * any new code that publishes readiness must do so AFTER it drops the
 * lock, and any new code that runs under proplock must not take a shim
 * lock outside nk_poll. Violating either direction reintroduces the
 * proplock <-> nk_lock deadlock ticket 1562c5c180 removed. A thread
 * holds at most one shard lock at a time, so the shard locks themselves
 * never form a cycle. */

/* Lock-order rule [Ticket 1562c5c180]: with CONFIG_LIBPOSIX_SOCKET_POLLED=y,
 * ukfile calls the driver poll hook with the file's poll-queue proplock held
 * (pollqueue.h _uk_pollq_poll_locked), and nk_poll takes this shim lock
 * inside that hook. So ukfile threads establish proplock -> nk_lock. An op
 * that publishes readiness with uk_file_event_set while holding nk_lock
 * takes the reverse order on the same queue: a poller holding proplock spins
 * for nk_lock while the publisher holds nk_lock spins for proplock, and the
 * guest hangs. To keep the one legal order, an op running inline under
 * nk_lock does not publish: it hands (sock, events) to the TLS pending ring
 * below, and the shard-lock release (nk_unlock_shard) publishes after
 * it drops the lock.
 * Routed ops run on the executor with no nk_lock held and publish directly;
 * executor poll-waits for callers are impossible here because poll runs
 * inline on the caller [Ticket e7c1f0fea0]. */
#define NK_PUBLISH_PENDING_MAX 16
#define NK_RELEASE_PENDING_MAX 16
struct nk_publish_pending {
	posix_sock *sock; /* pinned with a weak ref while queued */
	uk_pollevent ev;
};
static __thread int nk_lock_held;
static __thread struct nk_publish_pending nk_publish_pending[NK_PUBLISH_PENDING_MAX];
static __thread int nk_publish_pending_n;
static __thread posix_sock *nk_release_pending[NK_RELEASE_PENDING_MAX];
static __thread int nk_release_pending_n;

/* Test-and-set spin with a yield backoff, the same shape the global
 * lock used before ticket a4a4939931. */
static void nk_spin_lock(volatile int *v)
{
	unsigned int spins = 0;

	for (;;) {
		if (!__atomic_load_n(v, __ATOMIC_RELAXED) &&
		    !__atomic_exchange_n(v, 1, __ATOMIC_ACQUIRE))
			return;
		if (++spins < 64) {
			__asm__ __volatile__("pause" ::: "memory");
		} else {
			spins = 0;
			if (uk_thread_current() != NULL &&
			    !uk_lcpu_irqs_disabled())
				uk_sched_yield();
			else
				__asm__ __volatile__("pause" ::: "memory");
		}
	}
}

/* Take one shard lock. Out-of-range shards clamp to 0: the D bridge
 * already resolves untracked descriptors to shard 0, and a routed op
 * clamps the same way in nk_shard_run(). */
static void nk_lock_shard(int shard)
{
	if (shard < 0 || shard >= NK_MAX_SHARDS)
		shard = 0;
	nk_spin_lock(&nk_locks[shard].v);
	nk_lock_held = 1;
}

/* Deliver the publishes and weak releases queued while this thread held a shim lock. */
static void nk_flush_pending_publish(void)
{
	int i;

	for (i = 0; i < nk_publish_pending_n; i++) {
		posix_sock *sock = nk_publish_pending[i].sock;
		uk_pollevent ev = nk_publish_pending[i].ev;

		nk_publish_pending[i] = (struct nk_publish_pending){ NULL, 0 };
		if (ev)
			uk_file_event_set(sock, ev);
		uk_file_release_weak(sock);
	}
	nk_publish_pending_n = 0;
	for (i = 0; i < nk_release_pending_n; i++) {
		posix_sock *sock = nk_release_pending[i];

		nk_release_pending[i] = NULL;
		if (sock)
			uk_file_release_weak(sock);
	}
	nk_release_pending_n = 0;
}

/* Transfer ownership of a weak ref to be released after dropping nk_lock. */
static inline void nk_defer_release_weak(posix_sock *sock)
{
	if (!sock)
		return;
	if (!nk_lock_held) {
		uk_file_release_weak(sock);
		return;
	}
	if (nk_release_pending_n < NK_RELEASE_PENDING_MAX) {
		nk_release_pending[nk_release_pending_n++] = sock;
	}
}

/* Drop one shard lock, then publish. Publish outside the lock: the
 * proplock wait here must never block a thread that holds a shim lock
 * [Ticket 1562c5c180]. The weak refs queued at defer time keep the
 * sockets alive. */
static void nk_unlock_shard(int shard)
{
	if (shard < 0 || shard >= NK_MAX_SHARDS)
		shard = 0;
	nk_lock_held = 0;
	__atomic_store_n(&nk_locks[shard].v, 0, __ATOMIC_RELEASE);
	nk_flush_pending_publish();
}

/* Shard-free wrappers kept for callers that carry no shard context.
 * Every entry point in this file now names the socket's shard; these
 * stay the shard-0 form of the old global ABI. */
void netkraft_posix_lock(void)
{
	nk_lock_shard(0);
}

void netkraft_posix_unlock(void)
{
	nk_unlock_shard(0);
}

/* Cold-path lock for the caller-side shim tables (SO_REUSEPORT
 * bookkeeping). It guards plain caller-side arrays only, never the D
 * core, so it stays one global word off the hot path [Ticket
 * a4a4939931]. */
static volatile int nk_meta_lock;

static void nk_meta_lock_acquire(void)
{
	nk_spin_lock(&nk_meta_lock);
}

static void nk_meta_lock_release(void)
{
	__atomic_store_n(&nk_meta_lock, 0, __ATOMIC_RELEASE);
}

/* ---- owner-handoff executor (ticket 2f7914f4ecb prototype) ----
 *
 * Each shard names one executor thread, its pump, bound with
 * netkraft_posix_pump_bind(). Calls that enter this file on another
 * thread post a request to the shard's ring and wait for completion.
 * The pump drains the ring every round with netkraft_posix_drain().
 * With an executor bound, the D core and the descriptor bridge are
 * entered by exactly one thread per shard, so that path needs no
 * lock: single-owner routing replaces the shard locks.
 *
 * Request storage lives on the caller stack and the caller blocks
 * until the result is written, so argument and result buffers need
 * no extra lifetimes.
 */
#define NK_DRAIN_BUDGET 64
#define NK_RING_CAP 64u /* power of two, far above max in-flight */
#define NK_RING_MASK (NK_RING_CAP - 1u)

typedef long (*nk_op_fn)(void *args);

struct nk_req {
	nk_op_fn fn;
	void *args;
	long result;
	int err;            /* executor errno: the op sets errno in the
	                     * executor's TLS, the caller reads its own */
	volatile int done;
};

static struct uk_thread *nk_executor[NK_MAX_SHARDS];
/* Slot-claim MPSC ring. Producers claim an index (fetch-add), then
 * fill only their own slot. Request storage is the routed caller's
 * stack frame, valid until done; the ring holds no node data and
 * never writes another thread's memory. */
static struct nk_req *volatile nk_slot[NK_MAX_SHARDS][NK_RING_CAP];
static volatile unsigned int nk_rhead[NK_MAX_SHARDS]; /* claim next */
static volatile unsigned int nk_rtail[NK_MAX_SHARDS]; /* consume next */

/* Bind the calling thread as the shard executor. Scope note, measured
 * on ticket e7c1f0fea0: this is for clients whose socket calls are
 * already netkraft-native (the integration gate). Do NOT bind a pump
 * that serves clients of the core posix layer (the samples' JVM and
 * nginx): the core posix layer binds per-file and per-thread state
 * (fdmap critical bits, wait-queue parks, errno in caller TLS) to the
 * calling thread, so its descriptor operations must run on the caller.
 * Those clients stay in the locked regime. */
int netkraft_posix_pump_bind(int shard)
{
	if (shard < 0 || shard >= NK_MAX_SHARDS)
		return -EINVAL;
	if (!uk_thread_current())
		return -ESRCH;
	/* The ring arrays are zero-initialized at load; bind runs
	 * before any routed caller exists. */
	__atomic_store_n(&nk_executor[shard], uk_thread_current(),
			 __ATOMIC_RELEASE);
	return 0;
}

/* TX batch window entries from the net-stack netdev shim (D): a
 * bracketed op stages every frame it emits and flushes the batch
 * once, at op end [Ticket 9708d7c1cd]. They are called only on the
 * paths below, inline under the shard lock, the same lock that
 * serializes every other submitter; netdev.d keeps the window depth
 * there. No-op until a sample registers its device shim. */
extern void netkraft_netdev_tx_begin(void);
extern void netkraft_netdev_tx_end(void);

static long nk_shard_run(int shard, nk_op_fn fn, void *args)
{
	struct uk_thread *exec;
	unsigned int claim;
	struct nk_req req;
	unsigned int spins = 0;

	if (shard < 0 || shard >= NK_MAX_SHARDS)
		shard = 0;
	exec = __atomic_load_n(&nk_executor[shard], __ATOMIC_ACQUIRE);
	if (!exec) {
		/* No executor wired for this shard: today's regime,
		 * serialized by that shard's lock. */
		long rc;

		nk_lock_shard(shard);
		netkraft_netdev_tx_begin();
		rc = fn(args);
		netkraft_netdev_tx_end();
		nk_unlock_shard(shard);
		return rc;
	}
	if (exec == uk_thread_current())
		return fn(args);
	req.fn = fn;
	req.args = args;
	req.result = 0;
	req.err = 0;
	req.done = 0;
	unsigned int claim_spins = 0;
	for (;;) {
		unsigned int head = __atomic_load_n(&nk_rhead[shard],
		                                    __ATOMIC_RELAXED);
		unsigned int tail = __atomic_load_n(&nk_rtail[shard],
		                                    __ATOMIC_ACQUIRE);
		if ((unsigned int)(head - tail) < NK_RING_CAP) {
			if (__atomic_compare_exchange_n(&nk_rhead[shard],
			                                &head, head + 1u,
			                                1, __ATOMIC_ACQ_REL,
			                                __ATOMIC_RELAXED)) {
				claim = head;
				break;
			}
			continue;
		}
		if (++claim_spins < 64) {
			__asm__ __volatile__("pause" ::: "memory");
		} else {
			claim_spins = 0;
			if (uk_thread_current() != NULL &&
			    !uk_lcpu_irqs_disabled())
				uk_sched_yield();
			else
				__asm__ __volatile__("pause" ::: "memory");
		}
	}
	__atomic_store_n(&nk_slot[shard][claim & NK_RING_MASK], &req,
	                 __ATOMIC_RELEASE);
	while (!__atomic_load_n(&req.done, __ATOMIC_ACQUIRE)) {
		if (++spins < 64) {
			__asm__ __volatile__("pause" ::: "memory");
		} else {
			spins = 0;
			if (uk_thread_current() != NULL &&
			    !uk_lcpu_irqs_disabled())
				uk_sched_yield();
			else
				__asm__ __volatile__("pause" ::: "memory");
		}
	}
	errno = req.err; /* the op ran on the executor: carry its
	                  * errno back [Ticket e7c1f0fea0] */
	return req.result;
}

/* Per-descriptor non-blocking flag, maintained by the ABI entry
 * points. The core posix layer wait-loops a blocking-mode fd by
 * calling the driver op under the file lock and parking this
 * thread; that wait must stay on the caller side, so I/O ops on a
 * blocking fd run inline under the global lock. A non-blocking fd
 * op always completes at once, so it can run on the shard
 * executor. Out-of-range descriptors default to blocking, the
 * safe side. [Ticket e7c1f0fea0] */
#define NK_FD_MAX 16384
#define NK_FL_NB 1u
static volatile unsigned int nk_fdfl[NK_FD_MAX];

static void nk_set_nonblock(int fd, int on)
{
	if (fd >= 0 && fd < NK_FD_MAX)
		__atomic_store_n(&nk_fdfl[fd], on ? NK_FL_NB : 0u,
		                 __ATOMIC_RELAXED);
}

static int nk_blocking(int fd)
{
	return fd < 0 || fd >= NK_FD_MAX ||
	       (__atomic_load_n(&nk_fdfl[fd], __ATOMIC_RELAXED) & NK_FL_NB) == 0;
}

/* Run a socket I/O op. Non-blocking descriptors route to the
 * shard executor. Blocking-mode descriptors run inline under the
 * global lock: the caller may wait on the core readiness path
 * across calls, and only the caller thread may park. */
static long nk_shard_run_io(int shard, int fd, nk_op_fn fn, void *args)
{
	if (!nk_blocking(fd))
		return nk_shard_run(shard, fn, args);
	nk_lock_shard(shard);
	netkraft_netdev_tx_begin();
	long res = fn(args);
	netkraft_netdev_tx_end();
	nk_unlock_shard(shard);
	return res;
}

int netkraft_posix_drain(int shard)
{
	struct nk_req *r;
	unsigned int tail;
	int n = 0;

	if (shard < 0 || shard >= NK_MAX_SHARDS)
		return 0;
	tail = nk_rtail[shard]; /* the executor is the only consumer */
	while (n < NK_DRAIN_BUDGET) {
		int saved_err;

		r = __atomic_load_n(&nk_slot[shard][tail & NK_RING_MASK],
		                    __ATOMIC_ACQUIRE);
		if (!r)
			break; /* next claim not published yet, or empty */
		__atomic_store_n(&nk_slot[shard][tail & NK_RING_MASK], NULL,
		                 __ATOMIC_RELEASE);
		tail++;
		__atomic_store_n(&nk_rtail[shard], tail, __ATOMIC_RELEASE);
		nk_lock_shard(shard);
		r->result = r->fn(r->args);
		saved_err = errno;
		nk_unlock_shard(shard);
		/* The op set errno in this thread's TLS: hand it to the
		 * caller, whose wrapper reads its own TLS. */
		r->err = saved_err;
		__atomic_store_n(&r->done, 1, __ATOMIC_RELEASE);
		n++;
	}
	return n;
}

/* D readiness entry points from the epoll/poll/fcntl bridge. */
extern int uk_posix_fcntl_setfl(int fd, int flags);
extern short uk_posix_poll_one(int fd);
extern unsigned int uk_posix_epoll_events(int fd);

/* F_SETFL, as passed by fcntl(2): 4 on Linux and Unikraft libc.
 * fcntl.h defines it; the fallback only covers a header-less libc. */
#ifndef F_SETFL
#define F_SETFL 4
#endif

/* musl sys/socket.h defines it; the fallback matches the Linux
 * x86-64 ABI, like the F_SETFL fallback above. */
#ifndef SOCK_NONBLOCK
#define SOCK_NONBLOCK 0x800
#endif

/* Pack the descriptor number, AF_INET6 flag, and datagram flag into one
 * non-NULL pointer. The caller has already checked fd >= 0. */
static void *nk_driver_data_ex(int fd, int type, int is_v6)
{
	uintptr_t v = ((uintptr_t) (fd + 1) << 2);

	if ((type & ~SOCK_FLAGS) == SOCK_DGRAM)
		v |= 1;
	if (is_v6)
		v |= 2;
	return (void *) v;
}

/* Decode the driver data back to the netkraft descriptor number. */
static int nk_fd(posix_sock *sock)
{
	return (int) ((uintptr_t) posix_sock_get_data(sock) >> 2) - 1;
}

/* Nonzero when the socket was created as SOCK_DGRAM. */
static int nk_dgram(posix_sock *sock)
{
	return ((uintptr_t) posix_sock_get_data(sock) & 1) != 0;
}

/* Nonzero when the socket was created as AF_INET6. */
static int nk_is_v6(posix_sock *sock)
{
	return ((uintptr_t) posix_sock_get_data(sock) & 2) != 0;
}



/* poll(2) bits as the D readiness bridge reports them. See POLL_IN,
 * POLL_OUT, POLL_ERR and POLL_HUP in src/netkraft/posix/epoll.d. */
#define NK_POLL_IN  0x0001
#define NK_POLL_OUT 0x0004
#define NK_POLL_ERR 0x0008
#define NK_POLL_HUP 0x0010

/* ukfile poll event groups. uk_file_event_set takes these, not the
 * poll(2) bits. The D wake path uses the same values as WAKE_POLLIN,
 * WAKE_POLLOUT, WAKE_POLLERR and WAKE_POLLHUP in
 * src/netkraft/posix/shard.d. */
#define NK_EV_POLLIN  0x141
#define NK_EV_POLLOUT 0x304
#define NK_EV_POLLERR 0x008
#define NK_EV_POLLHUP 0x010

/* Maps the poll(2) level of one descriptor to ukfile event bits. */
static uk_pollevent nk_level_events(short level)
{
	uk_pollevent ev = 0;

	if (level & NK_POLL_IN)
		ev |= NK_EV_POLLIN;
	if (level & NK_POLL_OUT)
		ev |= NK_EV_POLLOUT;
	if (level & NK_POLL_ERR)
		ev |= NK_EV_POLLERR;
	if (level & NK_POLL_HUP)
		ev |= NK_EV_POLLHUP;
	return ev;
}

/* Track the posix_sock* inside the D descriptor slot under nk_lock.
 * Takes a weak reference on the uk_file so the descriptor memory stays
 * valid until nk_close detaches and drops it outside nk_lock.
 * Returns initial readiness bits to publish AFTER releasing nk_lock. */
static uk_pollevent nk_track_locked(posix_sock *sock)
{
	int fd = nk_fd(sock);
	void *old;

	if (fd < 0)
		return 0;
	old = netkraft_posix_get_sock_handle(fd);
	if (old == sock)
		return 0;
	uk_file_acquire_weak(sock);
	netkraft_posix_set_sock_handle(fd, (void *) sock);
	if (old) {
		nk_defer_release_weak((posix_sock *) old);
		return 0;
	}
	return nk_level_events(uk_posix_poll_one(fd));
}

/* Publish per the lock-order rule above: direct when the caller holds no
 * nk_lock (routed executor, or the caller-side wake path that already
 * dropped nk_lock), deferred to the pending ring when it does. The queued
 * weak ref pins the socket until the unlock publishes it. [Ticket
 * 1562c5c180] */
static inline void nk_publish_unlocked(posix_sock *sock, uk_pollevent ev)
{
	int i;

	if (!ev)
		return;
	if (!nk_lock_held) {
		uk_file_event_set(sock, ev);
		return;
	}
	for (i = 0; i < nk_publish_pending_n; i++) {
		if (nk_publish_pending[i].sock == sock) {
			nk_publish_pending[i].ev |= ev;
			return;
		}
	}
	uk_file_acquire_weak(sock);
	if (nk_publish_pending_n < NK_PUBLISH_PENDING_MAX) {
		nk_publish_pending[nk_publish_pending_n].sock = sock;
		nk_publish_pending[nk_publish_pending_n].ev = ev;
		nk_publish_pending_n++;
		return;
	}
	/* Never call uk_file_event_set while holding nk_locks[shard]:
	 * that violates proplock -> nk_locks[shard] lock order. */
	uk_file_release_weak(sock);
}

/* Acquires a weak reference on the tracked posix_sock under nk_lock.
 * Using weak refs keeps struct socket_alloc live across wake_commit
 * without touching uk_file_release() (avoids uk/file.h:443 finalize bug). */
void *netkraft_posix_wake_acquire(int fd)
{
	posix_sock *f;

	if (fd < 0)
		return NULL;
	f = (posix_sock *) netkraft_posix_get_sock_handle(fd);
	if (!f)
		return NULL;
	uk_file_acquire_weak(f);
	return (void *) f;
}

/* Publishes readiness changes and drops the weak reference outside nk_lock. */
void netkraft_posix_wake_commit(void *handle, int evset, int evclr)
{
	posix_sock *f = (posix_sock *) handle;

	if (!f)
		return;
	if (evclr)
		uk_file_event_clear(f, (uk_pollevent) evclr);
	if (evset)
		uk_file_event_set(f, (uk_pollevent) evset);
	uk_file_release_weak(f);
}

void netkraft_posix_wake_shard(int shard_id, int fd, int evset, int evclr)
{
	posix_sock *f = NULL;
	int routed;

	if (shard_id < 0 || fd < 0)
		return;
	/* With an executor bound, wakes run on that executor while it
	 * drains or ingests, so the bridge needs no lock there. */
	routed = shard_id < NK_MAX_SHARDS &&
		 __atomic_load_n(&nk_executor[shard_id], __ATOMIC_ACQUIRE) != NULL;
	if (!routed)
		nk_lock_shard(shard_id);
	if (netkraft_posix_fd_shard(fd) == shard_id) {
		posix_sock *cand = (posix_sock *) netkraft_posix_get_sock_handle_on_shard(shard_id, fd);
		if (cand) {
			uk_file_acquire_weak(cand);
			f = cand;
		}
	}
	if (!routed)
		nk_unlock_shard(shard_id);
	if (f)
		netkraft_posix_wake_commit((void *) f, evset, evclr);
}

void netkraft_posix_wake(int fd, int evset, int evclr)
{
	posix_sock *f;
	int shard = netkraft_posix_fd_shard(fd);
	int routed;

	/* Same rule as wake_shard: the executor thread needs no lock. */
	routed = shard >= 0 && shard < NK_MAX_SHARDS &&
		 __atomic_load_n(&nk_executor[shard], __ATOMIC_ACQUIRE) != NULL;
	if (!routed)
		nk_lock_shard(shard);
	f = (posix_sock *) netkraft_posix_wake_acquire(fd);
	if (!routed)
		nk_unlock_shard(shard);
	if (f)
		netkraft_posix_wake_commit((void *) f, evset, evclr);
}

/* ---- caller-inline poll hook [Ticket aee47b1377] ----
 *
 * A pinned event-loop thread can drain its own shard from epoll_wait
 * instead of ping-ponging with a pump thread through yields and
 * sleeps. The shim exposes two pieces.
 * netkraft_posix_set_poll_hook registers a shard's drain round, one
 * per pinned core, set once at bring-up.
 * netkraft_posix_epoll_inline_poll is the strong definition of the
 * symbol that the upstream posix-poll epoll calls weakly on the wait
 * path when a round finds no ready events [Ticket 83a062dd409f].
 *
 * The hook runs on the caller thread and outside every core
 * proplock: epoll calls it before parking, never from the driver poll
 * hook, so it cannot reopen the 1562c5c180 lock order. The round it
 * runs is the same D pump round a pump thread runs today, so the
 * single-owner rule carries over: a shard with a bound pump executor
 * never drains inline, and one inline drain runs per shard at a
 * time. Routing follows the caller thread: a bound thread drains its
 * shard, an unbound caller drains shard 0, the same default the D
 * bridge uses for untracked descriptors, so a single-pinned-core
 * guest needs no binding calls. */
typedef void (*nk_poll_hook_fn)(int shard, void *ctx);

static nk_poll_hook_fn nk_poll_hook[NK_MAX_SHARDS];
static void *nk_poll_hook_ctx[NK_MAX_SHARDS];
static volatile int nk_draining[NK_MAX_SHARDS];
static __thread int nk_inline_draining;
static volatile int nk_inline_poll_seen;

/* Report whether the Unikraft core called the inline epoll hook. */
int netkraft_posix_inline_poll_seen(void)
{
	return __atomic_load_n(&nk_inline_poll_seen, __ATOMIC_ACQUIRE);
}

/* Register the inline drain round for a shard, or clear it with fn
 * NULL. Call at bring-up, before any wait. */
int netkraft_posix_set_poll_hook(int shard, nk_poll_hook_fn fn, void *ctx)
{
	if (shard < 0 || shard >= NK_MAX_SHARDS)
		return -EINVAL;
	__atomic_store_n(&nk_poll_hook_ctx[shard], ctx, __ATOMIC_RELAXED);
	__atomic_store_n(&nk_poll_hook[shard], fn, __ATOMIC_RELEASE);
	return 0;
}

/* The epoll wait-path entry. Cheap when unregistered: one TLS read
 * and one load, so guests that never register pay nothing beyond the
 * weak call site in epoll. */
void netkraft_posix_epoll_inline_poll(void)
{
	nk_poll_hook_fn hook;
	int shard;

	if (__builtin_expect(!nk_inline_poll_seen, 0))
		__atomic_store_n(&nk_inline_poll_seen, 1, __ATOMIC_RELEASE);
	if (nk_inline_draining)
		return; /* nested epoll_wait: the outer drain owns this thread */
	shard = netkraft_posix_thread_shard();
	if (shard < 0)
		shard = 0; /* unbound caller: the bridge default */
	if (shard >= NK_MAX_SHARDS)
		return;
	if (__atomic_load_n(&nk_executor[shard], __ATOMIC_ACQUIRE) != NULL)
		return; /* the pump executor owns this shard's core entry */
	hook = __atomic_load_n(&nk_poll_hook[shard], __ATOMIC_ACQUIRE);
	if (!hook)
		return;
	if (__atomic_exchange_n(&nk_draining[shard], 1, __ATOMIC_ACQUIRE))
		return; /* another drain is in flight on this shard */
	nk_inline_draining = 1;
	hook(shard, __atomic_load_n(&nk_poll_hook_ctx[shard],
	                            __ATOMIC_ACQUIRE));
	nk_inline_draining = 0;
	__atomic_store_n(&nk_draining[shard], 0, __ATOMIC_RELEASE);
}

static int nk_ipv4(const struct sockaddr *addr, socklen_t len,
                   unsigned char *ip, int *port)
{
	struct sockaddr_in sin;

	if (!addr)
		return -EINVAL;
	if (len >= sizeof(struct sockaddr_in6) && addr->sa_family == AF_INET6) {
		struct sockaddr_in6 sin6;
		const unsigned char *b;
		int all_zero = 1;
		int i;

		memcpy(&sin6, addr, sizeof(sin6));
		b = sin6.sin6_addr.s6_addr;
		for (i = 0; i < 16; i++)
			if (b[i] != 0)
				all_zero = 0;
		if (all_zero) {
			/* Dual-stack wildcard :: maps to 0.0.0.0 bind. */
			memset(ip, 0, 4);
			*port = nk_ntohs(sin6.sin6_port);
			return 0;
		}
		/* IPv4-mapped ::ffff:a.b.c.d (RFC 4291). */
		for (i = 0; i < 10; i++)
			if (b[i] != 0)
				return -EAFNOSUPPORT;
		if (b[10] != 0xFF || b[11] != 0xFF)
			return -EAFNOSUPPORT;
		memcpy(ip, b + 12, 4);
		*port = nk_ntohs(sin6.sin6_port);
		return 0;
	}
	/* Check the length before reading any field. A short len can
	 * point at fewer bytes than sa_family occupies, so reading the
	 * family first reads past the caller's buffer. */
	if (len < sizeof(sin))
		return -EINVAL;
	if (addr->sa_family != AF_INET)
		return -EAFNOSUPPORT;
	memcpy(&sin, addr, sizeof(sin));
	memcpy(ip, &sin.sin_addr.s_addr, 4);
	*port = nk_ntohs(sin.sin_port);
	return 0;
}

static void nk_fill(struct sockaddr *addr, socklen_t *len,
                    const unsigned char *ip, int port)
{
	struct sockaddr_in sin;

	if (!addr || !len)
		return;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = nk_htons((uint16_t) port);
	memcpy(&sin.sin_addr.s_addr, ip, 4);
	if (*len < sizeof(sin))
		memcpy(addr, &sin, *len);
	else
		memcpy(addr, &sin, sizeof(sin));
	*len = sizeof(sin);
}

static void nk_fill6(struct sockaddr *addr, socklen_t *len,
                     const unsigned char *ip6, int port)
{
	struct sockaddr_in6 sin6;

	if (!addr || !len)
		return;
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_family = AF_INET6;
	sin6.sin6_port = nk_htons((uint16_t) port);
	memcpy(sin6.sin6_addr.s6_addr, ip6, 16);
	if (*len < sizeof(sin6))
		memcpy(addr, &sin6, *len);
	else
		memcpy(addr, &sin6, sizeof(sin6));
	*len = sizeof(sin6);
}

/* Shard of a tracked socket; untracked sockets live on shard 0. */
static int nk_shard(posix_sock *sock)
{
	int fd = nk_fd(sock);

	return fd < 0 ? 0 : netkraft_posix_fd_shard(fd);
}

/* Track + core op + publish as one unit that may run on either the
 * caller (executor) or the executor thread (routed). Each op_args
 * struct lives on the routed caller's stack for the whole wait. */
struct nk_track_args {
	posix_sock *sock;
};

/* Track now, publish after: readiness is sampled before the core op
 * and delivered when the op completes. Safe to repeat. */
static void nk_touch(posix_sock *sock)
{
	nk_publish_unlocked(sock, nk_track_locked(sock));
}

static long op_track_publish(void *p)
{
	struct nk_track_args *a = p;

	nk_touch(a->sock);
	return 0;
}

struct nk_create_args {
	int type;
	int is_v6;
	int shard; /* caller-bound shard, -1 = unbound */
	int fd;
};

/* The executor runs this for its shard. A caller-bound create names
 * the shard explicitly: the executor's own thread binding is not the
 * caller's, so resolving through the caller rule here would pick the
 * wrong shard. An unbound create keeps the D-side fallback: the sole
 * active shard, else -EINVAL. [Ticket 493b573ae0] */
static long op_create(void *p)
{
	struct nk_create_args *a = p;

	if (a->shard >= 0) {
		a->fd = a->is_v6
			? netkraft_posix_create6_on_shard(a->shard, a->type)
			: netkraft_posix_create_on_shard(a->shard, a->type);
		/* The request named its shard: the returned descriptor
		 * must resolve to that shard's range. A miss is a
		 * routing defect, not a guest error. [Ticket
		 * 493b573ae0] */
		if (a->fd >= 0 && netkraft_posix_fd_shard(a->fd) != a->shard) {
			netkraft_posix_close(a->fd);
			a->fd = -EINVAL;
		}
	} else {
		a->fd = a->is_v6
			? netkraft_posix_create6(a->type)
			: netkraft_posix_create(a->type);
	}
	return 0;
}

static void *nk_create(struct posix_socket_driver *d __unused, int family,
                       int type, int protocol __unused)
{
	struct nk_create_args a;
	int shard;

	if (family != AF_INET && family != AF_INET6)
		return ERR2PTR(-EAFNOSUPPORT);
	a.type = type;
	a.is_v6 = (family == AF_INET6);
	a.fd = -EINVAL;
	/* Read the caller thread's D-side binding here, before the
	 * request can move to another thread. A bound caller routes to
	 * its shard's pump and names the shard for the create, so each
	 * shard's pump serves its own create traffic. An unbound caller
	 * gets an auto-assignment shard, picked here on the caller
	 * thread: only the chosen shard's executor may touch that
	 * shard's table. [Ticket 493b573ae0, b121c32b13] */
	shard = netkraft_posix_thread_shard();
	if (shard < 0)
		shard = netkraft_posix_autobind_shard();
	a.shard = shard;
	nk_shard_run(shard < 0 ? 0 : shard, op_create, &a);
	if (a.fd < 0)
		return ERR2PTR(a.fd);
	nk_set_nonblock(a.fd, (type & SOCK_NONBLOCK) != 0);
	return nk_driver_data_ex(a.fd, type, a.is_v6);
}

struct nk_bind_args {
	posix_sock *sock;
	unsigned char ip[4];
	unsigned char ip6[16];
	int is_v6;
	int port;
};

static long op_bind(void *p)
{
	struct nk_bind_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	long rc = a->is_v6
		? netkraft_posix_bind6(nk_fd(a->sock), a->ip6, a->port)
		: netkraft_posix_bind(nk_fd(a->sock), a->ip, a->port);

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

static int nk_bind(posix_sock *sock, const struct sockaddr *addr,
                   socklen_t len)
{
	struct nk_bind_args a;
	int rc;

	a.sock = sock;
	a.is_v6 = 0;
	if (addr && len >= sizeof(struct sockaddr_in6) &&
	    addr->sa_family == AF_INET6) {
		struct sockaddr_in6 sin6;

		memcpy(&sin6, addr, sizeof(sin6));
		memcpy(a.ip6, sin6.sin6_addr.s6_addr, 16);
		a.port = nk_ntohs(sin6.sin6_port);
		a.is_v6 = 1;
	} else {
		rc = nk_ipv4(addr, len, a.ip, &a.port);
		if (rc)
			return rc;
	}
	rc = (int) nk_shard_run(nk_shard(sock), op_bind, &a);
	if (rc == 0) { /* record the port for a reuse listener */
		nk_meta_lock_acquire();
		{
			struct nk_reuse_entry *e = nk_reuse_find(nk_fd(sock));

			if (e)
				e->port = a.port;
		}
		nk_meta_lock_release();
	}
	return rc;
}

struct nk_listen_args {
	posix_sock *sock;
	int backlog;
};

static long op_listen(void *p)
{
	struct nk_listen_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	long rc = netkraft_posix_listen(nk_fd(a->sock), a->backlog);

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

static int nk_listen(posix_sock *sock, int backlog)
{
	struct nk_listen_args a = { sock, backlog };
	int rc = (int) nk_shard_run(nk_shard(sock), op_listen, &a);

	if (rc == 0) { /* mark the reuse-group member active */
		nk_meta_lock_acquire();
		{
			struct nk_reuse_entry *e = nk_reuse_find(nk_fd(sock));

			if (e)
				e->listening = 1;
		}
		nk_meta_lock_release();
	}
	return rc;
}

struct nk_accept_args {
	posix_sock *sock;
	unsigned char ip[4];
	unsigned char ip6[16];
	int is_v6;
	int port;
	int child;
};

static long op_accept(void *p)
{
	struct nk_accept_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);

	a->port = 0;
	memset(a->ip, 0, sizeof(a->ip));
	memset(a->ip6, 0, sizeof(a->ip6));
	if (a->is_v6)
		a->child = netkraft_posix_accept6(nk_fd(a->sock), a->ip6, &a->port);
	else
		a->child = netkraft_posix_accept(nk_fd(a->sock), a->ip, &a->port);
	nk_publish_unlocked(a->sock, ev);
	return 0;
}

static void *nk_accept4(posix_sock *sock, struct sockaddr *restrict addr,
                        socklen_t *restrict addr_len, int flags)
{
	struct nk_accept_args a;
	int is_dgram = nk_dgram(sock);
	int is_v6 = nk_is_v6(sock);

	a.sock = sock;
	a.is_v6 = is_v6;
	nk_shard_run_io(nk_shard(sock), nk_fd(sock), op_accept, &a);
	if (a.child < 0)
		return ERR2PTR(a.child);
	nk_set_nonblock(a.child, !nk_blocking(nk_fd(sock)) ||
	                          (flags & SOCK_NONBLOCK) != 0);
	if (is_v6)
		nk_fill6(addr, addr_len, a.ip6, a.port);
	else
		nk_fill(addr, addr_len, a.ip, a.port);
	return nk_driver_data_ex(a.child, is_dgram ? SOCK_DGRAM : SOCK_STREAM, is_v6);
}

struct nk_connect_args {
	posix_sock *sock;
	unsigned char ip[4];
	int port;
};

static long op_connect(void *p)
{
	struct nk_connect_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	long rc = netkraft_posix_connect(nk_fd(a->sock), a->ip, a->port);

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

static int nk_connect(posix_sock *sock, const struct sockaddr *addr,
                      socklen_t len)
{
	struct nk_connect_args a;
	int rc;

	a.sock = sock;
	rc = nk_ipv4(addr, len, a.ip, &a.port);
	if (rc)
		return rc;
	return (int) nk_shard_run_io(nk_shard(sock), nk_fd(sock), op_connect, &a);
}

static ssize_t nk_sendto_locked(posix_sock *sock, const void *buf, size_t len,
                                int flags __unused, const struct sockaddr *addr,
                                socklen_t addrlen)
{
	unsigned char ip[4] = { 0, 0, 0, 0 };
	int port = 0;

	if (nk_is_v6(sock) && nk_dgram(sock) && addr &&
	    addrlen >= sizeof(struct sockaddr_in6) &&
	    addr->sa_family == AF_INET6) {
		struct sockaddr_in6 sin6;

		memcpy(&sin6, addr, sizeof(sin6));
		return netkraft_posix_sendto6(nk_fd(sock),
		                              sin6.sin6_addr.s6_addr,
		                              nk_ntohs(sin6.sin6_port),
		                              buf, len);
	}
	if (addr) {
		int rc = nk_ipv4(addr, addrlen, ip, &port);

		if (rc)
			return rc;
	}
	return netkraft_posix_sendto(nk_fd(sock), ip, port, buf, len);
}

struct nk_sendto_args {
	posix_sock *sock;
	const void *buf;
	size_t len;
	int flags;
	const struct sockaddr *addr;
	socklen_t addrlen;
};

static long op_sendto(void *p)
{
	struct nk_sendto_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	long rc = nk_sendto_locked(a->sock, a->buf, a->len, a->flags,
	                           a->addr, a->addrlen);

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

static ssize_t nk_sendto(posix_sock *sock, const void *buf, size_t len,
                         int flags, const struct sockaddr *addr,
                         socklen_t addrlen)
{
	struct nk_sendto_args a = { sock, buf, len, flags, addr, addrlen };

	return (ssize_t) nk_shard_run_io(nk_shard(sock), nk_fd(sock), op_sendto, &a);
}

static ssize_t nk_recvfrom_locked(posix_sock *sock, void *restrict buf,
                                  size_t len, int flags __unused,
                                  struct sockaddr *restrict from,
                                  socklen_t *restrict fromlen)
{
	if (nk_is_v6(sock) && nk_dgram(sock)) {
		unsigned char ip6[16];
		int port = 0;
		long n;

		memset(ip6, 0, sizeof(ip6));
		n = netkraft_posix_recvfrom6(nk_fd(sock), buf, len, ip6, &port);
		if (n >= 0)
			nk_fill6(from, fromlen, ip6, port);
		return n;
	}
	unsigned char ip[4] = { 0, 0, 0, 0 };
	int port = 0;
	long n = netkraft_posix_recvfrom(nk_fd(sock), buf, len, ip, &port);

	if (n >= 0)
		nk_fill(from, fromlen, ip, port);
	return n;
}

struct nk_recvfrom_args {
	posix_sock *sock;
	void *buf;
	size_t len;
	struct sockaddr *from;
	socklen_t *fromlen;
};

static long op_recvfrom(void *p)
{
	struct nk_recvfrom_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	long rc = nk_recvfrom_locked(a->sock, a->buf, a->len, 0, a->from,
	                             a->fromlen);

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

static ssize_t nk_recvfrom(posix_sock *sock, void *restrict buf, size_t len,
                           int flags, struct sockaddr *restrict from,
                           socklen_t *restrict fromlen)
{
	struct nk_recvfrom_args a = { sock, buf, len, from, fromlen };

	(void) flags; /* nk_recvfrom_locked ignores flags, as before */
	return (ssize_t) nk_shard_run_io(nk_shard(sock), nk_fd(sock), op_recvfrom, &a);
}

#define NK_IOV_GATHER 1
#define NK_IOV_SPLIT  0

static int nk_iov_plan(const struct iovec *iov, size_t iovcnt, int dgram)
{
	size_t need = 0;
	size_t i;

	if (!iov)
		return -EINVAL;
	for (i = 0; i < iovcnt; i++) {
		if (!iov[i].iov_base && iov[i].iov_len) {
			if (dgram)
				return -EFAULT;
			return NK_IOV_SPLIT;
		}
		if (iov[i].iov_len > NK_UDP_MAX_DATAGRAM - need) {
			if (dgram)
				return -EMSGSIZE;
			return NK_IOV_SPLIT;
		}
		need += iov[i].iov_len;
	}
	return NK_IOV_GATHER;
}

static ssize_t nk_send_iov_locked(posix_sock *sock, const struct iovec *iov,
                                  size_t iovcnt, int flags,
                                  const struct sockaddr *name, socklen_t namelen)
{
	unsigned char stage[NK_UDP_MAX_DATAGRAM];
	size_t off = 0;
	size_t i;
	ssize_t total = 0;
	int plan;

	if (iovcnt == 0)
		return 0;
	plan = nk_iov_plan(iov, iovcnt, nk_dgram(sock));
	if (plan < 0)
		return plan;
	if (plan == NK_IOV_GATHER) {
		/* One segment already matches the sink's shape: pass
		 * the caller buffer straight through. Copying it into
		 * stage[] first cost a full payload copy on the hottest
		 * write path (write(2), single-iov sendmsg) for no
		 * gathering benefit. [Ticket a4a4939931] */
		if (iovcnt == 1)
			return nk_sendto_locked(sock, iov[0].iov_base,
			                        iov[0].iov_len, flags, name,
			                        namelen);
		for (i = 0; i < iovcnt; i++) {
			if (iov[i].iov_len) {
				memcpy(stage + off, iov[i].iov_base, iov[i].iov_len);
				off += iov[i].iov_len;
			}
		}
		return nk_sendto_locked(sock, stage, off, flags, name, namelen);
	}
	for (i = 0; i < iovcnt; i++) {
		if (iov[i].iov_len == 0)
			continue;
		ssize_t n = nk_sendto_locked(sock, iov[i].iov_base, iov[i].iov_len,
		                             flags, name, namelen);

		if (n < 0)
			return total ? total : n;
		total += n;
		if ((size_t) n < iov[i].iov_len)
			break;
	}
	return total;
}

struct nk_sendmsg_args {
	posix_sock *sock;
	const struct iovec *iov;
	int iovcnt; /* guest msg_iovlen, still signed; op_sendmsg checks it */
	int flags;
	const struct sockaddr *name;
	socklen_t namelen;
};

static long op_sendmsg(void *p)
{
	struct nk_sendmsg_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	size_t iovcnt;
	long rc;

	/* The guest libc (unikraft nolibc, musl shape) types msg_iovlen
	 * as int. The count crosses to this thread signed on purpose.
	 * Check it once here, before a cast can turn a negative count
	 * into a huge bound that walks the loops in nk_send_iov_locked
	 * past iov[]. [Ticket 869d739a0b]
	 */
	if (a->iovcnt < 0) {
		nk_publish_unlocked(a->sock, ev);
		return -EINVAL;
	}
	iovcnt = (size_t) a->iovcnt;
	rc = nk_send_iov_locked(a->sock, a->iov, iovcnt, a->flags, a->name,
	                        a->namelen);

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

static ssize_t nk_sendmsg(posix_sock *sock, const struct msghdr *msg,
                          int flags)
{
	struct nk_sendmsg_args a;

	if (!msg)
		return -EFAULT;
	if (msg->msg_iovlen == 0)
		return 0;
	if (!msg->msg_iov)
		return -EFAULT;
	a.sock = sock;
	a.iov = msg->msg_iov;
	a.iovcnt = msg->msg_iovlen;
	a.flags = flags;
	a.name = msg->msg_name;
	a.namelen = msg->msg_namelen;
	return (ssize_t) nk_shard_run_io(nk_shard(sock), nk_fd(sock), op_sendmsg, &a);
}

struct nk_recvmsg_args {
	posix_sock *sock;
	struct msghdr *msg;
	int flags;
};

static long op_recvmsg(void *p)
{
	struct nk_recvmsg_args *a = p;
	struct msghdr *msg = a->msg;
	const struct iovec *iov = msg->msg_iov;
	ssize_t total = 0;
	uk_pollevent ev = nk_track_locked(a->sock);
	size_t iovcnt;
	size_t i;

	/* The guest libc (unikraft nolibc, musl shape) types msg_iovlen as
	 * int, while the loop index is size_t. Check the signed bound once
	 * and cache it as size_t. Every loop below then compares size_t
	 * with size_t, so a clean -Wall -Wextra build of this shim is
	 * silent, and a negative count cannot reach a loop as a huge bound
	 * that walks past iov[]. [Ticket ab75bd609b]
	 */
	if (msg->msg_iovlen < 0) {
		nk_publish_unlocked(a->sock, ev);
		return -EINVAL;
	}
	iovcnt = (size_t) msg->msg_iovlen;

	if (nk_dgram(a->sock)) {
		if (iovcnt == 1) {
			if (!iov[0].iov_base && iov[0].iov_len > 0) {
				nk_publish_unlocked(a->sock, ev);
				return -EFAULT;
			}
			total = nk_recvfrom_locked(a->sock, iov[0].iov_base,
			                           iov[0].iov_len, a->flags,
			                           msg->msg_name,
			                           &msg->msg_namelen);
		} else {
			unsigned char stage[NK_UDP_MAX_DATAGRAM];
			ssize_t n;
			size_t off = 0;

			for (i = 0; i < iovcnt; i++) {
				if (!iov[i].iov_base && iov[i].iov_len > 0) {
					nk_publish_unlocked(a->sock, ev);
					return -EFAULT;
				}
			}
			n = nk_recvfrom_locked(a->sock, stage, sizeof(stage),
			                       a->flags, msg->msg_name,
			                       &msg->msg_namelen);
			if (n < 0) {
				total = n;
			} else {
				size_t rem = (size_t) n;

				for (i = 0; i < iovcnt && rem > 0; i++) {
					size_t take = rem < iov[i].iov_len
					              ? rem : iov[i].iov_len;
					if (take > 0) {
						memcpy(iov[i].iov_base,
						       stage + off, take);
						off += take;
						rem -= take;
					}
				}
				total = (ssize_t) off;
			}
		}
		nk_publish_unlocked(a->sock, ev);
		return total;
	}

	for (i = 0; i < iovcnt; i++) {
		ssize_t n = nk_recvfrom_locked(a->sock, iov[i].iov_base,
		                               iov[i].iov_len, a->flags,
		                               i == 0 ? msg->msg_name : NULL,
		                               i == 0 ? &msg->msg_namelen : NULL);

		if (n < 0) {
			if (!total)
				total = n;
			break;
		}
		total += n;
		if ((size_t) n < iov[i].iov_len)
			break;
	}
	nk_publish_unlocked(a->sock, ev);
	return total;
}

static ssize_t nk_recvmsg(posix_sock *sock, struct msghdr *msg, int flags)
{
	struct nk_recvmsg_args a = { sock, msg, flags };

	if (!msg)
		return -EFAULT;
	if (msg->msg_iovlen == 0)
		return 0;
	if (!msg->msg_iov)
		return -EFAULT;
	return (ssize_t) nk_shard_run_io(nk_shard(sock), nk_fd(sock), op_recvmsg, &a);
}

struct nk_write_args {
	posix_sock *sock;
	const struct iovec *iov;
	size_t iovcnt;
};

static long op_write(void *p)
{
	struct nk_write_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	long rc = nk_send_iov_locked(a->sock, a->iov, a->iovcnt, 0, NULL, 0);

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

static ssize_t nk_write(posix_sock *sock, const struct iovec *iov,
                        size_t iovcnt)
{
	struct nk_write_args a = { sock, iov, iovcnt };

	return (ssize_t) nk_shard_run_io(nk_shard(sock), nk_fd(sock), op_write, &a);
}

struct nk_read_args {
	posix_sock *sock;
	const struct iovec *iov;
	size_t iovcnt;
};

static long op_read(void *p)
{
	struct nk_read_args *a = p;
	ssize_t total = 0;
	uk_pollevent ev = nk_track_locked(a->sock);
	size_t i;

	for (i = 0; i < a->iovcnt; i++) {
		ssize_t n = netkraft_posix_recvfrom(nk_fd(a->sock),
		                                   a->iov[i].iov_base,
		                                   a->iov[i].iov_len,
		                                   NULL, NULL);

		if (n < 0) {
			if (!total)
				total = n;
			break;
		}
		total += n;
		if ((size_t) n < a->iov[i].iov_len)
			break;
	}
	nk_publish_unlocked(a->sock, ev);
	return total;
}

static ssize_t nk_read(posix_sock *sock, const struct iovec *iov,
                       size_t iovcnt)
{
	struct nk_read_args a = { sock, iov, iovcnt };

	return (ssize_t) nk_shard_run_io(nk_shard(sock), nk_fd(sock), op_read, &a);
}

struct nk_close_args {
	posix_sock *sock;
};

static long op_close(void *p)
{
	struct nk_close_args *a = p;
	int fd = nk_fd(a->sock);
	void *old = NULL;
	long rc;

	if (fd >= 0) {
		old = netkraft_posix_get_sock_handle(fd);
		if (old == a->sock)
			netkraft_posix_set_sock_handle(fd, NULL);
	}
	rc = netkraft_posix_close(fd);
	/* Detach and defer the weak-ref drop until nk_lock is released. */
	if (old == a->sock)
		nk_defer_release_weak(a->sock);
	return rc;
}

static int nk_close(posix_sock *sock)
{
	struct nk_close_args a = { sock };
	int rc = (int) nk_shard_run_io(nk_shard(sock), nk_fd(sock),
				op_close, &a);

	if (rc == 0) { /* forget any reuse entry for this fd */
		nk_meta_lock_acquire();
		nk_reuse_drop(nk_fd(sock));
		nk_meta_lock_release();
	}
	return rc;
}

struct nk_shutdown_args {
	posix_sock *sock;
	int how;
};

static long op_shutdown(void *p)
{
	struct nk_shutdown_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	long rc = netkraft_posix_shutdown(nk_fd(a->sock), a->how);

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

static int nk_shutdown(posix_sock *sock, int how)
{
	struct nk_shutdown_args a = { sock, how };

	return (int) nk_shard_run_io(nk_shard(sock), nk_fd(sock),
				     op_shutdown, &a);
}

struct nk_name_args {
	posix_sock *sock;
	unsigned char ip[4];
	int port;
};

static long op_getpeername(void *p)
{
	struct nk_name_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	long rc = netkraft_posix_getpeername(nk_fd(a->sock), a->ip, &a->port);

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

struct nk_name6_args {
	posix_sock *sock;
	unsigned char ip6[16];
	int port;
};

static long op_getpeername6(void *p)
{
	struct nk_name6_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	long rc = netkraft_posix_getpeername6(nk_fd(a->sock), a->ip6, &a->port);

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

static long op_getsockname6(void *p)
{
	struct nk_name6_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	long rc = netkraft_posix_getsockname6(nk_fd(a->sock), a->ip6, &a->port);

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

struct nk_v6only_args {
	posix_sock *sock;
	int val;
};

static long op_get_v6only(void *p)
{
	struct nk_v6only_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	long rc = netkraft_posix_get_v6only(nk_fd(a->sock));

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

static long op_set_v6only(void *p)
{
	struct nk_v6only_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	long rc = netkraft_posix_set_v6only(nk_fd(a->sock), a->val);

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

/* TCP Fast Open backlog set on the stack table (ticket 2fea09befc).
 * The query rides op_getsockopt, which already owns the track and the
 * optval/optlen copies. */
static long op_set_tfo(void *p)
{
	struct nk_v6only_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	long rc = netkraft_posix_set_fastopen(nk_fd(a->sock), a->val);

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

static int nk_getpeername(posix_sock *sock, struct sockaddr *restrict addr,
                          socklen_t *restrict addr_len)
{
	if (nk_is_v6(sock)) {
		struct nk_name6_args a;
		int rc;

		a.sock = sock;
		memset(a.ip6, 0, sizeof(a.ip6));
		a.port = 0;
		rc = (int) nk_shard_run(nk_shard(sock), op_getpeername6, &a);
		if (rc)
			return rc;
		nk_fill6(addr, addr_len, a.ip6, a.port);
		return 0;
	}
	struct nk_name_args a;
	int rc;

	a.sock = sock;
	memset(a.ip, 0, sizeof(a.ip));
	a.port = 0;
	rc = (int) nk_shard_run(nk_shard(sock), op_getpeername, &a);
	if (rc)
		return rc;
	nk_fill(addr, addr_len, a.ip, a.port);
	return 0;
}

static long op_getsockname(void *p)
{
	struct nk_name_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	long rc = netkraft_posix_getsockname(nk_fd(a->sock), a->ip, &a->port);

	nk_publish_unlocked(a->sock, ev);
	return rc;
}

static int nk_getsockname(posix_sock *sock, struct sockaddr *restrict addr,
                          socklen_t *restrict addr_len)
{
	if (nk_is_v6(sock)) {
		struct nk_name6_args a;
		int rc;

		a.sock = sock;
		memset(a.ip6, 0, sizeof(a.ip6));
		a.port = 0;
		rc = (int) nk_shard_run(nk_shard(sock), op_getsockname6, &a);
		if (rc)
			return rc;
		nk_fill6(addr, addr_len, a.ip6, a.port);
		return 0;
	}
	struct nk_name_args a;
	int rc;

	a.sock = sock;
	memset(a.ip, 0, sizeof(a.ip));
	a.port = 0;
	rc = (int) nk_shard_run(nk_shard(sock), op_getsockname, &a);
	if (rc)
		return rc;
	nk_fill(addr, addr_len, a.ip, a.port);
	return 0;
}

struct nk_gso_args {
	posix_sock *sock;
	int level;
	int optname;
	void *optval;
	socklen_t *optlen;
};

/* Whole query runs on the executor: track once, compute, publish
 * once. Return values match the old per-branch track/publish shape. */
static long op_getsockopt(void *p)
{
	struct nk_gso_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	int value = 0;
	long rc = 0;

	if (!a->optval || !a->optlen) {
		rc = -EFAULT;
		goto out;
	}
	if (a->level == SOL_SOCKET) {
		if (a->optname == SO_LINGER) {
			struct linger lg = { 0, 0 };

			if (*a->optlen < sizeof(lg)) {
				rc = -EINVAL;
				goto out;
			}
			memcpy(a->optval, &lg, sizeof(lg));
			*a->optlen = sizeof(lg);
			goto out;
		}
		switch (a->optname) {
		case SO_ERROR:
			value = netkraft_posix_getsockopt_error(nk_fd(a->sock));
			if (value < 0) {
				rc = value;
				goto out;
			}
			break;
		case SO_SNDBUF:
		case SO_RCVBUF:
			value = 4096;
			break;
		case SO_TYPE:
			value = nk_dgram(a->sock) ? SOCK_DGRAM : SOCK_STREAM;
			break;
		case SO_REUSEADDR:
			value = 1;
			break;
		case SO_KEEPALIVE:
		case SO_OOBINLINE:
			value = 0;
			break;
		default:
			rc = -EINVAL;
			goto out;
		}
	} else if (a->level == IPPROTO_TCP && a->optname == TCP_NODELAY) {
		value = 1;
	} else if (a->level == IPPROTO_TCP && a->optname == TCP_FASTOPEN) {
		/* The backlog the stack holds for this socket
		 * (ticket 2fea09befc). */
		value = netkraft_posix_get_fastopen(nk_fd(a->sock));
		if (value < 0) {
			rc = -EINVAL;
			goto out;
		}
	} else {
		rc = -EINVAL;
		goto out;
	}
	if (*a->optlen < sizeof(int)) {
		rc = -EINVAL;
		goto out;
	}
	memcpy(a->optval, &value, sizeof(int));
	*a->optlen = sizeof(int);
out:
	nk_publish_unlocked(a->sock, ev);
	return rc;
}

static int nk_getsockopt(posix_sock *sock, int level, int optname,
                         void *optval, socklen_t *optlen)
{
	struct nk_gso_args a = { sock, level, optname, optval, optlen };

	if (level == IPPROTO_IPV6 && optname == IPV6_V6ONLY &&
	    optval != NULL && optlen != NULL &&
	    *optlen >= (socklen_t) sizeof(int)) {
		struct nk_v6only_args va = { sock, 0 };
		int v = (int) nk_shard_run(nk_shard(sock), op_get_v6only, &va);

		if (v < 0)
			return v;
		*(int *) optval = v;
		*optlen = (socklen_t) sizeof(int);
		return 0;
	}
	if (level == SOL_SOCKET && optname == SO_REUSEPORT &&
	    optval != NULL && optlen != NULL &&
	    *optlen >= (socklen_t) sizeof(int)) {
		/* Option state lives in the shim table. [Ticket
		 * b121c32b13] */
		int on = 0;

		nk_meta_lock_acquire();
		on = nk_reuse_find(nk_fd(sock)) != NULL;
		nk_meta_lock_release();
		*(int *) optval = on;
		*optlen = (socklen_t) sizeof(int);
		return 0;
	}
	return (int) nk_shard_run(nk_shard(sock), op_getsockopt, &a);
}

static int nk_setsockopt(posix_sock *sock, int level, int optname,
                         const void *optval, socklen_t optlen)
{
	struct nk_track_args a = { sock };

	if (level == IPPROTO_IPV6 && optname == IPV6_V6ONLY) {
		if (optval == NULL)
			return -EFAULT;
		if (optlen < (socklen_t) sizeof(int))
			return -EINVAL;
		struct nk_v6only_args va = { sock, *(const int *) optval };

		return (int) nk_shard_run(nk_shard(sock), op_set_v6only, &va);
	}
	if (level == IPPROTO_TCP && optname == TCP_FASTOPEN) {
		/* TCP Fast Open backlog reaches the stack table
		 * (ticket 2fea09befc). 0 clears the option, like
		 * Linux. */
		if (optval == NULL)
			return -EFAULT;
		if (optlen < (socklen_t) sizeof(int))
			return -EINVAL;
		struct nk_v6only_args ta = { sock, *(const int *) optval };

		return (int) nk_shard_run(nk_shard(sock), op_set_tfo, &ta);
	}
	if (level == SOL_SOCKET && optname == SO_REUSEPORT) {
		/* Table bookkeeping only, safe on the caller thread.
		 * [Ticket b121c32b13] */
		if (optval == NULL)
			return -EFAULT;
		if (optlen < (socklen_t) sizeof(int))
			return -EINVAL;
		const int *on = optval;
		struct nk_reuse_entry *e = NULL;
		int rc = 0;

		nk_meta_lock_acquire();
		if (*on == 0)
			nk_reuse_drop(nk_fd(sock)); /* disable: forget it */
		else
			e = nk_reuse_get(nk_fd(sock), 1, !nk_dgram(sock));
		if (!e && *on != 0)
			rc = -ENOSPC; /* table full: option not recorded */
		nk_meta_lock_release();
		if (rc)
			return rc;
	}
	nk_shard_run(nk_shard(sock), op_track_publish, &a);
	return 0;
}

struct nk_ioctl_args {
	posix_sock *sock;
	int request;
	void *argp;
};

static long op_ioctl(void *p)
{
	struct nk_ioctl_args *a = p;
	uk_pollevent ev = nk_track_locked(a->sock);
	int rc = -EINVAL;

	if (a->request == F_SETFL) {
		rc = uk_posix_fcntl_setfl(nk_fd(a->sock),
		                          (int) (intptr_t) a->argp);
		if (rc == 0)
			nk_set_nonblock(nk_fd(a->sock),
			                ((int) (intptr_t) a->argp &
			                 O_NONBLOCK) != 0);
	}
#if defined(FIONBIO)
	else if (a->request == FIONBIO && a->argp) {
		int *on = a->argp;

		rc = uk_posix_fcntl_setfl(nk_fd(a->sock),
		                         *on ? O_NONBLOCK : 0);
		if (rc == 0)
			nk_set_nonblock(nk_fd(a->sock), *on != 0);
	}
#endif
	nk_publish_unlocked(a->sock, ev);
	return rc;
}

static int nk_ioctl(posix_sock *sock, int request, void *argp)
{
	struct nk_ioctl_args a = { sock, request, argp };

	return (int) nk_shard_run(nk_shard(sock), op_ioctl, &a);
}

struct nk_poll_args {
	posix_sock *sock;
	unsigned int mask;
};

static long op_poll_masked(void *p)
{
	struct nk_poll_args *a = p;

	(void) nk_track_locked(a->sock);
	return (long) ((unsigned int) uk_posix_poll_one(nk_fd(a->sock)) &
	               (a->mask | NK_POLL_ERR | NK_POLL_HUP));
}

#if CONFIG_LIBPOSIX_SOCKET_POLLED
static unsigned int nk_poll(posix_sock *sock, unsigned int mask)
{
	struct nk_poll_args a = { sock, mask };

	{
		long rr;
		int shard = nk_shard(sock);

		/* Readiness checks park the caller (poll timeout), so
		 * they run on the caller thread: an executor must never
		 * park for a caller. [Ticket e7c1f0fea0]
		 *
		 * ukfile calls this hook from uk_pollq_poll_register
		 * with the descriptor proplock held, so this path fixes
		 * the one legal lock order: proplock -> nk_locks[shard].
		 * No publisher may hold a shim lock while it takes a
		 * proplock, so an inline op defers its readiness publish
		 * to after the shard-lock release; see the lock-order
		 * rule. That keeps the shim locks terminal and the order
		 * acyclic. [Tickets 1562c5c180, a4a4939931] */
		nk_lock_shard(shard);
		rr = op_poll_masked(&a);
		nk_unlock_shard(shard);
		return (unsigned int) rr;
	}
}
#endif

static void nk_poll_setup(posix_sock *sock)
{
	struct nk_track_args a = { sock };

	nk_shard_run(nk_shard(sock), op_track_publish, &a);
}

static const struct posix_socket_ops netkraft_socket_ops = {
	.create = nk_create,
	.accept4 = nk_accept4,
	.bind = nk_bind,
	.shutdown = nk_shutdown,
	.getpeername = nk_getpeername,
	.getsockname = nk_getsockname,
	.getsockopt = nk_getsockopt,
	.setsockopt = nk_setsockopt,
	.connect = nk_connect,
	.listen = nk_listen,
	.recvfrom = nk_recvfrom,
	.recvmsg = nk_recvmsg,
	.sendmsg = nk_sendmsg,
	.sendto = nk_sendto,
	.write = nk_write,
	.read = nk_read,
	.close = nk_close,
	.ioctl = nk_ioctl,
#if CONFIG_LIBPOSIX_SOCKET_POLLED
	.poll = nk_poll,
#endif
	.poll_setup = nk_poll_setup,
};

static long op_epoll_events(void *p)
{
	struct nk_poll_args *a = p;

	(void) nk_track_locked(a->sock);
	return (long) uk_posix_epoll_events(nk_fd(a->sock));
}

unsigned int uk_posix_netkraft_epoll_events(posix_sock *sock)
{
	struct nk_poll_args a = { sock, ~0u };

	(void) a.mask; /* epoll returns the full level, unmasked */
	return (unsigned int) nk_shard_run(nk_shard(sock), op_epoll_events,
	                                   &a);
}

short uk_posix_netkraft_poll_one(posix_sock *sock)
{
	struct nk_poll_args a = { sock, 0xFFFFu };

	{
		long rr;
		int shard = nk_shard(sock);

		/* Same rule as the masked-poll entry above. */
		nk_lock_shard(shard);
		rr = op_poll_masked(&a);
		nk_unlock_shard(shard);
		return (short) rr;
	}
}

POSIX_SOCKET_FAMILY_REGISTER(AF_INET, &netkraft_socket_ops);
POSIX_SOCKET_FAMILY_REGISTER(AF_INET6, &netkraft_socket_ops);

#else /* !CONFIG_LIBPOSIX_SOCKET */

/* Keep the translation unit non-empty when posix-socket is off. */
typedef int netkraft_posix_netsock_disabled;

#endif /* CONFIG_LIBPOSIX_SOCKET */
# Shared-State Gate Map

This page names one owner and one gate for every mutable state in
NetKraft that more than one thread can reach. Ticket 3089b8760a
started this map. Update this page whenever new code adds shared
mutable state. The exit rule: every row names one gate, and
`make test-tsan` reports zero data races.

The ThreadSanitizer gate builds and runs the threaded host suite
under the sanitizer. It is host-only: it needs the glibc host build
plus the sanitizer runtime that ships with LDC. The unikraft target
cannot be sanitized because the guest has no sanitizer runtime.

Gate types used in this map:

- **CAS or atomic**: lock-free atomic access covers the state.
- **Ring**: lock-free ring with release/acquire cursors.
- **Lock**: a spinlock covers the state.
- **Single-owner**: one thread owns the state by contract. Doc
  comments pin the contract.
- **Bring-up phase**: mutators run before worker threads start.
  Threads only read the state after that.

## Host platform (src/netkraft/posix)

| # | State | File | Owner | Gate |
|---|-------|------|-------|------|
| 1 | `threadShardBindings` slot table | `src/netkraft/posix/socket.d` | every thread that binds or probes | CAS slot claim; relaxed atomic probe loads and stores. Fixed in ticket 3089b8760a. |
| 2 | `autoBindCursor` round-robin word | `src/netkraft/posix/socket.d` | every unbound bridge create | Relaxed atomic fetch-add bump. A racing bump can repeat one shard for two callers: a policy blip, not a safety issue. Fixed in ticket 3089b8760a. |
| 3 | `shardBindings`, `registeredShardCount`, `registeredFdStride` | `src/netkraft/posix/socket.d` | registration calls write; all bridge callers read | Bring-up phase: `registerPosixShardOps`, `setPosixShardWake`, and `resetPosixBridge` run before pump or app threads start. |
| 4 | `shardTxHold`, `shardTxHoldLen`, `shardTxHoldMark`, `shardTxHoldSink` | `src/netkraft/posix/socket.d` | one slot per shard, touched only on that shard's bridge emit path | Single-owner slots; registration phase clears them. |
| 5 | `SocketShardT` fields, stack, and `SocketTableT` | `src/netkraft/posix/shard.d` | one pump thread per shard | Single-owner pump. Disjoint descriptor ranges keep shard tables apart. On Unikraft the C shim serializes bridge entries per shard, or routes them to the bound executor. |
| 6 | `ArpSpscRing` slots and cursors; `ArpPropagationBus` ring matrix | `src/netkraft/posix/shard.d` | producer shard pushes; consumer shard pops | Ring: one producer and one consumer per ring. Tail and head move with release stores; the partner cursor loads with acquire; own-cursor reads stay relaxed. |
| 7 | `PolicyState` instance: stats, buckets, flow map | `src/netkraft/net/classify.d` | one shard or one queue | Single-owner instance. `bindQueuePolicy` and `attachPerShardPolicies` reject aliased pointers (ticket 0762ad39d3). `copyConfigFrom` copies config and leaves mutable state private. |
| 8 | `PlatformClock.hostTickCounter` (host builds only) | `src/netkraft/plat/unikraft/clock.d` | each thread | TLS copy of the module global. LDC emits it into `.tbss`, so every thread gets its own counter. |

## Unikraft platform (src/netkraft/plat/unikraft)

| # | State | File | Owner | Gate |
|---|-------|------|-------|------|
| 9 | `NetdevShim` bring-up fields: config, `devInfo`, `initialized`, `started` | `src/netkraft/plat/unikraft/netdev.d` | bring-up thread | Bring-up phase: `setDriver`, `init`, `start`, and `bindQueue` run before pumps start. Queue handles copy ops, `devInfo`, and the clock at bind time. |
| 10 | `NetdevQueueT` RX rings and poll paths | `src/netkraft/plat/unikraft/netdev.d` | pump thread of the bound queue | Single-owner contract: the struct doc comment pins one owner per queue handle. |
| 11 | `NetdevQueueT` TX staging: `txQ`, `txHead`, `txCount`, `classifierStats` | `src/netkraft/plat/unikraft/netdev.d` | pump thread of the bound queue | TX single-owner fix from ticket d9e9369b56. See the gate note in `netdev.d` after the merge. |
| 12 | Per-shard shim locks `nk_locks[]` | `src/netkraft/plat/unikraft/posix_netsock_abi.c` | one lock per shard, held by one caller | Lock plus a fixed lock order: the shim lock is terminal. Only `nk_poll` may take it under a ukfile proplock. Readiness publishers defer events to the TLS pending ring and publish after the unlock. Tickets 1562c5c180 and a4a4939931. |
| 13 | `nk_reuse[]` SO_REUSEPORT table | `src/netkraft/plat/unikraft/posix_netsock_abi.c` | caller-side shim code | Lock: the cold-path `nk_meta_lock` global spinlock. |
| 14 | `nk_executor[]`, `nk_slot[][]`, `nk_rhead`, `nk_rtail` | `src/netkraft/plat/unikraft/posix_netsock_abi.c` | callers produce; one bound executor consumes per shard | MPSC slot-claim ring: producers claim with fetch-add and fill only their own slot. With an executor bound, single-owner routing replaces the shard locks for the D core. |
| 15 | `nk_fdfl[]` descriptor flag words | `src/netkraft/plat/unikraft/posix_netsock_abi.c` | every shim caller | Atomic: relaxed load and store per word. |
| 16 | `nk_poll_hook[]`, `nk_poll_hook_ctx[]`, `nk_draining[]` | `src/netkraft/plat/unikraft/posix_netsock_abi.c` | registrant at bring-up; wait path reads | Bring-up phase: registration runs before any wait. The context store releases before the function store publishes it. |

## Rules for new state

1. Give the state one owner thread when the design allows it. Pin the
   contract in a doc comment and add a row here.
2. When owners must overlap, use an atomic word, a ring, or a lock.
3. Run `make test-tsan`. The run must report zero warnings.
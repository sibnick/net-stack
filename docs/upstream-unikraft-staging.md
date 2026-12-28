# Upstream Unikraft `staging` Compatibility

This document explains how `libnetkraft` works with upstream Unikraft `staging`.
It compares upstream `staging` (`e5997419a`) with the pinned `sibnick/unikraft` fork (`trunk` at `c9c234324`).

## Summary

The core `libnetkraft` library compiles and links against upstream Unikraft `staging` without changes.
The default `CONFIG_LIBNETKRAFT_MODE_INLINE_EPOLL=y` and `CONFIG_LIBNETKRAFT_SELFTEST=y` configuration now works out of the box on unmodified upstream `staging`.
When the core lacks `netkraft_posix_epoll_inline_poll()`, boot selftest step 7b skips cleanly and `netkraft_auto_runtime_ctor()` starts a fallback `uk_sched` pump thread.
You can also use a custom poll loop (`CONFIG_LIBNETKRAFT_AUTO_RUNTIME=n`) or `CONFIG_LIBNETKRAFT_MODE_FFM_MQ=y`.
Multi-queue `virtio-net`, the Go ELF-loader sample, and the repository SMP test gates require the `sibnick/unikraft` fork.

| Feature or mode | Upstream `staging` (`e5997419a`) | Notes |
| :--- | :--- | :--- |
| Core `libnetkraft` build and link | Works | All required headers, structs, and Kconfig symbols exist. |
| Custom poll loop (`CONFIG_LIBNETKRAFT_AUTO_RUNTIME=n`) | Verified PASS | `samples/http-serve` served 75,496.80 req/s on `msi`. |
| Auto-runtime default (`INLINE_EPOLL=y`, `SELFTEST=y`) | Verified PASS (`nginx`) | Automatically starts fallback pump thread. `samples/nginx` served 49.9k-59.9k req/s on `msi`. |
| Auto-runtime FFM-MQ (`CONFIG_LIBNETKRAFT_MODE_FFM_MQ=y`, `SELFTEST=n`) | Verified PASS (`nginx`) | `samples/nginx` served 15,961.64 req/s on 1 VirtIO queue with `KLVL_INFO=y`. |
| Auto-runtime boot selftest (`CONFIG_LIBNETKRAFT_SELFTEST=y`) | Verified PASS | Step 7b detects the missing inline hook and skips cleanly. |
| Go ELF-loader (`samples/go-gin`, `FFM_MQ=y`, `SELFTEST=n`) | Did not serve HTTP | Booted past NetKraft init, then stalled during Go setup. |
| VirtIO multi-queue (`> 1` queue) | Falls back to 1 queue | Upstream `virtio_net.c` sets `max_vqueue_pairs = 1`. |
| Repo SMP and allocpool test gates | Requires fork | Uses fork-only affinity and 2 MiB `ukallocpool` APIs. |

## Verified Test Results (`msi`, QEMU/KVM)

All tests ran on `msi` with `ldc2` 1.43.0, 1 vCPU, KVM acceleration, and QEMU user networking.
The upstream checkout `e5997419a9663a9595edf4aa57d721f37308fc8c` was clean and unmodified.
The fork checkout `c9c2343244ef10e5cc59d574388cf98f45af3969` was clean and rebased onto `e5997419a`.

| Test | Unikraft tree | Key config | Result |
| :--- | :--- | :--- | :--- |
| `samples/http-serve` | upstream `staging` (`e5997419a`) | `AUTO_RUNTIME=n`, `NETKRAFT_ALLOCPOOL=0` | **PASS** — byte-exact 327-byte body, `wrk -t2 -c16 -d3s`: **75,496.80 req/s** (234,040 reqs) |
| `samples/nginx` | upstream `staging` (`e5997419a`) | `FFM_MQ=y`, `SELFTEST=y` (default) | **HANG at boot** — halted in `plat_native_lcpu_halt_irq` inside selftest step 7b |
| `samples/nginx` | upstream `staging` (`e5997419a`) | `FFM_MQ=y`, `SELFTEST=n`, `KLVL_INFO=y` | **PASS** — served `Unikraft unikernel`, `wrk -t2 -c16 -d3s`: **15,961.64 req/s** (47,936 reqs, INFO logs on) |
| `samples/go-gin` | upstream `staging` (`e5997419a`) | `FFM_MQ=y`, `SELFTEST=y` (default) | **HANG at boot** — halted right after `netdev0: Started interface` inside selftest step 7b |
| `samples/go-gin` | upstream `staging` (`e5997419a`) | `FFM_MQ=y`, `SELFTEST=n`, `-append "go-gin"` | **NO HTTP within 25s** — NetKraft initialized 1 queue and FFM v4, then Go stalled after `rt_sigaction` warnings |
| `samples/nginx` | upstream `staging` (`e5997419a`) | `INLINE_EPOLL=y`, `SELFTEST=y` (default, fallback pump) | **PASS** — `c=16`: **49,942.87 req/s**, `c=64`: **59,633.32 req/s**, `c=128`: **58,993.41 req/s** and **59,910.03 req/s** (3.70M reqs, `curl=200`) |
| `samples/nginx` | `sibnick/unikraft` (`c9c234324`) | `INLINE_EPOLL=y`, `SELFTEST=y` (default, inline hook) | **PASS** — `c=16`: **53,915.54 req/s**, `c=64`: **59,072.82 req/s**, `c=128`: **60,905.20 req/s** and **58,821.19 req/s** (3.86M reqs, `curl=200`) |
| `samples/go-gin` | `sibnick/unikraft` (`c9c234324`) | `INLINE_EPOLL=y` (default), `-append "go-gin"` | **PASS** — `GET /`, `GET /user/alice`, `POST /user`, `wrk -t2 -c16 -d3s`: **43,425.00 req/s** (134,591 reqs) |

For `samples/go-gin`, pass `-append "go-gin"` when invoking QEMU directly so `app-elfloader` starts with `argc=2`.
Without `-append "go-gin"`, `argc=1` misaligns the guest stack and faults on `movaps` inside `ld-linux-x86-64.so.2`.

## What Works on Unmodified Upstream `staging`

### Matching Core Unikraft APIs

Every required Unikraft interface in `src/netkraft/plat/unikraft/` exists in upstream `staging`:

- **`lib/posix-socket`**: Identical to the fork. It includes `CONFIG_LIBPOSIX_SOCKET_POLLED`, `POSIX_SOCKET_FAMILY_REGISTER`, `struct posix_socket_ops`, and `posix_sock_get_data`.
- **`lib/uknetdev`**: Includes all required `uk_netdev_*` calls, `uk_netdev_einfo_get` (`UK_NETDEV_IPV4_*`), and `uk_netbuf` offload fields (`csum_start`, `csum_offset`, `header_len`, `gso_size`).
  The offload bits (`UK_NETDEV_F_PARTIAL_CSUM`, `UK_NETDEV_F_TSO4`, `UK_NETBUF_F_DATA_VALID`, `UK_NETBUF_F_PARTIAL_CSUM`, `UK_NETBUF_F_GSO_TCPV4`) match `src/netkraft/plat/unikraft/netdev.d`.
- **Other core libraries**: `lib/ukalloc`, `lib/ukfile`, `lib/ukprint` (`_uk_printk`), `lib/uksched`, and `ukplat_monotonic_clock` / `ukplat_wall_clock` match `alloc_abi.c` and `clock.d`.

### Graceful Fallback for Optional Fork Hooks

Two fork-only symbols use `__weak` linkage and degrade safely when absent:

- `virtio_netdev_tx_flush` in `src/netkraft/plat/unikraft/netdev_abi.c` returns `-ENOSYS` when absent. NetKraft then keeps per-frame TX notifies instead of batched doorbells.
- `uk_posix_pthread_set_worker` in `src/netkraft/plat/unikraft/runtime_init.c` is skipped when absent.

### Upstream Fixes and Built-In Workarounds

- **File release bug**: Upstream `staging` fixed the `uk_file_release` bitwise-OR bug in `6b43e325e`.
  `src/netkraft/plat/unikraft/posix_netsock_abi.c` still keeps weak file references (`uk_file_acquire_weak` and `uk_file_release_weak`) for older cores.
- **VirtIO RX partial checksums**: `completeRxPartialCsum()` in `src/netkraft/plat/unikraft/netdev.d` finishes `UK_NETBUF_F_PARTIAL_CSUM` RX frames in software when the driver does not.

### Automatic Fallback for Missing Inline Epoll Hook

`netkraft_auto_runtime_ctor()` in `src/netkraft/plat/unikraft/runtime_init.c` checks `netkraft_posix_inline_poll_seen()` at boot.
If the core did not invoke `netkraft_posix_epoll_inline_poll()`, the constructor runs a 1 ms `epoll_wait()` probe.
On unmodified upstream `staging`, the probe sees no hook call.
The constructor then disables deferred TX flushes and starts the `nk-pump` `uk_sched` thread to call `netkraft_runtime_poll()`.
On the `sibnick/unikraft` fork, the hook fires during the probe or selftest, so the zero-pump inline epoll path stays active.

`tests/unikraft/posix_selftest.c` step 7b runs the same 1 ms probe before its infinite `epoll_wait()`.
It skips step 7b cleanly when the core does not invoke the inline hook.

## Limitations on Unmodified Upstream `staging`

1. **VirtIO `virtio-net` stays single-queue.**
   Upstream `drivers/virtio/net/virtio_net.c` sets `vndev->max_vqueue_pairs = 1`.
   Multi-queue sharding on VirtIO falls back to one queue.
   Other multi-queue drivers, such as ENA, are not affected.

2. **Repository test and sample scripts pin the fork.**
   `tests/unikraft/pool_glue.c` and `defconfig-smp` use fork-only APIs (`uk_sched_thread_setaffinity`, `uk_cpumask_*`, `uk_allocpool_alloc_aligned`, `uk_allocpool_set_owner`).
   `tests/unikraft/Makefile` and `samples/common/fetch_deps.sh` pin `sibnick/unikraft` at `c9c234324`.

3. **Go ELF-loader sample requires fork runtime fixes.**
   `samples/go-gin` booted past NetKraft initialization on upstream `staging`, then stalled before serving HTTP.

## Go and JVM Runtime Fixes

The `sibnick/unikraft` fork pin was bumped from `fa8e6829e` to `c9c234324` in `samples/common/fetch_deps.sh` and `tests/unikraft/Makefile`.
`c9c234324` rebases the fork onto upstream `staging` `e5997419a`.

- **Included in `c9c234324` (`sibnick/unikraft` `trunk`):** SMP futex lost-wakeup, `schedcoop` idle wake stall, steal-thrash, and LAPIC MMIO reservation fixes (`e43c29c3c7`, ticket `f048a9a730`).
  These fixes resolve multi-vCPU JVM and glibc hangs under load.
- **Not yet on `sibnick/unikraft` `trunk` or upstream `staging`:** Forced delivery for synchronous hardware-fault signals (`9933e47cc2` in `Unikraft-SMP.fossil`, GitHub branch `sibnick/unikraft` `fix/pf-force-signal` at `b9816ed3a`).
  That fix prevents masked, ignored, or default `SIGSEGV` faults from Go or JVM runtimes from crashing the unikernel.

## How to Use NetKraft on Upstream `staging`

Pick one of these three options:

1. **Auto-runtime default (no Unikraft patches).**
   Set `CONFIG_LIBNETKRAFT=y`, `CONFIG_LIBNETKRAFT_AUTO_RUNTIME=y`, and `CONFIG_LIBNETKRAFT_MODE_INLINE_EPOLL=y`.
   Leave `CONFIG_LIBNETKRAFT_SELFTEST=y` enabled if you want the boot selftest.
   At boot, `runtime_init.c` detects the missing inline hook and starts the `nk-pump` fallback thread automatically.

2. **Custom poll loop (no Unikraft patches).**
   Set `CONFIG_LIBNETKRAFT=y` and `CONFIG_LIBNETKRAFT_AUTO_RUNTIME=n`.
   Drive `NetdevShim` and `SocketTableT` or `SocketShardT` from your own poll loop or pump thread.
   See `samples/http-serve/` and `tests/unikraft/guest.d` for examples.

3. **Inline epoll mode and full Go/JVM support (lowest overhead).**
   Use the pinned `sibnick/unikraft` fork at `c9c234324`, or port `netkraft_posix_epoll_inline_poll` into `lib/posix-poll/epoll.c`.
   You can also port `virtio_netdev_tx_flush` for batched TX doorbells.

# Upstream Unikraft `staging` Compatibility

This document explains how `libnetkraft` works with upstream Unikraft `staging`.
It compares upstream `staging` (`a4c494e80`) with the pinned `sibnick/unikraft` fork (`trunk` at `fa8e6829e`).

## Summary

The core `libnetkraft` library compiles and links against upstream Unikraft `staging` without changes.
You can run it on upstream `staging` with a custom poll loop or with `CONFIG_LIBNETKRAFT_MODE_FFM_MQ=y`.

The default `CONFIG_LIBNETKRAFT_MODE_INLINE_EPOLL=y` auto-runtime mode does not work on unmodified upstream `staging`.
Multi-queue `virtio-net` and the repository SMP test gates also require the `sibnick/unikraft` fork.

| Feature or mode | Upstream `staging` | Notes |
| :--- | :--- | :--- |
| Core `libnetkraft` build and link | Works | All required headers, structs, and Kconfig symbols exist. |
| Custom poll loop (`CONFIG_LIBNETKRAFT_AUTO_RUNTIME=n`) | Works | Drive `NetdevShim` and `SocketTableT` or `SocketShardT` directly. |
| Auto-runtime FFM-MQ mode (`CONFIG_LIBNETKRAFT_MODE_FFM_MQ=y`) | Works (1 VirtIO queue) | Starts a background pthread pump for POSIX sockets. |
| Auto-runtime inline epoll (`CONFIG_LIBNETKRAFT_MODE_INLINE_EPOLL=y`) | Does not work | Upstream `lib/posix-poll/epoll.c` lacks the inline poll hook. |
| VirtIO multi-queue (`> 1` queue) | Falls back to 1 queue | Upstream `virtio_net.c` sets `max_vqueue_pairs = 1`. |
| Repo SMP and allocpool test gates | Requires fork | Uses fork-only affinity and 2 MiB `ukallocpool` APIs. |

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

### Built-In Workarounds for Upstream Bugs

NetKraft already handles two upstream `staging` issues internally:

- **File release bug**: `src/netkraft/plat/unikraft/posix_netsock_abi.c` uses weak file references (`uk_file_acquire_weak` and `uk_file_release_weak`). This avoids the upstream `uk_file_release` bitwise-OR bug in `lib/ukfile/include/uk/file.h`.
- **VirtIO RX partial checksums**: `completeRxPartialCsum()` in `src/netkraft/plat/unikraft/netdev.d` finishes `UK_NETBUF_F_PARTIAL_CSUM` RX frames in software when the driver does not.

## What Does Not Work on Unmodified Upstream `staging`

1. **`CONFIG_LIBNETKRAFT_MODE_INLINE_EPOLL=y` hangs at runtime.**
   This is the default mode under `CONFIG_LIBNETKRAFT_AUTO_RUNTIME` in `Config.uk`.
   `samples/common/defconfig.elfloader` and `samples/nginx` enable it.
   It starts no pump thread and relies on `lib/posix-poll/epoll.c` calling `extern void netkraft_posix_epoll_inline_poll(void) __weak`.
   Upstream `staging` does not have that call site, so no code polls RX queues or runs TCP timers.

2. **VirtIO `virtio-net` stays single-queue.**
   Upstream `drivers/virtio/net/virtio_net.c` sets `vndev->max_vqueue_pairs = 1`.
   Multi-queue sharding on VirtIO falls back to one queue.
   Other multi-queue drivers, such as ENA, are not affected.

3. **Repository test and sample scripts pin the fork.**
   `tests/unikraft/pool_glue.c` and `defconfig-smp` use fork-only APIs (`uk_sched_thread_setaffinity`, `uk_cpumask_*`, `uk_allocpool_alloc_aligned`, `uk_allocpool_set_owner`).
   `tests/unikraft/Makefile` and `samples/common/fetch_deps.sh` pin `sibnick/unikraft` at `fa8e6829e`.

## How to Use NetKraft on Upstream `staging`

Pick one of these three options:

1. **Custom poll loop (no Unikraft patches).**
   Set `CONFIG_LIBNETKRAFT=y` and `CONFIG_LIBNETKRAFT_AUTO_RUNTIME=n`.
   Drive `NetdevShim` and `SocketTableT` or `SocketShardT` from your own poll loop or pump thread.
   See `samples/http-serve/` and `tests/unikraft/guest.d` for examples.

2. **Auto-runtime with POSIX sockets (no Unikraft patches).**
   Set `CONFIG_LIBNETKRAFT=y`, `CONFIG_LIBNETKRAFT_AUTO_RUNTIME=y`, and `CONFIG_LIBNETKRAFT_MODE_FFM_MQ=y`.
   Leave `CONFIG_LIBNETKRAFT_MODE_INLINE_EPOLL` disabled.
   `runtime_init.c` starts the background `nk_pump_main` pthread, which drains shard 0 for POSIX sockets even without FFM.
   On upstream `virtio-net`, it negotiates 1 queue automatically.

3. **Inline epoll mode (small upstream patch).**
   Port the `netkraft_posix_epoll_inline_poll` weak hook from `sibnick/unikraft` into `lib/posix-poll/epoll.c`.
   You can also port `virtio_netdev_tx_flush` for batched TX doorbells and the `lib/ukfile/include/uk/file.h` release fix.

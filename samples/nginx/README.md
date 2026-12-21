# Nginx on NetKraft

Sample: the nginx web server running as a Unikraft unikernel, with all
TCP traffic served by the NetKraft D network stack. No lwip and no
Linux network stack is involved. nginx comes from the
[lib-nginx](https://github.com/unikraft/lib-nginx) port, adapted from
the port's EOL nginx 1.15.6 pin to legacy LTS nginx 1.28.3 by
`patches/lib-nginx-lts-1.28.3.patch` [Ticket 123dcf1b00]. Patches drop
the port's `select LIBLWIP` chain, so
the only `AF_INET` driver in the image is the one NetKraft registers
through `src/netkraft/plat/unikraft/posix_netsock_abi.c`.

```
 host                                unikernel
 curl http://127.0.0.1:8080/          nginx_main (epoll loop)
      |                                     |
 QEMU user-net, hostfwd 8080 -> 80     musl socket syscalls
      |                                     |
 virtio-net-pci  <-------------->  posix-socket -> netkraft AF_INET driver
                                          |
                              inline drain in the epoll wait path:
                              RX ingest, timer tick, TX flush
                              (runtime.d round, netkraft stack)
```

## How it fits together

- `main.c` brings the stack up, then calls `nginx_main()` from
  libnginx. No pump thread runs [Ticket aee47b1377]: the nginx epoll
  loop moves the stack itself. `patches/core-epoll-inline-poll.patch`
  adds a weak hook call site to the pinned core's posix-poll epoll,
  and `runtime.d` registers shard 0's drain round with
  `netkraft_posix_set_poll_hook()`. `epoll_wait` runs that round
  whenever a round finds no ready events, and parks in 100 us slices
  while the hook is present, so timers and retransmits keep beating.
  `fetch_deps.sh` applies the core patch to the shared core store. It
  also applies `patches/core-virtio-deferred-kick.patch` [Ticket
  9708d7c1cd]: the virtio driver defers its doorbell to
  `virtio_netdev_tx_flush`, so a drain round or a send op that emits
  many frames rings the host once instead of once per frame. The
  netdev shim detects the symbol and falls back to the old per-frame
  notifies on a core without the patch. The patch is ported to the
  multi-queue virtio driver of the pinned fork tip. The KVM
  block-underflow fix [Ticket fdbcf2a4d4] and the posix worker API are
  upstream in that tip, so their former core patches are gone, and
  `main.c` no longer carries the paging TLB stubs: ukschedcoop guards
  every `uk_paging_tlb_*` call behind `CONFIG_LIBUKPAGING`
  [Ticket 4ccaf9abc8]. `defconfig-smp` builds the sample for two
  vCPUs; the default defconfig stays single-vCPU.
  The Spring Boot sample keeps its own pump thread.
- `runtime.d` mirrors the poll cycle of `tests/unikraft/guest.d`:
  drain the netdev RX ring into `SocketTable.ingest`, run
  `tickTimers`, and flush output frames. It registers the descriptor
  table with the posix_netsock bridge, like the gate does. After each
  cycle it compares `SocketTable.ready` per descriptor against the
  previous pass and calls `netkraft_posix_wake()` in the glue, which
  sets or clears posix events on the socket file. That wake is what
  lets nginx's blocked `epoll_wait(2)` return when a connection or its
  request bytes arrive: in polled mode the driver hook is the truth
  for levels, and the event bit only needs to break the wait.
- nginx runs its `epoll` event module: `fetch_deps.sh` applies
  `patches/lib-nginx-epoll-event-method.patch`, which sets
  `NGX_HAVE_EPOLL` [Ticket c2bcedcfb0]. Set `NGINX_NK_EPOLL=0` to keep
  the `select` module instead. Every readiness check crosses the D
  bridge. `sendfile` stays off in `rootfs/nginx/conf/nginx.conf`;
  responses go out through `writev`.
- The guest takes the static address `10.0.2.15`, the QEMU user-netting
  default. The root filesystem (conf, html, logs) arrives as a cpio
  initrd mounted as ramfs.

## Requirements

- Linux x86-64, Git, GNU Make, a C toolchain, `ldc2` (1.36 or 1.43),
  Python 3, `cpio`, and `qemu-system-x86_64`.
- A Unikraft checkout. The default is the pinned tree under
  `.unikraft/unikraft`, one default repo-wide [Ticket 41f6a196e6].
  The build does not pin the revision for this sample; pass `UK_ROOT=`
  to choose another tree. The core's `ukschedcoop` calls the paging
  TLB fence
  hooks [Ticket 8921c68fee]; `main.c` provides single-CPU no-op
  stubs so the sample needs neither `libukpaging` nor SMP.

## Build and run

```sh
./fetch_deps.sh        # clones lib-nginx + lib-musl into workdir/libs,
                       # applies the lib-nginx patches: LTS bump to
                       # 1.28.3, NetKraft backend, epoll event method
make                   # packs the initrd, builds the unikernel (with the
                       # rootfs embedded) into workdir/build
./run_qemu.sh          # boots QEMU; host port 8080 maps to guest port 80
```

From another host terminal:

```sh
curl -sS http://127.0.0.1:8080/
```

The page should come back with the `nginx on NetKraft` body. The guest
console shows the boot banner, `netkraft-nginx: starting nginx...`, and
nginx worker start messages. `Ctrl-A X` exits QEMU.

Useful overrides:

```sh
make UK_ROOT=/path/to/unikraft
HOST_PORT=8081 ./run_qemu.sh
UK_BUILD_DIR=/path/to/build ./run_qemu.sh
DUMP=1 ./run_qemu.sh   # also writes workdir/dump.pcap via QEMU filter-dump
```

## Known limits

- The sample proves request serving over NetKraft TCP. It is not a
  performance build: the inline drain parks in 100 us slices and
  re-arms steady readiness once per millisecond.
- ICMP echo from the host through QEMU user-netting does not answer:
  SLIRP does not deliver the guest echo reply back to `ping`. ARP and
  ICMP are covered byte-exact by the QEMU integration gate with a raw
  peer instead (`make test-qemu`).
- The socket shim is non-blocking. `shutdown()` is a no-op in the glue;
  close releases the connection.
- nginx runs single process (`master_process off`, `daemon off`).
- The guest address is static (`10.0.2.15/24` in `runtime.d`). There is
  no DHCP.
- Large static files are limited by send-buffer pacing in the stack,
  not by nginx.

## Files

| Path | Purpose |
| :-- | :-- |
| `Makefile` | Drives the Unikraft build against `UK_ROOT`. |
| `Makefile.uk`, `Config.uk`, `defconfig` | App library registration and kernel config. |
| `main.c` | Entry: init, `nginx_main`. |
| `runtime.d` | NetKraft bring-up, the RX/TX/timer drain round, and its hook registration. |
| `patches/lib-nginx-lts-1.28.3.patch` | Bumps the libnginx port from nginx 1.15.6 to LTS 1.28.3. |
| `patches/lib-nginx-netkraft-backend.patch` | Removes lwip/pthread-embedded/uktime selects from libnginx. |
| `patches/lib-nginx-epoll-event-method.patch` | Enables the epoll event module [Ticket c2bcedcfb0]. |
| `rootfs/nginx/` | conf, html, and logs served from the initrd. |
| `fetch_deps.sh`, `build_initrd.sh`, `run_qemu.sh` | Setup, packaging, and launch helpers. |
| `workdir/` | Cloned ports, kernel build, and initrd. Not tracked. |
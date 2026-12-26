# VM Configuration Guide

This guide explains how to configure the NetKraft network stack on Unikraft VMs. It covers QEMU/KVM, AWS EC2, and Google Cloud targets.

The Kconfig symbols come from `Config.uk` and `Makefile.uk`. For ELF-loader app porting steps, read `skills/netkraft-app-porting/SKILL.md`.

## Core Kconfig Setup

Add these symbols to your Unikraft `defconfig` to enable NetKraft with the built-in runtime:

```kconfig
CONFIG_LIBNETKRAFT=y
CONFIG_LIBNETKRAFT_AUTO_RUNTIME=y
CONFIG_LIBPOSIX_SOCKET=y
CONFIG_LIBPOSIX_POLL=y

# Required: the synthesized TCP dispatch chain exceeds the 64 KiB default stack.
CONFIG_STACK_SIZE_PAGE_ORDER=6
```

Do not enable `CONFIG_LIBLWIP`. Keep it unset so NetKraft is the only `AF_INET` and `AF_INET6` provider.

With `CONFIG_LIBNETKRAFT_AUTO_RUNTIME=y`, a C constructor in `src/netkraft/plat/unikraft/runtime_init.c` starts the network device and stack before `main()`.

For ELF-loader guests, inherit `samples/common/defconfig.elfloader`. Put only app-specific overrides in `defconfig.app`.

## Auto-Runtime Modes and Options

These Kconfig options live under `LIBNETKRAFT_AUTO_RUNTIME` in `Config.uk`:

| Kconfig symbol | Default | Behavior |
| :--- | :---: | :--- |
| `CONFIG_LIBNETKRAFT_MODE_INLINE_EPOLL` | `y` | Runs shard 0 inline inside `epoll_wait` with no pump thread. Use for nginx, Go, Node.js, and Python. |
| `CONFIG_LIBNETKRAFT_MODE_FFM_MQ` | `n` | Uses 1 to 4 hardware queues as lock-free `SocketShardT` shards. Publishes `NETKRAFT_FFM_TABLE` and starts a fallback pump thread. |
| `CONFIG_LIBNETKRAFT_SERVE_LIMITS` | `n` | Selects `ServeLimits` (2048 TCP slots, 1024 listen backlog, 2048 TIME_WAIT) instead of `RuntimeLimits` (64 TCP slots, 32 backlog). Adds about 40 MiB static data. |
| `CONFIG_LIBNETKRAFT_IPV6` | `n` | Enables dual-stack IPv6 and Neighbor Discovery Protocol (NDP). |
| `CONFIG_LIBNETKRAFT_DEFER_TX_FLUSH` | `y` | Batches up to 16 TX frames before the driver rings the doorbell. Set `n` for immediate flush, such as nginx. |
| `CONFIG_LIBNETKRAFT_DRIVER_RING_SIZE` | `n` | Passes `(0, 0)` to `device.init()` so the driver chooses its ring size. Required for GCP gVNIC. |
| `CONFIG_LIBNETKRAFT_ARP_GCP_STATIC` | `n` | Seeds static GCP ARP entries (`42:01:<gateway-ipv4>`) instead of an ARP request. |
| `CONFIG_LIBNETKRAFT_SELFTEST` | `y` | Runs `netkraft_posix_selftest()` at boot. |
| `CONFIG_LIBNETKRAFT_DIAG` | `n` | Prints RX, TX, and poll counters every 2 seconds. |

When you use `CONFIG_LIBNETKRAFT_MODE_FFM_MQ=y`, also add these options:

```kconfig
CONFIG_LIBUKNETDEV_MAXNBQUEUES=4
CONFIG_LIBNETKRAFT_FFM=y
CONFIG_LIBPOSIX_POLL_YIELD=y
```

When you use `CONFIG_LIBNETKRAFT_SERVE_LIMITS=y`, also set `CONFIG_LIBPOSIX_FDTAB_MAXFDS=4096`.

## IP Addressing and Hardware Offloads

NetKraft uses static IP addressing. It does not run DHCP.

The helper `netkraft_runtime_einfo_ipv4()` in `src/netkraft/plat/unikraft/runtime_init.c` resolves IPv4 settings in this order:

1. Read `uknetdev` `einfo` values from the kernel command line first.
   To enable this override, set `CONFIG_LIBUKNETDEV_EINFO_LIBPARAM=y`.
   Then pass `netdev.ip=<ip>/<prefix>[:<gateway>]` on the kernel command line.
   For example, pass `netdev.ip=10.0.2.15/24:10.0.2.2`.
   If you override the IP without a gateway, NetKraft sets the gateway to `<a.b.c>.1`.
2. Use the compile-time Kconfig fallback values when `einfo` is absent:
   - `CONFIG_LIBNETKRAFT_DEFAULT_IPV4` (default `"10.0.2.15"`)
   - `CONFIG_LIBNETKRAFT_DEFAULT_NETMASK` (default `"255.255.255.0"`)
   - `CONFIG_LIBNETKRAFT_DEFAULT_GATEWAY` (default `"10.0.2.2"`)
   - `CONFIG_LIBNETKRAFT_DEFAULT_PEER_IPV4` (default `"10.150.0.11"`, used only with `CONFIG_LIBNETKRAFT_ARP_GCP_STATIC=y`)

When you set `CONFIG_LIBNETKRAFT_IPV6=y`, `src/netkraft/plat/unikraft/runtime.d` assigns address `fd00::15/64` and gateway `fd00::2`.

At boot, NetKraft reads the MAC address and MTU from `uknetdev` device `0`. It also detects partial checksum offload (`UK_NETDEV_F_PARTIAL_CSUM`) and TSO4/GSO (`UK_NETDEV_F_TSO4`) from the driver.

## Target Profiles (NIC Drivers and SMP)

Copy the driver block that matches your hypervisor or cloud platform.

### QEMU/KVM (`virtio-net`)

From `samples/common/defconfig.elfloader`:

```kconfig
CONFIG_LIBVIRTIO_NET=y
CONFIG_LIBVIRTIO_PCI=y
```

### AWS EC2 (`ENA`)

From `samples/nginx/defconfig-ec2`:

```kconfig
CONFIG_LIBENA=y
CONFIG_LIBENA_LLQ=y
CONFIG_LIBENA_MAX_QUEUES=8
CONFIG_LIBENA_RSS=y
CONFIG_LIBUKINTCTLR_MSIX=y
CONFIG_LIBENA_MSIX=n
# CONFIG_LIBVIRTIO_NET is not set
# CONFIG_LIBVIRTIO_PCI is not set
```

### Google Cloud (`gVNIC`)

From `samples/nginx/defconfig-gcp`:

```kconfig
CONFIG_KVM_PCI=y
CONFIG_LIBGVE=y
CONFIG_LIBGVE_TX_CHECKSUM=y
CONFIG_LIBGVE_RX_CHECKSUM=y
CONFIG_LIBNETKRAFT_ARP_GCP_STATIC=y
CONFIG_LIBNETKRAFT_DRIVER_RING_SIZE=y
CONFIG_LIBNETKRAFT_DEFAULT_IPV4="10.150.0.10"
CONFIG_LIBNETKRAFT_DEFAULT_NETMASK="255.255.240.0"
CONFIG_LIBNETKRAFT_DEFAULT_GATEWAY="10.150.0.1"
CONFIG_LIBNETKRAFT_DEFAULT_PEER_IPV4="10.150.0.11"
# CONFIG_LIBVIRTIO_NET is not set
# CONFIG_LIBVIRTIO_PCI is not set
```

### Multi-vCPU SMP

From `samples/nginx/defconfig-smp`:

```kconfig
CONFIG_UKPLAT_CPU_MAXCOUNT=2
CONFIG_HAVE_SMP=y
CONFIG_LIBUKBOOT_INITSECONDARY=y
CONFIG_LIBUKBOOT_INITSCHEDCOOP=y
CONFIG_LIBUKSCHEDCOOP=y
```

Match `CONFIG_UKPLAT_CPU_MAXCOUNT` to the `-smp` count on the VM command line.

## Booting on QEMU/KVM

Use `samples/common/run_qemu.sh` to boot ELF-loader samples. You can also launch `qemu-system-x86_64` directly with these steps:

1. Start `passt` for the default dual-stack backend (`10.0.2.15/24` and `fd00::15/64`):

```sh
passt -1 -f -q \
    -s /tmp/nk-passt.sock \
    -m 1500 \
    -a 10.0.2.15 -n 24 -g 10.0.2.2 \
    -a fd00::15 -g fd00::2 \
    -t 127.0.0.1/3000:3000 \
    -t ::1/3000:3000 &
```

2. Attach the Unix stream socket to `virtio-net-pci`:

```sh
qemu-system-x86_64 \
    -machine pc,accel=kvm -cpu host \
    -smp 1 \
    -kernel workdir/build/app-qemu-x86_64 \
    -initrd workdir/initrd.cpio \
    -m 2048 \
    -netdev stream,id=net0,server=off,addr.type=unix,addr.path=/tmp/nk-passt.sock \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    -nographic -no-reboot
```

3. If you do not have KVM, replace `-machine pc,accel=kvm -cpu host` with `-cpu qemu64,+pdpe1gb,+rdrand,+rdseed`.
   `libukpaging` requires `+pdpe1gb`. `libukrandom` requires `+rdrand` and `+rdseed`.

4. If you only need IPv4, use QEMU user-net instead of `passt` (or run `NET=user ./run_qemu.sh`):

```sh
-netdev user,id=net0,hostfwd=tcp:127.0.0.1:3000-:3000
```

5. If you need a packet capture, run `DUMP=1 ./run_qemu.sh`.
   This adds a `filter-dump` object and writes `workdir/dump.pcap`.

## Custom Bare-Metal Apps

Set `CONFIG_LIBNETKRAFT_AUTO_RUNTIME=n` when your app needs a custom poll loop, custom queue ownership, or custom IP setup.

In your D code, initialize these objects directly:

- `NetdevShim` and optional per-queue `ukallocpool` allocators via `bindRxQueuePool()` and `bindTxQueuePool()`
- `Ipv4Config` for the local IP, netmask, gateway, MAC, MTU, and offload flags
- `SocketTableT` for single-queue mode or `SocketShardT` for per-CPU multi-queue mode

See `samples/ena-sharded/guest_ena.d` for a multi-queue bare-metal example.

## Compile-Time Protocol Policy and Build Flags

Protocol defaults live in `DeterminizationPolicy` in `src/netkraft/meta/config.d`:

- `ccAlgo`: selects `CongestionAlgo.newReno` (default), `CongestionAlgo.cubic`, or `CongestionAlgo.bbr`.
- `delackEnabled`, `delackTimeoutMs`, and `delackEveryNSegs`: control delayed ACK behavior.
- `enableTimestamps` and `enableWindowScale`: control TCP option negotiation.

Buffer and descriptor limits use `SocketLimits` in `src/netkraft/meta/config.d`:

- `TestLimits`: 8 UDP slots, 8 TCP slots, 4 backlog, 2048-byte rings, 16 TIME_WAIT slots.
- `RuntimeLimits` (default): 32 UDP slots, 64 TCP slots, 32 backlog, 16384-byte rings, 256 TIME_WAIT slots.
- `ServeLimits`: 32 UDP slots, 2048 TCP slots, 1024 backlog, 4096-byte rings, 2048 TIME_WAIT slots.

`Makefile.uk` builds D code with `-O3` and overflow-checked integer arithmetic enabled. Pass `CHECKED_INT=off` to `make` only for performance A/B runs.

## Verification

1. Boot the VM image and inspect the serial log.
2. Confirm the log shows `netkraft-runtime: stack up, drain runs inline from epoll_wait`.
   For FFM multi-queue mode, confirm it shows `netkraft-runtime: multi-shard FFM v4 ready`.
3. If `CONFIG_LIBNETKRAFT_SELFTEST=y`, confirm boot completes without a selftest failure exit.
4. Send a test request with `curl` to the forwarded host port (for example, `curl -sS http://127.0.0.1:3000/`).
5. Run `make test-qemu` to execute the repository QEMU integration gate.
6. If a request fails, re-run with `DUMP=1 ./run_qemu.sh` and inspect `workdir/dump.pcap`.

# Go httpbin on NetKraft (Go in Unikraft)

Sample: **mccutchen/go-httpbin** (the httpbingo echo/debug server)
running **inside** a Unikraft unikernel on the Linux binary-
compatibility layer, served by the **NetKraft D network stack**. No
lwIP and no Linux kernel is involved.

```
 host                                   unikernel
 curl http://127.0.0.1:9101/get           elfloader: loads /usr/bin/go-httpbin
      |                                   (static Go ELF + ld.so relocator)
 QEMU user-net, hostfwd 9101 -> 8080        |
      |                                   Go server goroutines + netpoll
 virtio-net-pci  <--------------->     syscall shim (Linux ABI)
                                            |
                                runtime.d drain round, inline from
                                epoll_wait: RX ingest, timer tick, TX
                                flush (netkraft stack)
```

This extends the sample set that already runs a foreign runtime on
NetKraft (`samples/spring-boot`, a HotSpot JVM) to the Go toolchain.
Go is simpler than the JVM case: a default Go build is one static ELF
with no glibc and no dynamic loader, so the relocation and `ld.so`
crash surface the JVM cells carry is out of scope.

## How it fits together

- The app is the upstream [mccutchen/go-httpbin](https://github.com/mccutchen/go-httpbin)
  at the pinned tag (v2.9.2). Nothing in it knows about Unikraft.
- `build_app.sh` compiles `./cmd/go-httpbin` with `CGO_ENABLED=0
  GOOS=linux GOARCH=amd64 -buildmode=pie`. `-buildmode=pie` is
  required, not optional: app-elfloader's loader rejects
  non-position-independent images ("ELF executable is not
  position-independent!"). Go answers with a static `ET_DYN` that
  carries the standard `PT_INTERP` hint but zero `DT_NEEDED` entries,
  so the script checks those two facts instead of PT_INTERP absence.
- The guest root filesystem (`build_rootfs.sh`) is the binary at
  `/usr/bin/go-httpbin`, the glibc `ld.so` at
  `/lib64/ld-linux-x86-64.so.2` (it relocates the self-contained
  image and jumps; nothing else is ever loaded), plus empty `/tmp`,
  `/etc`, and `/root`. `build_initrd.sh` packs it as cpio; the kernel
  build embeds it (vfscore EINITRD), so QEMU boots with `-kernel`
  alone.
- The app is the external [app-elfloader](https://github.com/unikraft/app-elfloader)
  template, pinned and patched by `fetch_deps.sh`
  (`patches/app-elfloader-netkraft.patch`). The patch starts the
  NetKraft stack in `main()` before the Go ELF is loaded, and compiles
  `runtime.d` (the D stack module) into the app. It is derived from the
  `samples/spring-boot` patch with the hook symbols renamed to
  `netkraft_go_*` and the pump pthread dropped [Ticket dc1f97d471].
- The Go binary is an unmodified Linux x86-64 ELF. `newproc` threads
  become `clone(CLONE_VM)` on the posix-process layer, goroutine
  preemption arrives as `SIGURG` via `rt_sigaction`, channel and mutex
  waits become `futex`, and the netpoll becomes `epoll_*` syscalls.
- Every socket syscall ends in `src/netkraft/plat/unikraft/posix_netsock_abi.c`:
  the AF_INET driver NetKraft registers with the posix-socket layer.
  `runtime.d` runs the `samples/nginx` inline shape [Ticket
  aee47b1377, switch dc1f97d471]: it registers the drain round with
  `netkraft_posix_set_poll_hook()`, and the patched posix-poll epoll
  (`patches/core-epoll-inline-poll.patch`) runs that round from Go's
  `epoll_wait(2)` downcalls, bounding each park to a 100 us slice. The
  round drains the netdev RX ring into `SocketTable`, runs
  `tickTimers`, flushes output frames, and pushes readiness pulses with
  `netkraft_posix_wake()` so Go threads blocked in `epoll_wait(2)` wake
  when the stack state changes. The round holds the shard-0 shim lock,
  snapshots readiness under it, and publishes after dropping it
  [Ticket d331cdc842]. There is no pump thread.
- The ABI bracket batches TX [Ticket 9708d7c1cd]. `nk_shard_run` and
  `nk_shard_run_io` open a batch window around each inline op under
  the shard lock, so every frame one send op emits stages without a
  flush and leaves with one flush and one host notify at op end. With
  the deferred-kick core patch applied (`fetch_deps.sh`), a round or a
  multi-segment send costs one doorbell instead of one per frame.
- The guest takes the static address `10.0.2.15`, the QEMU user-netting
  default. Ports are pinned: the guest listens on `:8080` (the real
  go-httpbin v2.9.2 default, confirmed on the guest console; the
  ticket's opening guess of 9101 does not match this release), and the
  host side forwards `9101` to it.

## Requirements

- Linux x86-64, Git, GNU Make, a C toolchain, `ldc2` (1.36 or 1.43),
  `cpio`, `readelf`, `qemu-system-x86_64`, and a Go toolchain 1.23 or
  newer for the app build (`build_app.sh` finds `$GO`, `go`, or
  `~/sdk/go/bin/go`).
- A Unikraft core checkout at 0.21 (`Ijiraq`). `fetch_deps.sh` clones
  the pinned revision (`65fe4316`, the `samples/spring-boot` pin) into
  `../../.unikraft/unikraft` (the repository root `.unikraft/unikraft`).
  Pass `UK_ROOT=` to build against another tree; the tree must carry
  the merged `posix-*` libs, `ukbinfmt`, `ukvmem`, and `libukpaging`.

## Build and run

```sh
./fetch_deps.sh     # clones app-elfloader + libelf + musl + go-httpbin
                    # into workdir/libs, pins the Unikraft core,
                    # applies the three NetKraft core patches
./build_app.sh      # static Go build -> workdir/bin/go-httpbin
./build_rootfs.sh   # assembles workdir/rootfs: just the binary + dirs
./build_initrd.sh   # packs workdir/initrd.cpio (~4 MB)
make                # builds the unikernel into workdir/build
./run_qemu.sh       # boots QEMU; host 9101 -> guest 8080
```

`make` seeds the kernel configuration once with `defconfig` on a clean
build tree and refreshes it with `olddefconfig` afterwards; it never
re-runs a bare `defconfig`, which would silently drop hand-set values.
The C flags carry `-std=gnu17` and `-Wa,--noexecstack`; the build is
warning-free.

From another host terminal, the five ticket checks:

```sh
curl -sS 'http://127.0.0.1:9101/get?foo=bar'          # 200, JSON echoes foo=bar
curl -sS  http://127.0.0.1:9101/headers               # 200, JSON reflects the request
curl -sS  http://127.0.0.1:9101/ip                    # 200, JSON shows the client IP
curl -sS  http://127.0.0.1:9101/user-agent            # 200, JSON echoes the UA header
curl -sS -o /dev/null -w '%{http_code}\n' \
     http://127.0.0.1:9101/status/418                 # 418
curl -sS -X POST --data 'netkraft' \
     http://127.0.0.1:9101/post                       # 200, JSON echoes the body
```

The guest console shows the boot banner and `netkraft-go: stack up,
drain runs inline from epoll_wait`, then nothing until requests
arrive: the Go server prints its startup line and then serves
silently. `Ctrl-A X` exits QEMU.

Useful overrides:

```sh
make UK_ROOT=/path/to/unikraft
GO=/path/to/go ./build_app.sh
STRIP=1 ./build_app.sh    # drop Go debug sections (~3 MB smaller binary)
HOST_PORT=19101 MEM=2048 ./run_qemu.sh
APP_ARGS="go-httpbin -port 9101" GUEST_PORT=9101 ./run_qemu.sh
```

## Kernel configuration notes

`defconfig` selects the Linux-ABI set the sample needs on this core
(`posix-*` libs, `syscall_shim`, `ukbinfmt`, paging via
`CONFIG_LIBUKPAGING`, `ukvmem`, devfs with `/dev/urandom`, vfscore +
embedded cpio automount, INFO console level). Points that cost real
debugging time in this sample family:

- `CONFIG_APPELFLOADER_CUSTOMAPPNAME=n` must be written explicitly:
  the symbol defaults to `y`, and with it on, the loader reads the
  program path from `argv[1]` of the kernel command line. With it off,
  the path is compiled in (`VFSEXEC_PATH`) and the rest of the command
  line becomes the guest argv.
- `run_qemu.sh` passes `-cpu qemu64,+pdpe1gb,+rdrand,+rdseed`.
  libukpaging demands 1 GiB page support (`qemu64` does not advertise
  it); ukrandom needs RDRAND/RDSEED entropy, or `uk_random_fill_buffer`
  fails with `-ENODEV` while loading the guest ELF.
- `CONFIG_AUXSTACK_SIZE_PAGE_ORDER=8` (1 MiB): the syscall-shim handler
  code for a guest thread runs on that thread's *auxiliary* stack. The
  default 64 KiB overflows once the NetKraft poll/recv handler chain
  runs deep on the first real request (same finding as
  `samples/spring-boot`).
- `CONFIG_LIBPOSIX_FDTAB_MAXFDS=4096`: Go's netpoll keeps the epoll
  descriptor plus every connection open; the default 64 hits ENFILE.
- `CONFIG_LIBUKTEST_ALL=n` and `UK_CFLAGS=-std=gnu17` keep the build
  warning-free.
- The boot log carries one `rt_sigaction.c: ks_flags: SA_RESTART not
  supported, ignoring` warn per Go `signal.Notify` registration. The
  fork's posix-process does not implement `SA_RESTART`; Go retries the
  interrupted syscall itself, so the noise is benign.
- The sample boots one vCPU against the pinned core. SMP works on this
  fork but the shared-heap crashes are owned on the Unikraft-SMP
  tracker (`dfd7bc97f0`, `279f08bafe`, `d331cdc842`, `6cbd4d0fce`);
  single CPU is the supported shape.

## Known limits

- Single vCPU, cooperative scheduler: functional sample only, no
  throughput target. Go threads time-share on the cooperative
  scheduler; the inline drain round runs on 100 us epoll park slices.
  The msi A/B (msi `~/projects/task/ab-go-inline-poll`) measured this
  shape at +3.8% req/s versus the earlier pump-thread shape at wrk c1
  under TCG, and it removed the 56 ms echo-RTT outliers. [Ticket
  dc1f97d471]
- No `/proc` filesystem in the guest. Go falls back where it can; the
  runtime does not need it for these endpoints.
- `fork()` into a new address space is not supported by this fork's
  posix-process (only `CLONE_VM` threads). go-httpbin does not fork.
- NetKraft's socket shim has 16 descriptor slots (8 UDP, 8 TCP, see
  `POSIX_MAX_*_SOCKETS` in `src/netkraft/posix/socket.d`). That is
  plenty for a curl session; it is not a production connection table.
- The QEMU hostfwd is TCP-only, like the other samples.
- App responses that need more than one segment stall on the
  guest-serve path: `GET /get?q=<800 chars>` never returns a byte
  while the 100-char form works, and echo bodies over one MSS fail
  the same way. Filed as its own defect ticket `b6e694596f` with the
  pcap and repro; the five acceptance checks pass because their
  responses fit one segment.
- If the Go runtime faults, treat it as a posix-process/NetKraft seam
  defect, not an app defect: the paths to watch are `clone` and
  `rt_sigaction` (SIGURG preemption), `epoll_wait` (netpoll), `futex`,
  and `mmap`. File such a find as its own defect ticket.

## Memory footprint

Measured on the msi rig with the stripped build (`STRIP=1`) at
`MEM=1024` (MiB guest RAM), QEMU 10.2 TCG, hostfwd user-net:

| Point | QEMU process RSS |
| :-- | :-- |
| After warm-up (first 200 OK) | 206 MiB |
| After 100 GET + echo POST attempts | 218 MiB |

The RSS includes the QEMU device model; the guest's own touched RAM
is what the drain round, musl, the loader, the Go heap arena, and the ring
buffers fault in during that run. On-disk: kernel 28 MiB (embeds the
8.3 MiB initrd). The Go server itself stays small: httpbin keeps no
state between requests.

## Files

| Path | Purpose |
| :-- | :-- |
| `Makefile` | Drives the Unikraft build against `UK_ROOT`, app = patched app-elfloader. |
| `defconfig` | Kernel config: Linux ABI + paging + ukvmem + NetKraft, no lwip. |
| `runtime.d` | NetKraft bring-up and the inline RX/TX/timer drain round (D). |
| `patches/app-elfloader-netkraft.patch` | Stack bring-up hook in `main()`, build rules, LIBNETKRAFT selects. |
| `patches/core-epoll-inline-poll.patch` | Core patch, shared with `samples/nginx`: posix-poll epoll gains the weak inline-drain call site [Ticket aee47b1377]. Applied by `fetch_deps.sh`. |
| `patches/core-virtio-deferred-kick.patch` | Core patch, shared with `samples/nginx`: the virtio driver defers its doorbell to `virtio_netdev_tx_flush`, so one flush or one batched op costs one host notify instead of one per frame [Ticket 9708d7c1cd]. Applied by `fetch_deps.sh`; the shim falls back to per-frame notifies when the patch is absent. |
| `patches/core-pit-block-underflow.patch` | Core patch, shared with `samples/nginx`: the KVM clock block path subtracts an expired deadline unsigned. The wrap arms the PIT for its full 65535-tick range, so a short park sleeps 54.9 ms and every burst request behind it stalls. The patch returns on an expired deadline [Ticket fdbcf2a4d4]. Applied by `fetch_deps.sh`; unpatched cores keep the old sleep behavior. |
| `patches/musl-uktsd-guard.patch` | musl glue guard shared with `samples/spring-boot`. |
| `fetch_deps.sh`, `build_app.sh`, `build_rootfs.sh`, `build_initrd.sh`, `run_qemu.sh` | Setup, Go build, packaging, launch. |
| `workdir/` | Cloned ports, Go binary, rootfs, initrd, kernel build. Not tracked. |

Built and verified on the msi rig at `-smp 1`, QEMU user-net, against
trunk with this ticket. [Ticket 89842c4acf]
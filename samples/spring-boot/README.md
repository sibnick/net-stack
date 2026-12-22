# Spring Boot on NetKraft (JVM in Unikraft)

Sample: a **real HotSpot JVM** (distro OpenJDK 25, glibc build) running
**inside** a Unikraft unikernel on the Linux binary-compatibility
layer, serving a **Spring Boot 4.2 web app** over the NetKraft D
network stack. No lwIP and no Linux kernel is involved.

```
 host                                   unikernel
 curl http://127.0.0.1:8080/              elfloader: loads /usr/lib/jvm/.../bin/java
      |                                   (glibc ld.so -> libjli -> libjvm, HotSpot)
 QEMU user-net, hostfwd 8080 -> 80          |
      |                                   Spring Boot / Tomcat threads
 virtio-net-pci  <--------------->     syscall shim (Linux ABI)
                                            |
                                runtime.d pump thread: RX ingest,
                                timer tick, TX flush (netkraft stack)
```

## How it fits together

- `app/` is a plain Spring Boot web app (Spring Boot 4.2, Java 25).
  Nothing in it knows about Unikraft. It is packed as a normal fat jar.
- The guest root filesystem (`build_rootfs.sh`) ships a **jlink runtime
  image** of this host's OpenJDK 25 (the modules a Spring Boot web app
  needs, ~60 MB; `FULL_JDK=1` ships the whole distro JDK instead), plus
  the glibc runtime libraries under the same absolute paths as on the
  host, like the `unikraft/catalog` java images and the
  `website/benchmarks/java-vertx` recipe. `run_qemu.sh` passes the
  rootfs with `-initrd`; vfscore unpacks it into a ramfs root at boot.
- The app is the external [app-elfloader](https://github.com/unikraft/app-elfloader)
  template, pinned and patched by `fetch_deps.sh`
  (`patches/app-elfloader-netkraft.patch`). The patch starts the
  NetKraft stack and a pump thread in `main()` before the JVM ELF is
  loaded, and compiles `runtime.d` (the D pump) into the app.
- The JVM is an unmodified Linux x86-64 ELF. glibc's `ld.so` (carried
  in the rootfs) resolves the shared libraries; `pthread_create`
  becomes `clone(CLONE_VM)` on the posix-process layer; locks become
  `futex` waits; Tomcat's polling loop becomes `epoll_*` syscalls.
- Every socket syscall ends in `src/netkraft/plat/unikraft/posix_netsock_abi.c`:
  the AF_INET driver NetKraft registers with the posix-socket layer.
  `runtime.d` mirrors the pump of `samples/nginx/runtime.d`: drain the
  netdev RX ring into `SocketTable`, run `tickTimers`, flush output
  frames, and push readiness transitions with `netkraft_posix_wake()`
  so JVM threads blocked in `epoll_wait(2)` wake when the stack state
  changes.
- The guest takes the static address `10.0.2.15`, the QEMU user-netting
  default. The JVM runs with `SerialGC` and one tier of JIT
  (`-XX:TieredStopAtLevel=1`) to keep the thread count small on the
  single-vCPU cooperative guest.

## Requirements

- Linux x86-64, Git, GNU Make, a C toolchain, `ldc2` (1.36 or 1.43),
  Python 3, `cpio`, `qemu-system-x86_64`, and a host JDK 25
  (default `/usr/lib/jvm/java-25-openjdk-amd64`) plus Maven for the
  demo jar (`build_app.sh` finds `mvn` or a cached wrapper dist).
- A Unikraft core checkout at the fork `integration/smp-scalability`
  tip (`b89b6518`). `fetch_deps.sh` clones the pinned revision into
  `../../.unikraft/unikraft` (the repository root `.unikraft/unikraft`).
  This sample does not bind per-queue `ukallocpool` arenas yet. Pass
  `UK_ROOT=` to build against another tree. It needs the merged
  `posix-*` libs, `ukbinfmt`, `ukvmem`, and `libukpaging`. The pin
  carries the paging fixes (former mirror issues 1 and 2), so the
  non-SMP build compiles again [Ticket 4ccaf9abc8].

## Build and run

```sh
./fetch_deps.sh     # clones app-elfloader + libelf + musl into workdir/libs,
                    # pins the Unikraft core, applies both patches below
./build_app.sh      # maven package: app/target/netkraft-demo.jar
./build_rootfs.sh   # assembles workdir/rootfs: JVM + glibc libs + etc + jar
./build_initrd.sh   # packs workdir/initrd.cpio (~85 MB)
make                # builds the unikernel into workdir/build
./run_qemu.sh       # boots QEMU; host 8080 -> guest 80
```

From another host terminal:

```sh
curl -sS http://127.0.0.1:8080/
curl -sS http://127.0.0.1:8080/api/status
```

The page should come back with the `Spring Boot on NetKraft` body, and
`/api/status` reports the JVM version. The guest console shows the
boot banner, `netkraft-spring: pump running`, then the
Spring Boot startup log. Boot takes longer than the nginx sample: the
initrd unpacks ~85 MB and HotSpot class loading is demand-paged.
`Ctrl-A X` exits QEMU.

Useful overrides:

```sh
make UK_ROOT=/path/to/unikraft
JVM_SRC=/usr/lib/jvm/java-25-openjdk-amd64 ./build_rootfs.sh
FULL_JDK=1 ./build_rootfs.sh   # ship the whole JDK, not a jlink image
HOST_PORT=9080 MEM=4096 ./run_qemu.sh
JAVA_ARGS="java -Xmx512m -jar /app/netkraft-demo.jar --server.port=8080" ./run_qemu.sh
```

## Kernel configuration notes

`defconfig` selects the Linux-ABI set the sample needs on this core
(`posix-*` libs, `syscall_shim`, `ukbinfmt`, paging via
`CONFIG_LIBUKPAGING`, `ukvmem`, devfs with `/dev/urandom`, vfscore +
cpio initrd automount, INFO console level). Points that cost real
debugging time:

- `CONFIG_APPELFLOADER_CUSTOMAPPNAME=n` must be written explicitly:
  the symbol defaults to `y` in app-elfloader, and with it on, the
  loader reads the program path from `argv[1]` of the kernel command
  line and mistakes a JVM flag for a filename. With it off, the path
  is compiled in (`VFSEXEC_PATH`) and the rest of the command line
  becomes the `java` argv.
- `run_qemu.sh` passes `-cpu qemu64,+pdpe1gb,+rdrand,+rdseed`.
  libukpaging demands 1 GiB page support (`qemu64` does not advertise
  it); ukrandom needs RDRAND/RDSEED entropy, or `uk_random_fill_buffer`
  fails with `-ENODEV` while loading the guest ELF.
- `CONFIG_LIBUKPAGING` is on because HotSpot needs real demand paging
  and `mprotect`. Note for other trees: the current `exp-ship` fork tip
  calls the paging TLB fence hooks unguarded from `syscall_shim` and
  `ukschedcoop`, and its paging debug instrumentation only compiles
  with `CONFIG_HAVE_SMP` on, so building this sample against that tip
  does not work yet. The pinned core builds clean with paging, single
  CPU.
- The sample boots one vCPU against the pinned core. SMP works on this
  fork but the scheduler steal work is still in progress; single CPU
  is the supported shape.
- `build_rootfs.sh` ships a plain file `proc/self/exe` that symlinks to
  the `java` binary. The Ubuntu `libjli` launcher resolves the JDK root
  with `readlink("/proc/self/exe")` and `execve`s the result. With no
  procfs, it execs a null path and the kernel's execve asserts. The
  symlink answers the readlink on ramfs; HotSpot falls back for every
  other `/proc` reader.
- The NetKraft glue state in `src/netkraft/posix/{socket,epoll}.d` is
  `__gshared`. D makes module globals thread-local by default, so LDC
  places them in `.tbss`. Before `execve` all unikernel threads share
  the boot TLS block and the socket registration is visible; after
  `execve` each guest thread gets the guest ELF's TLS image, and a TLS
  copy reads null, so every `socket(AF_INET)` fails with `-EAFNOSUPPORT`
  inside the JVM. Process-wide stack state must not be TLS.
- Debug prints from the D side must call the real `_uk_printk`
  signature: `(flags, libid, srcname, srcline, fmt, ...)`. A D
  `extern(C)` declaration that skips the `unsigned int srcline`
  argument misaligns the varargs: `fmt` arrives null and the first
  print faults at address `0x1` ("Cannot deliver SIGSEGV for pf at
  0x1"), killing the whole kernel.
- A posix thread created before the guest image must yield after
  `pthread_create`: the cooperative scheduler runs the child only
  when the parent gives up the CPU. Without one `sched_yield()`, the
  pump thread never reaches its worker marking and the stack has no
  driver after `execve`.
- `CONFIG_AUXSTACK_SIZE_PAGE_ORDER=8` (1 MiB): the syscall-shim handler
  code for a guest thread runs on that thread's *auxiliary* stack, not
  on its own thread stack. The default 16 pages (64 KiB) overflow part
  way through the first HTTP request once the NetKraft poll/recv
  handler chain runs deep: the fault lands on the aux stack guard page,
  SIGSEGV cannot be delivered, and the kernel panics around ten seconds
  before anything looks wrong on the wire. A guest `-Xss` flag never
  touches this size; it is a kernel-side allocation.
- `CONFIG_LIBSYSCALL_SHIM_STRACE=n`: per-syscall strace prints tens of
  thousands of console lines during JVM startup and starves the
  cooperative single-vCPU guest. Flip it to `y` only when debugging a
  guest syscall sequence.

## Known limits

- Single vCPU, cooperative scheduler: request throughput is modest.
  JVM threads time-share through the pump's 1 ms yield.
- No `/proc` filesystem in the guest. HotSpot falls back where it can;
  a few diagnostics print warnings at boot.
- `fork()` into a new address space is not supported by this fork's
  posix-process (only `CLONE_VM` threads). Spring Boot does not fork.
- NetKraft's socket shim has 16 descriptor slots (8 UDP, 8 TCP, see
  `POSIX_MAX_*_SOCKETS` in `src/netkraft/posix/socket.d`). That is
  plenty for a browser session; it is not a production connection
  table.
- The QEMU hostfwd is TCP-only, like the other samples. ICMP echo from
  the host does not answer (SLIRP limitation; see `samples/nginx`).
- Boot time is dominated by the ~85 MB initrd unpack and JVM class
  loading on demand-paged memory.

## Files

| Path | Purpose |
| :-- | :-- |
| `app/` | Spring Boot demo source (pom.xml + two controllers). |
| `Makefile` | Drives the Unikraft build against `UK_ROOT`, app = patched app-elfloader. |
| `defconfig` | Kernel config: Linux ABI + paging + ukvmem + NetKraft, no lwip. |
| `runtime.d` | NetKraft bring-up and the RX/TX/timer pump (D). |
| `patches/app-elfloader-netkraft.patch` | Stack + pump start hook in `main()`, build rules, LIBNETKRAFT selects. |
| (upstream) | The posix worker API (`uk_posix_pthread_set_worker`) and the execve survival guard are upstream in the pinned core; `core-netkraft-worker.patch` is no longer shipped or applied [Ticket 4ccaf9abc8]. |
| `fetch_deps.sh`, `build_app.sh`, `build_initrd.sh`, `run_qemu.sh` | Setup, jar build, packaging, launch. |
| `build_rootfs.sh` | jlink JVM image + glibc libs + etc + jar -> workdir/rootfs. |
| `workdir/` | Cloned ports, rootfs, initrd, kernel build. Not tracked. |
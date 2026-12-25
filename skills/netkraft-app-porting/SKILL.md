---
name: netkraft-app-porting
description: Step-by-step guide for porting Linux applications (Go, Node.js, Python, JVM, Rust, C) or native Unikraft apps onto Unikraft + NetKraft using CONFIG_LIBNETKRAFT_AUTO_RUNTIME and samples/common.
---

# Porting Applications to Unikraft + NetKraft

Use this skill when adding a new application or sample under `samples/`. It covers the standard `samples/common/` workflow, compile-time `CONFIG_LIBNETKRAFT_AUTO_RUNTIME` options, rootfs assembly, QEMU/KVM testing, and NetKraft vs Linux benchmarking.

---

## 1. Choose an Integration Pattern

Pick the pattern that matches your application:

| Pattern | When to Use | Examples | Required Files |
| :--- | :--- | :--- | :--- |
| **ELF-loader guest** (default) | Linux binaries or runtimes (Go, Node.js, Python, JVM, Rust) | `go-gin`, `nodejs`, `python-tornado`, `spring-boot` | `Makefile` (3 lines), `defconfig.app`, `sample.env`, `build_rootfs.sh`, `run_qemu.sh`, `bench_vs_linux.sh`, `app/` |
| **Native Unikraft app** | C/C++ library ports linked directly into the unikernel | `nginx` | `Makefile`, `Config.uk`, `Makefile.uk`, `main.c`, `defconfig*`, `rootfs/` |
| **Custom bare-metal D/C** | Zero-POSIX custom poll loops using `SocketTableT` / `SocketShardT` directly | `ena-sharded`, `tfb-ena`, `http-serve` | Custom `guest*.d` with `CONFIG_LIBNETKRAFT_AUTO_RUNTIME=n` |

Do not copy `runtime.d`, `patches/`, `fetch_deps.sh`, or `build_initrd.sh` into a new sample. All of those live in `libnetkraft` and `samples/common/`.

---

## 2. Quickstart: New ELF-Loader Sample (5 Minutes)

Create `samples/<app>/` with these files:

### A. `Makefile` (3 lines)

```makefile
# <App> on NetKraft sample.
EMBED_INITRD := 0          # Use 1 for small static binaries (EINITRD), 0 for external -initrd
include ../common/elfloader.mk
```

### B. `defconfig.app` (5–12 lines)

`elfloader.mk` merges `samples/common/defconfig.elfloader` with `defconfig.app`. List only the overrides your app needs:

```kconfig
# <App> sample overrides (merged onto samples/common/defconfig.elfloader).
CONFIG_APPELFLOADER_VFSEXEC_PATH="/usr/bin/<binary>"
CONFIG_LIBPOSIX_ENVIRON_ENVP4="KEY=VALUE"

# Pick one initrd mode:
CONFIG_LIBVFSCORE_AUTOMOUNT_CI_INITRD=y     # External -initrd (EMBED_INITRD := 0)
# CONFIG_LIBVFSCORE_AUTOMOUNT_CI_EINITRD=y  # Embedded cpio (EMBED_INITRD := 1)

# Optional NetKraft compile-time features:
CONFIG_LIBNETKRAFT_SERVE_LIMITS=y           # 2048 TCP slots, 1024 listen backlog
CONFIG_LIBNETKRAFT_IPV6=y                   # Dual-stack IPv4 + IPv6 (NDP)
```

### C. `sample.env`

```sh
SAMPLE_NAME="<app>"
BENCH_TITLE="<App> Dual-Stack (IPv4 + IPv6)"
EMBED_INITRD=0
APP_ARGS="<binary> /app/<entrypoint>"
LINUX_EXEC="/usr/bin/<binary> /app/<entrypoint>"
LINUX_ENV="export KEY=VALUE"
BENCH_PROTOS="ipv4 ipv6"
```

### D. `run_qemu.sh` and `bench_vs_linux.sh` (2-line wrappers)

```sh
#!/bin/sh
exec "$(dirname -- "$0")/../common/run_qemu.sh" "$(dirname -- "$0")" "$@"
```

```sh
#!/bin/sh
exec "$(dirname -- "$0")/../common/bench_vs_linux.sh" "$(dirname -- "$0")" "$@"
```

Make both executable with `chmod +x`.

### E. `build_rootfs.sh`

Extract a **PIE (`ET_DYN`)** binary and its shared libraries (Alpine musl images ship compact PIE binaries). Always unset host proxy variables inside container commands and call `../common/rootfs_etc.sh "$ROOTFS"` for `/etc/*`:

```sh
#!/bin/sh
set -eu
SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS="$SAMPLE_DIR/workdir/rootfs"

rm -rf "$ROOTFS"
mkdir -p "$ROOTFS/usr/bin" "$ROOTFS/usr/lib" "$ROOTFS/lib" "$ROOTFS/app" "$ROOTFS/proc/self"

# Extract PIE binary + musl runtime + app files here...
# Unset http_proxy/https_proxy inside container if installing packages.

ln -sf /usr/bin/<binary> "$ROOTFS/proc/self/exe"
"$SAMPLE_DIR/../common/rootfs_etc.sh" "$ROOTFS"
du -sh "$ROOTFS"
```

---

## 3. Compile-Time Auto-Runtime Options (`Config.uk`)

`libnetkraft` compiles `src/netkraft/plat/unikraft/runtime.d` and `runtime_init.c` when `CONFIG_LIBNETKRAFT_AUTO_RUNTIME=y`. The runtime starts before `main()` via a C constructor inside `ukboot`'s `do_main()`. Unused paths compile out at zero cost.

| Kconfig Symbol | Default | Purpose |
| :--- | :---: | :--- |
| `CONFIG_LIBNETKRAFT_AUTO_RUNTIME` | `n` | Enable built-in runtime and C constructor startup. |
| `CONFIG_LIBNETKRAFT_MODE_INLINE_EPOLL` | `y` | Single-shard inline epoll drain (zero pump thread). Best for Go, Node.js, Python, nginx. |
| `CONFIG_LIBNETKRAFT_MODE_FFM_MQ` | `n` | 1..4 hardware-queue `SocketShardT` + FFM v3 ABI (`NETKRAFT_FFM_TABLE`) + fallback pump thread. |
| `CONFIG_LIBNETKRAFT_SERVE_LIMITS` | `n` | 2048 TCP descriptors, 1024 listen backlog (instead of 64). |
| `CONFIG_LIBNETKRAFT_IPV6` | `n` | Dual-stack `Ipv6Stack` + proactive NDP for gateway `fd00::2`. |
| `CONFIG_LIBNETKRAFT_DEFER_TX_FLUSH` | `y` | Batch up to 16 TX frames before ringing doorbell. Set `n` for immediate flush (`nginx`). |
| `CONFIG_LIBNETKRAFT_ARP_GCP_STATIC` | `n` | Seed GCP encoded-MAC (`42:01:<gw>`) static ARP instead of ARP request. |
| `CONFIG_LIBNETKRAFT_DRIVER_RING_SIZE` | `n` | Pass `(0, 0)` to `device.init()` so drivers like GCP gVNIC choose ring size. |
| `CONFIG_LIBNETKRAFT_SELFTEST` | `y` | Run `netkraft_posix_selftest()` at boot. |
| `CONFIG_LIBNETKRAFT_DIAG` | `n` | Print 2-second counters-only tail diagnostics. |
| `CONFIG_LIBNETKRAFT_DEFAULT_IPV4` | `"10.0.2.15"` | Fallback guest IPv4 when `uknetdev` einfo is absent. |

---

## 4. Build, Run, and Benchmark Workflow

```sh
cd samples/<app>
make deps          # Clones/patches shared libs into samples/.deps/ once
./build_rootfs.sh  # Builds workdir/rootfs
make initrd        # Packs workdir/initrd.cpio via samples/common/build_initrd.sh
make -j$(nproc)    # Merges defconfig, seeds tarball cache, builds unikernel
./run_qemu.sh      # Boots via passt (IPv4 127.0.0.1:3000 + IPv6 [::1]:3000)
```

To benchmark against Linux on a KVM host (e.g., `msi`):

```sh
DUR=10s WARMUP=2s ./bench_vs_linux.sh
```

Override `NK_BIN`, `NK_INITRD`, `LINUX_KERNEL`, `LINUX_INITRD`, or `BENCH_PROTOS="ipv4"` as environment variables when running on a remote benchmark host.

---

## 5. Common Gotchas and Fixes

| Symptom | Root Cause | Fix |
| :--- | :--- | :--- |
| `ELF executable is not position-independent` | Guest binary is `ET_EXEC` (common on Debian/Ubuntu packages). | Use Alpine musl images or compile Go with `CGO_ENABLED=0 go build -buildmode=pie`. Check with `readelf -h <bin> \| grep Type:`. |
| `musl-1.2.3.tar.gz: No such file` in offline build | Unikraft tried to `wget` musl into a fresh `UK_BUILD`. | `elfloader.mk` and `unikraft.mk` auto-seed from `samples/.deps/cache/`. Place tarballs there once. |
| `ProxyError` inside `podman`/`docker` during `build_rootfs.sh` | Host `http_proxy`/`https_proxy` points to `127.0.0.1`. | Run `unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY` inside the container shell. |
| Slow cold boot on interpreted languages (Python, Ruby) | `ukcpio` unpacks thousands of tiny source files into `ramfs`. | Strip `test/`, `pip`, `tkinter`, and consider zipimport (e.g., `python312.zip`) to reduce file count. |
| Guest listens only on IPv4 or only on IPv6 | App bound `0.0.0.0` or set `IPV6_V6ONLY=1`. | Bind `::` with `IPV6_V6ONLY=0` and enable `CONFIG_LIBNETKRAFT_IPV6=y`. |
| Per-request serial log kills throughput | App access logging writes to stdout/serial on every request. | Disable access logs in benchmark servers (e.g., `GIN_MODE=release`, Tornado `log_function=lambda _: None`). |
| `ENFILE` under wrk load (`c=64` or `c=256`) | Default descriptor limit is too small. | Keep `CONFIG_LIBPOSIX_FDTAB_MAXFDS=4096` (in `defconfig.elfloader`) and set `CONFIG_LIBNETKRAFT_SERVE_LIMITS=y`. |

---

## 6. Native Unikraft Apps (`samples/common/unikraft.mk`)

For C libraries linked directly into Unikraft (like `samples/nginx`):
1. Select `LIBNETKRAFT` and `LIBNETKRAFT_AUTO_RUNTIME` in `Config.uk`.
2. Keep `Makefile.uk` minimal (only your `main.c`, no `runtime.d` or `posix_selftest.c`).
3. Do not call `netkraft_*_init()` in `main.c` — the auto-runtime constructor runs before `main()`.
4. Include `../common/unikraft.mk` in `Makefile` and support cloud targets (`qemu`, `smp`, `ec2`, `gcp`) via `UK_DEFCONFIG` and `EXTRA_LIBS` rather than duplicating sample directories.

# Python Tornado on NetKraft

Dual-stack (IPv4 + IPv6) Python 3.12 Tornado HTTP server running on Unikraft
with NetKraft's built-in auto-runtime (`CONFIG_LIBNETKRAFT_AUTO_RUNTIME=y`)
and `samples/common/elfloader.mk`.

This sample contains no custom `runtime.d`, no `patches/`, and no
`fetch_deps.sh`.

## Build

```sh
cd samples/python-tornado
make deps
./build_rootfs.sh
make initrd
make -j$(nproc)
```

## Run

```sh
./run_qemu.sh
```

## Benchmark vs Linux

```sh
./bench_vs_linux.sh
```

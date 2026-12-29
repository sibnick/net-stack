# micro-httpd

A micro HTTP server that reproduces the `apex` 1.3 benchmark entry from
[the-benchmarker/web-frameworks](https://github.com/the-benchmarker/web-frameworks)
(`c/apex/server.c`). Apex is the top entry of that benchmark. Apex itself
cannot run as a unikernel: it is a Linux io_uring reverse proxy. This
sample serves the same routes, port, and responses from one small C
binary, so the network stack becomes the measured variable.
[Ticket b726e4f015]

## Routes

| Method | Path        | Response              |
| :----- | :---------- | :-------------------- |
| GET    | `/`         | 200, empty body       |
| GET    | `/user/:id` | 200, body is `:id`    |
| POST   | `/user`     | 200, empty body       |
| *      | *           | 404 (400 on bad form) |

Port 3000, HTTP/1.1 keep-alive, pipelined requests supported.

## Why one app for every stack

The app uses only POSIX sockets and level-triggered epoll. Both the
NetKraft AF_INET driver and lib-lwip register AF_INET through
`lib/posix-socket`, so the same `micro_httpd.c` builds against either
stack with no source changes. The build variant selects the stack and
the Unikraft core, never the app code.

## Build variants

`variants.toml` drives the stack x core matrix used by `nktest`, plus a
native baseline:

| Variant           | Core                        | Stack    |
| :---------------- | :-------------------------- | :------- |
| `linux-gcc`       | none (native Linux)         | kernel TCP |
| `fork-netkraft`   | sibnick/unikraft `c9c234324`| NetKraft |
| `staging-netkraft`| upstream staging `e5997419a`| NetKraft |
| `fork-lwip`       | sibnick/unikraft `c9c234324`| lib-lwip |
| `staging-lwip`    | upstream staging `e5997419a`| lib-lwip |

Manual builds use the sample `Makefile`:

```sh
make host            # native Linux binary (workdir/host/micro_httpd)
make deps            # fetch pinned lib-lwip into samples/.deps
make                 # NetKraft on the pinned fork
make STACK=lwip      # lib-lwip on the pinned fork
make UK_ROOT=~/projects/unikraft-staging STACK=lwip UK_BUILD=workdir/build-staging-lwip
```

The staging core checkout:

```sh
git clone https://github.com/unikraft/unikraft.git ~/projects/unikraft-staging
git -C ~/projects/unikraft-staging checkout e5997419a9663a9595edf4aa57d721f37308fc8c
```

## Run locally

```sh
./run_qemu.sh            # netkraft build, passt, host 127.0.0.1:3000
./run_qemu.sh lwip       # lwip build
HOST_PORT=8080 ./run_qemu.sh
```

## Benchmark with nktest

The msi matrix runs the full 2x2 at 1 vCPU and 1 queue. It benches each
of the three routes with wrk and gates every kernel with a local
preflight smoke before syncing it to the remote host:

```sh
tools/nktest/nktest.py run --matrix tools/nktest/matrices/micro-httpd-msi.toml --run-id micro-httpd-c64
tools/nktest/nktest.py run --matrix tools/nktest/matrices/micro-httpd-msi.toml --conns 256 --run-id micro-httpd-c256
tools/nktest/nktest.py run --matrix tools/nktest/matrices/micro-httpd-msi.toml --conns 512 --run-id micro-httpd-c512
```

The native Linux baseline uses its own matrix. It builds the same
source with gcc and runs it directly on msi, benched over loopback:

```sh
tools/nktest/nktest.py run --matrix tools/nktest/matrices/micro-httpd-linux-msi.toml --run-id micro-httpd-linux-c64
```

Two more arms close the comparison. `micro-httpd-linuxqemu-msi.toml`
boots Linux as a QEMU guest (msi's own kernel + this sample's
`initramfs-linux.cpio`) under the unikernel cells' exact topology.
`micro-httpd-nk-host-msi.toml` runs the NetKraft host-platform binary
(`samples/micro-httpd-host`) natively on msi over the `nktap0` TAP device:
NetKraft as a userspace stack, no unikernel, no QEMU.

Results land in `build/nktest/<run-id>/summary.{json,md}`.

## Notes

- On lib-lwip the socket API needs `CONFIG_LWIP_THREADS=y`: the lwIP
  core runs as its own thread and owns the netif. DHCP supplies the
  address (passt runs a DHCP server).
- On the fork core the deferred virtio TX doorbell requires every TX
  submitter to flush. `samples/common/patches/lib-lwip/` adds that
  flush to lib-lwip's `uknetdev_output`. The symbol is weak, so the
  same patch links unchanged on upstream staging. [Ticket b726e4f015]
- `CONFIG_LIBNETKRAFT_SELFTEST=n`: the boot selftest expects the fork
  core epoll hook and would only add boot noise on staging.

# NetKraft nginx on Google Cloud gVNIC

This sample runs nginx inside a Unikraft unikernel. NetKraft serves
AF_INET sockets. The image does not use lwIP or Linux networking.

The network path is:

```
Ubuntu client                         Unikraft unikernel
curl or wrk  <---- gVNIC ---->  nginx_main
                                  |
                                  +-> NetKraft AF_INET driver
                                  |
                                  +-> polled gVNIC RX/TX
```

## Build inputs

- A net-stack checkout with this sample.
- A unikraft-gcp checkout with `drivers/gve` and its pinned Unikraft core.
- LDC 1.43.0. Source `/home/nikolay/dlang/ldc-1.43.0/activate` first.
- Git, GNU Make, a C toolchain, Python 3, and `cpio`.

The sample uses the NetKraft inline epoll drain. `fetch_deps.sh` applies
the lib-nginx LTS, NetKraft backend, and epoll patches. The pinned
upstream core provides the inline-poll hook and deadline handling
[Ticket 83a062dd409f], so no local core epoll patch is applied.

## Build

From the unikraft-gcp checkout:

```sh
./scripts/prepare-unikraft.sh
```

From this sample directory:

```sh
export GCP_ROOT=/path/to/unikraft-gcp
export UK_ROOT="$GCP_ROOT/.unikraft/unikraft"
./fetch_deps.sh
make -j"$(nproc)"
```

The kernel is written to `build/nginx-gcp_qemu-x86_64`. The initrd is
written to `initrd.cpio`.

`GCP_ROOT` selects the unikraft-gcp checkout. `UK_ROOT` selects its core.
`GVE_ROOT` can override `drivers/gve` independently. `UK_BUILD` and
`UK_DEFCONFIG` can select another build directory or configuration.

## GCP smoke run

From the unikraft-gcp checkout:

```sh
NETSTACK_ROOT=/path/to/net-stack \
  scripts/gcp_run_nginx_netkraft.sh <run-id>
```

The runner builds the image, starts a `c3-standard-4` target and an
Ubuntu client, and requires two markers:

- `GATE_NETKRAFT_BOOT_PASS` on the target serial console.
- `GATE_NGINX_SMOKE_PASS status=200 marker=ok` on the client serial console.

The runner uses internal-only firewall rules. It tears down its resources
and stores the serial evidence in Fossil unversioned storage.

## Addressing

The initial image uses the runner defaults:

| Item | Value |
| :--- | :--- |
| Guest | `10.150.0.10/20` |
| Gateway | `10.150.0.1` |
| Client | `10.150.0.11` |
| HTTP port | `80` |

`runtime.d` seeds static ARP entries for the gateway and client. GCP routes
these frames through its virtual gateway with MAC `42:01` followed by the
gateway IPv4 bytes. Custom IP plans require matching changes in
`runtime.d` and the runner.

## Current limits

- The initial config uses one vCPU and polled RX. APIC and dispatcher
  threads are disabled.
- gVNIC TX and RX checksum offload is enabled. TSO4 is not advertised by
  this driver, so NetKraft uses software segmentation.
- QEMU cannot emulate gVNIC. Host validation covers compilation and the
  existing NetKraft tests. The cloud run is the end-to-end validator.
- Multi-queue and SMP scaling are not enabled in this first image.
- Ticket `4ccaf9abc8` records EC2/ENA `ena-sharded` results, not a matching
  nginx workload. A later wrk comparison must state that difference or
  use a matching EC2 nginx run.

## Files

| Path | Purpose |
| :--- | :--- |
| `Makefile` | Builds against the GCP core and gVNIC driver. |
| `defconfig` | Single-vCPU NetKraft/gVNIC configuration. |
| `main.c` | NetKraft init, boot marker, and nginx entry. |
| `runtime.d` | NetKraft pump, GCP addressing, and static ARP. |
| `rootfs/nginx/` | nginx configuration and test page. |
| `fetch_deps.sh` | Fetches and patches nginx and musl; uses the upstream core hook. |
| `build_initrd.sh` | Packs the root filesystem. |

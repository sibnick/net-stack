# Node.js 24 on NetKraft (Dual-Stack IPv4 + IPv6 in Unikraft)

Sample: **Node.js v24.24.0** (`node:http`) HTTP benchmark server matching the
Vert.x / Go Gin benchmark endpoints (`the-benchmarker/web-frameworks` contract),
running **inside** a Unikraft unikernel on the Linux binary-compatibility layer
and served by the **NetKraft D dual-stack (IPv4 + IPv6) network stack** with
`ServeLimits` (2048 TCP descriptors, 1024 listen backlog) and inline
`epoll_wait` draining.

The server binds a single dual-stack `AF_INET6` wildcard socket (`[::]:3000`,
`IPV6_V6ONLY=0`) and serves both IPv4 (`10.0.2.15`) and native IPv6
(`fd00::15` + link-local `fe80::5054:ff:fe12:3456`) traffic concurrently.

## Endpoints (port 3000)

- `GET /` — `200 OK`, empty body
- `GET /user/:name` — `200 OK`, echoes `:name`
- `POST /user` — `200 OK`, empty body

## Build and run

```sh
./fetch_deps.sh
./build_rootfs.sh   # extracts PIE node:24-alpine binary + musl libs
./build_initrd.sh
make
./run_qemu.sh       # dual-stack via passt (IPv4 127.0.0.1:3000 + IPv6 [::1]:3000)
```

Verify both IPv4 and IPv6 endpoints:

```sh
# IPv4
curl -sS -i http://127.0.0.1:3000/
curl -sS    http://127.0.0.1:3000/user/alice
curl -sS -i -X POST http://127.0.0.1:3000/user

# IPv6
curl -6 -sS -i http://[::1]:3000/
curl -6 -sS    http://[::1]:3000/user/alice
curl -6 -sS -i -X POST http://[::1]:3000/user
```

## Performance benchmark (NetKraft vs minimal Linux, IPv4 & IPv6)

Run `./bench_vs_linux.sh` to compare the exact same PIE Node.js v24.24.0 binary
and `/app/server.js` on NetKraft (Unikraft) vs minimal Linux
(`vmlinuz-6.8.0-151-generic`), 1 vCPU, 2048 MB RAM, QEMU/KVM modern
`virtio-net-pci`, `passt` L2/L3 dual-stack backend (`MTU 1500`), `wrk -t4 -d15s
--latency` after a `3s` warmup, fresh VM per cell.

Measured 2026-12-25 (`0` non-2xx, `0` socket errors, `0` crashes across all 20 cells):

### IPv4 (`127.0.0.1` -> `10.0.2.15:3000`)

| Endpoint | Conns | NetKraft req/s | Linux req/s | Ratio | NetKraft p50 / p99 | Linux p50 / p99 |
| :--- | ---: | ---: | ---: | ---: | :---: | :---: |
| `GET /` | 32 | **162,779** | 119,711 | **1.36×** | 171 µs / 2.54 ms | 209 µs / 2.06 ms |
| `GET /` | 64 | **189,058** | 126,847 | **1.49×** | 314 µs / 2.05 ms | 427 µs / 2.27 ms |
| `GET /` | 256 | **193,821** | 137,980 | **1.40×** | 1.26 ms / 3.58 ms | 1.77 ms / 4.51 ms |
| `GET /user/alice` | 64 | **182,352** | 123,912 | **1.47×** | 321 µs / 2.34 ms | 427 µs / 3.13 ms |
| `POST /user` | 64 | **186,190** | 135,047 | **1.38×** | 312 µs / 2.17 ms | 385 µs / 2.14 ms |

### IPv6 (`[::1]` -> `[fd00::15]:3000` / link-local)

| Endpoint | Conns | NetKraft req/s | Linux req/s | Ratio | NetKraft p50 / p99 | Linux p50 / p99 |
| :--- | ---: | ---: | ---: | ---: | :---: | :---: |
| `GET /` | 32 | **158,178** | 124,439 | **1.27×** | 178 µs / 1.74 ms | 220 µs / 2.05 ms |
| `GET /` | 64 | **180,006** | 132,973 | **1.35×** | 323 µs / 2.18 ms | 389 µs / 2.39 ms |
| `GET /` | 256 | **202,576** | 144,273 | **1.40×** | 1.31 ms / 3.11 ms | 1.65 ms / 5.99 ms |
| `GET /user/alice` | 64 | **179,787** | 120,960 | **1.49×** | 322 µs / 2.24 ms | 432 µs / 2.43 ms |
| `POST /user` | 64 | **186,395** | 134,259 | **1.39×** | 317 µs / 1.88 ms | 384 µs / 2.34 ms |

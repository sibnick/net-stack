# Live QUIC and HTTP/3 End-to-End Gate Report

This report records the live QUIC and HTTP/3 verification for ticket `fac72b85f7`.
All arms ran unmodified Linux binaries over `LD_PRELOAD=libnetkraft_preload.so`.
Unikraft arms are deferred to keep scope on Linux host mode.

## Pinned Toolchain

The container image `netkraft-tapnet-http3:phase7` builds from `tests/conformance/tools.lock`.

| Component | Version | Notes |
| --- | --- | --- |
| OpenSSL | `3.5.0` | TLS 1.3 and QUIC crypto library |
| nghttp3 | `1.9.0` | HTTP/3 framing for `curl` |
| ngtcp2 | `1.27.1` | QUIC transport for `curl` |
| nginx | `1.28.0` | Built with `--with-http_v3_module` and `--with-http_v2_module` |
| curl | `8.24.0` | Built with `HTTP2`, `HTTP3`, and OpenSSL 3.5.0 |

The preload shim (`src/netkraft/plat/host/preload.c`) compiles inside the image against Debian bookworm glibc `2.36` with `-Wall -Wextra -Werror`.

## Test Topology

The runner creates an isolated veth pair (`nkh0` <-> `nkh1`) inside `--network=none`.

- `nkh0` (NetKraft `raw` backend): `10.88.0.2/24`, `fd00:88::2/64`, MAC `02:00:00:00:00:02`.
- `nkh1` (Linux kernel peer): `10.88.0.1/24`, `fd00:88::1/64`.
- `ethtool -K` disables `tx-udp-segmentation`, `gso`, `gro`, and `tso` on both veth ends.
- `tx-checksumming` stays on so `raw_rx.d` still repairs deferred IPv4 and IPv6 checksums.

## Verified Results

All `raw` arms passed with zero HTTP/3 or HTTP/2 errors.

- **Server IPv4 HTTP/3**: `GET /health`, `POST /echo` (proxied to `127.0.0.1:18080`), and `GET /blob64k` (exact SHA-256) passed.
- **Server IPv4 HTTP/2**: `GET /health` passed over TCP port 443.
- **Server IPv6 HTTP/3**: `GET /health`, `POST /echo`, and `GET /blob64k` (exact SHA-256) passed against `[fd00:88::2]:443`.
- **Server IPv6 HTTP/2**: `GET /health` passed over dual-stack TCP port 443.
- **Telemetry and shutdown**: `tools/nkstat.py show` read live `TCP=1 UDP=2` counters with `RX=17 TX=16`. `SIGTERM` exited cleanly and removed the stats shared-memory file.
- **PCAP headers**: Captured `123` IPv4 UDP/443 frames (`123` with `DF=1`, `TOS=[0]`) and `118` IPv6 UDP/443 frames (`TC=[0]`).
- **Client IPv4 HTTP/3**: Preloaded `curl --http3-only` passed `GET /health`, `POST /echo`, and `GET /blob64k` (exact SHA-256) against native `nginx`.
- **Client IPv6 HTTP/3**: Preloaded `curl --http3-only` passed `GET /health`, `POST /echo`, and `GET /blob64k` (exact SHA-256) against native `[fd00:88::1]:443`.
- **Kernel UDP isolation**: A preloaded UDP client reached `127.0.0.1:15353` on the kernel outside `NETKRAFT_UDP_TARGETS`.
- **AF_XDP arm**: Skipped in the unprivileged rootless container. Run with host root or `CAP_BPF` and `NETKRAFT_H3_XDP=1` to exercise AF_XDP.

## Bugs Found and Fixed

1. **Dual-stack UDP RX demux (`src/netkraft/net/udp/endpoint.d`, `src/netkraft/posix/socket.d`)**: `selectSocketForRx` and `selectSocketForRxV6` did not filter by address family, `IPV6_V6ONLY`, or bound local IP. When `nginx` bound both `10.88.0.2:443` and `[fd00:88::2]:443`, half of inbound flows landed on the wrong socket. Added `setBindFilter` and exact-over-wildcard demux for explicit and implicit IPv4 and IPv6 binds.
2. **Missing `SO_COOKIE` in preload (`src/netkraft/plat/host/preload.c`)**: `nginx 1.28.0` calls `getsockopt(SOL_SOCKET, SO_COOKIE)` for QUIC connection keys. Added a deterministic per-fd `uint64_t` response on promoted UDP sockets.
3. **veth UDP GSO into `AF_PACKET`**: `curl`/`ngtcp2` emits `2400`-byte `UDP_SEGMENT` superpackets on `veth`. Disabling `tx-udp-segmentation` with `ethtool -K` makes the kernel deliver MTU-sized frames to the `raw` socket.

## Reproduction

```bash
make LDC2=~/dlang/ldc-1.43.0/bin/ldc2 test-http3-e2e
```

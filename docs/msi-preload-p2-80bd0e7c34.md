# P2.4 Live Unmodified-Binary LD_PRELOAD Gate on msi

Ticket: `[80bd0e7c34]`
Branch: `feature/80bd0e7c34-msi-preload-gate`
Date: 2026-12-31

## Scope

This gate validates an unmodified Linux `epoll` HTTP server running under `LD_PRELOAD=libnetkraft_preload.so` over `AF_XDP` on `msi`.
The test binary (`epoll_httpd.c`) includes only standard POSIX headers and has zero knowledge of NetKraft.
It serves HTTP on port 3000 (`/user/health`, `/user/<id>`, `/blob/64`) and echoes TCP on port 2222 in one `epoll_wait` loop.

## Environment and Setup

- Host: `msi`
- Kernel: `Linux 7.0.0-56-generic #56-Ubuntu SMP PREEMPT_DYNAMIC x86_64`
- C library: `Ubuntu GLIBC 2.43-2ubuntu2.9`
- Link: 1-queue `veth` pair (`nkp0` at `10.97.0.2/24`, `nkp1` at `10.97.0.1/24` in network namespace `nkp-cli`)
- Offloads: `tx rx tso gso gro off` on both ends
- Preload configuration: `NETKRAFT_BACKEND=xdp`, `NETKRAFT_DEV=nkp0`, `NETKRAFT_IP=10.97.0.2`, `NETKRAFT_MASK=255.255.255.0`, `NETKRAFT_PORTS=3000`, `NETKRAFT_BPF_OBJ=/tmp/nktest-p2-gate/xdp_port_steer.bpf.o`, `NETKRAFT_STATS_PATH=/tmp/nktest-p2-gate/stats.bin`, `NETKRAFT_PCAP=/tmp/nktest-p2-gate/capture.pcap`, `NETKRAFT_SPIN_US=50`
- Load generator: `wrk -t2 -c32 -d8s --latency http://10.97.0.2:3000/user/42`

## Issue Found and Fixed

The first Arm B run completed the TCP handshake and received the 89-byte HTTP GET, then sent `RST+ACK`.
`nm -u epoll_httpd` showed that Ubuntu `gcc -O2` compiled `recv()` into `__recv_chk@GLIBC_2.4` under `_FORTIFY_SOURCE=3`.
Because `libnetkraft_preload.so` did not interpose fortified `*_chk` wrappers, `__recv_chk` called glibc on the dummy `/dev/null` descriptor and returned `ENOTSOCK`.
The server then closed the socket, and NetKraft emitted `RST+ACK` for the unread receive buffer.

To fix this in `src/netkraft/plat/host/preload.c`:

1. Added fortified interposition wrappers `__read_chk`, `__recv_chk`, `__recvfrom_chk`, `__poll_chk`, and `fcntl64`.
2. Parsed `NETKRAFT_SPIN_US` (default `50`) so `do_epoll_wait()` spins before falling back to a 1 ms kernel wait or 200 us sleep.
3. Added `max_slot` tracking on `struct nk_ep_table` so `collect_nk_epoll_events()` scans only occupied slots instead of all 4096 entries.

All 5 new symbols (`__read_chk`, `__recv_chk`, `__recvfrom_chk`, `__poll_chk`, `fcntl64`) appear as exported `T` symbols in `build/libnetkraft_preload.so`.
Local `preload`, `test-preload`, `test`, and `test-unikraft` (906 symbols within the 40960-byte limit) all pass.

## Results

| Metric | Arm A (Native Linux) | Arm B (`LD_PRELOAD` AF_XDP 1q) |
| :--- | ---: | ---: |
| Requests/sec | 112,883.17 | 96,313.95 |
| Total requests (8 s) | 903,087 | 780,137 |
| Transfer/sec | 10.33 MB | 8.82 MB |
| Latency avg | 278.34 us | 331.60 us |
| Latency p50 | 259.00 us | 280.00 us |
| Latency p75 | 268.00 us | 297.00 us |
| Latency p90 | 351.00 us | 580.00 us |
| Latency p99 | 537.00 us | 659.00 us |
| Latency max | 1.86 ms | 3.09 ms |
| Errors / non-2xx | 0 | 0 |
| `GET /user/health` | `ok` | `ok` |
| `GET /blob/64` bytes | 65,536 | 65,536 |
| Port 2222 echo | `KERNEL-OK` | `KERNEL-OK` (before and after `wrk`) |

Note that `veth` attaches `xdp_port_steer.bpf.o` in SKB/generic mode with one queue.
Even in SKB mode without recompiling the server, the preloaded binary reached 85.3% of native Linux throughput with zero errors.

## Telemetry, PCAP, and Cleanup Verification

Live `nkstat.py show /tmp/nktest-p2-gate/stats.bin`:

```
pid=238742 backend=af_xdp shards=1 ring_bytes=65536 mtu=1500 cc=newreno uptime_ms=8265 seq=70
SHARD           RX           TX     MISS     TIMERS       WAKE    TCP   UDP     TW FREE_UMEM ZC CSUM
    0       775253           85        0          0          0     33     0      0      2048  0    0
```

Live `nkstat.py prom /tmp/nktest-p2-gate/stats.bin` exported valid Prometheus metrics including:

```
netkraft_uptime_seconds 8.516
netkraft_ring_bytes 65536
netkraft_mtu_bytes 1500
netkraft_active_shards 1
netkraft_shard_rx_frames_total{shard="0"} 780344
netkraft_shard_tx_frames_total{shard="0"} 86
netkraft_shard_rx_missteered_total{shard="0"} 0
netkraft_shard_active_tcp{shard="0"} 1
netkraft_shard_free_umem_frames{shard="0"} 2048
```

Post-shutdown checks after `SIGTERM`:

- Server log: `epoll_httpd: clean exit`.
- Shared-memory stats file: `PASS: stats.bin unlinked on exit`.
- BPF check (`sudo bpftool prog show`): `PASS: no netkraft XDP prog attached`.
- PCAP check: `PASS: pcap valid (magic=0xa1b2c3d4, v2.4, snaplen=2048, linktype=1, packets=473917, captured_bytes=59526141, file_bytes=67108837)`.

## Fast-Path Optimization Results (Ticket `7c16740bfe`)

The first `preload.c` version reached 85.3% of native Linux throughput because of per-request syscalls and active PCAP capture.
Four changes in `src/netkraft/plat/host/preload.c` kept target binaries unmodified and removed that overhead:

1. Added `epoll_refs` per socket so non-blocking `epoll`-driven `send()` passes `flush_now=0` and batches TX frames until `epoll_wait` entry (or 16 queued frames).
2. Skipped per-`EAGAIN` `pump_nk_locked()` calls on non-blocking `epoll` `accept()` and `recv()` descriptors.
3. Removed redundant `flush_tx_shard(0)` calls inside `pump_nk_locked()` and `close()`.
4. Fast-pathed `do_epoll_wait()` to check NetKraft events first, omit `clock_gettime()` on busy batches, skip kernel `epoll_wait` inside the spin loop, and poll kernel descriptors once every 32 busy batches.

We also added a `Makefile` dependency so `shard_runtime.o` rebuilds whenever `SHARED_SRCS` changes.
This fixed a stale template object file from before ticket `357e000931` and enabled accurate `tx_frames` counts in `libnetkraft.so`.

### Same-Host `msi` Results (1-queue SKB `veth`, Unmodified `epoll_httpd`)

| Concurrency | Metric | Arm A (Native Linux) | Arm B (`LD_PRELOAD`, PCAP off) | Arm C (`LD_PRELOAD`, PCAP on, 2 s) |
| :--- | :--- | ---: | ---: | ---: |
| `c32` (`-t2`) | Requests/sec | 114,525.45 | **221,071.71** (1.93x) | **197,417.66** (1.72x) |
| `c32` (`-t2`) | Latency p50 / p99 | 256 us / 526 us | 136 us / 313 us | avg 151.87 us |
| `c32` (`-t2`) | Errors / non-2xx | 0 | 0 | 0 |
| `c64` (`-t4`) | Requests/sec | 107,153.66 | **185,132.59** (1.73x) | n/a |
| `c64` (`-t4`) | Latency p50 / p99 | 524 us / 1.29 ms | 322 us / 0.91 ms | n/a |
| `c64` (`-t4`) | Errors / non-2xx | 0 | 0 | n/a |

Both arms passed `/user/health` (`ok`), `/blob/64` (exact 65,536 bytes), and port 2222 echo (`KERNEL-OK`) before and after `wrk`.
Arm C captured a valid 474,333-packet PCAP file (`magic=0xa1b2c3d4`, v2.4, snaplen 2048, linktype 1, 67,108,810 bytes).
After `SIGTERM`, both Arm B and Arm C unlinked `stats.bin` and detached the XDP program cleanly.

Live `nkstat.py show /tmp/nktest-p2-gate/stats.bin` after Arm B (`c32` + `c64`):

```
pid=431491 backend=af_xdp shards=1 ring_bytes=65536 mtu=1500 cc=newreno uptime_ms=16533 seq=136
SHARD           RX           TX     MISS     TIMERS       WAKE    TCP   UDP     TW FREE_UMEM ZC CSUM
    0      3290821      3290517        0          0          0      1     0      0      2048  0    0
```

## Dirty-FD Ready-Queue Results (Ticket `4b1f45b465`)

To avoid scanning `0..max_slot` on every `epoll_wait`, `src/netkraft/plat/host/preload.c` now dispatches events from `poll_events_shard()`:

1. Added an O(1) reverse map (`g_nk_to_pfd`) from NetKraft descriptors to POSIX descriptors.
2. Added per-epoll O(1) slot lookup (`fd_slot`) and a circular FIFO ready queue (`ready_q`) preserving LT, `EPOLLET`, and `EPOLLONESHOT` behavior.
3. Routed dirty-FD pairs returned by `poll_events_shard()` into all matching `epoll` tables under strict `g_nk_mu -> g_ep_mu` lock order.
4. Changed `collect_nk_epoll_events()` to drain only `ready_q` (zero `ready()` calls when idle) and re-arm active LT entries at the tail.

### Scaling on `msi` (`c32` to `c512`, 1-queue SKB `veth`, Unmodified `epoll_httpd`)

| Concurrency | Native Linux (Arm A) | Dirty-FD `LD_PRELOAD` (Arm B) | Speedup | Native p50 / p99 | Dirty-FD p50 / p99 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `c32` (`-t2`) | 117,448.92 req/s | **227,885.85 req/s** | **1.94x** | 254 us / 522 us | **143 us / 218 us** |
| `c64` (`-t4`) | 103,000.80 req/s | **198,393.07 req/s** | **1.93x** | 545 us / 1.34 ms | **317 us / 0.95 ms** |
| `c256` (`-t4`) | 96,750.80 req/s | **184,516.18 req/s** | **1.91x** | 2.31 ms / 3.36 ms | **1.12 ms / 2.25 ms** |
| `c512` (`-t4`) | 104,367.79 req/s | **150,375.93 req/s** | **1.44x** | 4.66 ms / 6.64 ms | **2.67 ms / 4.82 ms** |

Compared to the prior `max_slot` scan run, `c32` p99 latency dropped from 313 us to 218 us (-30%) and `c64` throughput rose from 185,132.59 to 198,393.07 req/s (+7.2%).
All four tiers completed with zero errors and zero non-2xx responses.
Live `nkstat.py show` after Arm B (`6,140,122` total HTTP requests across `c32` to `c512`):

```
pid=445777 backend=af_xdp shards=1 ring_bytes=65536 mtu=1500 cc=newreno uptime_ms=32546 seq=264
SHARD           RX           TX     MISS     TIMERS       WAKE    TCP   UDP     TW FREE_UMEM ZC CSUM
    0      6127630      6125239        0          0          0    513     0      0      2048  0    0
```

Post-shutdown checks passed: `/user/health` (`ok`), `/blob/64` (65,536 bytes), port 2222 echo (`KERNEL-OK`) before and after `wrk`, `stats.bin` unlinked, and no NetKraft XDP program attached.

## Observation

Ticket `357e000931` moved `stats.txFrames` into `SocketShardT.stageTxOrHold()`.
After adding the `Makefile` template dependency and rebuilding `shard_runtime.o`, `TX` (`3,290,517`) matched `RX` (`3,290,821`) across the 3,290,244 completed HTTP requests.

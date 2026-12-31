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

## Observation

`netkraft_shard_tx_frames_total` recorded only frames counted on the `txFrames` path (86) rather than all transmitted HTTP responses, while `rx_frames` matched total requests (780,344).
Tracking all AF_XDP TX frames in `stats.txFrames` is a good follow-on improvement outside P2.4 scope.

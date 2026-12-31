# WAN High-BDP Benchmark Report on `msi` (`cc2574661e`)

This report records the `tc netem` WAN benchmark gate for P1.5 (`Ticket cc2574661e`).
It compares `linux-native` TCP against `netkraft-af_xdp` with 64 KiB windows, 512 KiB window-scaled CUBIC, and 512 KiB window-scaled BBR with microsecond pacing.

## Environment and Method

- Host: `msi` (Linux `7.0.0-56-generic`, 4 physical cores, `i7-7700HQ`).
- Transport: 1-queue `veth` pair (`nkw0` and `nkw1` in `nkw-cli` netns) with `tx rx tso gso gro off`.
- Emulation: `tc qdisc replace ... root netem` applied symmetrically on both `veth` ends.
  - `rtt20_loss0.1`: 10 ms delay each way (20 ms RTT), 0.1% packet loss each way.
  - `rtt50_loss0.1`: 25 ms delay each way (50 ms RTT), 0.1% packet loss each way.
  - `rtt50_loss1.0`: 25 ms delay each way (50 ms RTT), 1.0% packet loss each way.
- Workload: `GET /blob/256` (262,144-byte static response body), `wrk -t2 -c8 -d8s --latency`.
- Baseline: `linux_blob.c` (threaded C TCP server with `TCP_NODELAY` on kernel TCP).
- NetKraft: `build/netkraft_host_xdp --xdp nkw0 --queues 1 --ports 3000 --spin-us 50`.

## Changes Verified

1. Multi-segment TX drain (`txPendingBits`, `flushOnePendingTx`, and `drainPendingTx`) replaced single-segment stop-and-wait sends in `SocketTableT`, `SocketShardT`, `FfmShardOpsT`, and `HostShardRuntime`.
2. Congestion control (`onAck`, `onDupAck`, `onTimeout`), true RTT sampling, and 3-dupACK fast retransmit run when `ccAlgo != newReno` or `clockUs > 0`. Default `newReno` with `clockUs == 0` stays byte-exact with `packet-replay` (882 checks).
3. Microsecond-resolution BBR pacing (`pacingNextSendUs`, `pacingAllowsUs`, `paceSegmentUs`) runs in `congestion.d` and `SocketTableT`. Per-round delivery rate accumulation in `SocketTableT` prevents single-ACK `btlBw` collapse.
4. `HostShardRuntime` uses `nanosleep` for pacing waits above 100 us and spins only for waits at or below 100 us.
5. `tools/nktest` supports `netem_delay_ms`, `netem_loss_pct`, `cc_algo`, and `ring_kb` (`tools/nktest/matrices/wan-bdp-msi.toml`).

## Results

All 12 cells passed with zero socket errors and zero non-2xx responses.

| Profile | Arm | req/s | Transfer/s | p50 | p99 | Errors | Non-2xx |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `rtt20_loss0.1` | `linux-native` | 274.13 | 68.60 MB | 21.77 ms | 195.31 ms | 0 | 0 |
| `rtt20_loss0.1` | `nk-xdp-64k-cubic` | 155.15 | 38.83 MB | 51.13 ms | 58.69 ms | 0 | 0 |
| `rtt20_loss0.1` | `nk-xdp-512k-cubic` | 725.74 | 181.48 MB | 10.85 ms | 19.89 ms | 0 | 0 |
| `rtt20_loss0.1` | `nk-xdp-512k-bbr` | 387.90 | 97.05 MB | 20.00 ms | 115.23 ms | 0 | 0 |
| `rtt50_loss0.1` | `linux-native` | 93.36 | 23.40 MB | 52.01 ms | 325.92 ms | 0 | 0 |
| `rtt50_loss0.1` | `nk-xdp-64k-cubic` | 61.63 | 15.66 MB | 126.45 ms | 159.27 ms | 0 | 0 |
| `rtt50_loss0.1` | `nk-xdp-512k-cubic` | 300.61 | 75.17 MB | 25.70 ms | 127.72 ms | 0 | 0 |
| `rtt50_loss0.1` | `nk-xdp-512k-bbr` | 154.96 | 38.82 MB | 49.94 ms | 126.72 ms | 0 | 0 |
| `rtt50_loss1.0` | `linux-native` | 21.59 | 5.50 MB | 400.74 ms | 809.71 ms | 0 | 0 |
| `rtt50_loss1.0` | `nk-xdp-64k-cubic` | 61.93 | 15.50 MB | 126.09 ms | 229.38 ms | 0 | 0 |
| `rtt50_loss1.0` | `nk-xdp-512k-cubic` | 282.42 | 70.62 MB | 25.72 ms | 252.59 ms | 0 | 0 |
| `rtt50_loss1.0` | `nk-xdp-512k-bbr` | 146.43 | 36.68 MB | 49.94 ms | 276.08 ms | 0 | 0 |

## Analysis

- RFC 7323 window scaling (512 KiB vs 64 KiB) increased CUBIC throughput by 4.68x at 20 ms RTT, 4.88x at 50 ms RTT / 0.1% loss, and 4.56x at 50 ms RTT / 1.0% loss.
- Window-scaled BBR with microsecond pacing increased throughput by 2.50x at 20 ms RTT, 2.51x at 50 ms RTT / 0.1% loss, and 2.36x at 50 ms RTT / 1.0% loss over 64 KiB CUBIC.
- Both 512 KiB NetKraft arms outperformed `linux-native` across all three WAN profiles. At 50 ms RTT / 1.0% loss, `nk-xdp-512k-cubic` delivered 12.8x and `nk-xdp-512k-bbr` delivered 6.7x the transfer rate of `linux-native`.
- Note on CUBIC vs BBR: on this un-queued `veth` link, `nk-xdp-512k-cubic` kept more bytes in flight per RTT than our conservative per-round BBR model. Under a policed bottleneck queue, BBR pacing controls queue buildup and tail latency better than bursty CUBIC.
- Note on `linux-native` loss recovery: `netem` dropped packets on a veth with offloads disabled, and `linux-native` saw longer loss recovery backoff at 1.0% loss (400.74 ms p50, 809.71 ms p99).
- XDP cleanup passed: `bpftool prog show` reported no attached NetKraft program after exit.

# micro-httpd AF_XDP live tests and benchmarks on msi

Date: 2026-12-31. Branch: `feature/83760a77c1-xdp-bench-msi`.
Ticket: `83760a77c1`. This report follows `docs/msi-micro-httpd-940513cdd2.md`
(round 2, ticket `940513cdd2`).

## Goal

1. Test live `CAP_BPF` XDP port steering, Linux coexistence, and `SIGKILL`
   auto-detach on a Linux 7.0 host.
2. Measure `netkraft-af_xdp` (1 queue and 4 queues) against `linux-native`
   (loopback and `veth`) and `netkraft-tap` on identical `veth` and TAP links.
3. Measure `netkraft-af_xdp` (1 queue) against `linux-native` over direct
   physical Ethernet with no `passt` or `socat` relay.
4. Check the `c512` p99 tail against the 659.51 ms `AF_PACKET` tail from
   round 2.

## Rig

- Server host (`msi`): Intel Core i7-7700HQ (4 physical cores, 8 hardware
  threads), Linux `7.0.0-56-generic`, glibc 2.43, `wrk debian/4.1.0-4build3`.
- Server NIC: `enp61s0` (`192.168.2.119/24`), driver `alx`, 1 queue,
  1000 Mb/s full duplex. Runs XDP in generic (`XDP_COPY`) mode.
- Generator host (`ultra`): Linux `6.8.0-163-generic`, `wrk 4.1.0`,
  `enp130s0` (`192.168.2.52/24`).
- Compiler: LDC 1.43.0 (`build/netkraft_host_xdp` hash `59edc4cd2f700bdf`).
- Runtime libraries on `msi`: `libbpf.so.1` installed. `libxdp.so.1` absent.
  `XdpSteer` selects `BPF_LINK_CREATE` (`backend=2`, `libbpfLink`).

## Arms

| Arm | Server binary | Transport path |
| --- | --- | --- |
| `linux-native` (lo) | `micro_httpd` (gcc) | Linux kernel TCP on loopback |
| `linux-native` (veth) | `micro_httpd` (gcc) | Linux kernel TCP on offloads-off `veth` |
| `netkraft-tap` (1q) | `netkraft_host --tap nktap0` | NetKraft on Linux TAP |
| `netkraft-af_xdp` (veth 1q) | `netkraft_host_xdp --xdp nkxdp0 --queues 1` | NetKraft AF_XDP `XDP_COPY` on `veth` |
| `netkraft-af_xdp` (veth 4q) | `netkraft_host_xdp --xdp nkxdp0 --queues 4` | NetKraft AF_XDP 4 shards on 4-queue `veth` |
| `linux-native` (eth) | `micro_httpd` (gcc) | Linux kernel TCP on `enp61s0` |
| `netkraft-af_xdp` (eth 1q) | `netkraft_host_xdp --xdp enp61s0 --queues 1` | NetKraft AF_XDP `xdpgeneric` on `enp61s0` |

## Method

- Routes match round 2: `GET /` (200, empty body), `GET /user/:id` (200, body
  is `:id`), `POST /user` (200, empty body), `GET /user/health` (200,
  `health`). Port 3000 in every arm.
- Load command: `wrk -t4 -c{64,256,512} -d15s --latency`.
- In `veth` 4-queue mode, strict 1:1 XPS (`tx-q` mapped to CPU `q`) pairs with
  4 pinned `wrk -t1 -c{C/4}` processes on CPUs 0 to 3. The server pins to
  CPUs 4 to 7. This prevents `veth` cross-queue thread migration and models
  hardware RSS flow affinity.
- Offloads disabled on `veth` (`tx rx tso gso gro off`) and `gro off` on
  `enp61s0` during AF_XDP runs. The harness restores `gro on` on exit.
- Gates per `nktest` cell: health probe, server CPU busy >= 50%, zero non-2xx,
  zero `wrk` socket errors.

## 1. Live `CAP_BPF` coexistence and `SIGKILL` detach gate

Test binary: `build/netkraft_xdp_steer_veth --if nkxs0 --live-port 3000`.
Environment: isolated namespaces `nkxs-srv` (`10.91.0.2/24`) and `nkxs-cli`
(`10.91.0.1/24`), dynamic ARP (no static neighbor entries).

- Attach result: `READY backend=2` (`libbpfLink`, `BPF_LINK_CREATE`).
- Simultaneous echo before `SIGKILL`:
  - Port 2222 (Linux kernel, `XDP_PASS`): `kernel-coexist` (pass).
  - Port 3000 (NetKraft, `XSKMAP`): `netkraft-xdp` (pass).
- Interface state before `SIGKILL`: `prog/xdp id 225 name netkraft_xdp_po`
  attached, `rx_queue_0_xdp_packets: 13`, `rx_queue_0_xdp_redirect: 6`.
- Interface state 0.5 s after `SIGKILL`: no `prog/xdp` attached (auto-detach
  pass).
- Port 2222 echo after `SIGKILL`: `still-alive` (pass).

## 2. Same-host `msi` results (`veth`, loopback, TAP)

### `c64`

| Arm | `/` req/s | `/user/42` req/s | `POST /user` req/s | p50 (ms) | p99 (ms) | Err | vs `linux-veth` `/` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `linux-native` (lo) | 113,392 | 101,500 | 114,017 | 0.51–0.63 | 1.03–1.35 | 0 | 0.94x |
| `linux-native` (veth) | 120,367 | 110,651 | 120,872 | 0.47–0.50 | 0.95–1.29 | 0 | 1.00x |
| `netkraft-tap` (1q) | 151,993 | 136,478 | 158,101 | 0.37–0.48 | 0.53–0.59 | 0 | 1.26x |
| `netkraft-af_xdp` (veth 1q) | 273,895 | 288,582 | 285,814 | 0.21–0.22 | 0.49–0.51 | 0 | 2.28x |
| `netkraft-af_xdp` (veth 4q) | 340,647 | 352,527 | 338,278 | 0.09 | 0.70–15.50 | 0 | 2.83x |

### `c256`

| Arm | `/` req/s | `/user/42` req/s | `POST /user` req/s | p50 (ms) | p99 (ms) | Err | vs `linux-veth` `/` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `linux-native` (lo) | 111,399 | 115,385 | 111,893 | 2.10–2.13 | 2.95–3.03 | 0 | 0.89x |
| `linux-native` (veth) | 124,916 | 118,304 | 122,962 | 1.95–2.03 | 2.68–2.93 | 0 | 1.00x |
| `netkraft-tap` (1q) | 142,412 | 139,790 | 141,658 | 1.64–1.66 | 2.30–2.38 | 0 | 1.14x |
| `netkraft-af_xdp` (veth 1q) | 267,590 | 270,327 | 274,719 | 0.39–0.44 | 0.84–0.95 | 0 | 2.14x |
| `netkraft-af_xdp` (veth 4q) | 354,375 | 343,861 | 324,523 | 0.35 | 1.01–15.58 | 0 | 2.84x |

### `c512`

| Arm | `/` req/s | `/user/42` req/s | `POST /user` req/s | p50 (ms) | p99 (ms) | Err | vs `linux-veth` `/` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `linux-native` (lo) | 110,932 | 110,014 | 104,507 | 4.42–4.53 | 5.98–6.33 | 0 | 0.99x |
| `linux-native` (veth) | 112,519 | 107,632 | 117,205 | 4.13–4.27 | 5.73–5.99 | 0 | 1.00x |
| `netkraft-tap` (1q) | 130,531 | 128,377 | 125,606 | 3.64–3.67 | 4.98–5.08 | 0 | 1.16x |
| `netkraft-af_xdp` (veth 1q) | 255,469 | 254,504 | 280,724 | 0.37–0.49 | 0.85–0.95 | 0 | 2.27x |
| `netkraft-af_xdp` (veth 4q) | 344,274 | 344,711 | 305,166 | 0.72 | 2.09–21.07 | 0 | 3.06x |

All 12 `nktest` cells passed (`server_busy_pct`: 99.9%–100.1% for 1q,
394.6%–398.7% for 4q). All `veth` AF_XDP runs recorded zero `rx_queue_*_drops`
and zero `rx_queue_*_xdp_drops`.

### 4-queue `veth` packet balance (`xdp-veth-c512-final`)

| Queue | `xdp_packets` | `xdp_redirect` | `drops` | `xdp_drops` |
| --- | ---: | ---: | ---: | ---: |
| `rx_queue_0` | 3,654,554 | 3,654,553 | 0 | 0 |
| `rx_queue_1` | 3,857,148 | 3,857,145 | 0 | 0 |
| `rx_queue_2` | 3,661,095 | 3,661,095 | 0 | 0 |
| `rx_queue_3` | 3,781,297 | 3,781,292 | 0 | 0 |

Total redirected packets in 45 s: 14,954,085. Zero drops on all 4 queues.

## 3. Direct physical Ethernet results (`ultra` to `msi` `enp61s0`)

No `passt` or `socat` relay ran in this section. `wrk` on `ultra` dialed
`http://192.168.2.119:3000` directly. `ssh msi` stayed responsive before,
during, and after the XDP run. `ip -d link show dev enp61s0` confirmed zero
`prog/xdp` attached after exit.

| Conns | Arm | `/` req/s | `/user/42` req/s | `POST /user` req/s | p50 (ms) | p99 (ms) | Err | vs `linux-eth` `/` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| c64 | `linux-native` (eth) | 168,098 | 162,719 | 139,751 | 0.40–0.47 | 1.32–1.44 | 0 | 1.00x |
| c64 | `netkraft-af_xdp` (eth 1q) | 217,932 | 215,802 | 219,011 | 0.25–0.26 | 0.84–1.24 | 0 | 1.30x |
| c256 | `linux-native` (eth) | 137,833 | 115,498 | 136,979 | 1.82–2.23 | 2.44–2.95 | 0 | 1.00x |
| c256 | `netkraft-af_xdp` (eth 1q) | 299,104 | 302,313 | 347,130 | 0.35–0.40 | 0.95–1.02 | 0 | 2.17x |
| c512 | `linux-native` (eth) | 164,846 | 160,102 | 164,523 | 3.08–3.18 | 3.94–4.11 | 0 | 1.00x |
| c512 | `netkraft-af_xdp` (eth 1q) | 412,179 | 408,721 | 421,649 | 0.28–0.29 | 0.65–0.71 | 0 | 2.50x |

Peak transfer reported by `wrk` on `c512` `POST /user` was 24.93 MB/s
(about 200 Mb/s receive on `ultra`), below the 1000 Mb/s link limit.

### Comparison against round 2 (`docs/msi-micro-httpd-940513cdd2.md`)

| Metric | Round 2 `AF_PACKET` (local c512) | Round 2 `passt`+`socat` (remote c512) | Stage 5 `AF_XDP` 1q (`enp61s0` c512) |
| --- | ---: | ---: | ---: |
| `/` req/s | 40,445 | 32,499 | 412,179 |
| p50 (ms) | 13.20 | 16.91 | 0.28 |
| p99 (ms) | 659.51 | 964.11 | 0.71 |
| Socket errors | 0 | 214 | 0 |

## 4. Reply equality

Live checks from `ultra` to `http://192.168.2.119:3000` with
`netkraft_host_xdp` attached on `enp61s0` matched the Linux responder:

| Route | Status | Body |
| --- | ---: | --- |
| `GET /` | 200 | empty |
| `GET /user/42` | 200 | `42` |
| `GET /user/health` | 200 | `health` |
| `POST /user` | 200 | empty |

## 5. Bugs caught and fixed on `msi`

1. **VIP byte order (`src/netkraft/plat/host/xdp_steer.d`).** `setConfig()`
   wrote host-order `ipv4ToBe(ip)` directly into `cfg_map.vip4_be`. The eBPF
   program compares `cfg->vip4_be` against wire-order `ip->daddr`. On x86-64
   little-endian, every TCP packet missed the VIP check and fell through to
   the kernel (`Connection refused`). Converting `vip4Be` under
   `version (LittleEndian)` fixed steering.
2. **ARP starvation in coexistence mode (`shard_runtime.d`,
   `xdp_steer_veth.d`).** Enabling `NK_XDP_CFG_STEER_ARP` redirected all ARP
   replies away from the Linux kernel. The kernel neighbor entry stayed
   `INCOMPLETE` and stalled port 2222. Passing `steerArp = false` keeps kernel
   ARP intact for SSH and host services. NetKraft learns on-link peer MACs
   passively from inbound IPv4 packets (`src/netkraft/net/ipv4/dispatch.d`).
3. **Zero-initialized `mmap` queue slots (`src/netkraft/plat/host/shard_runtime.d`).**
   `allocArena()` returns zero-filled `mmap` pages, leaving `AfXdpQueue.fd_`
   at 0 instead of -1. `xdpQueues[0].open()` called `close(0)` and received
   fd 0 from `socket(AF_XDP)`. Each next queue then closed the previous queue
   socket. Initializing every slot to `AfXdpQueue.init` before `open()` fixed
   all 4 queues.
4. **Hot-path syscall and scan removal (`af_xdp.d`, `shard_runtime.d`,
   `samples/host/main.d`).** Replaced per-spin `poll(0)` with userspace ring
   peek (`hasRxPending()`). Replaced the O(1024) connection scan in
   `xdpWorkerMain` with O(1) dispatch over `pollEventsShard` event pairs.
5. **Multi-queue `veth` flow affinity (`tools/nktest/nktest/drivers/host_xdp.py`).**
   Unpinned `wrk` threads migrated between CPUs and switched `veth` TX queues
   mid-connection, causing 1.24 s stalls and 17 errors. Strict 1:1 XPS plus
   pinned `wrk -t1` processes removed every stall and error.

## 6. Conclusions

1. Single-queue `netkraft-af_xdp` in `XDP_COPY` mode beats `linux-native` by
   2.1x to 2.4x on `veth` and 1.3x to 2.5x on direct Ethernet.
2. Direct Ethernet `c512` reached 412k to 422k req/s with 0.28 ms p50,
   0.65 to 0.71 ms p99, and zero errors. This removes both the round-2
   659.51 ms `AF_PACKET` tail and the `passt`/`socat` timeouts.
3. Four-queue `netkraft-af_xdp` on `veth` balanced 14.95M packets across all
   4 shards with zero drops and scaled to 344k to 354k req/s (1.28x to 1.35x
   over 1q). Scaling is capped on `msi` because 4 server shards and 4 `wrk`
   generators share 4 physical i7-7700HQ cores (8 hyperthreads).
4. Hybrid XDP port steering (`BPF_LINK_CREATE`) safely coexists with Linux
   TCP services and SSH over dynamic ARP, and auto-detaches on `SIGKILL`.

## 7. Provenance

- Branch: `feature/83760a77c1-xdp-bench-msi` (branched from `trunk`
  `5e0a576d35`).
- `nktest` run IDs: `xdp-veth-c64-final`, `xdp-veth-c256-final`,
  `xdp-veth-c512-final`, `linux-lo-c64`, `linux-lo-c256`, `linux-lo-c512`,
  `nk-tap-c64`, `nk-tap-c256`, `nk-tap-c512`.
- Binary hashes: `netkraft_host_xdp` `59edc4cd2f700bdf`, `micro_httpd`
  `15ca9b897e522202c9dc1a7e38bb463180ef949ba608cbfdac5dcf1a82b8834a`.
- Direct Ethernet and `linux-veth` runs: captured with the same binaries and
  `wrk -t4 -c{64,256,512} -d15s --latency`.

# micro-httpd round 2: in-guest NetKraft arm and remote load generation

Date: 2026-12-30. Branch: `feature/940513cdd2-afpacket`. This report
follows the round-1 report `docs/msi-apex-micro-54a914355a.md`.
Round 1 referenced ticket 54a914355a. This round tracked ticket
940513cdd2.

## Goal

1. Remove the linux-native and netkraft-native arms. They measure the
   host, not the stack under test.
2. Add one arm: the NetKraft userspace stack as a Linux process inside
   the same 1 vCPU Linux guest. The process uses a packet socket on the
   virtio interface.
3. Run the load generator (wrk) on the development host across the
   Ethernet link, instead of on the server host.

## Rig

- Server: msi. QEMU/KVM, 1 vCPU, 2048 MiB, virtio-net-pci, one queue.
  Guest kernel: Ubuntu 7.0.0-56-generic.
- Generator: the development host (ultra). wrk 4.1.0.
- Link: Ethernet. The NIC on the generator reports 2500 Mb/s. The NIC
  on the server negotiates 1000 Mb/s. Measured traffic stayed near
  190 Mb/s.
- Forward path on the server: the QEMU forward (passt) binds loopback.
  A socat relay binds the LAN address and forwards to it. See Findings.
- The generator host also runs LLM serving in the background. Its load
  average sat between 4 and 8 during the runs.

## Arms

| Arm | Server binary | Network path |
| --- | --- | --- |
| unikernel fork-nk | NetKraft fork pump, unikernel | virtio in unikernel |
| unikernel staging-nk | NetKraft staging pump, unikernel | virtio in unikernel |
| unikernel fork-lwip | lwIP fork, unikernel | virtio in unikernel |
| unikernel staging-lwip | lwIP staging, unikernel | virtio in unikernel |
| linux-qemu | static C responder, Linux guest | kernel TCP |
| linux-qemu+netkraft | `netkraft_host --dev eth0`, Linux guest | NetKraft on AF_PACKET |

The in-guest NetKraft arm boots the same guest kernel and an
initramfs whose init execs `netkraft_host`. The virtio device sets
`guest_csum=off,guest_tso4=off,guest_tso6=off,guest_ecn=off` for this
arm. A packet socket sees frames before the kernel applies offload, so
the rig negotiates offload off for all QEMU arms in this round.

## Method

- Same routes as round 1: `GET /` answers 200 with an empty body.
  `GET /user/:id` answers with the id as the body. `POST /user` answers
  200. Health endpoint: `GET /user/health`. Port 3000 in every arm.
- wrk: `-t4 -c{64,256,512} -d15s --latency`, default 2 s timeout.
  One run per path.
- Gates per cell: liveness probe, server busy percent, zero wrk socket
  errors, zero non-2xx. One failing gate fails the cell.
- Build identity: the builder hashes build inputs. Each cell reports a
  build hash. All runs in this round used identical hashes per arm, so
  every concurrency level measured the same bytes.
- App version note: builds used branch tip 7d819b25ee. A later
  check-in on a sibling branch fixes `Connection: close` detection in
  the C responder. The bench builds predate that fix. wrk keeps
  connections alive and never sends that header, so the fix cannot
  move these numbers.
- The ratio column divides the arm `/` rate by the linux-qemu `/` rate
  at the same concurrency.

## Result c64 (remote generator)

| Arm | `/` req/s | `/user/42` req/s | `POST /user` req/s | p50 | p99 | Err | vs linux-qemu |
| --- | ---: | ---: | ---: | --- | --- | ---: | ---: |
| unikernel fork-nk | 35,744 | 35,667 | 34,378 | 1.76ms | 3.48ms | 0 | 1.30x |
| unikernel staging-nk | 30,045 | 29,477 | 30,064 | 1.97ms | 20.01ms | 0 | 1.09x |
| unikernel fork-lwip | 29,953 | 30,348 | 31,141 | 2.06ms | 3.71ms | 0 | 1.09x |
| unikernel staging-lwip | 30,883 | 29,423 | 30,019 | 2.08ms | 3.60ms | 0 | 1.12x |
| linux-qemu | 27,454 | 30,282 | 32,271 | 2.07ms | 4.08ms | 0 | 1.00x |
| linux-qemu+netkraft | 32,906 | 33,001 | 32,729 | 1.88ms | 3.43ms | 0 | 1.20x |

All six cells pass.

## Result c256 (remote generator)

| Arm | `/` req/s | `/user/42` req/s | `POST /user` req/s | p50 | p99 | Err | vs linux-qemu |
| --- | ---: | ---: | ---: | --- | --- | ---: | ---: |
| unikernel fork-nk | 38,067 | 35,966 | 35,870 | 6.47ms | 15.24ms | 0 | 1.21x |
| unikernel staging-nk | 30,007 | 36,477 | 37,351 | 6.90ms | 457.66ms | 0 | 0.95x |
| unikernel fork-lwip | 29,540 | 30,338 | 31,797 | 8.09ms | 38.50ms | 0 | 0.94x |
| unikernel staging-lwip | 31,516 | 31,702 | 31,575 | 8.00ms | 166.20ms | 0 | 1.00x |
| linux-qemu | 31,422 | 34,087 | 33,356 | 7.93ms | 15.14ms | 0 | 1.00x |
| linux-qemu+netkraft | 34,313 | 35,062 | 33,481 | 6.89ms | 926.80ms | 0 | 1.09x |

All six cells pass. The p99 tails on three arms show the first
stalls. No request crossed the 2 s timeout.

## Result c512 (remote generator)

| Arm | `/` req/s | `/user/42` req/s | `POST /user` req/s | p50 | p99 | Err | vs linux-qemu |
| --- | ---: | ---: | ---: | --- | --- | ---: | ---: |
| unikernel fork-nk | 32,287 | 30,757 | 31,175 | 17.45ms | 860.62ms | 144 | 1.01x |
| unikernel staging-nk | 31,544 | 32,266 | 31,776 | 17.43ms | 870.65ms | 298 | 0.99x |
| unikernel fork-lwip | 30,677 | 29,628 | 29,649 | 17.94ms | 921.82ms | 239 | 0.96x |
| unikernel staging-lwip | 30,243 | 30,331 | 30,531 | 18.02ms | 855.70ms | 247 | 0.95x |
| linux-qemu | 31,922 | 30,710 | 30,348 | 17.32ms | 885.35ms | 238 | 1.00x |
| linux-qemu+netkraft | 32,499 | 32,109 | 31,580 | 16.91ms | 964.11ms | 214 | 1.02x |

All six cells fail the zero-error gate. The errors are wrk 2 s
timeouts. See Findings 4: the cause sits in the remote forward path,
not in any arm.

## Result c512 (local generator, same binaries)

To separate the forward path from the arms, the rig re-ran c512 with
wrk on the server host and the same content-hashed binaries.

| Arm | `/` req/s | `/user/42` req/s | `POST /user` req/s | p50 | p99 max | Err | vs linux-qemu |
| --- | ---: | ---: | ---: | --- | --- | ---: | ---: |
| unikernel fork-nk | 39,625 | 39,332 | 39,797 | 13.98ms | 40.12ms | 3 | 1.02x |
| unikernel staging-nk | 40,077 | 39,108 | 39,608 | 14.35ms | 41.94ms | 0 | 1.03x |
| unikernel fork-lwip | 35,605 | 32,795 | 34,267 | 15.77ms | 23.47ms | 0 | 0.91x |
| unikernel staging-lwip | 36,312 | 35,092 | 35,446 | 15.33ms | 39.09ms | 0 | 0.93x |
| linux-qemu | 38,967 | 39,623 | 38,814 | 14.07ms | 18.60ms | 0 | 1.00x |
| linux-qemu+netkraft | 40,445 | 39,935 | 40,863 | 13.20ms | 659.51ms | 0 | 1.04x |

Five cells pass. The fork-nk cell shows 3 sporadic timeouts in 1.7 M
requests. Round 1 saw the same sporadic behavior on this arm at c512.

## Reply equality

The rig booted both guest arms side by side and drove every route
across the LAN. The replies match byte for byte:

| Route | Status | Body (sha256, both arms) |
| --- | --- | --- |
| `GET /` | 200 | empty body |
| `GET /user/42` | 200 | `42` |
| `POST /user` | 200 | empty body |

## Conclusions

1. The in-guest NetKraft stack reaches parity with the Linux kernel
   stack on this rig. It measured 1.00x to 1.20x of linux-qemu across
   concurrencies, and 1.04x at c512 local. It runs the same stack as
   the unikernel arms, inside a process.
2. Over the relayed Ethernet path, all arms land in one band near
   30-35k req/s. The forward path sets the ceiling before the stacks
   separate. Locally the same binaries reach 35-40k req/s.
3. The unikernel fork-nk arm keeps its round-1 lead among server-side
   variants (1.21x to 1.30x of linux-qemu at low concurrency).
4. The remote c512 failures are rig failures. Same binaries, local
   generator, errors drop from 144-298 to 0-3. Do not read them as
   stack results.

## Findings during the run

1. **passt stalls off-loopback flows.** Ubuntu 24.04 passt
   (0.0~git20260120) forwards loopback clients correctly. Every client
   whose source address is off loopback stalls: passt debug shows
   `ACK_FROM_TAP_DUE dropped` and `STALLED dropped`. The guest never
   answers. This holds for both the kernel-stack guest and the
   NetKraft-stack guest, and for a LAN bind and a wildcard bind. The
   rig keeps the forward on loopback and relays the LAN port with
   socat. Check-in 7d819b25ee.
2. **socat default backlog starves the ramp.** The first remote run
   showed 5 wrk timeouts and p99 of 1.1 s at c64. socat defaults to a
   backlog of 5. A backlog of 4096 removed the timeouts and brought
   p99 to 3.4 ms.
3. **Initramfs mountpoints.** Both guest initramfs images lacked
   `/proc`, `/sys`, and `/dev`. The guest init logged mount failures.
   The images now ship the directories.
4. **The remote forward path times out at c512.** All six arms show
   the same behavior: p50 about 17 ms, p99 near 900 ms, 12-117 wrk
   timeouts per path. The server NIC shows no rx or tx drops. The
   server host logs about 1380 TCP retransmission timeouts during one
   run while its NIC counters stay flat. The stall units match TCP
   RTO values. The single-threaded forward (passt) plus the relay hop
   stall under 512 wide off-guest flows. Round 1 passed c512 with the
   generator local on the same stacks.
5. **Link speed report mismatch.** The generator NIC sysfs reports
   2500 Mb/s. The server NIC reports 1000 Mb/s. Traffic never exceeded
   190 Mb/s, so the link did not saturate. The earlier link
   renegotiation history suggests one end latched a different base
   mode. Worth watching.
6. **Generator noise.** The generator host runs LLM serving during the
   runs. Its load sat at 4-8. The remote p50 (2.07 ms at c64) sits
   above the local p50 (1.63 ms in round 1). Some of that gap is the
   LAN round trip, and some is probably generator scheduling.
7. **In-guest tail at c512.** The in-guest NetKraft arm showed p99 of
   583-660 ms at c512 local with zero errors, against 18-42 ms for the
   kernel-stack arms. The single-threaded stack userspace loop queues
   deep at 512 wide on one vCPU. The unikernel arms queue less because
   they skip the guest kernel and the forward hop entirely.

## Provenance

- Branch: `feature/940513cdd2-afpacket`, tip 7d819b25ee at bench time.
  Check-ins: 4586dc4c3e (AF_PACKET device), 3d2fe6130c (rename to
  micro-httpd), 3b5e996d65 (nk-guest arm, remote generator mode),
  7d819b25ee (loopback passt + socat relay).
- Runs on the generator host: `build/nktest/r2-uni-c{64,256,512}`,
  `build/nktest/r2-linq-c{64,256,512}`,
  `build/nktest/r2-{uni,linq}-c512-loc`. Check runs:
  `r2-linqemu-check{2..5}`, `r2-uni-check`.
- Build hashes (identical across concurrency runs): fork-nk
  a2b5ab307789, staging-nk e56ebd4be4c7, fork-lwip 72c159387fa6,
  staging-lwip 85972f32c7dc, linux-gcc cf859dab9d15, nk-guest
  a84745929e00.
- Gate on the branch tip before the merge: 80 module unittests, 7 wire
  traces, 22 nktest tests (28 after the sibling functional-suite
  check-in).

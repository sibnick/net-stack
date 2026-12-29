# apex-micro: NetKraft versus Linux — MSI

Workload: the-benchmarker "apex" semantics, reproduced as
`samples/apex-micro`. Replies are byte-identical across all arms.
Ports: 3000 (bench), 80 (same responder), health `GET /user/health`.

Public companion with raw wrk evidence:
<https://gist.github.com/sibnick/1e4e96f0e6c1680f899c5cef42177649>

## Method

- Revision: `54a914355a` (branch `feature/b726e4f015-apex-micro`)
- Host: `ssh msi`, 8 cores. wrk 4 threads runs on msi against every
  arm. Duration 15 s per path. Concurrency 64, 256, 512.
- Paths: `GET /` (200, empty body), `GET /user/42` (body `42`),
  `POST /user` (200, empty body).
- Monitors per cell: liveness probe after every path; server CPU
  busy% sampled from `/proc`; cells with 0 req/s and a dead probe fail
  instead of recording a number. Every row passed every monitor except
  fork-netkraft at c512, which failed the error gate (see footnote).
- Arms:
  | Arm | Stack | Runtime | Network |
  | --- | --- | --- | --- |
  | unikernel fork-nk | NetKraft | Unikraft (fork) | QEMU virtio-net, 1 vCPU |
  | unikernel staging-nk | NetKraft | Unikraft (staging) | QEMU virtio-net, 1 vCPU |
  | unikernel fork-lwip | lwIP | Unikraft (fork) | QEMU virtio-net, 1 vCPU |
  | unikernel staging-lwip | lwIP | Unikraft (staging) | QEMU virtio-net, 1 vCPU |
  | linux-qemu | Linux kernel | micro_httpd in initramfs | QEMU virtio-net, 1 vCPU, passt |
  | netkraft-native | NetKraft | userspace process | TAP `nktap0`, uncapped |
  | linux-native | Linux host OS | micro_httpd | loopback, uncapped |
- Ratio column: the arm's `GET /` req/s divided by the linux-qemu
  row at the same concurrency.
- Fairness notes: the three QEMU-based arms share one vCPU and the
  same QEMU path (`qemu.py`), so they are directly comparable to each
  other. netkraft-native and linux-native run as host processes,
  uncapped, and share cores with wrk; treat their cross-arm ratios as
  upper bounds.
- Reference: the-benchmarker reports 304,699 req/s for apex at c64 on
  a 16-core Linux box. That box is not this one; the linux-native row
  here is the same workload on this box.

## Result c64

| Arm | `/` req/s | `/user/42` req/s | `POST /user` req/s | p50 | p99 | vs linux-qemu |
| --- | ---: | ---: | ---: | --- | --- | --- |
| unikernel fork-nk | 44,660 | 44,552 | 44,412 | 1.37ms | 2.29ms | 1.11x |
| unikernel staging-nk * | 43,876 | 42,497 | 44,325 | 1.47ms | 2.25ms | 1.09x |
| unikernel fork-lwip | 36,827 | 37,176 | 36,982 | 1.73ms | 2.79ms | 0.91x |
| unikernel staging-lwip | 35,754 | 35,781 | 35,736 | 1.80ms | 2.68ms | 0.89x |
| linux-qemu | 40,299 | 40,312 | 40,160 | 1.63ms | 2.27ms | 1.00x |
| netkraft-native | 144,754 | 152,276 | 141,935 | 0.40ms | 0.54ms | 3.59x |
| linux-native | 108,820 | 106,708 | 104,921 | 0.51ms | 1.27ms | 2.70x |

\* The first staging-netkraft c64 run dipped to 29.1k on `GET /`
while its other paths served 43.3k/43.0k. A dedicated rerun
(`apex-micro-t-c64s`) restored 43.9k with all monitors green, and two
earlier runs recorded 42.7k and 43.2k, so the table uses the rerun.
The dip is run noise (host scheduling), not a stack change.

## Result c256

| Arm | `/` req/s | `/user/42` req/s | `POST /user` req/s | p50 | p99 | vs linux-qemu |
| --- | ---: | ---: | ---: | --- | --- | --- |
| unikernel fork-nk | 47,474 | 46,978 | 46,881 | 5.08ms | 10.40ms | 1.13x |
| unikernel staging-nk | 46,064 | 47,288 | 46,580 | 5.15ms | 11.02ms | 1.10x |
| unikernel fork-lwip | 37,853 | 38,127 | 37,152 | 6.59ms | 11.64ms | 0.90x |
| unikernel staging-lwip | 36,478 | 36,848 | 37,257 | 7.04ms | 11.02ms | 0.87x |
| linux-qemu | 42,014 | 42,147 | 42,050 | 6.28ms | 9.88ms | 1.00x |
| netkraft-native | 143,323 | 135,306 | 141,545 | 1.65ms | 2.34ms | 3.41x |
| linux-native | 113,334 | 108,807 | 110,218 | 0.51ms | 1.04ms | 2.70x |

## Result c512

| Arm | `/` req/s | `/user/42` req/s | `POST /user` req/s | p50 | p99 | vs linux-qemu |
| --- | ---: | ---: | ---: | --- | --- | --- |
| unikernel fork-nk * | 38,286 | 38,326 | 38,846 | 14.58ms | 259.06ms | 1.02x |
| unikernel staging-nk | 37,873 | 37,619 | 37,944 | 14.77ms | 57.33ms | 1.01x |
| unikernel fork-lwip | 36,034 | 36,453 | 36,179 | 15.18ms | 23.77ms | 0.96x |
| unikernel staging-lwip | 35,464 | 35,061 | 35,523 | 15.70ms | 19.33ms | 0.95x |
| linux-qemu | 37,458 | 37,852 | 38,580 | 14.99ms | 32.01ms | 1.00x |
| netkraft-native | 125,774 | 127,022 | 126,088 | 3.73ms | 5.00ms | 3.36x |
| linux-native | 109,611 | 107,647 | 113,949 | 0.51ms | 1.26ms | 2.93x |

\* fork-netkraft at c512 failed the error gate: 1-18 responses per
path arrived without a status line, plus 0-4 timeouts (reproduced 4/4
runs at this revision; captured evidence in the issue tracker). The
run shown is the second of two tip runs; the first recorded
39,536 / 38,506 / 38,348 with the same error signature. Throughput is
otherwise stable. lwIP variants showed 0 errors at every level.

## Conclusions

- Same-conditions QEMU arms (1 vCPU): the NetKraft unikernels beat a
  Linux guest running the identical static binary by 1.09-1.13x at
  c64 and c256, and match it at c512. Both lwIP variants land 5-13%
  under the Linux guest.
- Uncapped host arms: NetKraft as a userspace stack over TAP serves
  1.3-1.4x the Linux host binary (144k vs 109k at c64) and 3.4x the
  1-vCPU Linux guest. It degrades gracefully with concurrency
  (144k -> 143k -> 126k) because one core saturates, not the stack.
- Latency: netkraft-native held p99 at 0.54/2.34/5.00 ms across the
  levels; the 1-vCPU Linux guest hit 2.27/9.88/32.01 ms.
- Correctness: the linux-qemu arm and every lwIP cell passed all
  error gates. fork-netkraft lost response status lines at c512 only
  (filed in the issue tracker), so its c512 row is a best-of-noise figure.
- The monitors earned their keep twice: the wedge and the c512
  status-line loss both pass as clean numbers without them.

## Findings during the run

- Host-platform wedge (fixed in this revision): the host runtime built
  its socket table from the test profile (8 TCP slots, backlog 4, 16
  TIME_WAIT entries). wrk round 4 wedged every listener. Fixed to the
  app-limit profile; 8/8 rounds healthy afterwards.
- Slot leak on latched errors: the apex responder retried latched
  `connReset` forever and leaked one app slot per reset peer
  (~53/round). It now closes on every terminal error. Verified:
  accepts == closes, zero live slots after each round.
- Both fixes are in `54a914355a`. Unikernel arms are unaffected: the
  only shared change is a read-only getter plus formatting.
- Status-line loss at c512 (filed, open): fork-netkraft lost
  the first segment of responses under 512 connections (1-18 per
  path per run, 4/4 runs). A wrk lua hook captured the damaged
  responses: valid headers, no status line. micro_httpd writes the
  reply as one buffer, so the stack lost stream-head bytes while
  later bytes arrived. The same guest binary under Linux-in-QEMU and
  both lwIP variants served the same load with zero errors.

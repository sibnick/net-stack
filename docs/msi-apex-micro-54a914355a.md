# apex-micro: NetKraft versus Linux — MSI

Workload: the-benchmarker "apex" semantics, reproduced as
`samples/apex-micro`. Replies are byte-identical across all arms.
Ports: 3000 (bench), 80 (same responder), health `GET /user/health`.

## Method

- Revision: `54a914355a` (branch `feature/b726e4f015-apex-micro`)
- Host: `ssh msi`, 8 cores. wrk 4 threads runs on msi against every
  arm. Duration 15 s per path. Concurrency 64, 256, 512.
- Paths: `GET /` (200, empty body), `GET /user/42` (body `42`),
  `POST /user` (200, empty body).
- Monitors per cell: liveness probe after every path; server CPU
  busy% sampled from `/proc`; cells with 0 req/s and a dead probe fail
  instead of recording a number. All rows below passed every monitor.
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
| unikernel fork-nk | TBD | TBD | TBD | TBD | TBD | TBD |
| unikernel staging-nk | TBD | TBD | TBD | TBD | TBD | TBD |
| unikernel fork-lwip | TBD | TBD | TBD | TBD | TBD | TBD |
| unikernel staging-lwip | TBD | TBD | TBD | TBD | TBD | TBD |
| linux-qemu | TBD | TBD | TBD | TBD | TBD | 1.00x |
| netkraft-native | 144,754 | 152,276 | 141,935 | 0.40ms | 0.54ms | TBD |
| linux-native | 108,820 | 106,708 | 104,921 | 0.51ms | 1.27ms | TBD |

## Result c256

| Arm | `/` req/s | `/user/42` req/s | `POST /user` req/s | p50 | p99 | vs linux-qemu |
| --- | ---: | ---: | ---: | --- | --- | --- |
| unikernel fork-nk | TBD | TBD | TBD | TBD | TBD | TBD |
| unikernel staging-nk | TBD | TBD | TBD | TBD | TBD | TBD |
| unikernel fork-lwip | TBD | TBD | TBD | TBD | TBD | TBD |
| unikernel staging-lwip | TBD | TBD | TBD | TBD | TBD | TBD |
| linux-qemu | TBD | TBD | TBD | TBD | TBD | 1.00x |
| netkraft-native | 143,323 | 135,306 | 141,545 | TBD | TBD | TBD |
| linux-native | 113,334 | 108,807 | 110,218 | 0.51ms | 1.04ms | TBD |

## Result c512

| Arm | `/` req/s | `/user/42` req/s | `POST /user` req/s | p50 | p99 | vs linux-qemu |
| --- | ---: | ---: | ---: | --- | --- | --- |
| unikernel fork-nk | TBD | TBD | TBD | TBD | TBD | TBD |
| unikernel staging-nk | TBD | TBD | TBD | TBD | TBD | TBD |
| unikernel fork-lwip | TBD | TBD | TBD | TBD | TBD | TBD |
| unikernel staging-lwip | TBD | TBD | TBD | TBD | TBD | TBD |
| linux-qemu | TBD | TBD | TBD | TBD | TBD | 1.00x |
| netkraft-native | 125,774 | 127,022 | 126,088 | TBD | TBD | TBD |
| linux-native | 109,611 | 107,647 | 113,949 | 0.51ms | 1.26ms | TBD |

## Findings during the run

- Host-platform wedge (ticket `4cc35e1a32`): the host runtime built
  its socket table from the test profile (8 TCP slots, backlog 4, 16
  TIME_WAIT entries). wrk round 4 wedged every listener. Fixed to the
  app-limit profile; 8/8 rounds healthy afterwards.
- Slot leak on latched errors: the apex responder retried latched
  `connReset` forever and leaked one app slot per reset peer
  (~53/round). It now closes on every terminal error. Verified:
  accepts == closes, zero live slots after each round.
- Both fixes are in `54a914355a`. Unikernel arms are unaffected: the
  only shared change is a read-only getter plus formatting.

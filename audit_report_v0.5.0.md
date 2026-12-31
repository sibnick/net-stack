# NetKraft v0.5.0 — Project and Code Audit

Date: 2026-12-31. Audited at trunk `843e4e0d2c`, tags `trunk, release, v0.5.0`.
Method: release-hygiene checks, full test-gate re-run on the tag, and three
focused read-only code reviews (AF_XDP datapath; LD_PRELOAD interposer and TCP
close path; observability, tests, and docs). Findings were verified against
the code at the tag, not against assumptions.

## 1. Verdict

**v0.5.0 is shippable.** The release mechanics are complete, every automated
gate passes on the tag, and the close-path audit found no state-machine hole
that leaks a TCP slot or ring. Two High findings should be fixed soon: the
`nkstat` multi-shard decoder is wrong, and the LD_PRELOAD interposer does not
cover the `ppoll`/`select`/`recvmsg` family. No Critical defects were found.

Totals: **0 Critical, 2 High, 14 Medium, 24 Low.**

## 2. Release state (project audit)

| Check | Result |
| --- | --- |
| Tag placement | `v0.5.0` and `release` on trunk tip `843e4e0d2c` ("chore(release): prepare NetKraft v0.5.0"). |
| Workspace | `fossil status` clean, no extras. |
| Tech Note | `23ea0ab30f` "Release v0.5.0" on the timeline, tagged `release, v0.5.0`. |
| Evidence | 12 gate artifacts archived in `fossil uv` under `reports/v0.5.0/` (build-all, test, conformance, asan, tsan, unikraft, qemu x4, host-userspace, tools-tests). |
| Git mirror | `fossil git status`: up-to-date, 643 check-ins, exported at the release check-in, autopush to GitHub `main`. |
| Scope | v0.4.0 → v0.5.0: 88 check-ins, 43 modified + 94 new files (~7.5k diff lines). Content: Linux-userspace P0/P1/P2 (AF_XDP, XDP eBPF steering, `HostShardRuntime`, FFM v4, `LD_PRELOAD`, nkstat, PCAP, netlink sync, µs BBR pacing, dynamic arenas), TCP lifecycle fixes, IPv6 conformance suites, `nktest`. |
| Tickets | 212 Closed/Fixed, 12 Open (10 Feature_Request, 2 Code_Defect, all Low/Medium). Open defect `f20b7138d2` verified still real (3 unfixed Low housekeeping items); not release-blocking. Same-day ticket hygiene for all v0.5.0 work is good. |
| Docs | README current for v0.5.0 surface. Wiki `Home` stops at v0.4.0 (DOC-2). |

## 3. Gate verification (re-run on the tag, LDC 1.43.0)

| Gate | Result |
| --- | --- |
| `make test` | PASS — 87 modules, packet-replay 7 traces / 882 byte-exact checks, QEMU-gate unit tests 17/17. |
| `make test-shared` | PASS — ABI v4 208 B, 2-shard host runtime v2+v1. |
| `make test-preload` | PASS — passthrough and loopback modes. |
| `make test-host-ffm` | PASS — 58 modules. |
| `make test-xdp-veth` | PASS — 128 frames, 0 leaked frames. |
| `make test-xdp-steer` | PASS unprivileged tier; live attach SKIPs without CAP_BPF (expected). |
| `make test-netlink-netns` | PASS. |
| `make conformance` | PASS — 12 groups, FLAT-EQUIV PASS, IPv6 PASS. |
| `make conformance-external` | PASS — 6 groups, 0 SKIP; packetdrill-v6 7/7, scapy-v6 PASS. |
| `make test-asan` | PASS — 882 checks under ASan. |
| `make test-tsan` | PASS — 59 modules, no reported races. |
| `make test-unikraft` | PASS — 906 symbols, all frames ≤ 40,960 B. |

Note: the live AF_XDP NIC gates, the msi `LD_PRELOAD` gate, and root-only tiers
run outside this machine's unprivileged sandbox. They are evidenced in
`fossil uv` and `docs/msi-*.md`.

## 4. High findings

### H-1 — `nkstat.py` decodes every shard ≥ 1 as garbage (stride 76 vs ABI 80)
`tools/nkstat.py:19-21,43`. The decoder uses `SHARD_FMT = "<QQQQQIIIIIIIII"`
(76 bytes) while the writer ABI pads the shard record to 80 bytes
(`shard_runtime.d:127-128` static asserts, `shared_abi_test.c:32-33` asserts
1344 total). Shard offsets drift by `4*i` bytes, so `show`, `prom`, `watch`,
and the Prometheus endpoint emit wrong numbers for multi-shard hosts. The
size guard cannot catch it (writer stamps 1344 ≥ reader minimum 1280). CI
never runs `nkstat.py`, and the live msi gates used one queue, so shard 0 —
the only correct offset — masked it.
**Fix:** stride 80 (`"4x"` padding) plus a Python round-trip test pinned to
1344 with distinct values in shard ≥ 1. Verified directly: `calcsize=76`.

### H-2 — LD_PRELOAD misses `ppoll`/`select`/`pselect`/`recvmsg`/`sendmsg` and their `_chk` twins
`src/netkraft/plat/host/preload.c` (verified: zero occurrences of these
symbols; 34 `LOAD_SYM` entries cover none of them). Fortified or
poll-alternative apps talk to the kernel backing fd directly. The backing fd
is a dup of `/dev/null`, which is always readable: an app polling a NetKraft
connection with `ppoll` or `select` sees a false readable, then an unwrapped
`recvmsg` returns 0 — a false EOF. A listener never appears readable, so a
`select`-based accept loop hangs. The "always readable `/dev/null`" property
turns any miss into a silent data path, not just a missed optimization.
**Fix:** wrap `ppoll`/`ppoll64`/`__ppoll_chk` onto the existing poll
multiplexer, translate `select`/`pselect` to poll, and implement
`recvmsg`/`sendmsg` over the internal recv/send. Verified `__write_chk`,
`__send_chk`, `__select_chk` do not exist in this glibc, so the existing
write-side wrappers need no `_chk` twins.

## 5. Medium findings

AF_XDP datapath and host runtime (`src/netkraft/plat/host/`):
- **M-1** `af_xdp.d:421-451,661-665` — TX checksum offload is enabled when
  `XDP_UMEM_REG` accepts `XDP_UMEM_TX_METADATA_LEN`; the driver TX-metadata
  capability is never verified (`zeroCopy_` is read but unused). Opt-in only
  (`NETKRAFT_TX_CSUM=1`), but wrong on drivers that accept the option and
  ignore it. Gate on `txMetadataActive_ && zeroCopy_`. Verified.
- **M-2** `shard_runtime.d:484-496,539-564` + `af_xdp.d:961-1061` — AF_XDP TX
  producer state (`txRing_.cachedProd`, `txStaged_`) is non-atomic. Safe only
  while all `host_ffm_send` calls run on the shard-owner thread; the affinity
  contract is implicit. Document or assert it.
- **M-3** `xdp_steer.d` attach path — steering-map arm and attach visibility
  issues (netlink-attached programs can outlive the process view; operator
  cannot inspect what is attached). Degrades to kernel-stack traffic, not
  drops (verified `XDP_PASS` fallback).
- **M-4** `xdp_port_steer.bpf.c` — UDP port bit semantics: header comment and
  the port-map bit for UDP do not agree; one-line decision needed.

Netlink control plane (`netlink_sync.d`):
- **M-5** `:34,681-708` — `NLMSG_ERROR` is declared but never parsed, so
  `ENOBUFS` receive overflow loses route/neighbor updates silently. No
  `SO_RCVBUF` increase, no resync. Fix: parse errors, re-dump on overflow,
  export a dropped counter.
- **M-6** `:405` + `shard_runtime.d:586-591` — events past the fixed 32-entry
  `poll()` window are consumed and discarded with no counter and no resync.
  Route churn bursts leave shards stale. Fix: drain in batches until empty.
- **M-7** `:653-677` — the 4-stage dump state machine is untested, and
  `advanceDump` ignores `sendDumpReq` return codes, so a failed intermediate
  request silently truncates the snapshot.

TCP core (`src/netkraft/posix/socket.d`):
- **M-8** `:3768-3771` (+ 3651, 3974, 4030) — `sinkBusy` retries deliberately
  spend no budget. A locally wedged TX ring (no completions ever) re-arms the
  1 ms persist clock forever and pins the slot, rings, and timer. The design
  protects against a busy pump but not against a dead one. Fix: a per-slot
  consecutive-busy wall-clock cap (e.g. 30 s → `dropTimedOut`).

LD_PRELOAD interposer (`preload.c`):
- **M-9** `:1211-1228` — `dup`/`dup2`/`dup3`/`F_DUPFD` are not interposed. A
  clone aliases `/dev/null` (immediate EOF); `dup2` onto a NetKraft fd number
  leaks the stack slot/ring and leaves a stale map entry.
- **M-10** `:340-342,634-637` — `EPOLLET` edge masking: zero-readiness marks
  are dropped, so a fall-then-rise cycle can re-compute `fire = cur &
  ~last_ready = 0` and lose an `EPOLLOUT`. Classic ET stall pattern.
- **M-11** `:1268-1272` (verified) — `ioctl` returns success for every request
  on NetKraft fds; `FIONREAD` leaves the caller's int uninitialized.
- **M-12** `:88,1142-1156` (verified) — `so_error` is read by
  `getsockopt(SO_ERROR)` but never written anywhere; unknown options return a
  fabricated 0 instead of `ENOPROTOOPT`. The standard `EPOLLERR` →
  `SO_ERROR` handshake can never observe errors.
- **M-13** `:1378-1391` — mixed `epoll_wait` swallows `EINTR`; NetKraft-only
  waits are un-interruptible sleep loops. Signal-driven shutdown patterns
  hang until the next network event.

Process/gates:
- **M-14** `.github/workflows/ci.yml` — CI does not run `test-preload`,
  `test-host-ffm`, the three netns tests, or any `nkstat.py` check. The
  release's headline subsystems can regress on trunk with green CI. H-1 is
  exactly this failure mode. Open FR `8baee575a2` covers the intent; wire at
  least preload + nkstat + netns (with SKIP idiom) into the release tier.

## 6. Low findings

| ID | Location | Problem |
| --- | --- | --- |
| L-1 | `ffm/registry.d:52-57,130-137` | Register is a non-atomic test-and-set; `unregister` memsets a table readers may hold. Latent under single-thread init. |
| L-2 | `shard_runtime.d:395-462,895-906` | Listen fan-out unwind leaks the shard-0 listener fd; `bind` writes global listen ip/port that a later `listen` consumes. |
| L-3 | `shard_runtime.d:1468-1478` | Stats seqlock writer relies on x86 store order (release store does not order later writes). Correct on x86-64 only. |
| L-4 | `shard_runtime.d:1437-1452` | Telemetry counters read cross-thread without atomics (telemetry-only). |
| L-5 | `shard_runtime.d:921-926` | v1 callers' `ring_bytes` is ignored (gated behind the 80-byte v2 size). |
| L-6 | `shard_runtime.d:620-637,655-674` | `recvPacketChecked` drain loops are dead code — no caller runs `pollRx()` first. |
| L-7 | `shard_runtime.d:851-857` | `poll()` EINTR retry reuses stale `remMs`; timer deadline overshoot. |
| L-8 | `shard_runtime.d:454-458,1165-1166` | `addTcpPort` return codes dropped; failed steering-map updates are silent. |
| L-9 | `host_abi.h:18` | `NK_HOST_ABI_VERSION` declared, never negotiated. |
| L-10 | `af_xdp.d:49,127-135` | `XDP_STATISTICS` mirror declared, never fetched; kernel drop counters invisible. |
| L-11 | `af_xdp.d:153-155` | `uint` where the C ABI says `size_t`/`socklen_t` (harmless on x86-64 SysV). |
| L-12 | `netlink_sync.d:686` | 8192-byte recv without `MSG_TRUNC`; oversized messages silently dropped. |
| L-13 | `netlink_sync.d:612,628-650` | Dump replies not matched by `nlmsg_seq`/portid. |
| L-14 | `pcap_tap.d:56-86,141-158` | Spinlock held across a blocking `write(2)`; no yield/backoff. |
| L-15 | `pcap_tap.d:74-86` | Write error discards the unsent buffer and can leave a torn record tail; `writtenBytes_` over-counts. |
| L-16 | `preload.c:854-879,1306` | `kernel_fds` drifts upward when kernel member fds close; needless 1 ms kernel slices. |
| L-17 | `preload.c:433,594,1332,770` | `epoll_refs`, `kern_poll_skip`, `g_null_fd` touched outside their owning lock (benign on x86; leaks one fd in a rare accept race). |
| L-18 | `preload.c:211-217` | `NETKRAFT_SPIN_US` truncates at 2^32 and is uncapped (typo pins a core). |
| L-19 | `preload.c:881-911` | `SHUT_RD`/read half of `SHUT_RDWR` is a silent no-op; `MSG_PEEK` returns `EOPNOTSUPP`. |
| L-20 | `preload.c:984,1002,1031` | `_chk` fallback drops the bounds check when `dlsym` fails; `__fcntl_time64` unexported on time64 archs (fine on x86-64). |
| L-21 | `socket.d:2009-2014,1940` | Close-time abort RST is dropped when the sink refuses; no `rstPending` fallback. Peer SYN-retransmits until the no-connection path answers. |
| L-22 | `socket.d:4396` | No IPv6 2MSL TIME_WAIT entry (pre-existing). Late v6 segments hit the no-connection RST path. |

Documentation:
- **DOC-1** `README.md:213` calls the PCAP tap "ring-buffered"; it is
  buffered drop-on-cap, not a ring. `NETKRAFT_PCAP_SNAPLEN` and
  `NETKRAFT_PCAP_MAX_MB` are undocumented.
- **DOC-2** Wiki `Home` lists releases only through v0.4.0; add the v0.5.0
  bullet linking tech note `23ea0ab30f`.

## 7. What held up well

- **ABI pinning is bidirectional**: D `static assert`s mirror C asserts
  (208/80/80/1344) plus v1/v2 config back-compat. Only the Python consumer
  escaped pinning (H-1).
- **Close-path integrity**: every traced path to a terminal state with
  `appClosed` releases the slot (idempotent `releaseSlot`, new backlog-slab
  free). Bounded budgets for RST retries (10), FIN-pump probes (30 s), TX
  retry, and keep-alive. The v0.4.0 slot/ring-leak class found no survivors.
  Only M-8 (wedged sink) can hold a slot forever.
- **`b92045f7de` fix verified complete**: sinkBusy honors SYN,ACK retransmit
  without consuming backoff, SYN_RECEIVED retransmit ordering fixed, fast-path
  ACK flushes queued TX.
- **Lock order `nk_mu → ep_mu` in `preload.c` is respected everywhere** — no
  inversion found. The ready_q FIFO (dedup, wrap, re-arm) is correct.
- **AF_XDP datapath**: ring barriers, descriptor bounds, the ZEROCOPY→SG→COPY
  bind fallback chain, teardown order, and wait/wakeup handshake all checked;
  no Critical/High.
- **Hermetic gates degrade honestly**: netns tests SKIP with a reason instead
  of failing falsely; ticket 357e000931 (`txFrames` under-report) has a real
  regression assert running in `make test`.
- **µs BBR pacing** mirrors the byte-exact 1 ms scheduler with saturating
  math and unit tests; Unikraft/replay profiles stay byte-exact.

## 8. Recommended actions

1. Fix H-1 (one-line stride + test) before anyone consumes multi-shard
   telemetry; cut a v0.5.1 once H-1 and H-2 are fixed.
2. Add the `ppoll`/`select`/`recvmsg` interposers (H-2), or document that
   `LD_PRELOAD` mode requires poll/epoll apps.
3. File one netlink-hardening ticket (M-5/M-6/M-7 + L-12/L-13).
4. File a preload-completeness ticket (M-9..M-13, L-16..L-20).
5. File a sinkBusy wall-clock budget ticket (M-8) and a TX-metadata capability
   ticket (M-1 + L-10 read together).
6. Wire `test-preload`, `nkstat.py` tests, and netns tiers into CI (M-14;
   extends open FR `8baee575a2`).
7. Update wiki Home (DOC-2) and README pcap wording (DOC-1).

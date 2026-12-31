# NetKraft v0.5.0 Audit Remediation — Fix Verification Audit

Date: 2026-12-31 (evening). Audited at trunk tip `574a864e43`, child of merge
`b05ce36822` ("Merge feature/v0.5.0-audit-fixes into trunk").
Method: per-ticket diff review (`fossil diff --checkin`) plus full re-read of
current code, live probes against native-vs-preload behavior (review agents),
and an independent gate re-run on the trunk tip. All 10 tickets from
`audit_report_v0.5.0.md` are Closed/Fixed.

## 1. Verdict

**The remediation is real and high quality overall. Do not tag v0.5.1 yet.**
Eight of ten tickets verified clean with tests. The two preload tickets are
largely sound, but their fixes introduced two new High defects (a `dup3`
failure path that can destroy a live connection, and an unsynchronized
`MSG_PEEK` cache that races `close()`), and one Medium fix (`EINTR`) is only
half done. File and fix those before the next release cut.

Result: 8 of 10 VERIFIED clean · 2 of 10 VERIFIED-with-defects ·
0 regressions in byte-exact, TSan, ABI, netns, or veth gates · **3 new High
findings overall** (2 preload, 1 counting the stuck netlink resync as Low-Med
below) · 1 transient gate flake.

## 2. Gate evidence (re-run on trunk tip, LDC 1.43.0)

| Gate | Result |
| --- | --- |
| `make test` | PASS — packet-replay 7 traces / 882 byte-exact checks. |
| `make test-preload` | PASS — passthrough and loopback modes. |
| `make test-shared` | PASS — ABI v4 208 B, shard 80 B / stats 1344 B pinned in D + C. |
| `nkstat.py` pytest | PASS — 5/5, sizes 64/80/1344 asserted. |
| `make test-xdp-veth` | PASS — 128 frames, 0 leaked. |
| `make test-xdp-steer` | PASS unprivileged; live tier SKIP (no CAP_BPF), expected. |
| `make test-netlink-netns` | PASS — includes the new 4-stage dump phase. |
| `make conformance` | PASS — 12 groups. |
| `make conformance-external` | PASS — 6 groups, 0 SKIP, twice in a row (run C below). |
| `make test-asan` / `make test-tsan` | PASS — TSan 59 modules, no races. |
| `make test-unikraft` | PASS — 906 symbols within the 40,960 B frame limit. |

Flake note: the first batch run showed one `packetdrill-v6` FAIL. The
standalone suite then passed 7/7, and two full external runs passed 6/6 with
packetdrill-v6 7/7. Each scenario uses a fresh runner process, so the new IPv6
TIME_WAIT table cannot cross scenarios. Treat as a startup-timing flake;
consider a retry-once wrapper in the suite driver.

## 3. Ticket-by-ticket verification

| Ticket | Fix commit | Verdict | Notes |
| --- | --- | --- | --- |
| ee8d4224dc nkstat stride | 29b90b0226 | **VERIFIED** | Stride 80 single-sourced; pytest pins 64/80/1344; producer/consumer agree in D, C, Python. |
| e0fe50809b netlink overflow | 0e2f9955bc | **VERIFIED** | NLMSG_ERROR + ENOBUFS resync, tail-safe member buffer, MSG_TRUNC, seq+pid match on DONE only (multicast seq 0 unaffected), SO_RCVBUF 256 KiB, dump tested in netns. Two follow-ups below. |
| e375b51af8 sinkBusy budget | 147cf97f97 | **VERIFIED** | 30 s consecutive-busy cap at all four busy paths; resets on success and release; model-clock arithmetic — replay stays byte-exact; refused close RST deferred and bounded. |
| 4c0b9f6e05 IPv6 TIME_WAIT | 290d6415de | **VERIFIED** | v6 entries in twMap with per-family keys; RFC 1337 RST ignore; RFC 1122 SYN reuse with wrap-aware compare + PAWS; conformance unittest added; v4 unchanged. |
| 987fe9d8bc XDP TX-csum + stats | dfdd54a337 | **VERIFIED** | netdev genl `NETDEV_A_DEV_XSK_FEATURES` bit 2 verified against `/usr/include/linux/netdev.h`; copy mode correct (generic xmit); fail-safe to software csum; `XDP_STATISTICS` exported into the 80 B ABI. Affinity contract documented, not runtime-asserted. |
| 3ef3c47a07 ports_map + arm visibility | 61c1970121 | **VERIFIED** | Lookup-merge-update path fixes TCP/UDP bit overwrite; failures set a stats flag + stderr; attach mode reported. |
| 410218a8bd runtime/pcap Lows | 52ccbe695c | **VERIFIED** | Real CAS registry states; unregister no longer zeroes live table; per-fd listen endpoints; seqlock fences + atomic loads; v1 `ring_bytes` proven by C test; dead loops removed; pcap yield + write-error latch. One Low follow-up below. |
| 9922dffb85 README pcap docs | d46ed3cbf6 | **VERIFIED** | Wording matches drop-on-cap code; env defaults match `pcap_tap.d`. |
| c992f0741d preload poll family | 8bcf7c4c48 | **VERIFIED with defects** | All symbols exported and routed through the multiplexer; ppoll sigmask honored. Edges: select return counts set-bits; recvmsg edge semantics diverge; new High peek UAF (below). `ppoll64` claim vacuous on this glibc (symbol does not exist here). |
| 7ebbaad27b preload completeness | 473bf636d3 (+574a864e43) | **VERIFIED with defects** | dup/dup2 refcounting, EPOLLET edge math, SO_ERROR atomic latch, kernel_fds, lock order, SPIN_US cap all real. But dup3 ordering bug (High, below) and EINTR only fixed for non-`SA_RESTART` handlers (Medium). |

## 4. New findings from the fixes (file these)

### High
- **N-1 `dup3` destroys the destination before validating flags**
  (`preload.c:1072-1079`). On `EINVAL` (bad flags) the kernel leaves `newfd`
  untouched; the shim has already dropped the epfd table and, when the
  destination held the last refcount, called `g_abi->close()`. Probe-verified:
  a failed `dup3` orphaned a live listener fd; with the last ref it would
  close a live connection. Fix: validate `flags` before any teardown.
- **N-2 `MSG_PEEK` cache races `close()`** (`preload.c:1139-1152` vs
  `:981/:1002`). `nk_close_fd_slot` frees `peek_buf` after releasing the lock;
  a concurrent peek replay `memcpy`s from freed memory. Fix: free `peek_buf`
  under the lock, or synchronize the replay path.

### Medium
- **N-3 `SA_RESTART` swallows `EINTR` on shim-slept waits.** Native
  `epoll_wait`/`ppoll` always return `EINTR`; the shim's `nanosleep`-based
  waits restart transparently under `SA_RESTART`. Probe table confirms:
  native returns at 60 ms, preload returns after the full 1000 ms timeout.
  Signal-wakeup poller patterns stall.
- **N-4 Second promoted listener fails:** `NETKRAFT_PORTS=3000,3001` gives
  `listen(3001) = EBUSY` under preload; native succeeds.
- **N-5 `accept()` does not inherit the listener's `O_NONBLOCK`**
  (`preload.c:902`); accepted fds block where the kernel returns `EAGAIN`.
  Pre-existing, newly confirmed.
- **N-6 `select`/`pselect` count set-bits, not distinct fds** — a duplex fd
  in both sets inflates the return count (`preload.c:2067-2086`).
- **N-7 `recvmsg` edge semantics diverge:** EOF/zero-length returns 0 and
  fills `msg_name` (native: `ENOTCONN`); `msg_iov==NULL` returns 0 not
  `EFAULT`; `MSG_WAITALL`/`MSG_OOB`/ancillary silently ignored.
- **N-8 `ep_drop_epfd` leaves stale `epoll_refs` on members** — send-only
  loops after epfd close can stall TX flush with `flush_now=0`. Pre-existing.
- **N-9 Netlink resync can stick off:** resync is gated on `dumpStep_ == 0`;
  an overrun that kills an in-flight dump leaves `dumpStep_` > 0 forever
  (no dump-stage timeout). Add a dump timeout or reset on resync.
- **N-10 `getsockopt` returns `ENOPROTOOPT` for `SO_DOMAIN`, `SO_PROTOCOL`,
  `SO_ACCEPTCONN` (native succeeds).**

### Low
- Peek multi-iov duplication (same bytes copied into each iovec,
  `preload.c:1409-1421`); `select` `nfds > FD_SETSIZE` returns `EINVAL` where
  the kernel clamps; ns conversion overflow above `tv_sec` 9.2e9 (theoretical);
  `calloc` failure silently drops kernel-fd polling in `do_poll_ns`;
  `POLLRDNORM`/`POLLRDBAND` unmapped; `ioctl(FIONREAD, NULL)` errno;
  `rd_shutdown` not shared across dup'd fds; 65536-entry `g_nk_to_pfd` scan
  per close (perf); un-exported `close_range` stale `g_fds` entries;
  v6 specific-address listener replicated as `[::]` wildcard on shards ≥1
  (`shard_runtime.d` `localOf`); u32 saturation on `XDP_STATISTICS` mirrors;
  uninitialized `localIp6` copy on v4 TIME_WAIT entries (cosmetic);
  FIONREAD is a readiness stub, not a byte count (ABI has no backlog query).

### Process
- **P-1 No `[Ticket]` reference** on follow-up commit `574a864e43`
  ("fix(preload): stop idle epoll re-spin...") — convention gap.
- **P-2 No fix-campaign gate logs were archived to `fossil uv`** — this audit
  supplies them (`reports/v0.5.0-fixes/`).
- **P-3 Toolchain pin:** system `ldc2 1.36` cannot compile the tree
  (pre-existing `cast(void*) -1` errors); builds silently depend on PATH.
  Record `LDC ≥ 1.43` in AGENTS.md or pin in the Makefile.
- **P-4 preload test suite is single-threaded smoke-level** — it structurally
  cannot catch N-1, N-2, or the concurrency races. Add threaded peek/close,
  dup3-flag, multi-listener, and EPOLLET cases with the fixes.
- **P-5 packetdrill-v6 startup flake** — see section 2.

## 5. What the remediation did well

- Every fix shipped with tests, and the tests are in the right tier: pytest
  ABI pin, C ABI asserts, in-source D unit tests, netns dump phase, posix
  conformance unittests for the v6 TIME_WAIT machine.
- Determinism was protected deliberately: the sinkBusy cap uses the model
  clock, and the 882-check byte-exact replay proves the replay profiles see
  no behavior change.
- The XDP capability probe is genuinely fail-safe and was validated against
  the installed kernel headers, not folklore.
- The follow-up `574a864e43` removed an idle epoll re-spin and made the EINTR
  test deterministic — good instinct, but see N-3 for the half-fixed signal
  semantics.

## 6. Recommendation

Fix N-1 and N-2 (small, testable), then N-3..N-10 in one preload-completeness
pass, and N-9 (one-time netlink dump timeout). Re-run `make test-preload` and
`test-netlink-netns` plus the full chain, archive evidence, then cut v0.5.1.

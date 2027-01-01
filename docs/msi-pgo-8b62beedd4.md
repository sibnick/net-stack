# PGO host profile A/B on msi: AF_XDP and LD_PRELOAD cells

Date: 2027-01-01. Branch: `feature/8b62beedd4-pgo-measure`.
Ticket: `8b62beedd4`. Follows ticket `2ae9d02089` (Makefile PGO targets)
and `docs/msi-af-xdp-83760a77c1.md`. Wiki: `PGO-Build-Plan`.

## Goal

Measure the throughput and latency effect of the PGO host profile
against the current trunk default build. Decide adopt or reject from
the ticket rule: adopt when at least one production cell gains
throughput with zero new errors and no p99 regression beyond noise.

## Arms

| Arm | Build | Flags |
| --- | --- | --- |
| `baseline` | trunk default | `-O2` (library `-betterC`) |
| `pgo` | `make PGO=1` | `-O3 -fprofile-instr-use=build/netkraft.profdata` |

The comparison measures the release profile as ticket `2ae9d02089`
defines it. The PGO arm therefore folds in the `-O2` to `-O3` step that
the profile-use flag carries. The result applies to the whole profile
switch, not to profile data alone.

Profile provenance: `make pgo-train` on LDC 1.43.0 (LLVM 22.1.8). The
merge tool is `ldc-profdata` from the pinned LDC bundle. The corpus is
the hermetic deterministic gate set (netsem replay, packet replay, rfc
vectors, ipv6, sharding, host FFM, offload, ddos flood, flat synth, the
unit-test binary). Merged profile: `build/netkraft.profdata`, durable
copy in `fossil uv` at `reports/pgo/netkraft.profdata`.

## Rig

- Server host (`msi`): Intel Core i7-7700HQ (4 cores, 8 threads),
  `wrk` and `libbpf.so.1` installed, passwordless sudo.
- Builds run on the dev host with LDC 1.43.0. The arms directory holds
  one copy of `netkraft_host`, `netkraft_host_xdp`, `libnetkraft.so`,
  and `libnetkraft_preload.so` per arm, built from a purged object
  tree. The driver copies one arm into `build/` before each run.
  md5 checks confirm the arms differ (the preload shim is gcc-built,
  so it matches by design).
- AF_XDP cells: `tools/nktest/matrices/micro-httpd-xdp-msi.toml`.
  Direct veth with 1 queue and 4 queues at c64, c256, c512. wrk runs
  in the peer namespace on `msi`, so the server and the load share one
  machine.
- LD_PRELOAD cell: `tools/bench/msi_preload_bench.sh`. The unmodified
  POSIX epoll server `tools/bench/epoll_httpd.c` runs under
  `LD_PRELOAD=libnetkraft_preload.so` over an AF_XDP veth pair, like
  the P2.4 gate in `docs/msi-preload-p2-80bd0e7c34.md`. wrk
  `-t2 -c32 -d8s` against `/user/42`.
- Control cell: `tools/nktest/matrices/micro-httpd-nk-host-msi.toml`.
  `netkraft_host --tap nktap0` at c256. The TAP path is device-I/O
  bound, so it shows the floor the profile cannot move.
- nktest bench path: `/user/42` only, to keep the full matrix
  affordable. Earlier rounds (`docs/msi-af-xdp-83760a77c1.md`) cover
  the other paths.

## Method

- Same machine, back-to-back runs, fixed workload.
- Three rounds. Arms alternate inside each round
  (baseline, pgo, baseline, pgo, ...) so drift hits both arms.
- Report min-of-3, median, and spread (max minus min over min) per cell
  and arm. Deltas use medians.
- Raw rounds: `nktest` output directories plus
  `preload/preload-<arm>.csv`. Driver: step markers skip finished runs,
  so a killed driver resumes.
- Collector: `tools/bench/pgo_ab_report.py`.
- Rig note: `msi` rebooted before this run. The driver recreated the
  control TAP as a persistent tun/TAP device owned by the ssh user:
  `ip tuntap add dev nktap0 mode tap user <user>`.

## Results

Min-of-3, medians, and p50/p99 medians. Errors sum non-2xx plus wrk
socket errors over three rounds.

| cell | rounds | base min | base med | pgo min | pgo med | spread b/p | req/s delta | p50/p99 ms b | p50/p99 ms p | errors b/p |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | --- | --- | --- |
| xdp_q1_c64 | 3 | 262,303 | 271,248 | 262,602 | 282,448 | 5.0%/9.0% | +4.1% | 0.225/0.516 | 0.216/0.505 | 0/0 |
| xdp_q1_c256 | 3 | 254,647 | 259,246 | 261,960 | 270,565 | 1.9%/3.4% | +4.4% | 0.459/0.930 | 0.410/0.842 | 0/0 |
| xdp_q1_c512 | 3 | 247,994 | 251,776 | 252,538 | 264,623 | 2.7%/5.2% | +5.1% | 0.472/0.950 | 0.446/0.890 | 0/0 |
| tap_q1_c256 (control) | 3 | 141,078 | 142,759 | 139,222 | 142,621 | 6.1%/4.6% | -0.1% | 1.620/2.350 | 1.630/2.430 | 0/0 |
| preload_q1_c32 | 3 | 107,836 | 114,358 | 104,402 | 112,658 | 9.1%/8.8% | -1.5% | 0.238/0.574 | 0.236/0.643 | 0/0 |
| xdp_q4_c64 | 3 | 283,803 | 286,039 | 316,353 | 341,635 | 24.0%/13.0% | +19.4% | 0.085/0.180 | 0.085/3.060 | 415/402 |
| xdp_q4_c256 | 3 | 288,924 | 294,000 | 268,086 | 329,945 | 25.9%/25.1% | +12.2% | 0.322/1.180 | 0.342/8.260 | 2038/2361 |
| xdp_q4_c512 | 3 | 308,766 | 321,746 | 305,615 | 320,686 | 12.5%/8.0% | -0.3% | 0.610/5.600 | 0.521/3.530 | 4455/4246 |

Per-round values for the single-queue cells:

```
xdp_q1_c64-baseline   r1:275,296  r2:271,248  r3:262,303   (e0 each)
xdp_q1_c64-pgo        r1:286,335  r2:282,448  r3:262,602   (e0 each)
xdp_q1_c256-baseline  r1:259,478  r2:259,246  r3:254,647   (e0 each)
xdp_q1_c256-pgo       r1:270,984  r2:261,960  r3:270,565   (e0 each)
xdp_q1_c512-baseline  r1:254,678  r2:247,994  r3:251,776   (e0 each)
xdp_q1_c512-pgo       r1:252,538  r2:264,623  r3:265,661   (e0 each)
tap_q1_c256-baseline  r1:141,078  r2:149,657  r3:142,759   (e0 each)
tap_q1_c256-pgo       r1:142,621  r2:145,690  r3:139,222   (e0 each)
```

## Decision

**Adopt** the PGO release profile for the host build.

- The three single-queue AF_XDP production cells gain +4.1% to +5.1%
  median throughput. The `xdp_q1_c256` gain is consistent: every PGO
  round beats every baseline round. Errors stay at zero in both arms.
  p50 improves 4 to 11 percent and p99 improves in all three cells.
- The TAP control cell moves -0.1%, inside noise. The gain therefore
  tracks the profile switch, not rig drift.
- The LD_PRELOAD cell is flat to slightly negative (-1.5%, inside the
  ~9% run-to-run spread of that rig). PGO does not harm it. It does
  not support adoption either.
- The 4-queue cells are unusable for adoption. Both arms show hundreds
  to thousands of wrk socket errors and 13 to 26 percent spread. This
  is the pre-existing trunk listener behavior recorded in
  `docs/msi-af-xdp-83760a77c1.md`, not a PGO effect: the error counts
  match across arms. Their p99 medians swing up to 18 ms in single
  rounds in both arms.

`make PGO=1` stays opt-in. Adoption here means the release process
trains and uses the profile per the wiki `PGO-Build-Plan`: regenerate
after every LLVM bump with `make pgo-train && make pgo-store`, then
build release host binaries with `make pgo-build`. `CHECKED_INT` stays
on, as the plan requires.

## Suspected defects observed

- 4-queue direct veth cells lose wrk read/write socket errors on both
  arms at every connection count (ticket `2ae9d02089` sibling rig; the
  same signature as the earlier msi round). The PGO profile does not
  change the error rate.
- The preload rig shows ~9% run-to-run spread on `msi`, larger than
  the 1-2 percent nktest 1q spread. Treat small deltas there as noise.

## Reproduce

```
make pgo-train && make pgo-build                 # pgo arm artifacts
make host host-xdp shared preload                # baseline arm artifacts
# stash both arms, then per round:
cp <arm binaries> build/ && python3 tools/nktest/nktest.py run \
  --matrix tools/nktest/matrices/micro-httpd-xdp-msi.toml \
  --conns <64|256|512> --bench-paths /user/42 \
  --suite smoke,bench --run-id xdp-<arm>-c<C>-r<R> --out-dir <nk>
bash tools/bench/msi_preload_bench.sh --arm <arm> --so-dir <dir> \
  --round <r> --out <preload-dir>
python3 tools/bench/pgo_ab_report.py --nk <nk> --preload <csv...>
```

Raw rounds: `fossil uv` under `reports/8b62beedd4/`.

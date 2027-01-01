# nginx Test::Nginx Suite (ticket 6bca1e55cab0)

This suite runs the curated upstream nginx test files (the Perl
`*.t` tree of the nginx-tests project, the hg `tests/` tree of the
nginx source) against an unmodified nginx binary. Arm A runs nginx
natively on kernel TCP. Arm B runs the same tests with nginx under
`LD_PRELOAD=libnetkraft_preload.so`, so every request crosses the
NetKraft stack. The gate fails only when Arm B fails a test that Arm A
passed.

Run it with `make test-nginx-suite`. The target prints
`SKIP test-nginx-suite: <reason>` and exits 0 when podman,
`/dev/net/tun`, or the image is missing. The group also runs inside
the `conformance-external` umbrella; see [Promotion](#promotion)
below.

## Pins

`tests/conformance/tools.lock` pins every input:

| Pin | Value | Purpose |
| --- | --- | --- |
| `nginx_version` | `1.28.0` | release tag the binary builds from |
| `nginx_tarball_url`, `nginx_tarball_sha256` | nginx.org tarball, digest measured 2026-12-31 | the GitHub git mirror omits `configure`, so the official tarball is the source |
| `nginx_tests_repo`, `nginx_tests_revision` | `nginx/nginx-tests` at `d96485373132` | upstream tests; the tree has no per-release tags, so the pin is the last commit before the 1.28.0 release (2025-04-11) |
| `nginx_image_name` | `netkraft-tapnet-nginx:phase7` | derived image from `nginx/Containerfile` |

The release tarball ships no tests, so the tests come from the
upstream repository. `nginx/Containerfile` keeps both pristine.

## Attach mechanism: one TAP device

The preload picks its backend from `NETKRAFT_BACKEND`. This suite uses
`tap`, the simplest mechanism that works rootless in the existing
podman harness:

- The harness container already gets `--device /dev/net/tun` and
  namespaced `NET_ADMIN`, the exact privileges the tapnet suites use.
  The tapnet runner creates and serves its `nktap0` the same way, so
  no new permission appears in the gate set.
- Inside the container the driver creates `nktap0`. The preload opens
  it with `openTapDevice()` and NetKraft serves `10.88.0.2`. The
  container kernel takes `10.88.0.1`, the same address pair as the
  tapnet suites.

AF_XDP on a veth pair (the P2.4 msi setup) was rejected here: the
gate would need a second network namespace for the peer, XDP program
attachment, and root-class `bpf()` permissions that the podman harness
does not carry today.

## Two-arm model

`run.sh` runs inside the derived image. For each manifest test:

1. Arm A: `TEST_NGINX_BINARY=/usr/local/nginx/sbin/nginx`, no preload,
   client and server on `127.0.0.1`. This is the baseline.
2. Arm B: `TEST_NGINX_BINARY=<preload wrapper>`,
   `TEST_NGINX_SERVER_ADDR=10.88.0.2`. The wrapper runs the same nginx
   binary with `LD_PRELOAD` and the `NETKRAFT_*` environment. The Perl
   client stays on kernel TCP and dials `10.88.0.2`, so the full
   handshake, request, response, and close path crosses the stack.
   The client itself cannot join the preload: `preload.c` interposes
   bind, listen, and accept for target ports, not connect, so a
   preloaded client would still dial through the kernel.

`nginx-testnginx-adapt.patch` is the one adaptation file. It changes
only `lib/Test/Nginx.pm`: the new `TEST_NGINX_SERVER_ADDR` variable
redirects the client connect address and the expanded nginx configs.
Without the variable the module behaves exactly as upstream, so both
arms run byte-identical trees. The port reservation in `port()` stays
on the kernel loopback, because the kernel owns `127.0.0.1` even when
NetKraft serves `10.88.0.2`. `run.sh` applies the patch to a work copy
under `/artifacts/nginx-testnginx/work`; the image tree stays pristine.

`manifest.txt` lists the selected upstream tests. Round 1 covers
request/response, keepalive, shutdown on keepalive, and 100-continue.
Every entry runs with exactly one intercepted listen socket. Grow the
list only with tests that pass the delta. The manifest header records
the excluded tests and why.

## Known NetKraft gaps (2026-12-31 runs, not fixed here)

1. `host_ffm_listen()` answered `-EBUSY` after the first successful
   listen. Fixed on 2027-01-01 by ticket `ddc7bebc9c`: re-listen(2) on
   a listening socket updates the backlog, like Linux, and the shard
   path now replicates every listener to every shard, so a process can
   hold any number of listeners. Symptoms before the fix: one benign
   backlog-alert per listener from nginx's configure pass, fatal emerg
   for a second listen socket. Reproduction before the fix: bind and
   listen twice under `LD_PRELOAD` with two `NETKRAFT_PORTS` entries,
   or re-listen once on the same descriptor. The suite tolerates only
   the benign backlog alert through the TODO hook in the adaptation
   patch, the same mechanism upstream uses for platform alerts. The
   multi-listener candidates can join the manifest once the two-arm
   delta re-runs green.
2. A listener bound to an explicit IPv4 address never matches incoming
   SYNs to that address; only the wildcard key matches. The preload
   passes the raw `sin_addr` uint into an ABI that expects the
   `ntohl`ed value, so `bind(10.88.0.2)` lands on the byte-reversed
   address and the stack resets the SYN. `bind(0.0.0.0)` survives
   because zero is symmetric. Reproduction: run the mini server bound
   to `10.88.0.2:8080` on the tap backend and dial it from the kernel:
   the SYN gets `RST seq 0 win 0`; bound to `0.0.0.0` it works. The
   suite works around this by rewriting listen directives to `*:PORT`
   on Arm B; clients still dial `10.88.0.2`.

## Result reporting

The driver prints one line per test and a summary:

```
PASS(both) nginx-testnginx/<test>
FAIL(baseline) nginx-testnginx/<test>: ...   # Arm A already failed
FAIL(delta) nginx-testnginx/<test>: ...      # new stack failure
nginx-testnginx suite: 10 tests, 9 passed both, 1 baseline-only failures (...), 0 delta failures
```

The exit code is 0 when the delta failure list is empty. Baseline
failures are reported but tolerated. Per-test logs land under
`build/conformance/artifacts/nginx-testnginx/armA/` and `armB/`.

First recorded run, 2026-12-31, dev host: `6 tests, 6 passed both, 0
baseline-only failures, 0 delta failures`. Arm A runs nginx 1.28.0
natively and all ten candidate tests were green; three multi-listener
candidates and one skip-all candidate were then excluded, see the
manifest header.

## Promotion

The suite is promoted (ticket b22102463f). `external.sh` lists
`nginx-testnginx` in its `groups` array, so `make
conformance-external` runs this group in the derived image behind the
shared tap lock. The umbrella builds the image on demand on a machine
that has podman but no image, then probes it. A failed probe reports
`SKIP nginx-testnginx: <reason>` and the umbrella still exits 0. The
standalone `make test-nginx-suite` target stays unchanged. The
`tools/e2e_run.py` registry carries the suite in the full and release
tiers; the runner SKIPs it wherever `probe.sh` says the harness cannot
run.

To demote the group, remove `nginx-testnginx` from the `groups` array
in `tests/conformance/external.sh`. That is the only edit the demotion
needs. To re-skip one run without editing anything, keep the image
absent: the on-demand build fails or the probe reports SKIP, and the
group prints its SKIP line.

## Triage

1. Read the summary line. A delta name names the suspect.
2. Open `build/conformance/artifacts/nginx-testnginx/armB/<test>.log`.
   The nginx error log path is inside the test's temp directory, and
   prove leaves it in the log with `TEST_NGINX_LEAVE` unset trimmed.
3. Rerun one test by hand in the container:
   `bash tests/conformance/run.sh` with
   `IMAGE_KEY=nginx_image_name`, then inside the container start the
   preload wrapper under `strace` or with `NETKRAFT_STATS_PATH` set.
4. A FAIL that Arm A also shows is an environment or nginx failure,
   not a stack defect. Compare the two logs before filing anything.

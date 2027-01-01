# curl sw-suite gate (ticket 82729597d789)

This gate runs the upstream curl sw test flow twice and compares the
two runs. The sw flow is data-driven: `tests/runtests.pl` reads the
XML cases in `tests/data`, starts the sws HTTP server, runs the curl
client, and checks the request that sws logged.

## Topology

```
Arm A (baseline)            curl --kernel loopback--> sws (kernel TCP)

Arm B (stack arm)
  curl (kernel TCP) --kernel--> 10.88.0.1 (nktap0)
                                 ARP + reply side
  sws under LD_PRELOAD        <-- nktap0 frames --> NetKraft 10.88.0.2
```

* Arm A is the native upstream run. curl connects to sws over
  loopback. Nothing touches NetKraft.
* Arm B runs sws under `LD_PRELOAD=libnetkraft_preload.so` with
  `NETKRAFT_BACKEND=tap`. sws listens on NetKraft at 10.88.0.2. The
  container kernel owns the other end of nktap0 at 10.88.0.1, answers
  ARP, and dials from its kernel TCP stack.
* The curl client stays on kernel TCP. `libnetkraft_preload` interposes
  bind, listen, and accept for the ports in `NETKRAFT_PORTS`. It does
  not interpose connect(), so a preloaded client could not start an
  active open. The ticket's premise "client under preload" needs that
  hook first. Until then the server side carries the stack path. This
  matches the merged nginx gate (ticket 6bca1e55cab0).
* A curl wrapper passed to runtests with `-c` and `-vc` adds one
  `--connect-to :PORT:10.88.0.2:PORT` rule per operation, repeated
  after every `--next`. An empty host pattern matches every host, so
  custom host names, `--resolve` targets, and loopback addresses other
  than 127.0.0.1 all follow the stack path. URLs and Host headers stay
  what the data files wrote, so sws request verification needs no
  data-file changes. `--connect-to` does not rewrite proxy dials, so
  proxy tests stay outside the manifest.
* sws binds `INADDR_ANY`, so the wildcard bind path is enough. The
  adaptation patch fixes the sws port through `NK_HTTP_PORT=8080`
  because the preload only intercepts ports listed in
  `NETKRAFT_PORTS`, and upstream picks a random port.

## Pass rule

The gate fails only on a delta: a test that Arm A passed and Arm B
failed. Arm A failures are baseline environment failures and do not
fail the gate. runtests skips print the reason, and a missing verdict
(a test cut short by the timeout) counts as a failure.

## Selection

`run.sh` scans `tests/data` for HTTP-only candidates: the command is a
plain curl call, the only server is `http`, and the only port token is
`%HTTPPORT`. TLS, proxy, other protocols, extra servers, and helper
commands never qualify. The scan also drops the libtest, unittest, and
tunittest keywords: runtests runs a compiled client binary for those,
so the curl wrapper cannot steer them. The scan result is intersected
with `manifest.txt`, the reviewed seed list. Grow the manifest only
with tests that stay green in both arms, then record exclusions there.

Two-arm result of 2027-01-01: the scan reports 623 candidates, the
manifest lists 71, and all 71 pass in both arms (zero deltas). Tests
that need crypto features (177, 259, 565, 579), the libtest MIME
clients (510, 645, 650, 654, 667, 668, 1514), and the proxy tests
(see manifest comments) are excluded and documented.

## Adaptation patch

`adapt-8.24.0.patch` is the single patch to the upstream tree. It
changes only `tests/servers.pm`: the sws port comes from
`NK_HTTP_PORT` when set, and the server command takes its environment
from `NK_SERVER_PREFIX` when set. Arm A leaves both unset, so Arm A
stays byte-for-byte upstream behavior. The patch regenerates against
the pinned version only.

## How to run

```
make test-curl-suite            # host entry. SKIPs without podman or TUN
```

Host-side flow: `gate.sh` takes the shared tap lock, builds the image
when missing, runs `probe.sh`, then starts `run.sh` inside the
container through `tests/conformance/run.sh`. Inside the container the
driver copies the built curl tree to `/artifacts/curl-sw/work`,
applies the patch, runs both arms, and prints the delta report.

Artifacts under `build/conformance/artifacts/curl-sw/`:

| Path | Contents |
| --- | --- |
| `armA/runtests.out`, `armA/results.txt` | baseline arm log and verdicts |
| `armB/runtests.out`, `armB/results.txt` | stack arm log and verdicts |
| `candidates.txt`, `selected.txt` | scan output and final selection |

## Known NetKraft gaps

* `connect()` is not interposed by the preload. A preloaded process
  cannot start an active open, so this suite exercises the stack
  through the server side. Re-check `src/netkraft/plat/host/preload.c`
  before moving the client into the preload.
* `bind()` byte order: the preload passes the raw network-order
  `sin_addr` to the host ABI, which extracts octets from the
  big-endian side. A bind to a literal IPv4 address lands on the
  byte-reversed address. Wildcard binds (`INADDR_ANY`, used by sws)
  are safe. See `preload.c bind()` and `beToIpv4` in
  `src/netkraft/ffm/abi.d`.
* The tap backend runs one shard, so `listen()` EBUSY from the
  multi-shard fan-out path does not fire here. Re-check the manifest
  before a future sws variant runs two listeners in one process.

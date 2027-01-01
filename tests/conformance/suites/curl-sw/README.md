# curl sw-suite gate (ticket 82729597d789, client arm: ticket 8aa97e859e)

This gate runs the upstream curl sw test flow twice and compares the
two runs. The sw flow is data-driven: `tests/runtests.pl` reads the
XML cases in `tests/data`, starts the sws HTTP server, runs the curl
client, and checks the request that sws logged.

## Topology

```
Arm A (baseline)            curl --kernel loopback--> sws (kernel TCP)

Arm B (stack arm)
   curl under LD_PRELOAD  <-- nktap1 frames --> NetKraft client 10.0.0.3
        connect(10.0.0.1)           ARP + SYN over nkbr0
   sws under LD_PRELOAD   <-- nktap0 frames --> NetKraft server 10.0.0.1
   nkbr0 (kernel end 10.0.0.2) joins the two tap ports
```

* Arm A is the native upstream run. curl connects to sws over
  loopback. Nothing touches NetKraft.
* Arm B puts both ends of every transfer on NetKraft. The runtests
  shell exports the client preload environment, so curl runs under
  `LD_PRELOAD=libnetkraft_preload.so` with `NETKRAFT_BACKEND=tap` on
  nktap1. `NETKRAFT_CONNECT_TARGETS=10.0.0.1` lets only dials to the
  server stack leave through NetKraft connect(); every other socket
  in the same process passes to glibc. The server command gets its
  own `env` chain through `NK_SERVER_PREFIX`: nktap0, the server
  address, `NETKRAFT_PORTS`, and no `NETKRAFT_CONNECT_TARGETS`, so a
  server never takes the connect path.
* The adaptation patch makes `%HOSTIP` render `10.0.0.1` through
  `NK_HOSTIP`, so curl dials the real stack address. The address ends
  with `.0.0.1` on purpose: cookie tests suffix-match literal domains
  like `.0.0.1` against the host, exactly as against `127.0.0.1` on
  Arm A. No wrapper rewrites URLs or connections. Arm A leaves the
  variable unset, so `%HOSTIP` stays `127.0.0.1` there.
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
so the connect gate cannot steer them. The scan result is intersected
with `manifest.txt`, the reviewed seed list. Grow the manifest only
with tests that stay green in both arms, then record exclusions there.

Test 7 is excluded: its cookie output carries a literal
`domain=127.0.0.1` that no longer matches once `%HOSTIP` renders
`10.0.0.1`. Test 31 is excluded: `--resolve` pins its host to a
literal `127.0.0.1`, and it needs the `local-http` feature, which
reports false off the loopback address.

Two-arm result of 2027-01-01 (client-arm upgrade, ticket 8aa97e859e):
the scan reports 623 candidates, the manifest lists 69, and all 69
pass in both arms (zero deltas). The prior server-only run of
2027-01-01 recorded 71 of 71 with the same rule and the wrapper
design. Tests that need crypto features (177, 259, 565, 579), the
libtest MIME clients (510, 645, 650, 654, 667, 668, 1514), and the
proxy tests (see manifest comments) are excluded and documented.

## Adaptation patch

`adapt-8.24.0.patch` is the single patch to the upstream tree. It
changes only `tests/servers.pm`: `$HOSTIP` and `$CLIENTIP` take their
values from `NK_HOSTIP` and `NK_CLIENTIP` when set; the sws port comes
from `NK_HTTP_PORT` when set; and the server command takes its
environment from `NK_SERVER_PREFIX` when set. Arm A leaves all three
unset, so Arm A stays byte-for-byte upstream behavior. The patch
regenerates against the pinned version only.

## How to run

```
make test-curl-suite            # host entry. SKIPs without podman or TUN
make conformance-external       # umbrella group curl-sw, promoted 2027-01
```

Host-side flow: `gate.sh` takes the shared tap lock, builds the image
when missing, runs `probe.sh`, then starts `run.sh` inside the
container through `tests/conformance/run.sh`. Inside the container the
driver copies the built curl tree to `/artifacts/curl-sw/work`,
applies the patch, runs both arms, and prints the delta report.

The suite is promoted (ticket b22102463f). `external.sh` lists
`curl-sw` in its `groups` array, so the umbrella runs the same driver
in the derived image behind the shared tap lock. The umbrella builds
the image on demand, then probes it. A failed probe reports
`SKIP curl-sw: <reason>` and the umbrella still exits 0. The
standalone target stays unchanged. To demote the group, remove
`curl-sw` from the `groups` array in `tests/conformance/external.sh`.

Artifacts under `build/conformance/artifacts/curl-sw/`:

| Path | Contents |
| --- | --- |
| `armA/runtests.out`, `armA/results.txt` | baseline arm log and verdicts |
| `armB/runtests.out`, `armB/results.txt` | stack arm log and verdicts |
| `candidates.txt`, `selected.txt` | scan output and final selection |

## Known NetKraft gaps

* The client stack resolves the server MAC with its own ARP request.
  A dial to an address with no ARP reply holds the SYN until the
  handshake timer reports it.
* The tap backend runs one shard. It never hit the old multi-shard
  `listen()` fan-out guard, and that guard is gone now anyway: ticket
  ddc7bebc9c lets one process hold many listeners on every backend.
  Re-check the manifest before a future sws variant runs two listeners
  in one process.

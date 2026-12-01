# tcpreq RFC 9293 conformance suite (ticket e6b78483e2)

Phase 7 external target. The pinned tcpreq from `../../tools.lock`
probes the live NetKraft listener for the RFC 793bis and RFC 9293
MUST set: checksum, RST processing, option handling, MSS rules,
reserved bits, urgent data, and clock-driven ISN generation.

## Topology

tcpreq runs inside the harness container against the NetKraft HTTP
responder, using `AF_INET` raw sockets:

    tcpreq (10.88.0.1, raw)  ->  nktap0  ->  mediator  ->  NetKraft (10.88.0.2:80)

The container flags come from `run.sh` (`--network=none`, namespaced
`NET_ADMIN` + `NET_RAW`), so raw sockets and the firewall need no
sudo. `NET_RAW` alone covers tcpreq, per the container note on the
ticket.

## Firewall (skuid model)

`tcpreq-nft.conf` loads the upstream template's ruleset into the
container namespace. It drops every locally generated TCP segment
except frames owned by the tcpreq process (uid 0 in the namespaced
user namespace, the upstream README's root case). Without it the
container kernel answers NetKraft replies to tcpreq's ephemeral raw
ports with its own RSTs. `run.sh` applies the ruleset before the run
and deletes the table on exit.

## Checksum offloads

Tap devices expose no checksum offloads, so no `ethtool -K` toggle is
possible or needed (ticket container note). `run.sh` asserts that
`ethtool -k nktap0` still reads tx and rx checksumming off, and stops
the gate otherwise: a TX offload would rewrite tcpreq's deliberate
checksum faults before they reach the stack.

## Test selection

`-T` names every class the pinned tcpreq exports: the default set
plus the rst_ack, options, mss, reserved, and urgent cases, which is
`IncorrectChecksumTest ZeroChecksumTest RSTACKTest OptionSupportTest
UnknownOptionTest IllegalLengthOptionTest MSSSupportTest
MissingMSSTest LateOptionTest MultiMSSTest ReservedFlagsTest
UrgentPointerTest`. tcpreq pairs each with a `LivenessTest` round and
reports the ISNs it collects during handshakes for the clock-driven
ISN meta-test. The ALP cases send HTTP GET requests to port 80; the
runner's HTTP responder answers them (services.d).

## Vendored tcpreq changes (applied by the Containerfile at the pin)

- `../../tcpreq-rcvbuf.patch`: the raw multiplexer falls back from
  `SO_RCVBUFFORCE` to `SO_RCVBUF`. `SO_RCVBUFFORCE` needs
  `CAP_NET_ADMIN` in the initial user namespace, which a rootless
  container can never hold (EPERM even with `--privileged`).
- `../../tcpreq-py312.patch`: a shim in `tcpreq/__main__.py` drops the
  asyncio `loop` keyword that Python 3.10 removed and registers the
  custom event loop as the thread's current loop. The pinned upstream
  is dormant (last commit 2020-05-21), so the fixes are vendored, not
  bumped. `setup.sh` verifies both inside the image.

## Gate

`make test-tcpreq` runs `run.sh` in the harness container and prints
one line per result. ERR always fails the gate. FAIL or UNK fails
unless the test class is listed in the `KNOWN` table of `run.sh` with
its filed Code_Defect ticket, per the ticket triage rule. Every
finding is triaged on ticket e6b78483e2 and filed as a Code_Defect.

The full run takes roughly 15 minutes: tcpreq's own waits (up to 60 s
timeouts, 10 to 30 s settles) dominate, and the runner clock stays at
speed 1 so those waits read in wall seconds.

## Defect the umbrella gate caught (2026-12-01)

The first umbrella run (`make conformance-external`, ticket 89e1009af9)
stopped the runner mid-suite with
`core.exception.SwitchError@src/netkraft/net/tcp/options.d(102)`. The
option parser used a `final switch`, so an option kind outside the known
set raised an error and the `-betterC` check action halted the process.
tcpreq then saw `ENETUNREACH` on the vanished tap, and the gate reported
`tcpreq exited 124` at its 1800 second stop.

Ticket 4d56d40edb records the defect. RFC 793 section 3.1 says the scan
skips an option of an unknown kind, so the parser carries a `default`
clause now, and `options.d` has a unittest for it. This suite is the wire
gate: the option probes reach that parser, so a regression shows up as a
stopped runner and a gate timeout, not as a wrong result line.

## Artifacts

Everything lands in `build/conformance/artifacts/tcpreq/`:

| File | Content |
| --- | --- |
| `results.jsonl` | pinned tcpreq JSON Lines output (all statuses, ISNs) |
| `tcpreq.log` | tcpreq stdout/stderr (per-test progress) |
| `runner.log` | runner log lines |
| `frames.jsonl` | mediator frame trace for triage |

Store them after a run with, e.g.:

    fossil uv add build/conformance/artifacts/tcpreq/results.jsonl \
        --as reports/phase7-tcpreq-results.jsonl
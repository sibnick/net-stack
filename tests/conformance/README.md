# Phase 7 External Wire Harness (ticket 729b145583)

This directory runs the NetKraft stack against real packet tools on a
TAP device. No sudo is needed. One rootless podman container holds
the peer side; the D runner is a host build. The plan lives in the
Fossil wiki page `Phase-7-Plan`.

## Layout

| Path | Role |
| --- | --- |
| `tools.lock` | Pinned base image digest, packetdrill, tcpreq, and Scapy revisions |
| `Containerfile` | Builds the harness image from the pins |
| `setup.sh` | Builds and verifies the image (`make tapnet-setup`) |
| `probe.sh` | Prints `SKIP <target>: <reason>` when the machine cannot run the harness |
| `run.sh` | Runs one command in the harness container with the fixed flag set |
| `suite.sh` | Shared gate body for `test-packetdrill`, `test-tcpreq`, `test-scapy`, `test-fuzz` |
| `smoke.sh`, `smoke_peer.py` | ARP plus echo smoke for `make test-tapnet` |
| `../netkraft/conformance/tapnet/` | D sources: runner, mediator, scenario, services, self-test |

## How a run works

1. `make tapnet-bin` builds `build/conformance/bin/netkraft_tapnet`
   on the host. The binary is fully static, so the container needs no
   host libraries.
2. `run.sh` starts the container with
   `--network=none --device /dev/net/tun --cap-add=NET_ADMIN
   --cap-add=NET_RAW`. The repository mounts read-only at
   `/netkraft`; artifacts write to `build/conformance/artifacts`.
3. Inside the container the runner opens a unique TAP device
   (`nktap0`) and serves TCP echo on 7, UDP echo on 7, and HTTP on 80.
   The container kernel addresses the other end as `10.88.0.1/24`.
4. Every frame passes the frame mediator. It applies the JSON
   scenario rules (drop, delay, duplicate, mutate, corrupt), stamps
   each event into a JSON Lines trace, and drives `tickTimers` from a
   virtual clock, so timer behavior is deterministic.

## Scenario grammar

`--scenario <file>` takes one JSON object:

```json
{ "rules": [
  { "dir": "in|out|both",
    "match": { "src": "10.88.0.1", "dst": "10.88.0.2",
               "proto": "tcp|udp|arp|icmp|ip|<number>",
               "sport": 7, "dport": "any|<number>" },
    "action": "drop|delay|duplicate|mutate|corrupt",
    "ms": 40, "times": 2, "nth": 3,
    "field": "ip.ttl", "value": 7 } ] }
```

`mutate` repairs the affected checksums; `corrupt` writes a checksum
that is never correct. `delay` uses the virtual clock. `nth` applies
the rule to the Nth match only. See the header of
`../netkraft/conformance/tapnet/scenario.d` for the full grammar and
field list.

## Make targets

| Target | Behavior without permission/tools |
| --- | --- |
| `make test` | Hermetic. Includes the mediator self-test (socketpair loopback, no TAP needed) |
| `make test-tapnet` | Prints `SKIP test-tapnet: <reason>`, exits 0 |
| `make test-packetdrill` … `test-scapy` | Prints `SKIP test-<suite>: <reason>`, exits 0 |
| `make test-fuzz` | Prints `SKIP test-fuzz: <reason>`, exits 0. `FUZZ_SECS=<n>` sizes the budget; the report stores under fossil uv |
| `make tapnet-setup` | Builds the image (needs network access) |
| `make conformance` | Unchanged; stays hermetic |

## Artifact storage

Each run writes `runner.log` and `tap-frames.jsonl` to
`build/conformance/artifacts/`. Store a run for the record:

```bash
fossil uv add build/conformance/artifacts/runner.log \
    --as reports/phase7-runner.log
```
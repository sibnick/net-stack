# Phase 7 External Wire Harness

Tickets 729b145583 through 89e1009af9. This directory runs the NetKraft
stack against third-party packet tools on a TAP device. No sudo is
needed. One rootless podman container holds both the stack side and the
peer tools, so traffic never leaves the container namespace. The plan
lives in the Fossil wiki page `Phase-7-Plan`.

The external gates are not hermetic. `make conformance` stays hermetic:
it never starts a container. `make conformance-external` runs the eight
external groups and prints PASS, FAIL, or SKIP per group.

## Layout

| Path | Role |
| --- | --- |
| `tools.lock` | Pinned base image digest, packetdrill, tcpreq, Scapy, and image names |
| `Containerfile` | Builds the harness image from the pins |
| `qemu/Containerfile` | Adds `qemu-system-x86` to the harness image for the guest gate |
| `nginx/Containerfile` | Adds the pinned nginx, perl, and Test::Nginx tree for the nginx suite |
| `setup.sh` | Builds and verifies all four images (`make tapnet-setup`) |
| `probe.sh` | Prints `SKIP <target>: <reason>` when the machine cannot run the harness |
| `run.sh` | Runs one command in the harness container with the fixed flag set |
| `suite.sh` | Shared gate body for `test-packetdrill`, `test-tcpreq`, `test-scapy`, `test-fuzz` |
| `external.sh` | Umbrella body for `make conformance-external` |
| `smoke.sh`, `smoke_peer.py` | ARP plus echo smoke for `make test-tapnet` |
| `qemu/run-tap.sh`, `qemu/guest-boot.sh` | QEMU tap variant: bridge, guest tap, peer veth; one guest boot per check |
| `suites/<name>/` | One suite per ticket: driver, checks, README |
| `../netkraft/conformance/tapnet/` | D sources: runner, mediator, scenario, services, self-test |

## Setup

One command. It needs network access and podman, and no sudo.

```sh
make tapnet-setup          # same as: bash tests/conformance/setup.sh
```

`setup.sh` reads every pin from `tools.lock` and builds four images:

1. `netkraft-tapnet:phase7` from `Containerfile`. It carries iproute2,
   nftables, ethtool, and tcpdump, plus packetdrill and tcpreq at their
   pins and a venv with Scapy at its pin.
2. `netkraft-tapnet-qemu:phase7` from `qemu/Containerfile`. It is the
   image above plus `qemu-system-x86`, which the unikernel tap gate
   needs. QEMU runs inside the container because its tap netdev lives in
   the container namespace.
3. `netkraft-tapnet-nginx:phase7` from `nginx/Containerfile`. It is the
   harness image plus the pinned nginx build, perl, and the pinned
   upstream Test::Nginx tree, which the nginx suite gate needs
   (`make test-nginx-suite`, ticket 6bca1e55cab0).
4. `netkraft-tapnet-curl:phase7` from `curl/Containerfile`. It is the
   harness image plus the pinned curl build and its sw test servers,
   which the curl suite gate needs (`make test-curl-suite`, ticket
   82729597d789).

`setup.sh` then verifies the pins inside the images: both tool binaries,
the three vendored patch markers, the Scapy version string, the network
tools, the QEMU emulator, the nginx plus test-tree pins, and the curl
version and server pins. A failed
check stops the setup.

## Permissions

`probe.sh` checks the machine before any external target runs. It prints
one `SKIP <target>: <reason>` line when a check fails, and the target
then exits 0.

| Requirement | Fix |
| --- | --- |
| `podman` is installed | Install podman. The harness does not use docker. |
| `/dev/net/tun` exists | Create it: `mknod /dev/net/tun c 10 200`. |
| `/dev/net/tun` is writable for your user | Grant the device group, or run the gate as a user with access. |
| the harness image exists | Run `make tapnet-setup`. |
| the container can open `/dev/net/tun` | Enable unprivileged user namespaces. |
| `test-qemu-tap` only: the QEMU image carries `qemu-system-x86_64` | Rebuild it with `make tapnet-setup`. |
| `test-nginx-suite` only: the nginx image carries `nginx`, `prove`, and the test tree | Rebuild it with: `bash tests/conformance/nginx/build-image.sh`. |
| `test-curl-suite` only: the curl image carries the built curl, its sw servers, and the harness Perl modules | Rebuild it with: `bash tests/conformance/curl/build-image.sh`. |

No gate uses sudo. Inside the container the harness is root in its own
user and network namespace, so `NET_ADMIN` and `NET_RAW` are namespaced
and enough for TAP creation, addressing, firewall rules, and raw
sockets. This podman build drops `NET_RAW` from the default capability
set, so every target passes it explicitly. `--network=none` is required,
not optional: the default podman network on the dev host joins a
namespace that already owns a `tap0`, and reuse fails with `EBUSY`.

A machine with no container runtime can still run a suite by hand. See
[Bare-host fallback](#bare-host-fallback-optional).

## Tool pins

Every pin is in `tools.lock`, one `key=value` per line. Follows the
`UK_REVISION` pattern from `tests/unikraft/Makefile`: exact revisions,
never branches.

| Pin | Purpose |
| --- | --- |
| `base_image` | `python:3.12-slim-bookworm`, amd64 manifest digest |
| `image_name` | harness image for tapnet, packetdrill, tcpreq, scapy, and fuzz |
| `qemu_image_name` | harness image plus QEMU, for `make test-qemu-tap` |
| `packetdrill_revision`, `packetdrill_ynlc_revision` | google/packetdrill and its ynl-c submodule |
| `tcpreq_revision` | TheJokr/tcpreq, the RFC 9293 MUST probe set |
| `scapy_revision`, `scapy_version` | secdev/scapy commit and the version string `setup.sh` asserts |

The apt packages inside both images, `qemu-system-x86` included, are not
version-pinned one by one. The `base_image` digest pins the Debian
package set, the same way it pins iproute2, nftables, ethtool, and
tcpdump.

Refresh rule: bump a pin only together with a full suite run that
records the result under `fossil uv reports/`. Three vendored patches
ride on top of their pin and are verified inside the image:

| Patch | Pin | Reason |
| --- | --- | --- |
| `packetdrill-local-open.patch` | packetdrill | local-mode scripts start at the stack's own outbound SYN |
| `tcpreq-rcvbuf.patch` | tcpreq | a rootless container can never hold `SO_RCVBUFFORCE` privilege |
| `tcpreq-py312.patch` | tcpreq | Python 3.10 removed the asyncio `loop` keyword |

## Make targets

| Target | What it checks | Without the tools or permissions |
| --- | --- | --- |
| `make test` | hermetic unit, CTFE, replay, and mediator self-test | runs |
| `make conformance` | hermetic conformance gate, seven groups | runs |
| `make conformance-external` | umbrella: 8 groups, tapnet through curl-sw (see below) | `SKIP <group>: <reason>`, exit 0 |
| `make test-tapnet` | ARP plus TCP echo smoke over one TAP | `SKIP test-tapnet: <reason>`, exit 0 |
| `make test-packetdrill` | scripted handshake, window, timer, and close cases | SKIP, exit 0 |
| `make test-tcpreq` | RFC 9293 MUST probes through the container firewall | SKIP, exit 0 |
| `make test-scapy` | thirteen hostile-input checks against the host runner | SKIP, exit 0 |
| `make test-fuzz` | frame mutation fuzz. `FUZZ_SECS=<n>` sizes the budget | SKIP, exit 0 |
| `make test-qemu-tap` | the same thirteen checks against the unikernel guest | SKIP, exit 0 |
| `make test-nginx-suite` | upstream nginx Test::Nginx tests, native plus `LD_PRELOAD` arms | SKIP, exit 0 |
| `make test-curl-suite` | upstream curl HTTP sw tests, native plus sws-under-`LD_PRELOAD` arms | SKIP, exit 0 |
| `make tapnet-setup` | build both images | fails without podman |

`make conformance-external` fails only on a FAIL. A SKIP is a report,
not a failure, so a laptop with no podman passes the umbrella with
eight SKIP lines. The fuzzer and the QEMU tap gate stay out of the
umbrella on purpose: the fuzzer is a long run, and the guest gate is a
release run.

Every container run goes through `tests/conformance/run.sh`, which caps
the container at 8 GiB (swap equal to memory). `NK_TEST_MEMORY=<size>`
changes the cap. A runaway worker then dies inside its container and
its group reports FAIL. It cannot push the host into a global OOM.

## Umbrella groups and runtime

The umbrella runs these groups, in order, one at a time behind the
shared tap lock:

1. `tapnet`: ARP plus echo smoke, the same body as `make test-tapnet`.
2. `packetdrill`, `tcpreq`, `scapy`, `scapy-v6`, `packetdrill-v6`: the
   harness-image suites, run through `suite.sh`.
3. `nginx-testnginx` and `curl-sw`: the promoted application suites
   (ticket b22102463f). They run in their derived images, not the
   harness image. The umbrella builds a missing derived image on
   demand, probes it with the group's image key, then runs the suite
   driver in it. A suite's own `gate.sh` cannot run here: it takes the
   tap lock a second time and would wait for the umbrella forever.

Runtime on the dev host, full 8-group run, images already built
(recorded 2027-01-01, ticket b22102463f):

| Group | Wall time |
| --- | --- |
| tapnet | 1 s |
| packetdrill | 23 s |
| tcpreq | 12 min 04 s |
| scapy | 2 min 24 s |
| scapy-v6 | 1 min 53 s |
| packetdrill-v6 | 8 s |
| nginx-testnginx | 32 s |
| curl-sw | 24 s |
| total | 17 min 50 s |

`tcpreq` dominates with its protocol waits. The two promoted groups
add about one minute to a run that was already close to 17 minutes,
so the promotion does not change the umbrella's cost tier. A fresh
machine pays two extra image builds on its first umbrella run:
`nginx/build-image.sh` and `curl/build-image.sh`, minutes each. The
full umbrella fits a nightly run, not a per-commit hook. CI keeps only
the hermetic `make conformance` gate. `tools/e2e_run.py` keeps both
suites in the full and release tiers. Promotion into the umbrella is
the chosen tier placement (ticket b22102463f): the suite owners run
the umbrella nightly or by hand, and nothing in the per-commit path
waits on it.

## How a run works

1. `make tapnet-bin` builds `build/conformance/bin/netkraft_tapnet`
   on the host. The binary is fully static, so the container needs no
   host libraries.
2. `run.sh` starts the container with
   `--network=none --device /dev/net/tun --cap-add=NET_ADMIN
   --cap-add=NET_RAW`. The repository mounts read-only at
   `/netkraft`. Artifacts write to `build/conformance/artifacts`.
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

`mutate` repairs the affected checksums. `corrupt` writes a checksum
that is never correct. `delay` uses the virtual clock. `nth` applies
the rule to the Nth match only. See the header of
`../netkraft/conformance/tapnet/scenario.d` for the full grammar and
field list.

## QEMU tap variant (release gate)

`make test-qemu-tap` runs the Scapy robustness checks against the pinned
unikernel guest instead of the host runner build. Run it once per
release. It needs the pinned Unikraft checkout, so pass `UK_ROOT` when
it is not at `.unikraft/unikraft`.

```sh
make test-qemu-tap UK_ROOT=/path/to/unikraft
```

The target builds the guest through `make test-unikraft`, at the pinned
Unikraft revision `dd99f7491214edadffb9c5018ec102e1294abf44`, then boots
it inside the QEMU harness image:

    Scapy peer  --  nkpeer   --+
                               |-- nkbr0 (bridge, no IP address)
    unikernel   --  nkguest  --+

- QEMU uses the tcg accelerator, so the gate needs no KVM. It attaches
  its tap netdev inside the container namespace, so the peer and the
  guest share one closed network namespace.
- The bridge holds no IP address and no route, so the container kernel
  never answers ARP or RST for the guest. Its MAC is lower than every
  port MAC, so the kernel keeps it and switches guest frames to the peer
  port instead of delivering them up the bridge device.
- The guest addressing comes from `tests/unikraft/guest.d`: `10.0.2.15`
  with MAC `52:54:00:12:34:56`. The peer takes `10.0.2.2`, the same pair
  the Phase 6 socket gate uses.
- One fresh guest boots per check, which gives the same isolation the
  host driver gets from one fresh runner process per check.

A passing run ends with `scapy suite: 13 passed, 0 failed`. Artifacts
land in `build/conformance/artifacts/qemu-tap/`: one `<check>.pcap` per
check and one `<check>.runner.log` with the guest serial output.

## Triage per suite

Read the FAIL line first. It names the group, the case, and the observed
frames. Then open the matching artifact.

| Group | Artifacts under `build/conformance/artifacts/` | Suite notes |
| --- | --- | --- |
| tapnet | `runner.log`, `tap-frames.jsonl` | this file |
| packetdrill | `packetdrill/` | `suites/packetdrill/README.md` |
| tcpreq | `tcpreq/` with the JSON Lines results | `suites/tcpreq/README.md` |
| scapy | `scapy/<check>.pcap`, `scapy/<check>.frames.jsonl` | `suites/scapy/README.md` |
| qemu tap | `qemu-tap/<check>.pcap`, `qemu-tap/<check>.runner.log` | `suites/scapy/README.md` |
| fuzz | `fuzz/report.txt`, `fuzz/coverage.json`, frame rings | `suites/fuzz/README.md` |
| nginx suite | `nginx-testnginx/armA/`, `nginx-testnginx/armB/` prove logs | `suites/nginx-testnginx/README.md` |
| curl suite | `curl-sw/armA/`, `curl-sw/armB/` testcurl logs and results | `suites/curl-sw/README.md` |

Then work the case:

1. Replay the one case alone. `make test-scapy` and friends run the whole
   list. The suite README of the group shows how to start the runner and
   run a single check or script.
2. Separate the peer from the stack. A frame the container kernel itself
   produced is a topology bug, not a stack bug. `tap-frames.jsonl` shows
   the direction and the timestamp of every frame.
3. Confirm on both gates. A host-runner FAIL that the QEMU tap run passes
   points at the runner or the mediator, not the stack.
4. File one `Code_Defect` ticket per defect with the captured frame pair.
   Store the evidence first with the command below.
5. After the fix, keep the case: add it to the suite checks, and for fuzz
   findings add a permanent mediator scenario. The fuzz README holds the
   full procedure.

## Artifact storage

Each run writes `runner.log` and `tap-frames.jsonl` to
`build/conformance/artifacts/`. Store a run for the record:

```bash
fossil uv add build/conformance/artifacts/runner.log \
    --as reports/phase7-runner.log
```

Use one prefix per gate: `reports/phase7-scapy/`, `reports/phase7-qemu-tap/`,
`reports/phase7-tcpreq/`, `reports/phase7-fuzz/`. The fuzz gate stores its
report and coverage file by itself through `suites/fuzz/store.sh`.

## Bare-host fallback (optional)

No make target uses this path. Use it on a machine with no container
runtime. It needs sudo once, to make a persistent TAP your user owns.

```sh
sudo ip tuntap add dev nktap0 mode tap user "$USER"
sudo ip link set nktap0 up
./build/conformance/bin/netkraft_tapnet --device nktap0 --ip 10.88.0.2 \
    --netmask 255.255.255.0 --gw 10.88.0.1 --speed 1 \
    --ready /tmp/nk.ready --trace /tmp/nk-frames.jsonl &
```

Then run the peer side from any environment that carries the pinned
tool. The checks read their addressing from the environment, so one
check list serves the host runner, the guest, and this path:

```sh
NK_DEVICE=nktap0 NK_STACK_IP=10.88.0.2 NK_STACK_MAC=02:00:00:00:00:02 \
NK_PEER_IP=10.88.0.1 NK_BCAST_IP=10.88.0.255 \
    sudo python3 tests/conformance/suites/scapy/checks.py \
    baseline_echo /tmp/nk-art
```

The peer side sends raw frames, so it needs `CAP_NET_RAW`: run it with
sudo, or grant the capability to the peer interpreter. The external make
targets still report SKIP on such a machine, because `probe.sh` probes
for podman.
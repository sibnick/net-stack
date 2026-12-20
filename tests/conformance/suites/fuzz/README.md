# Frame mutation fuzz suite (ticket f399c309c6)

Phase 7 external target. Hand-written robustness checks miss odd
inputs. This suite supplies them: a mutation fuzzer feeds the live
stack frames that no script would write. The harness mediator owns
the runner, so the runner also hosts the fuzzer. The fuzzer is never
part of a conformance gate.

## Topology

One tapnet runner (10.88.0.2, services TCP/7, UDP/7, and 80, virtual
clock at speed 10) serves a whole session. The fuzzer peers over
`AF_PACKET` on `nktap0` exactly like the Scapy suite: the container
kernel holds no address on the device, so no kernel socket or kernel
RST joins the exchange. One exception: during the packetdrill capture
phase the kernel temporarily owns 10.88.0.1 for the relay topology of
that suite. The address is removed before fuzzing starts.

    fuzz.py (AF_PACKET, mutate + inject) -> nktap0 -> mediator -> NetKraft

The runner clock runs at speed 10 so half-open children that escape
the scrub recycle on their retransmit timers within the session.

## Session layout

1. **Preflight.** Replay every pinned scenario under `scenarios/`.
   Each fixed frame sequence must draw its named outcome, and the
   clean session path must still work afterwards. A preflight failure
   stops the session: a pinned regression just broke.
2. **Corpus.** Seeds come from three sources: a live Scapy exchange
   (ARP, handshake, echo, teardown, closed-port RST, bad-checksum and
   SYN+FIN probes), captures taken while two pinned packetdrill
   scripts run, and the hex frames of the in-tree `.pkt` traces under
   `tests/packets/`.
3. **Fuzz loop.** For each round: pick a seed, apply one to four
   structural mutations, then the checksum policy. Mutations cover
   the Ethernet, IPv4, and TCP layers: length, flags, options,
   sequence space, and fragmentation. Checksum handling runs last:
   repair (65%), leave stale (20%), or corrupt with a value that can
   never verify (15%). Injected SYNs get a fresh source port and are
   recorded; when the runner answers a SYN with a SYN,ACK, the fuzzer
   sends an edge RST (a scrub) so half-open children never occupy the
   fixed descriptor-table slots.
4. **Watchdog.** After every injection the fuzzer checks the runner
   process. A dead process is a crash. Every 75 injections or 8
   seconds, one clean liveness probe (handshake, echo, edge-RST
   teardown) must complete; a live runner that stops answering is a
   hang. Either incident stops the loop and saves the last 1000
   frames of the ring.

## Coverage

Two dimensions, printed in the report and stored as JSON:

- **TCP state**: the state each injected frame targets (`listen`,
  `syn-received`, `established`, `close-wait`, `any-reset`,
  `no-flags`, plus `non-tcp`, `non-ip`, `corrupt-l2`).
- **Mutation branch**: the named branch that produced the frame. The
  branch names are stable across runs; soak diffs key on them. See
  `BRANCHES` and `BRANCH_NAMES` in `fuzz.py`.

`FUZZ_SEED=<n>` pins the mutation RNG for a repeatable session.

## Gate and knobs

`make test-fuzz` runs one session inside the harness container and
exits nonzero on an incident. The `FUZZ_SECS` knob sizes the budget:

    make test-fuzz FUZZ_SECS=600

`soak.sh` is the nightly entry for longer runs and stores its report
(never a conformance gate):

    FUZZ_SECS=1800 bash tests/conformance/suites/fuzz/soak.sh

`make test-fuzz-asan` runs the same session against a tapnet runner
built with AddressSanitizer, so the wire path is sanitizer-checked end
to end (ticket d2f94caea6). It rebuilds the runner, runs one
`FUZZ_SECS` session, and removes the ASan runner on exit so the next
plain target rebuilds the static one:

    make test-fuzz-asan FUZZ_SECS=600

## Artifacts

Everything lands in `build/conformance/artifacts/fuzz/`:

| File | Content |
| --- | --- |
| `report.txt` | run parameters, counters, coverage, PASS/FAIL |
| `coverage.json` | machine-readable coverage snapshot |
| `session.runner.log` | runner log lines for the session |
| `session.frames.jsonl` | mediator frame trace for the session |
| `crash-N.jsonl` | the frame ring: last 1000 frames, both directions, base64, with notes naming the seed origin and branches |
| `crash-N.pcap` | the observed frames of the ring, for Wireshark |
| `crash-N.meta.json` | incident kind, detail, runner exit, seed, replay command |
| `crash-N.runner.log` | runner log copy at the incident |
| `replay.pcap`, `replay-report.txt` | output of a `--replay` reproduction |

`store.sh` copies the report, coverage, and any crash files to
`fossil uv` under `reports/phase7-fuzz/`. `make test-fuzz` and
`soak.sh` call it for you.

## Triage procedure

1. **Reproduce.** Re-run the saved ring against a fresh runner:

   ```bash
   bash tests/conformance/run.sh python3 \
       /netkraft/tests/conformance/suites/fuzz/fuzz.py \
       --replay /artifacts/fuzz/crash-1.jsonl
   ```

   `FUZZ REPLAY FAIL` means the sequence repeats the incident.
2. **File the defect.** Open a Code_Defect ticket. Its reproduction
   steps carry the saved scenario file: the `crash-N.*` set stored
   under `reports/phase7-fuzz/` plus the replay command from
   `crash-N.meta.json`.
3. **Shrink if useful.** Trim the ring by hand to the smallest frame
   sequence that still reproduces, and note it on the ticket.
4. **Pin the regression.** After the fix, add the reproduction to
   `scenarios/` as a permanent mediator scenario: one JSON file with
   `frames` (hex Ethernet frames, exact bytes) and `expect`
   (currently `silence`). The fuzz preflight replays it on every
   session, so the defect can never return unannounced. See
   `scenarios/syn_malformed_silent.json` for the pattern.
5. **Store the evidence.** Keep the crash artifacts and the report
   under `fossil uv` (`store.sh` does this automatically).

## Out of scope

- Payload-content or protocol-stateful fuzzing beyond frame shape.
  The service-level behavior is the Scapy and packetdrill suites'
  job.
- Outbound mutation. The fuzzer mutates only what the stack receives.
- SYN-cookie defense. That stays with the DDoS queue
  (ticket c3871e6327).
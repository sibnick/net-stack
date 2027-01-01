# Scapy robustness suite (ticket 1b632cfb7c)

Phase 7 external target. Scapy crafts full frames and reads replies
directly, so the suite proves the discard-vs-response matrix under
hostile input: RFC 5961 RST rules, RFC 4987 pressure, checksum
verification, malformed IPv4, and PAWS. Each check asserts exactly
one outcome per probe: silent discard, RST, challenge ACK, or the
named normal reply. A wrong outcome fails the check.

## Topology

Scapy runs inside the harness container over `AF_PACKET` on `nktap0`,
peering as 10.88.0.1 against the tapnet runner at 10.88.0.2. No
kernel socket answers behind the suite. One fresh runner serves each
check, so descriptor slots, ghosts, and ARP state never bleed between
probe sets. The tools.lock pin pairs Scapy 2.8.0 with the venv
Python 3.12; the container note on the ticket records the Python 3.13
`AF_PACKET` address format as a base-refresh constraint.

    scapy (AF_PACKET, 10.88.0.1)  ->  nktap0  ->  mediator  ->  NetKraft (10.88.0.2)

## Checks

| Check | Proves |
| --- | --- |
| `baseline_echo` | handshake plus echo round trip on a clean runner |
| `rst_offedge_challenge` | RFC 5961 3.2: in-window RST off the edge gets one challenge ACK and no state change |
| `rst_edge_reset` | RFC 5961 3.2: a RST at the exact next octet resets the connection |
| `rst_offwindow_silent` | RFC 5961 3.2: an off-window RST drops silently |
| `closed_port_rst` | a probe to a closed port answers RST on the exact four-tuple |
| `listen_rst_stray_ack` | RFC 9293 3.10.7.2: a stray SYN,ACK at the live listener answers a bare RST whose seq is the input ack |
| `listen_rst_flag_mix` | ticket 81d20a4f14: FIN-only, no-flag, and ACK+FIN inputs at the live listener answer the same reset fields as the closed-port rule; SYN+FIN stays silent |
| `broadcast_no_answer` | broadcast and multicast probes never pull an answer out |
| `bad_checksums` | bad TCP, UDP, and IPv4 checksums drop silently; UDP zero checksum echoes (RFC 768 policy) |
| `malformed_ipv4` | bad version, short IHL, total-length mismatch, overlapping and tiny fragments drop silently |
| `seq_overlap` | RFC 793bis 3.9: duplicate octets re-ACK with no redelivery; an overlap accepts only the new octet |
| `flag_edges` | policy: SYN+FIN discard, SYN+RST discard, bare segments on a listener get RST, reserved bits are ignored |
| `paws_old_drop` | RFC 7323 4.2.4.2: a timestamp older than ts_recent drops |
| `paws_wrap_accept` | RFC 7323 4.2.4.2: a newer timestamp past the 2^32 wrap accepts |
| `syn_flood` | RFC 4987 pressure: the listener answers ARP and keeps established sessions alive; half-open children stay bounded by the free slots of the fixed descriptor table |

## Project policy choices asserted here

- SYN with FIN is malformed: drop before socket lookup, in every
  state. The listener does not treat it as a plain SYN.
- Segments to broadcast or multicast destinations never get an
  answer, not even the closed-port RST. Only unicast traffic to the
  stack address is processed.
- Reserved flag bits are ignored on receipt (RFC 9293 3.1); a data
  segment that carries one is processed normally.
- A UDP datagram with a zero checksum is accepted on IPv4 (RFC 768);
  a nonzero checksum that fails verification drops.
- The SYN flood check stays pressure-only. SYN-cookie defense is the
  DDoS queue's scope (ticket c3871e6327).

## Gate

`make test-scapy` runs `run.sh` in the harness container and prints
one PASS or FAIL line per check. The gate passes only when all
checks pass. Defects found on the wire are filed as Code_Defect
tickets with the captured frame pair, per the ticket deliverables.

## Stack under test and addressing

`checks.py` reads its peer side and target from the environment, so the
same thirteen checks run against two stacks:

| Mode | Started by | Stack | Peer device | `NK_FLOOD_SYNACKS` |
| --- | --- | --- | --- | --- |
| host runner | `run.sh` through `suite.sh` | tapnet runner, `10.88.0.2` | `nktap0` | 5 |
| unikernel guest | `../qemu/run-tap.sh` (`make test-qemu-tap`) | pinned guest, `10.0.2.15` | `nkpeer` | 6 |

The other variables are `NK_DEVICE`, `NK_STACK_IP`, `NK_STACK_MAC`,
`NK_PEER_IP`, `NK_BCAST_IP`, and `NK_PROBE_IP`. With none of them set,
`checks.py` uses the host runner values above.

`NK_FLOOD_SYNACKS` is the `syn_flood` half-open bound: the free slots of
the eight-slot TCP descriptor table. The runner keeps three descriptors
open (TCP echo, HTTP, and the survivor), so five slots stay free. The
guest keeps two (TCP echo and the survivor), so six stay free.

## Artifacts

Everything lands in `build/conformance/artifacts/scapy/`:

| File | Content |
| --- | --- |
| `<check>.pcap` | full frame exchange of the check: probes, replies, and ARP (the frame pair for triage) |
| `<check>.frames.jsonl` | mediator frame trace for the check. Guest mode has no mediator, so no trace file |
| `<check>.runner.log` | runner log lines for the check. In guest mode it holds the guest serial log |

Store them after a run with, e.g.:

    fossil uv add build/conformance/artifacts/scapy/rst_offedge_challenge.pcap \
        --as reports/phase7-scapy/rst_offedge_challenge.pcap

## Triaged defects

The suite found four real stack defects on the first green-harness
run. Each Code_Defect ticket carries the captured frame pair, stored
under `reports/phase7-scapy-defects/` in the unversioned area.

| Check | Code_Defect ticket |
| --- | --- |
| `rst_offedge_challenge`, `rst_offwindow_silent` | f65db2b4ed (RFC 5961 RST placement missing) |
| `broadcast_no_answer` | 2aa4de0971 (TCP answered broadcast and multicast probes) |
| `flag_edges` | ae42848824 (listener accepted SYN+FIN as a plain SYN) |
| `paws_old_drop`, `paws_wrap_accept` | f206c3baa3 (the shim applied no PAWS test) |

All four were fixed together with this suite on the same branch, so
the shipped gate carries no KNOWN exception table: every check must
pass. The unit-test twins of the fixes live in
`tests/netkraft/posix_shims.d`.
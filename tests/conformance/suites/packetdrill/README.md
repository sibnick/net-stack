# packetdrill wire suite (ticket 1b2416a05d)

Phase 7 external target. Scripts assert the NetKraft wire behavior
with the pinned packetdrill peer from `../../tools.lock`.

## Topology (kernel relay)

packetdrill runs in local mode inside the harness container with
`--is_anyip --local_ip=10.88.0.2 --remote_ip=192.0.2.55`. Local mode
always peers over a tun0 device it owns, and 10.88.0.2 is deliberately
the NetKraft address, not a kernel address. The container kernel owns
10.88.0.1 on nktap0 and only routes (ip_forward):

    script <  frames: tun0 -> kernel route -> nktap0 -> mediator -> NetKraft
    script >  frames: NetKraft -> nktap0 -> kernel route -> tun0 -> checks

So scripts are pure-packet scripts for NetKraft itself. Ports and
sequence numbers align on the packetdrill socket automatically.

## Virtual clock

The runner clock advances `speed` times faster than wall time. Timer
scripts run `--speed 10`, so the pinned timers fit a script timeline:
the 6000 ms base RTO is 600 ms of wall time, and per-event tolerances
of 25 ms cover the 5 ms runner poll plus jitter.

## Active opens

packetdrill has no way to make a userspace stack-under-test call
connect(). The runner instead exposes a control UDP listener on port
9 (services.d): a script backtick event writes one command line to
`/dev/udp/10.88.0.2/9`, and the service opens the TCP connection.

    connect <ip> <port> [payload]   open TCP, send payload once established
    close                           close the newest open connector

The command path (kernel -> nktap0) never enters tun0, so packetdrill
does not see it.

The connect descriptor carries no application: nobody reads or writes
its bytes. Inbound octets stay buffered, which the advertised window
shows. A close command sends the FIN once; the shim then remembers
the quad without a timer, so every later peer frame is dropped
silently. Scripts therefore never assert an echo on a connect socket.

## Timing notes

packetdrill event times accumulate: `+d` waits d seconds after the
previous event. The shim answers an injected segment within one
runner poll (< 1 ms wall), so response asserts sit on the same tick
as the event that triggers them (`+.001` or `+.002`). Early arrivals
inside the tolerance match; a check placed later than the response
can miss it, so response asserts stay tight.

## Vendored packetdrill change

`../../packetdrill-local-open.patch` (applied by the Containerfile at
the pinned revision) lets a local-mode script start at the stack's own
outbound SYN. Upstream accepts the first outbound SYN only on wire
servers; local mode requires a connect() syscall event first, which a
kernel socket would answer. Without a kernel socket there is nothing
to answer, so the patch reuses the wire-server socket creation.
setup.sh verifies the change inside the image.

## Scripts

| Script | Covers |
| --- | --- |
| handshake_options | unknown SYN options, SYN,ACK option list |
| scale_bounds | window-scale bounds, raw 16-bit windows |
| zero_window_persist | zero window, persist probes, window update after app read |
| rexmt_backoff | data RTO: 6000 ms base, BSD multipliers 2, 3, 4 |
| syn_rto_backoff | SYN retransmit timing on an active open |
| synack_accept | SYN,ACK acceptance rule on a connect socket |
| simultaneous_open | crossing SYNs, SYN-RECEIVED transition |
| close_passive | FIN exchange, silence after the final ACK |
| close_race | simultaneous close, one FIN only (no unread RX bytes) |
| close_unread_rst | RFC 1122 4.2.2.13 abort with RST+ACK on close with unread RX bytes |
| reorder_gap | out-of-order segments, gap ACK, in-order release |
| duplicate_discard | duplicated segment, discard, single release |

Artifacts land in `build/conformance/artifacts/packetdrill/`: one
packetdrill log and one runner frame trace per script. Store them with
`fossil uv add ... --as reports/packetdrill/...` after a green run.
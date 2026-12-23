# POSIX Output Policy

Status: 2026-12-23 review for ticket `411f54d36b`.

This document records output decoupling and remaining conformance work.
It does not claim formal equivalence with Netsem.

## Handshake Close

POSIX emits a bare RST when close abandons SYN_SENT or SYN_RECEIVED.
This follows the RFC-based handshake-abort policy. The existing packet
trace covers SYN_SENT. A socket regression also covers SYN_RECEIVED and
slot release. Netsem `close_7` has no corresponding output queue.

## Listener Close

The listener branch releases queued children and the listener. The
current single-frame `close` API and `bridgeClose` path cannot represent
one RST per queued child. Full `close_8` multi-frame output remains
unimplemented. The regression checks slot release without asserting that
missing RST output is correct.

A conforming implementation needs an output queue, sink-driven emission,
or an extended close API. Busy-sink retry must preserve each pending RST
until acceptance.

## Output Rules and Bridge State

`deliver_out_1` and `deliver_out_99` remain outside the flat and trace
paths. POSIX sends through the IPv4 path directly. Existing wire tests
cover emitted bytes, but they are not Netsem output-rule proofs.

`ModelSockState` and `ModelSegment` still omit `snd_cwnd`, `sndurp`, and
`urp`. The output bridge does not commit a complete post-transition
control block. `cantsndmore` is propagated through the deliver-state
bridge, while POSIX manually handles FIN output. The state-aware output
helper added for CLOSE_WAIT sends does not change those limits.

The wire builder uses `advertisedWindow` instead of `ModelSegment.win`.
The flat bridge also assumes route and interface state. Manual output
fallback remains for routing and loopback failures. These are explicit
model decouplings, not evidence of `deliver_out_1` equivalence.

## Coverage and Next Work

The regressions in `tests/netkraft/posix_shims.d` cover handshake-close
RST output and listener slot release. Existing packet and flat tests
cover the current wire and model behavior.

Full `close_8`, `deliver_out_1`, and `deliver_out_99` conformance needs
new output-queue design and independent Netsem traces. Those items remain
open rather than being documented as fixed behavior.

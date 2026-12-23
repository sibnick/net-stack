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

POSIX now implements `close_8` child-owned pending RSTs. It initializes
every eligible child before the first emission. A buffer-only close can
emit the first RST and leaves later children pending for the timer pump.
Sink-driven emission can drain multiple children. A busy sink preserves
each pending RST and its retry deadline until acceptance.

The regressions cover buffer drainage, busy-sink retry, and exactly-once
release. A release-only red variant fails at `posix_shims.d:3569`. Full
`deliver_out_1` and `deliver_out_99` conformance remains open.

## Output Rules and Bridge State

`deliver_out_1` and `deliver_out_99` now have arena trace coverage through
`ev output` and `ev emit`. They remain outside `FLAT_TARGET_RULES`. POSIX
sends through the IPv4 path directly. Existing wire tests cover emitted
bytes, but they are not Netsem output-rule proofs.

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
RST output, listener child RST drainage, busy-sink retry, and slot release.
Existing packet and flat tests cover the current wire and model behavior.

Independent arena traces cover nonlocal emission, successful data output,
persist-only updates, and routing rollback. Negative driver tests cover
empty, local, and loopback output queues. The corpus uses a flattened list
of `Timed` entries for `iq` and `oq`. This is an explicit host encoding,
not a literal HOL proof of the `timed (list msg)` declaration.

`local_ips` now uses the union of interface `ipset` lists. Flat output
support and POSIX shim equivalence remain open. These traces do not claim
formal equivalence with the POSIX shim.

## Remaining Decouplings

The arena traces do not add output rules to `FLAT_TARGET_RULES`. The POSIX
bridge still omits `snd_cwnd`, `sndurp`, and `urp`. It also omits a complete
post-transition control block and assumes route and interface state.

The formal `close_8` relations are not fully modeled. `DRESTRICT`, `FILTER`,
`ORDERINGS`, `MAP2`, `EVERY`, `enqueue_each_and_ignore_fail`, and
`make_rst_segment_from_cb` remain outside the trace evaluator. POSIX
listener-close behavior has socket regressions, but it has no formal
`close_8` trace proof. The flattened queue encoding is also not a literal
HOL type proof.

# POSIX Timer Policy

Status: 2026-12-23 review for ticket `431ad471a1`.

This document records deliberate POSIX timer policy and model decoupling.
It does not claim formal equivalence between the POSIX shim and Netsem.

## Timer priority

`SocketTable.tickTimers` handles one firing per call.
A caller drains later firings with another call at the same timestamp.

The shim uses this priority:

1. A pending RST owns retry timing until the sink accepts it.
2. RTO retransmission or exhaustion runs through the model outcome.
3. Persist probes and shim retry clocks run.
4. Expired TIME_WAIT entries are swept before the slot scan.
5. Delayed ACK runs before keep-alive.
6. Keep-alive probes run.
7. Connection establishment expiry runs.
8. FIN_WAIT_2 max-idle expiry runs last.

The model order is RTO, persist, 2MSL, delayed ACK, keep-alive,
connection establishment, and FIN_WAIT_2. The TIME_WAIT sweep and
pending-RST priority are explicit shim decoupling. One-firing-per-call
is also a shim contract.

## Policy Matrix

| Timer or path | POSIX policy | Netsem difference | Disposition |
| :--- | :--- | :--- | :--- |
| RTO | Uses the model segment and close outcome. POSIX keeps its own ring and timer state. | The model also updates congestion, RTT, recovery, and option state. | Post-transition state is not copied. The unmeasured initial RTO is 1000 ms under RFC 6298. |
| Connection establishment | Arms 75000 ms on active connect. Expiry closes SYN_SENT with `SocketError.timeout` and no frame. | The model uses `TCPTV_KEEP_INIT` and `ETIMEDOUT`. | Normal and simultaneous-open handshakes cancel the timer. `connectTimeout` remains a compatibility helper. |
| Persist | Starts at 6000 ms and doubles to 64000 ms. Emits a bare ACK. FIN pumping uses 100 ms. TX retries use 1000 ms or 1 ms. | The model uses an RTT-based 5 to 60 second probe and can emit one payload byte. | Bare-ACK output and retry clocks are deliberate POSIX policy. Model post-state is not committed. |
| Delayed ACK | Uses a configurable 200 ms default and every-second-segment policy. Emits only the held bare ACK. | The model can flush queued payload and arm RTO through output rules. | Held-ACK-only output is deliberate. A sent frame discharges the pending ACK. |
| Keep-alive | Uses 75000 ms idle and interval periods. Allows eight unanswered probes before timeout. Uses normal `snd_nxt` output. | The model uses `snd_una - 1`, updates `last_ack_sent`, and does not clear delayed ACK. | Sequence, probe cap, and ACK discharge are documented POSIX deviations. |
| FIN_WAIT_2 | Uses 600000 ms max idle and releases the slot. | The model has a separate timer rule and socket close path. | The shim timer is integrated. JVM A/B smoke passed for the baseline and integrated revisions. The 600000 ms expiry remains covered by host regressions. |
| TIME_WAIT | Sweeps the FIFO head before scanning socket timers. | The model dispatches 2MSL per socket in timer order. | The FIFO sweep is deliberate decoupling. |

## Post-Transition State

`ModelTimerOutcome` carries match, close, and segment fields only.
It does not carry a complete post-transition `TcpCb`.

The POSIX slot therefore keeps its existing sequence, ring, congestion,
RTT, option, and timer fields. Model updates to those fields are not
committed. This is an explicit decoupling. It is not evidence of
formal equivalence.

## Units and Review

The runtime clock uses milliseconds. Model constants and comments use
their own integer-time conventions. The initial RTO, persist interval,
delayed-ACK timeout, keep-alive interval, and probe cap are POSIX policy
choices. They require separate review before any model-faithful change.

The shared-deadline regression in `tests/netkraft/posix_shims.d` proves
that delayed ACK fires before keep-alive. Existing keep-alive, persist,
and delayed-ACK tests pin the POSIX output policies above.
`tests/netkraft/flat_synth.d` provides the independent model oracle.

# POSIX Send Policy

Status: 2026-12-23 review for ticket `f1de53ef57`.

This document records POSIX send behavior and deliberate deviations from
Netsem. It does not claim complete model-output conformance.

## CLOSE_WAIT sends

Netsem `send_1` permits ESTABLISHED and CLOSE_WAIT. POSIX now accepts
both states. The output bridge receives the actual slot state. An
application send in CLOSE_WAIT sets `closeWaitSend`, which permits that
application flush and its retries.

Inbound ACK and persist flushes do not set this flag. They retain the
previous deferred-close behavior. A deferred FIN still rides the drain
that moves the last queued bytes.

## Pending errors

Netsem `send_5` returns a pending error and clears it. POSIX deliberately
keeps `softError` sticky for POSIX `SO_ERROR`, readiness, `recv`, and
`connectPoll` compatibility. `send` returns the error without clearing
it. Repeated sends return the same error. The regression in
`tests/netkraft/posix_shims.d` pins this choice.

A separate one-shot pending-send-error API would be required for strict
`send_5` behavior. It is not part of this change.

## UDP oversize datagrams

POSIX returns `SocketError.messageTooBig` for data above
`UDP_MAX_DATAGRAM`. The C bridge maps it to `-E_MSGSIZE`.

The implicit-bind path runs before the size error when needed. An
unconnected oversize send uses the wildcard peer for that bind. The
call reports zero written bytes and zero frame length. The regression
checks the bind and both errno mappings.

## Model Output Scope

The state-aware bridge does not copy a complete post-transition control
block. Congestion state, urgent state, routing rollback, and the remaining
close-output rules stay with ticket `411f54d36b`. The wire tests in this
change do not prove formal equivalence for those paths.

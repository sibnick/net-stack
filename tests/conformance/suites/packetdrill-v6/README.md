# IPv6 Packetdrill Conformance Suite

This suite runs TCPv6 wire scripts with `packetdrill --ip_version=ipv6` against a live dual-stack NetKraft stack (ticket `f85098f086`).
It requires `net.ipv6.conf.all.forwarding=1`, which `tests/conformance/run.sh` enables for the harness container.

## Run

```bash
make test-packetdrill-v6
```

Each script writes `<name>.log`, `<name>.frames.jsonl`, and `<name>.runner.log` under `build/conformance/artifacts/packetdrill-v6/`.

## Scripts

- `handshake_options.pkt`: SYN options ignored, SYN,ACK advertises `<mss 1440>`.
- `scale_bounds.pkt`: peer wscale 14 ignored, window throttling and persist probe verified.
- `zero_window_persist.pkt`: zero-window persist probes at speed 10.
- `rexmt_backoff.pkt`: RFC 6298 exponential retransmit backoff (100, 200, 400 ms at speed 10).
- `close_passive.pkt`: passive close exchange and silence after duplicate final ACK.
- `reorder_gap.pkt`: delayed segment via mediator scenario (`dst: fd00:88::2`).
- `duplicate_discard.pkt`: duplicate segment via mediator scenario (`dst: fd00:88::2`).

# IPv6 Scapy Conformance Suite

This suite tests IPv6 wire behavior against a live dual-stack NetKraft stack (ticket `f85098f086`).
It starts one fresh `netkraft_tapnet` runner per check inside the harness container.
Scapy sends and captures raw frames through `AF_PACKET` on `nktap0`.
The container kernel holds no IP address on `nktap0`.

## Run

```bash
make test-scapy-v6
```

Each check writes `<check>.pcap`, `<check>.frames.jsonl`, and `<check>.runner.log` under `build/conformance/artifacts/scapy-v6/`.

## Checks

1. `ndp_ns_na`: Neighbor Solicitation with SLLAO draws a solicited Neighbor Advertisement.
2. `ndp_bad_hlim_drop`: NDP messages with Hop Limit != 255 or Code != 0 drop silently.
3. `icmpv6_echo`: ICMPv6 Echo Request draws an Echo Reply with matching id, seq, and payload.
4. `icmpv6_ptb_floor`: Packet Too Big below 1280 clamps PMTU to 1280 (RFC 8201).
5. `ext_rh0_policy`: RH0 with `segleft > 0` returns Parameter Problem 4/0 ptr 42. RH0 with `segleft == 0` advances.
6. `ext_unknown_opt_actions`: Unknown Destination Options test RFC 8200 actions `00`, `01`, `10`, and `11` on unicast and multicast destinations.
7. `bad_checksums_v6`: Invalid TCPv6, UDPv6, ICMPv6, and zero UDPv6 checksums drop silently.
8. `rst_rfc5961_v6`: RFC 5961 off-window, off-edge, and on-edge RST handling over IPv6.
9. `closed_port_v6`: Closed TCPv6 port returns RST. Closed UDPv6 port returns ICMPv6 Port Unreachable (1/4).
10. `listen_rst_stray_ack_v6`: A stray SYN,ACK at the live IPv6 listener answers a bare RST whose seq is the input ack (RFC 9293 3.10.7.2).
11. `listen_rst_flag_mix_v6`: FIN-only, no-flag, and ACK+FIN inputs at the live IPv6 listener answer the same reset fields as the closed-port rule; SYN+FIN stays silent (ticket 81d20a4f14).
12. `flag_edges_v6`: Multicast SYN, SYN+FIN, SYN+RST, bare ACK, and reserved-bit policy over IPv6.
13. `dual_stack_isolation`: Concurrent IPv4 and IPv6 TCP echo sessions stay isolated.

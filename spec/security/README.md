# NetKraft DDoS Security Specifications

This directory holds Dolev-Yao symbolic models for NetKraft's three stateless DDoS authentication schemes (`Ticket b3ea1b68e9`).
Each model maps directly to `src/netkraft/net/classify.d`.

## Threat Model

The network attacker follows the Dolev-Yao model.
The attacker intercepts, replays, reorders, drops, and creates arbitrary messages on public network channels.
Cryptographic primitives use ideal keyed SipHash-2-4 MACs.
The attacker cannot forge a MAC without the active 128-bit secret key.

For TCP SYN cookies, the model assumes an off-path attacker for cross-client replay tests.
An on-path attacker can read every SYN-ACK sent to a victim IP.
An off-path attacker can spoof a victim SYN, but cannot read the return path `c_victim`.

## Domain Separation

All SipHash-2-4 MACs use distinct domain tags or distinct input lengths:

| Scheme | Domain Tag | Input Length | Source Function |
| :--- | :--- | :--- | :--- |
| Phase 1 UDP token (IPv4) | none | 20 bytes | `computeUdpTokenMac` |
| Phase 1 UDP token (IPv6) | none | 44 bytes | `computeUdpTokenMac` |
| Phase 2 TCP SYN cookie (IPv4) | `"NKSC"` | 22 bytes | `computeSynCookieIsn` |
| Phase 2 TCP SYN cookie (IPv6) | `"NK6C"` | 46 bytes | `computeSynCookieIsn` |
| Phase 3 QUIC DCID tag | `"NKQ1"` | 12 bytes | `computeQuicDcidMac` |
| Phase 3 QUIC Retry token | `"NKQR"` | 23 to 43 bytes | `computeQuicRetryTokenMac` |

## Models and Verified Properties

### Phase 1: UDP Fast-Path Tokens (`udp_token.pv`, `udp_token.spthy`)

Wire layout: `[version:1B][tier:1B][keyId:2B][tsSec:4B][mac:8B]`.

Proved properties:
- **Tier and tuple unforgeability**: An accepted token under an uncompromised key matches an issued token for the same 4-tuple, tier, `keyId`, and timestamp.
- **Key-rotation isolation**: Compromising a rotated-out key `KID1` does not let the attacker forge tokens under `KID2`.
- **Replay-window enforcement**: Tokens outside `[now - replayWindowSec, now + maxFutureSkewSec]` are rejected.
- **Revoked key rejection**: Revoked or expired keys reject tokens even when compromised.

### Phase 2: Stateless TCP SYN Cookies (`syn_cookie.pv`, `syn_cookie.spthy`)

Cookie ISN layout: `(epoch5 << 27) | (mssIdx << 24) | (mac & 0x00FFFFFF)`.

Proved properties:
- **Cookie unforgeability and binding**: An accepted ACK proves a matching SYN cookie for the exact 4-tuple, client ISN, epoch, and MSS.
- **Cross-client replay resistance**: An off-path attacker cannot replay another client's cookie or complete a spoofed handshake for `ipVictim`.
- **Two-epoch expiry**: Cookies from `EP0` fail verification by `EP2`.
- **Post-expiry key isolation**: Compromising an expired key does not forge cookies accepted in active epochs.

### Phase 3: QUIC DCID Tier Tags and Retry (`quic_dcid.pv`, `quic_dcid_unlinkability.pv`, `quic_dcid.spthy`)

DCID layout: `[version:1B][tier:1B][keyId:2B][nonce:4B][mac:8B]`.
Retry token layout: `[version:1B][keyId:2B][tsSec:4B][0:1B][mac:8B]`.

Proved properties:
- **DCID tag unforgeability and key isolation**: Forged DCID tags drop, and compromising `KID1` does not compromise `KID2`.
- **Roaming invariance**: Valid DCID tags keep their tier across client IP and port changes.
- **Retry token binding and replay window**: Retry tokens bind to 4-tuple, `origDCID`, and replay window.
- **Roaming unlinkability (`quic_dcid_unlinkability.pv`)**: Under RFC 9000 Section 9.5 CID rotation, one roaming client is observationally equivalent to two clients in the same `(tier, keyId)` set.

Static CID reuse across IP changes is linkable by protocol design.
Unlinkability holds within the `(tier, keyId)` anonymity set when clients switch to a fresh DCID upon path migration.

## Running the Proofs

Run the security specification suite from the repository root:

```bash
make test-security-spec
```

If `proverif`, `tamarin-prover`, or `maude` is missing, `make test-security-spec` prints `SKIP` and exits `0`.
This keeps `make conformance` hermetic.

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

### Phase 2b: TCP Fast Open Cookies (`syn_cookie.pv` carries over)

RFC 7413 server cookies (`Ticket 2fea09befc`) share Phase 2's exact construction, so `syn_cookie.pv` carries over without a new model. `computeTfoCookie` in `src/netkraft/net/classify.d` is the same keyed SipHash-2-4 MAC with the same epoch-rotation shape as `computeSynCookieIsn`:

- Cookie value layout: `(epoch5 << 59) | (mac & 0x07FF_FFFF_FFFF_FFFF)`. The 5-bit epoch rides the high bits. The low 59 bits carry the MAC, a wider MAC than the SYN cookie's 24-bit truncation, so forgery by truncation collision is further out of reach.
- Verification `verifyTfoCookie` accepts the current epoch and the previous one, exactly like `verifySynCookie` (the two-epoch window), and it iterates the policy's active keys under the same rotation-and-grace rule.

Domain separation holds between the two schemes and across families:

| Scheme | Domain Tag | Input Length | Bound Fields |
| :--- | :--- | :--- | :--- |
| Phase 2 TCP SYN cookie (IPv4) | `"NKSC"` | 22 bytes | 4-tuple, client ISN, epoch, MSS |
| Phase 2 TCP SYN cookie (IPv6) | `"NK6C"` | 46 bytes | 4-tuple, client ISN, epoch, MSS |
| Phase 2b Fast Open cookie (IPv4) | `"NKTF"` | 11 bytes | peer IP, local port, epoch |
| Phase 2b Fast Open cookie (IPv6) | `"NK6T"` | 23 bytes | peer IPv6, local port, epoch |

The tags and lengths differ, so a Fast Open cookie is never confused with a SYN cookie or with the other family, the same isolation `syn_cookie.pv` proves for the Phase-2 pair.

Every `syn_cookie.pv` property transfers with the field names renamed:
- **Cookie unforgeability and binding**: an accepted Fast Open SYN proves a matching cookie for the exact peer address, listener port, and epoch. The early-data path opens a connection only for a peer that earlier earned the cookie.
- **Cross-client replay resistance**: an off-path attacker who spoofs a victim SYN cannot present a cookie the stack issued to the real client, because the MAC binds the peer address.
- **Two-epoch expiry**: a cookie captured at `EP0` fails verification at `EP2`, so a captured cookie has a bounded life.
- **Post-expiry key isolation**: compromising a rotated-out key forges no cookie accepted in an active epoch.

Documented limitation: a stack that has installed no policy key signs and checks Fast Open cookies with a fixed, compiled-in default secret (`TFO_DEFAULT_SECRET`), the same role the fixed ISN-counter step plays for keyed ISNs. RFC 7413 Section 5.4.1 asks for a secret the attacker does not know, so a deployment that faces untrusted networks must install a policy key. With a key present, cookie generation and verification use it, and the `syn_cookie.pv` guarantees hold verbatim. The one-MSS per-connection cap and the table early-data byte budget bound what a flood can push into sockets during the window in which a leaked default secret could be used. They are enforced in `src/netkraft/posix/socket.d`, not modeled here.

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

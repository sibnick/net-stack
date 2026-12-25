# NetKraft IPv6 Formal Specifications (Lem)

This directory holds the normative Lem specifications for NetKraft's IPv6 Layer 2/3 state machines (`Ticket d21d4dbca4`).

## Modules

| File | Normative Scope | Relations |
| :--- | :--- | :--- |
| `IPv6_baseTypes.lem` | NDP, DAD, and extension-header state, event, and action vocabularies | — |
| `NDP_hostLTS.lem` | RFC 4861 §7.2.5 / §7.3.2 Neighbor Cache and RFC 4862 §5.4 DAD | `ndp_step`, `dad_step` |
| `IPv6_extHdr.lem` | RFC 8200 §4 extension-header walk, §4.2 option action bits, RFC 5095 RH0 drop | `exthdr_step`, `opt_action_step` |

## Synthesis Pipeline

The native D Lem parser (`spec/parser/`) parses and typechecks these modules in `--ipv6` mode and generates:

- `spec/ast/ipv6_ir.json`: canonical JSON IR
- `spec/ast/ipv6_synth_data.d`: flat integer transition tables imported at CTFE by `netkraft.net.ipv6`

Run `make test-lem` to verify both the upstream Netsem TCP artifacts and the IPv6 artifacts are byte-identical.

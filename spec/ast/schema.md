# Netsem Intermediate AST and DSL Format

This directory holds machine-extracted data models and transition rules from `spec/upstream/`.
The CTFE synthesis engine in `src/meta/` parses these files at compile time.

## Generated Artifacts

| File | Format | Purpose |
| :--- | :--- | :--- |
| `data_model.json` | JSON | Extracted `TcpState` enum, `SeqLocal`/`SeqForeign` types, `tcpSegment`, `tcpcb`, and timers |
| `rules.json` | JSON | Extracted `host_redn0` transition rules with guards, state transitions, `tcpcb` mutations, and actions |
| `types.d` | D (`-betterC`) | Compile-time D definitions for `TcpState`, `SeqLocal`, `SeqForeign`, `TcpSegmentWire`, `TcpTimers`, and `TcpCb` |

## `data_model.json` Structure

- `source_commit`: Pinned upstream commit SHA.
- `sequence_types`: Modulo $2^{32}$ wrappers for `tcp_seq_local` and `tcp_seq_foreign`.
- `tcp_states`: Ordered list of the 11 RFC 793 states from `TCP1_preHostTypes.lem`.
- `tcp_segment`: Fields of `tcpSegment` from `TCP1_netTypes.lem` with wire-header mappings.
- `rexmt_modes`: Variants of `rexmtmode` (`RexmtSyn`, `Rexmt`, `Persist`).
- `timers`: Timer fields from `tcpcb` (`tt_rexmt`, `tt_2msl`, `tt_delack`, `tt_keep`, `tt_conn_est`, `tt_fin_wait_2`, `t_idletime`).
- `tcpcb_fields`: All fields and Lem types of the `tcpcb` record in `TCP1_hostTypes.lem`.
- `rule_ids`: Authoritative list of rule identifiers from `TCP1_ruleids.lem`.

## `rules.json` Structure

The top-level object contains `source_commit`, `rule_count`, and `rules` (an array of rule objects).

Each rule object has these fields:

- `rule_id`: Unique rule identifier (for example, `deliver_in_1`, `bind_5`, `connect_1`, `close_1`).
- `source_line`: 1-based line number in `spec/upstream/TCP1_hostLTS.lem`.
- `rp`: Protocol predicate (`rp_all`, `rp_tcp`, `rp_udp`).
- `rc`: Rule category (`fast succeed`, `fast fail`, `network nonurgent`, `block`, or expression).
- `summary`: Short description extracted from the rule annotation.
- `label`: Transition label object with `kind` (`Lh_call`, `Lh_tau`, `Lh_epsilon`, `Lh_return`, `other`), `event`, and `raw`.
- `forall_vars`: List of universally quantified variable names in the rule header.
- `preconditions`: List of top-level guard expressions split at top-level `&&` boundaries.
- `tcp_states`: Object with `in` and `out` arrays of `TcpState` names referenced in the rule.
- `tcpcb_mutations`: List of `tcpcb` record update objects (`target`, `base`, and `fields` map).
- `output_actions`: List of detected output actions (`enqueue_oq`, `enqueue_iq`, `return_ok`, `return_fail`, and timer updates).

## Regeneration

Run the extraction script from the repository root:

```bash
python3 spec/scripts/extract_rules.py --verify
```

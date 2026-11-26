# Netsem Intermediate AST and DSL Format

This directory holds machine-extracted data models and transition rules from `spec/upstream/`.
The CTFE synthesis engine in `src/meta/` parses these files at compile time.

## Generated Artifacts

| File | Format | Purpose |
| :--- | :--- | :--- |
| `protocol_ir.json` | JSON | Versioned typed protocol IR emitted by the D Lem parser in `spec/parser/` |
| `data_model.json` | JSON | Legacy diagnostic data model from `extract_rules.py` |
| `rules.json` | JSON | Legacy diagnostic rule dump from `extract_rules.py` |
| `types.d` | D (`-betterC`) | Compile-time D definitions for `TcpState`, `SeqLocal`, `SeqForeign`, `TcpSegmentWire`, `TcpTimers`, and `TcpCb` |

## `protocol_ir.json` Structure

The D Lem parser (`spec/parser/`) reads all 9 pinned Lem modules in `spec/upstream/`.
It validates grammar, type names, constructors, record fields, and `rule_ids`.
It writes canonical, byte-stable JSON with sorted object keys.

- `ir_version`: Semantic version string (`1.0.0`).
- `upstream_pin`: Upstream repository URL, commit SHA, subdirectory, and SHA-256 hash of each module.
- `data_model`: Extracted `tcp_states`, `error_codes`, `rule_ids`, `rexmt_modes`, `timers`, `tcpcb_fields`, `tcp_segment_fields`, and all parsed `types` with source spans.
- `rule_count`: Total count of `host_redn0` transition rules (`192`).
- `rules`: Array of typed rule objects. Each rule has `rule_id`, `source_loc`, `rp`, `rc`, `summary`, `forall_vars`, `label`, `guards` (structured typed IR expressions, never opaque strings), `patterns`, `host_in`, `host_out`, `tcpcb_mutations`, and `actions`.
- `semantic_gaps`: List of known semantic gaps in the upstream Lem sources.

## Known Semantic Gaps

1. **Unvendored support modules**: External modules (`Pervasives_extra`, `TCP1_lemSupport`, `TCP1_utils`, `TCP1_signals`, `TCP1_evalSupport`, `TCP1_host0`) are not vendored. Helper symbols from those modules have type `any`.
2. **Commented HOL4 remnants**: Upstream HOL4 tactic and overload blocks are commented out in the `TCP-LEM/Spec1` sources and excluded from the AST.
3. **Nondeterministic guards**: Universal and existential quantifiers, `ARB`, and relational set constraints stay as typed IR nodes. CTFE synthesis (Ticket `2f97899685`) must determinise or reject them.
4. **Monadic helper functions**: Helper functions in `TCP1_hostLTS.lem` are parsed as `LetDecl` AST nodes. Inlining them into rule bodies happens in CTFE lowering.
5. **Upstream WIP block**: Lines 14873 to 18451 of `TCP1_hostLTS.lem` (43 rules from `deliver_in_1b` to `epsilon_2`) sit inside a `(** ... **)` WIP block with one extra `)` at line 17179 and a HOL4 `export_theory()` footer at line 18446. The parser unwraps this block to emit all 192 rules.

## `data_model.json` Structure

- `source_commit`: Pinned upstream commit SHA.
- `sequence_types`: Modulo $2^{32}$ wrappers for `tcp_seq_local` and `tcp_seq_foreign`.
- `tcp_states`: Ordered list of the 11 RFC 793 states from `TCP1_preHostTypes.lem`.
- `tcp_segment`: Fields of `tcpSegment` from `TCP1_netTypes.lem` with wire-header mappings.
- `rexmt_modes`: Variants of `rexmtmode` (`RexmtSyn`, `Rexmt`, `Persist`).
- `timers`: Timer fields from `tcpcb` (`tt_rexmt`, `tt_2msl`, `tt_delack`, `tt_keep`, `tt_conn_est`, `tt_fin_wait_2`, `t_idletime`).
- `tcpcb_fields`: All fields and Lem types of the `tcpcb` record in `TCP1_hostTypes.lem`.
- `rule_ids`: Authoritative list of rule identifiers from `TCP1_ruleids.lem`.

## `rules.json` Structure (Legacy Diagnostic Reference)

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

## Regeneration and Verification

Build the D Lem parser, regenerate `protocol_ir.json`, and run all corpus tests:

```bash
make lem-parser
./build/lem_parser --out spec/ast/protocol_ir.json
make test-lem
```

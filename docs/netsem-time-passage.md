# Netsem timer and time-passage coverage

Ticket 1adf977178 covers the pinned Netsem commit
`0b02450eee334fc42f74ad3da09d3ce1a0698a48`.

## Rule accounting

| Count | Meaning |
| ---: | --- |
| 195 | Constructors in `TCP1_ruleids.lem`. |
| 192 | Concrete `host_redn0` rules in `protocol_ir.json`. |
| 179 | Executable rules in the compiler's synthesized table. |
| 13 | Curated exclusions within those 192 rules. |

The 195 IDs are 192 `host_redn0` rules plus `connect_1a`, `epsilon_1`, and
`epsilon_2`. The compiler invariant is `179 + 13 = 192`. The 195 count is not
an executable-rule count.

`connect_1a` is marked `Spec3 only` in `TCP1_ruleids.lem`. It has no
`host_redn0` declaration and is not a parser defect.

## Epsilon rules

`epsilon_1` and `epsilon_2` use `host_redn`, not `host_redn0`. They are outside
the 192-rule corpus and outside the 179/13 partition.

`epsilon_1` requires a successful `Time_Pass_host` result and no enabled urgent
transition. `epsilon_2` composes epsilon, tau, and epsilon transitions. The
upstream comment calls `epsilon_2` controversial.

The trace reader's `ev time` driver advances the integer clock for a scenario.
It does not claim conformance to either epsilon relation. No epsilon trace is
fabricated.

## WIP block

The WIP source range at `TCP1_hostLTS.lem:14873-18451` contains 45 named rule
declarations. It contains 43 `host_redn0` rules and the two `host_redn` epsilon
rules. The parser unwraps the block's extra `)` and HOL4 export footer. It emits
the 43 `host_redn0` rules into the 192-rule corpus.

The WIP status does not silently exclude those 43 rules. All eight `timer_tt_*`
rules are present. The 13 exclusions are a separate compiler decision within
the 192 parsed rules, not a WIP exclusion list.

## New independent traces

- `timer_fin_wait_2.trace` covers `timer_tt_fin_wait_2_1` and BSD `tcp_close`.
- `timer_rexmt.trace` covers `timer_tt_rexmt_1` through the BSD LISTEN phantom
  segment branch.
- `timer_persist.trace` covers `timer_tt_persist_1` through a zero-window probe.

`tools/reference/lemref.py` derives these traces and their expectations from the
pinned Lem sources. It does not derive them from D output. The integer clock
keeps nominal timer deadlines, following the existing reference convention.

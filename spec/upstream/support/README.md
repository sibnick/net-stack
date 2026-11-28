# Upstream Netsem Support Modules (Reference Provenance)

These five Lem modules are pinned auxiliary sources from the same
upstream pin as the nine IR modules. They are not parsed into the
protocol IR. The executable transition model (`src/netkraft/net/tcp/package.d`)
and the Python reference evaluator (`tools/reference/lemref.py`) read
helper definitions from them: `initial_cb`, `tcp_close`,
`bound_port_allowed`, `autobind`, `match_score`, `tcp_socket_best_match`,
and `enqueue_and_ignore_fail`.

- Repository: `https://github.com/rems-project/netsem`
- Commit SHA: `0b02450eee334fc42f74ad3da09d3ce1a0698a48`
- Subdirectory: `unmaintained/TCP-LEM/Spec1/`

| File | SHA-256 |
| :--- | :--- |
| `TCP1_utils.lem` | `ff389a40c8ecd5f8faf576222517dae10adfeed93eddc640b6756a9d2f07cf1b` |
| `TCP1_lemSupport.lem` | `d5bc8b2ebfeb2202c32b53f94e20b2bf4cb0c133b5aa3417612d7e6ec14832db` |
| `TCP1_host0.lem` | `4c98410b8d3307b9ed52a86e6d169e8742ae8d3a5080d33b01cf489271b93b86` |
| `TCP1_auxFns.lem` | `2962fc614549fca2a71b5a73e08cc50e97f5c62318a31e25f99f8fd627d50c6c` |
| `TCP1_evalSupport.lem` | `9c3b263ec7ce01ec5662b6b7c5e248f3f33fb67fdf71f501721d0d57ef72b556` |

Do not edit these files by hand. Update only by re-fetching at the pin
and updating this table.
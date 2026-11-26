# Upstream Cambridge Netsem Sources

This directory holds pinned Cambridge Netsem Lem specification files.

## Source Pin

- Repository: `https://github.com/rems-project/netsem`
- Commit SHA: `0b02450eee334fc42f74ad3da09d3ce1a0698a48`
- Subdirectory: `unmaintained/TCP-LEM/Spec1/`
- Technical Reports: UCAM-CL-TR-624 and UCAM-CL-TR-625

## File Mapping

The Lem port in `Spec1/` uses the file names below:

| File | Role |
| :--- | :--- |
| `TCP1_baseTypes.lem` | Base types, sequence numbers (`tcp_seq_local`, `tcp_seq_foreign`), ports, and IP addresses |
| `TCP1_netTypes.lem` | Network datagram types (`tcpSegment`, UDP, and ICMP) |
| `TCP1_preHostTypes.lem` | TCP states (`tcpstate`) and host configuration structures |
| `TCP1_hostTypes.lem` | TCP control block (`tcpcb`), socket structures, and timer fields |
| `TCP1_params.lem` | Protocol parameters and sysctl defaults |
| `TCP1_timers.lem` | Deadline timers, time-window timers, tickers, and stopwatches |
| `TCP1_ruleids.lem` | Authoritative list of host LTS transition rule identifiers |
| `TCP1_hostLTS.lem` | Host labelled transition system (`host_redn0`) rule definitions |
| `TCP1_errors.lem` | POSIX socket error codes |

Note on naming: `TCP1_baseTypes.lem` and `TCP1_preHostTypes.lem` correspond to `TCP1_prelimBase.lem`.
`TCP1_ruleids.lem` and `TCP1_hostLTS.lem` correspond to `TCP1_ruleDefs.lem`.

## Update Policy

Do not edit files in this directory by hand.
Run `python3 spec/scripts/extract_rules.py` after any upstream update to regenerate `spec/ast/`.

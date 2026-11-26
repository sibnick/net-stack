#!/usr/bin/env python3
"""Extract Cambridge Netsem Lem data models and hostLTS transition rules.

Reads pinned Lem sources from spec/upstream/ and emits:
  - spec/ast/data_model.json
  - spec/ast/rules.json
  - spec/ast/types.d
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
UPSTREAM_DIR = REPO_ROOT / "spec" / "upstream"
AST_DIR = REPO_ROOT / "spec" / "ast"

SOURCE_COMMIT = "0b02450eee334fc42f74ad3da09d3ce1a0698a48"

TCP_STATES_ORDER = [
    "CLOSED",
    "LISTEN",
    "SYN_SENT",
    "SYN_RECEIVED",
    "ESTABLISHED",
    "CLOSE_WAIT",
    "FIN_WAIT_1",
    "CLOSING",
    "LAST_ACK",
    "FIN_WAIT_2",
    "TIME_WAIT",
]

TIMER_FIELDS = [
    "tt_rexmt",
    "tt_2msl",
    "tt_delack",
    "tt_keep",
    "tt_conn_est",
    "tt_fin_wait_2",
    "t_idletime",
]


def read_lem(filename: str) -> str:
    """Read a Lem source file from spec/upstream/ with UTF-8 fallback."""
    path = UPSTREAM_DIR / filename
    return path.read_text(encoding="utf-8", errors="replace")


def strip_lem_comments(text: str) -> str:
    """Strip nested (* ... *) Lem comments while preserving line numbers."""
    out: list[str] = []
    i = 0
    n = len(text)
    depth = 0
    in_str = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if depth == 0:
            if ch == '"' and (i == 0 or text[i - 1] != "\\"):
                in_str = not in_str
                out.append(ch)
                i += 1
            elif not in_str and ch == "(" and nxt == "*":
                depth = 1
                out.append("  ")
                i += 2
            else:
                out.append(ch)
                i += 1
        else:
            if ch == "(" and nxt == "*":
                depth += 1
                out.append("  ")
                i += 2
            elif ch == "*" and nxt == ")":
                depth -= 1
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1

    return "".join(out)


def split_top_level(expr: str, sep: str) -> list[str]:
    """Split expr on sep only at parenthesis/bracket/record depth 0."""
    parts: list[str] = []
    buf: list[str] = []
    paren = 0
    bracket = 0
    brace = 0
    record = 0
    in_str = False
    i = 0
    n = len(expr)
    sep_len = len(sep)

    while i < n:
        ch = expr[i]
        nxt = expr[i + 1] if i + 1 < n else ""

        if ch == '"' and (i == 0 or expr[i - 1] != "\\"):
            in_str = not in_str
            buf.append(ch)
            i += 1
            continue

        if not in_str:
            if ch == "<" and nxt == "|":
                record += 1
                buf.append("<|")
                i += 2
                continue
            if ch == "|" and nxt == ">":
                record = max(0, record - 1)
                buf.append("|>")
                i += 2
                continue
            if ch == "(":
                paren += 1
            elif ch == ")":
                paren = max(0, paren - 1)
            elif ch == "[":
                bracket += 1
            elif ch == "]":
                bracket = max(0, bracket - 1)
            elif ch == "{":
                brace += 1
            elif ch == "}":
                brace = max(0, brace - 1)

            if (
                paren == 0
                and bracket == 0
                and brace == 0
                and record == 0
                and expr.startswith(sep, i)
            ):
                part = " ".join("".join(buf).split())
                if part:
                    parts.append(part)
                buf.clear()
                i += sep_len
                continue

        buf.append(ch)
        i += 1

    tail = " ".join("".join(buf).split())
    if tail:
        parts.append(tail)
    return parts


def extract_balanced_block(text: str, start_pos: int, open_tok: str, close_tok: str) -> tuple[str, int]:
    """Extract balanced block starting at start_pos (which points to open_tok)."""
    depth = 0
    i = start_pos
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if ch == '"' and (i == 0 or text[i - 1] != "\\"):
            in_str = not in_str
        elif not in_str:
            if text.startswith(open_tok, i):
                depth += 1
                i += len(open_tok)
                continue
            if text.startswith(close_tok, i):
                depth -= 1
                i += len(close_tok)
                if depth == 0:
                    return text[start_pos + len(open_tok) : i - len(close_tok)], i
                continue
        i += 1
    return text[start_pos + len(open_tok) :], n


def extract_rule_ids() -> list[str]:
    """Parse rule_ids algebraic type from TCP1_ruleids.lem."""
    stripped = strip_lem_comments(read_lem("TCP1_ruleids.lem"))
    m = re.search(r"\btype\s+rule_ids\s*=\s*(.+)", stripped, re.S)
    if not m:
        raise RuntimeError("Could not locate rule_ids in TCP1_ruleids.lem")
    body = m.group(1)
    # Stop at next top-level keyword if any
    body = re.split(r"\n\s*(?:type|let|val|indreln)\b", body, maxsplit=1)[0]
    ids = [tok.strip() for tok in body.split("|") if tok.strip()]
    return ids


def extract_enum_variants(filename: str, type_name: str) -> list[str]:
    """Extract constructors of a simple sum type from a Lem file."""
    stripped = strip_lem_comments(read_lem(filename))
    m = re.search(rf"\btype\s+{re.escape(type_name)}\s*=\s*(.+)", stripped, re.S)
    if not m:
        raise RuntimeError(f"Could not locate type {type_name} in {filename}")
    body = m.group(1)
    body = re.split(r"\n\s*(?:type|let|val|indreln)\b", body, maxsplit=1)[0]
    variants = [tok.strip() for tok in body.split("|") if tok.strip()]
    return variants


def extract_record_fields(filename: str, record_name: str) -> list[dict[str, str]]:
    """Extract <| field : type; ... |> fields for a Lem record type."""
    stripped = strip_lem_comments(read_lem(filename))
    m = re.search(rf"\btype\s+{re.escape(record_name)}\s*=\s*<\|", stripped, re.S)
    if not m:
        raise RuntimeError(f"Could not locate record {record_name} in {filename}")
    block, _ = extract_balanced_block(stripped, m.end() - 2, "<|", "|>")
    fields: list[dict[str, str]] = []
    for raw_field in split_top_level(block, ";"):
        if ":" not in raw_field:
            continue
        name, ftype = raw_field.split(":", 1)
        fields.append(
            {
                "name": name.strip(),
                "lem_type": " ".join(ftype.split()),
            }
        )
    return fields


def build_data_model() -> dict[str, Any]:
    """Build the complete Netsem data model dictionary."""
    tcp_states = extract_enum_variants("TCP1_preHostTypes.lem", "tcpstate")
    rexmt_modes = extract_enum_variants("TCP1_hostTypes.lem", "rexmtmode")
    tcp_segment_fields = extract_record_fields("TCP1_netTypes.lem", "tcpSegment")
    tcpcb_fields = extract_record_fields("TCP1_hostTypes.lem", "tcpcb")
    rule_ids = extract_rule_ids()

    timers = [f for f in tcpcb_fields if f["name"] in TIMER_FIELDS]

    return {
        "source_commit": SOURCE_COMMIT,
        "sequence_types": {
            "tcp_seq_local": {
                "lem_def": "seq32 tcpLocal",
                "modulus": "2^32",
                "d_type": "SeqLocal",
                "underlying": "uint",
            },
            "tcp_seq_foreign": {
                "lem_def": "seq32 tcpForeign",
                "modulus": "2^32",
                "d_type": "SeqForeign",
                "underlying": "uint",
            },
        },
        "tcp_states": tcp_states,
        "rexmt_modes": rexmt_modes,
        "timers": timers,
        "tcp_segment": {
            "lem_record": "tcpSegment",
            "wire_struct": "TcpHeader",
            "wire_module": "net.wire.headers",
            "fields": tcp_segment_fields,
        },
        "tcpcb_fields": tcpcb_fields,
        "rule_ids": rule_ids,
    }


def classify_label(raw_label: str) -> dict[str, str]:
    """Classify a host_redn0 transition label."""
    lbl = " ".join(raw_label.split())
    if lbl.startswith("Lh_call"):
        m = re.search(r"Lh_call\s*\(\s*[^,]+,\s*([a-zA-Z0-9_]+)", lbl)
        event = m.group(1) if m else "call"
        return {"kind": "Lh_call", "event": event, "raw": lbl}
    if lbl.startswith("Lh_return"):
        return {"kind": "Lh_return", "event": "return", "raw": lbl}
    if lbl.startswith("Lh_epsilon"):
        return {"kind": "Lh_epsilon", "event": "epsilon", "raw": lbl}
    if lbl.startswith("Lh_tau"):
        return {"kind": "Lh_tau", "event": "tau", "raw": lbl}
    if lbl.startswith("Lh_trace"):
        return {"kind": "Lh_trace", "event": "trace", "raw": lbl}
    if lbl.startswith("Lh_interface"):
        return {"kind": "Lh_interface", "event": "interface", "raw": lbl}
    return {"kind": "other", "event": "unknown", "raw": lbl}


def extract_tcpcb_mutations(premise: str, conclusion_h2: str) -> list[dict[str, Any]]:
    """Extract <| cb... with field = expr; ... |> record updates."""
    mutations: list[dict[str, Any]] = []
    combined = premise + "\n" + conclusion_h2
    pattern = re.compile(r"\b([a-zA-Z0-9_']*cb[a-zA-Z0-9_']*)\s*=\s*<\|\s*(cb[a-zA-Z0-9_']*)\s+with\b")
    for m in pattern.finditer(combined):
        target = m.group(1)
        base = m.group(2)
        block_start = combined.find("<|", m.start())
        block, _ = extract_balanced_block(combined, block_start, "<|", "|>")
        # Strip leading "<base> with"
        with_idx = block.find("with")
        updates_str = block[with_idx + 4 :] if with_idx != -1 else block
        fields: dict[str, str] = {}
        for item in split_top_level(updates_str, ";"):
            if "=" not in item:
                continue
            k, v = item.split("=", 1)
            fields[k.strip()] = " ".join(v.split())
        if fields:
            mutations.append({"target": target, "base": base, "fields": fields})
    return mutations


def extract_output_actions(premise: str, conclusion_lbl: str, conclusion_h2: str) -> list[str]:
    """Detect high-level output actions and timer effects in a rule."""
    actions: list[str] = []
    combined = f"{premise}\n{conclusion_lbl}\n{conclusion_h2}"
    checks = [
        ("enqueue_oq", r"\benqueue_oq\b|\boq'\s*="),
        ("dequeue_iq", r"\bdequeue_iq\b"),
        ("return_ok", r"\bOK'"),
        ("return_fail", r"\bFAIL'"),
        ("tcp_output", r"\btcp_output\b"),
        ("timer_tt_rexmt", r"\btt_rexmt\b"),
        ("timer_tt_2msl", r"\btt_2msl\b"),
        ("timer_tt_delack", r"\btt_delack\b"),
        ("timer_tt_keep", r"\btt_keep\b"),
        ("timer_tt_conn_est", r"\btt_conn_est\b"),
        ("timer_tt_fin_wait_2", r"\btt_fin_wait_2\b"),
    ]
    for name, rx in checks:
        if re.search(rx, combined):
            actions.append(name)
    return actions


def extract_states_in_out(premise: str, conclusion_h1: str, conclusion_h2: str) -> dict[str, list[str]]:
    """Detect input and output TcpState values referenced in a rule."""
    state_rx = re.compile(r"\b(" + "|".join(TCP_STATES_ORDER) + r")\b")
    in_states: list[str] = []
    out_states: list[str] = []

    for m in state_rx.finditer(premise + "\n" + conclusion_h1):
        st = m.group(1)
        if st not in in_states:
            in_states.append(st)

    # Check explicit st' = STATE or conclusion h2 states
    for m in re.finditer(r"\bst'\s*=\s*(" + "|".join(TCP_STATES_ORDER) + r")\b", premise):
        st = m.group(1)
        if st not in out_states:
            out_states.append(st)

    for m in state_rx.finditer(conclusion_h2):
        st = m.group(1)
        if st not in out_states:
            out_states.append(st)

    return {"in": in_states, "out": out_states}


def extract_rules() -> list[dict[str, Any]]:
    """Parse all host_redn0 rules from TCP1_hostLTS.lem."""
    raw = read_lem("TCP1_hostLTS.lem")
    # The upstream Lem port wraps deliver_in_1b..deliver_in_99a in (** ... **).
    unwrapped = raw.replace("(**", "   ").replace("**)", "   ")
    stripped = strip_lem_comments(unwrapped)

    rule_header_rx = re.compile(r"^([a-zA-Z0-9_]+):\s*forall\b", re.M)
    headers = list(rule_header_rx.finditer(stripped))

    rules: list[dict[str, Any]] = []
    for idx, hdr in enumerate(headers):
        rule_id = hdr.group(1)
        start = hdr.start()
        end = headers[idx + 1].start() if idx + 1 < len(headers) else len(stripped)

        chunk_stripped = stripped[start:end]
        chunk_raw = raw[start:end]

        # Must contain host_redn0 <rule_id>
        hr_match = re.search(rf"\bhost_redn0\s+{re.escape(rule_id)}\b", chunk_stripped)
        if not hr_match:
            continue

        # Locate the '.' ending the forall variable list
        dot_pos = chunk_stripped.find(".", hdr.end() - start)
        if dot_pos == -1 or dot_pos > hr_match.start():
            continue

        vars_str = chunk_stripped[hdr.end() - start : dot_pos]
        forall_vars = [v for v in vars_str.split() if v]

        arrow_pos = chunk_stripped.find("==>", dot_pos)
        if arrow_pos == -1 or arrow_pos > hr_match.start():
            continue

        premise = chunk_stripped[dot_pos + 1 : arrow_pos].strip()
        preconditions = split_top_level(premise, "&&")

        # Extract summary from raw chunk near host_redn0
        hr_raw = re.search(rf"\bhost_redn0\s+{re.escape(rule_id)}\b[^\n]*", chunk_raw)
        summary = ""
        if hr_raw:
            line_raw = hr_raw.group(0)
            sum_m = re.search(r"\(\*:\s*(.*?)\s*:\*\)", line_raw)
            if sum_m:
                summary = " ".join(sum_m.group(1).split())

        # Extract rp, rc, h1, lbl, h2 from stripped conclusion
        after_hr = chunk_stripped[hr_match.end() :]
        # Next tokens are (rp) (rc) (h1) (lbl) (h2)
        parens: list[str] = []
        pos = 0
        while pos < len(after_hr) and len(parens) < 5:
            if after_hr[pos] == "(":
                blk, pos = extract_balanced_block(after_hr, pos, "(", ")")
                parens.append(" ".join(blk.split()))
            else:
                pos += 1

        rp = parens[0] if len(parens) > 0 else ""
        rc = parens[1] if len(parens) > 1 else ""
        h1 = parens[2] if len(parens) > 2 else ""
        lbl = parens[3] if len(parens) > 3 else ""
        h2 = parens[4] if len(parens) > 4 else ""

        source_line = stripped[:start].count("\n") + 1

        rules.append(
            {
                "rule_id": rule_id,
                "source_line": source_line,
                "rp": rp,
                "rc": rc,
                "summary": summary,
                "label": classify_label(lbl),
                "forall_vars": forall_vars,
                "preconditions": preconditions,
                "tcp_states": extract_states_in_out(premise, h1, h2),
                "tcpcb_mutations": extract_tcpcb_mutations(premise, h2),
                "output_actions": extract_output_actions(premise, lbl, h2),
            }
        )

    return rules


def generate_d_types(data_model: dict[str, Any]) -> str:
    """Generate D (-betterC) data model definitions in spec/ast/types.d."""
    states_d = ",\n    ".join(data_model["tcp_states"])
    rexmt_d = ",\n    ".join(data_model["rexmt_modes"])
    return f"""/// Netsem data model types extracted from spec/upstream/.
/// Pin: {SOURCE_COMMIT}
module spec.ast.types;

@safe @nogc nothrow pure:

/// TCP connection states (RFC 793 / Netsem TCP1_preHostTypes.tcpstate).
enum TcpState : ubyte
{{
    {states_d}
}}

/// Retransmission timer modes (Netsem TCP1_hostTypes.rexmtmode).
enum RexmtMode : ubyte
{{
    {rexmt_d}
}}

/// Modulo 2^32 sequence number wrapper (Netsem seq32).
struct Seq32(bool isLocal)
{{
@safe @nogc nothrow pure:
    uint raw;

    /// Returns true if this sequence number is strictly less than other in mod 2^32 space.
    bool opLess(Seq32 other) const
    {{
        return cast(int)(raw - other.raw) < 0;
    }}

    /// Returns true if this sequence number is less than or equal to other in mod 2^32 space.
    bool leq(Seq32 other) const
    {{
        return cast(int)(raw - other.raw) <= 0;
    }}

    /// Advances the sequence number by delta modulo 2^32.
    Seq32 add(uint delta) const
    {{
        return Seq32(raw + delta);
    }}

    /// Returns signed distance (this - other) in mod 2^32 space.
    int diff(Seq32 other) const
    {{
        return cast(int)(raw - other.raw);
    }}
}}

/// Local sequence number (Netsem tcp_seq_local).
alias SeqLocal = Seq32!true;

/// Foreign sequence number (Netsem tcp_seq_foreign).
alias SeqForeign = Seq32!false;

/// Netsem timer identifiers mapped from TCP1_hostTypes.tcpcb.
enum TcpTimerKind : ubyte
{{
    tt_rexmt,
    tt_2msl,
    tt_delack,
    tt_keep,
    tt_conn_est,
    tt_fin_wait_2
}}

/// Timer state for a single Netsem deadline timer.
struct DeadlineTimer
{{
    bool active;
    ulong deadlineNs;
}}

/// Timer bank for a TCP control block.
struct TcpTimers
{{
    DeadlineTimer tt_rexmt;
    RexmtMode rexmtMode;
    ubyte rexmtShift;
    DeadlineTimer tt_2msl;
    DeadlineTimer tt_delack;
    DeadlineTimer tt_keep;
    DeadlineTimer tt_conn_est;
    DeadlineTimer tt_fin_wait_2;
    ulong t_idletimeNs;
}}

/// Packed wire representation of Netsem tcpSegment fixed header (20 bytes).
align(1) struct TcpSegmentWire
{{
align(1):
    ushort srcPortBE;
    ushort dstPortBE;
    uint seqBE;
    uint ackBE;
    ubyte dataOffsetFlags;
    ubyte flags;
    ushort windowBE;
    ushort checksumBE;
    ushort urgentPtrBE;
}}

static assert(TcpSegmentWire.sizeof == 20);

/// Core TCP control block fields mapped from Netsem TCP1_hostTypes.tcpcb.
struct TcpCb
{{
    TcpState state;
    TcpTimers timers;
    bool tf_needfin;
    bool tf_shouldacknow;
    bool bsd_cantconnect;
    SeqLocal snd_una;
    SeqLocal snd_max;
    SeqLocal snd_nxt;
    SeqForeign snd_wl1;
    SeqLocal snd_wl2;
    SeqLocal iss;
    uint snd_wnd;
    uint snd_cwnd;
    uint snd_ssthresh;
    uint rcv_wnd;
    bool tf_rxwin0sent;
    SeqForeign rcv_nxt;
    SeqForeign rcv_up;
    SeqForeign irs;
    SeqForeign rcv_adv;
    SeqForeign last_ack_sent;
    uint t_maxseg;
    bool tf_doing_ws;
    ubyte snd_scale;
    ubyte rcv_scale;
    bool tf_doing_tstmp;
    bool tf_req_tstmp;
    uint ts_recent;
    ubyte t_dupacks;
    SeqLocal snd_recover;
}}

unittest
{{
    // Verify mod 2^32 wraparound comparison
    auto a = SeqLocal(0xFFFF_FFF0u);
    auto b = a.add(32);
    assert(b.raw == 0x0000_0010u);
    assert(a.opLess(b));
    assert(!b.opLess(a));
    assert(b.diff(a) == 32);

    // Verify all 11 RFC 793 states exist
    assert(TcpState.CLOSED == 0);
    assert(TcpState.TIME_WAIT == 10);
}}
"""


def verify_outputs(data_model: dict[str, Any], rules: list[dict[str, Any]]) -> None:
    """Validate extracted data model and core transition rules."""
    assert len(data_model["tcp_states"]) == 11, "Expected 11 TcpState variants"
    assert len(data_model["rexmt_modes"]) == 3, "Expected 3 RexmtMode variants"
    assert len(data_model["tcpcb_fields"]) >= 30, "Expected tcpcb fields"

    rule_map = {r["rule_id"]: r for r in rules}
    for required in ("deliver_in_1", "bind_5", "connect_1", "close_1"):
        assert required in rule_map, f"Missing required rule {required}"
        assert len(rule_map[required]["preconditions"]) > 0, f"Empty preconditions in {required}"

    # Verify deliver_in_1 has LISTEN -> SYN_RECEIVED and tcpcb mutations
    d1 = rule_map["deliver_in_1"]
    assert "LISTEN" in d1["tcp_states"]["in"]
    assert "SYN_RECEIVED" in d1["tcp_states"]["out"]
    assert len(d1["tcpcb_mutations"]) > 0

    # Verify connect_1 has CLOSED -> SYN_SENT
    c1 = rule_map["connect_1"]
    assert "CLOSED" in c1["tcp_states"]["in"]
    assert "SYN_SENT" in c1["tcp_states"]["out"]


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract Netsem AST/DSL from Lem sources.")
    parser.add_argument("--verify", action="store_true", help="Run sanity checks on extracted AST.")
    args = parser.parse_args()

    AST_DIR.mkdir(parents=True, exist_ok=True)

    data_model = build_data_model()
    rules = extract_rules()

    if args.verify:
        verify_outputs(data_model, rules)

    (AST_DIR / "data_model.json").write_text(
        json.dumps(data_model, indent=2) + "\n", encoding="utf-8"
    )
    (AST_DIR / "rules.json").write_text(
        json.dumps(
            {
                "source_commit": SOURCE_COMMIT,
                "rule_count": len(rules),
                "rules": rules,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (AST_DIR / "types.d").write_text(generate_d_types(data_model), encoding="utf-8")

    print(
        f"Extracted {len(rules)} rules, {len(data_model['tcp_states'])} TCP states, "
        f"and {len(data_model['tcpcb_fields'])} tcpcb fields into spec/ast/."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

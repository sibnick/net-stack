#!/usr/bin/env python3
"""Dump compiled rule/node trees from spec/ast/synth_data.d.

Usage: tools/nodedump.py NODE [NODE ...]        dump node ids
       tools/nodedump.py --rule RULE_ID          dump all guards/actions
"""

import re
import sys

OPS = [
    "N_FALSE",
    "N_TRUE",
    "N_LIT",
    "N_BOUND",
    "N_FREE",
    "N_CLOSED",
    "N_OPAQUE",
    "N_APP",
    "N_BINOP",
    "N_UNOP",
    "N_ITE",
    "N_FIELD",
    "N_RECORD",
    "N_RECUP",
    "N_NAME",
    "N_TUPLE",
    "N_LIST",
    "N_SET",
    "N_LET",
    "N_MATCH",
    "N_ARM",
    "N_HOLE",
    "N_PCON",
    "N_PBOUND",
    "N_PWILD",
    "N_PPLIT",
    "N_PTUPLE",
]


def parse(path):
    text = open(path).read()
    tables = {}
    for m in re.finditer(r"immutable (string|int)\[\] (SYNTH_\w+) = \[", text):
        ty, name = m.group(1), m.group(2)
        start = m.end()
        # find matching close bracket
        depth = 1
        i = start
        while depth:
            if text[i] == "[":
                depth += 1
            elif text[i] == "]":
                depth -= 1
            i += 1
        body = text[start : i - 1]
        if ty == "string":
            items = re.findall(r'"((?:[^"\\]|\\.)*)"', body)
            items = [re.sub(r"\\(.)", r"\1", s) for s in items]
        else:
            items = [int(x) for x in re.findall(r"-?\d+", body)]
        tables[name] = items
    return tables


T = parse("spec/ast/synth_data.d")
S = T["SYNTH_STRS"]


def sname(i):
    return S[i] if 0 <= i < len(S) else "<bad %d>" % i


def dump(n, depth=0, cap=None):
    if cap is not None and depth > cap:
        return
    op = T["SYNTH_N_OP"][n]
    a = T["SYNTH_N_A"][n]
    b = T["SYNTH_N_B"][n]
    st = T["SYNTH_N_S"][n]
    name = sname(a) if a >= 0 else ""
    extra = (" lit=%s" % sname(b)) if b >= 0 else ""
    if st >= 0:
        extra += " S=%s" % sname(st)
    kids = [
        T["SYNTH_KIDS"][c]
        for c in range(T["SYNTH_N_CS"][n], T["SYNTH_N_CS"][n] + T["SYNTH_N_CL"][n])
    ]
    print(
        "  " * depth
        + "%d %s %s%s kids=%s"
        % (n, OPS[op] if op < len(OPS) else op, name, extra, kids)
    )
    for k in kids:
        dump(k, depth + 1, cap)


if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] == "--rule":
        rid = args[1]
        for r in range(len(T["SYNTH_R_ID"])):
            if sname(T["SYNTH_R_ID"][r]) == rid:
                print("### rule %d %s" % (r, rid))
                gs, gc = T["SYNTH_R_GSTART"][r], T["SYNTH_R_GCOUNT"][r]
                for gi in range(gs, gs + gc):
                    print("GUARD", gi - gs)
                    dump(T["SYNTH_GUARDS"][gi])
                as_, ac = T["SYNTH_R_ASTART"][r], T["SYNTH_R_ACOUNT"][r]
                for ai in range(as_, as_ + ac):
                    print("ACTION", T["SYNTH_A_KIND"][ai], T["SYNTH_A_FIELD"][ai])
                    if T["SYNTH_A_ROOT"][ai] >= 0:
                        dump(T["SYNTH_A_ROOT"][ai])
                break
        else:
            print("rule not found")
    else:
        for n in args:
            dump(int(n))

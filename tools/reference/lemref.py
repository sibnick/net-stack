#!/usr/bin/env python3
"""Independent reference evaluator for the NetKraft trace corpus.

Route (b) of ticket 6c6a1ebeee: this program derives the pinned trace
scenarios directly from the Lem sources in spec/upstream (pin
0b02450eee). It shares nothing with the D model except the pinned
sources themselves: a different language, a different value
representation, and rule semantics translated by hand from the Lem
rule text. To keep the translation tied to the pinned files, every
constant below is guarded by a source assertion: the matching text must
appear in the pinned .lem source or the tool refuses to run.

Emitted format (canonical prefix grammar, same as the D reader):
  arch <atom> / privs <atom> / holes <kind>... / init
  wit <name> <value>            witness for one rule-local variable
  ev sock <tid> <socktype>      socket-create glue event
  ev call <tid> <name> <arg>... user-level call event
  ev time <t>                  advance the tick counter (timer tau step)
  ev deliver                   inbound datagram delivery (tau step)
  ev output                    socket output transition (tau step)
  ev emit                      output-queue datagram emission
  set <field>=<value>          host configuration before the step
  expect <rule_id> [value|-]    expected rule and return value
  snap <field>=<value>          expected host field after the step
Values: numbers, atoms, true/false, (Name a b), (L x y), (M),
(M (P k v) ...), (R (field value) ...) with fields sorted by name.
The executable corpus represents iq/oq as a flattened list of Timed entries.
This host encoding is explicit and is not a literal HOL type proof.

Usage:
  python3 tools/reference/lemref.py emit   # print derived traces
  python3 tools/reference/lemref.py --check  # committed traces are exact
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UP = ROOT / "spec" / "upstream"
SUPPORT = UP / "support"
TRACES = ROOT / "tests" / "traces"

# ---------------------------------------------------------------------------
# Source pin checks: each constant used below must appear in the pinned text
# ---------------------------------------------------------------------------


def read(rel):
    # Pinned upstream files mix UTF-8 with stray bytes; latin-1 keeps the
    # text decidable without altering ASCII patterns.
    return (UP / rel).read_text(encoding="latin-1")


MAIN = read("TCP1_hostLTS.lem")
RULE_IDS = read("TCP1_ruleids.lem")
TYPES = read("TCP1_hostTypes.lem")
PARAMS = read("TCP1_params.lem")
AUX = read("support/TCP1_auxFns.lem")
EVAL = read("support/TCP1_evalSupport.lem")


def must(text, pattern, why):
    if not re.search(pattern, text):
        sys.exit(f"pin check failed: {why} (pattern {pattern!r} not found)")


def checked_constant(text, pattern, group, cast=int, why=""):
    m = re.search(pattern, text)
    if not m:
        sys.exit(f"pin check failed: {why} (pattern {pattern!r} not found)")
    return cast(m.group(group))


def source_rule_ids():
    """Read the 195 constructors in TCP1_ruleids.lem without using the AST."""
    m = re.search(
        r"type\s+rule_ids\s*=\s*(.*?)\(\* REMARK connect_1a is Spec3 only \*\)",
        RULE_IDS,
        re.S,
    )
    if not m:
        sys.exit("pin check failed: rule_ids declaration")
    body = m.group(1)
    first = re.match(r"\s*(return_1)\b", body)
    ids = re.findall(r"\|\s*([A-Za-z][A-Za-z0-9_]*)", body)
    if first:
        ids.insert(0, first.group(1))
    if len(ids) != 195 or len(set(ids)) != 195:
        sys.exit(f"pin check failed: expected 195 rule IDs, got {len(ids)}")
    return ids


SOURCE_RULE_IDS = source_rule_ids()
SOURCE_RULE_ID_SET = set(SOURCE_RULE_IDS)
HOST_RED_N0_IDS = [
    name
    for name in re.findall(r"\bhost_redn0\s+([A-Za-z][A-Za-z0-9_]*)", MAIN)
    if name in SOURCE_RULE_ID_SET
]
HOST_RED_N_IDS = [
    name
    for name in re.findall(r"\bhost_redn\s+([A-Za-z][A-Za-z0-9_]*)", MAIN)
    if name in SOURCE_RULE_ID_SET
]


def check_rule_disposition():
    """Pin the source-level partition; compiler exclusions are a second layer."""
    if len(HOST_RED_N0_IDS) != 192 or len(set(HOST_RED_N0_IDS)) != 192:
        sys.exit(
            f"pin check failed: expected 192 host_redn0 rules, got {len(HOST_RED_N0_IDS)}"
        )
    if set(SOURCE_RULE_ID_SET) - set(HOST_RED_N0_IDS) != {
        "connect_1a",
        "epsilon_1",
        "epsilon_2",
    }:
        sys.exit("pin check failed: rule IDs outside host_redn0")
    if set(HOST_RED_N_IDS) != {"epsilon_1", "epsilon_2"}:
        sys.exit("pin check failed: epsilon rules must use host_redn")
    start = MAIN.find("(**   \nand\n\ndeliver_in_1b:")
    end = MAIN.find("export_theory()", start)
    if start < 0 or end < 0:
        sys.exit("pin check failed: WIP block markers")
    wip = MAIN[start:end]
    headers = [
        name
        for name in re.findall(r"(?m)^([A-Za-z][A-Za-z0-9_]*)\s*:\s*forall", wip)
        if name in SOURCE_RULE_ID_SET
    ]
    wip0 = [
        name
        for name in re.findall(r"\bhost_redn0\s+([A-Za-z][A-Za-z0-9_]*)", wip)
        if name in SOURCE_RULE_ID_SET
    ]
    wip_epsilon = [
        name
        for name in re.findall(r"\bhost_redn\s+([A-Za-z][A-Za-z0-9_]*)", wip)
        if name in SOURCE_RULE_ID_SET
    ]
    if (
        len(headers) != 45
        or len(wip0) != 43
        or set(wip_epsilon)
        != {
            "epsilon_1",
            "epsilon_2",
        }
    ):
        sys.exit(
            "pin check failed: WIP block must contain 43 host_redn0 and 2 epsilon rules"
        )


check_rule_disposition()
must(RULE_IDS, r"REMARK connect_1a is Spec3 only", "connect_1a Spec3-only remark")


# initial_cb (TCP1_auxFns.lem) names symbolic parameters; resolve the
# numeric constants from TCP1_params.lem.
must(
    AUX,
    r"snd_cwnd\s*=\s*\(shift_left TCP_MAXWIN TCP_MAXWINSCALE\)",
    "initial_cb snd_cwnd",
)
must(
    AUX,
    r"snd_ssthresh\s*=\s*\(shift_left TCP_MAXWIN TCP_MAXWINSCALE\)",
    "initial_cb snd_ssthresh",
)
must(AUX, r"t_maxseg\s*=\s*MSSDFLT", "initial_cb t_maxseg")
must(AUX, r"t_srtt\s*=\s*TCPTV_RTOBASE", "initial_cb t_srtt")
must(AUX, r"t_rttmin\s*=\s*TCPTV_MIN", "initial_cb t_rttmin")
CB_CWND = checked_constant(
    PARAMS, r"TCP_MAXWIN = \((\d+):nat\)", 1, why="TCP_MAXWIN"
) << checked_constant(
    PARAMS, r"TCP_MAXWINSCALE = \((\d+):nat\)", 1, why="TCP_MAXWINSCALE"
)
CB_MAXSEG = checked_constant(PARAMS, r"MSSDFLT = \((\d+) : nat\)", 1, why="MSSDFLT")
CB_SRTT = checked_constant(
    PARAMS, r"TCPTV_RTOBASE = \(\(real_of_num (\d+)\)", 1, why="TCPTV_RTOBASE"
)
CB_RTTMIN = checked_constant(
    PARAMS, r"TCPTV_MIN = \(\(real_of_num (\d+)\)", 1, why="TCPTV_MIN"
)

# Parameters (TCP1_evalSupport.lem).
MIN_EPH = checked_constant(EVAL, r"min_eph_port := (\d+)", 1, why="min_eph_port")
MAX_EPH = checked_constant(EVAL, r"max_eph_port := (\d+)", 1, why="max_eph_port")

# PRIVILEGED_PORTS: ports below 1024 (TCP1_hostTypes.lem).
must(TYPES, r"Ports below 1024", "privileged port bound")

# The rules under test must exist with the expected shapes.
must(
    MAIN,
    r"\nsocket_1: forall h ts tid d fid sid fd fds fds' files socks",
    "socket_1 header",
)
must(MAIN, r"\nbind_1: forall h h' h0 ts socks tid d", "bind_1 header")
must(MAIN, r"\nlisten_1: forall h ts socks listen0 tid d", "listen_1 header")
must(MAIN, r"\nreturn_1: forall h ts tid v d", "return_1 header")
must(MAIN, r"\ndupfd_1: forall h ts tid d", "dupfd_1 header")
must(MAIN, r"\ndup_2: forall h ts tid d fd", "dup_2 header")
must(MAIN, r"\nclose_1: forall h ts tid d fds fds'\n     fd fid", "close_1 header")
must(MAIN, r"\nconnect_5: forall h ts tid d", "connect_5 header")
must(
    MAIN,
    r"\ntimer_tt_2msl_1: forall h socks sid sock sock' d tcp_sock",
    "timer_tt_2msl_1 header",
)
must(MAIN, r"\ndeliver_in_4: forall h iq iq' seg is1 i2", "deliver_in_4 header")

PRE = read("TCP1_preHostTypes.lem")
must(
    PRE,
    r"unix_arch\s+arch = \(arch IN \{Linux_2_4_20_8; FreeBSD_4_6_RELEASE\}\)",
    "unix_arch definition",
)
must(PRE, r"bsd_arch.*FreeBSD_4_6_RELEASE", "bsd_arch definition")
OPEN_MAX = checked_constant(PARAMS, r"OPEN_MAX = \((\d+):nat\)", 1, why="OPEN_MAX")
must(PARAMS, r"OPEN_MAX_FD = FD OPEN_MAX", "OPEN_MAX_FD")
# connect_5 LISTEN arm: WinXP EINVAL, BSD EOPNOTSUPP (TCP1_hostLTS.lem).
must(
    MAIN,
    r"LISTEN\s+->\s+if\s+windows_arch h.arch then err = EINVAL[\s\S]{0,120}?"
    r"bsd_arch\s+h.arch then err = EOPNOTSUPP",
    "connect_5 LISTEN arm",
)
# dup_2 EMFILE guard.
must(
    MAIN,
    r"dup_2:[\s\S]{0,200}?\(CARD \(FDOM h\.fds\) \+ 1\) >= OPEN_MAX",
    "dup_2 guard",
)
# SYN-timeout and SYN-retransmit-exhaustion timer rules (ticket
# e9c7125610 traces): headers, timer-pattern guards, drop branch, and
# the exhaustion parameter TCP_MAXRXTSHIFT (TCP1_params.lem 760).
must(
    MAIN,
    r"\ntimer_tt_conn_est_1: forall h socks sid sock oq oq' sock'"
    r" outsegs d tcp_sock",
    "timer_tt_conn_est_1 header",
)
must(
    MAIN,
    r"tcp_sock\.cb\.tt_conn_est = Some \(Timed\(\(\),d\)\)",
    "timer_tt_conn_est_1 guard",
)
must(
    MAIN,
    r"timer_tt_rexmtsyn_1: forall h socks sid sock sock' cb cb' cb''",
    "timer_tt_rexmtsyn_1 header",
)
must(
    MAIN,
    r"tcp_sock\.cb\.tt_rexmt = Some \(Timed\(\(RexmtSyn,shift\),d\)\)",
    "timer_tt_rexmtsyn_1 guard",
)
must(
    MAIN,
    r"if shift\+1 >= TCP_MAXRXTSHIFT then",
    "timer_tt_rexmtsyn_1 drop branch",
)
MAX_RXTSHIFT = checked_constant(
    PARAMS, r"TCP_MAXRXTSHIFT = \((\d+) : nat\)", 1, why="TCP_MAXRXTSHIFT"
)
# dupfd_1 fresh-descriptor equation (LEAST over unused numbers).
must(
    MAIN,
    r"fd' = FD \(LEAST \{ n' \| num_of_int n <= n' && FD n' < OPEN_MAX_FD"
    r" && NOTIN \(FD n'\)  \(FDOM fds\)\}\)",
    "dupfd_1 LEAST equation",
)
# close_1 reference-count guard and DOMSUB action.
must(MAIN, r"close_1:[\s\S]{0,200}?fid_ref_count\(fds,fid\) > 1", "close_1 guard")
must(MAIN, r"close_1:[\s\S]{0,250}?fds' = DOMSUB fds  fd", "close_1 DOMSUB")
# listen_1 backlog queue record and listen-list action.
must(MAIN, r"listen_1:[\s\S]{0,700}?qlimit  = n \|>", "listen_1 lis record")
must(MAIN, r"listen  = sid :: listen0;", "listen_1 listen list")
# return_1 resumes the thread with Run and never_timer.
must(MAIN, r"return_1:[\s\S]{0,700}?Timed\(Run,never_timer\)", "return_1 action")
# timer_tt_2msl_1 closes the socket through tcp_close.
must(
    MAIN,
    r"timer_tt_2msl_1:[\s\S]{0,200}?tcp_sock\.cb\.tt_2msl = Some \(Timed\(\(\),d\)\)",
    "timer_tt_2msl_1 guard",
)
must(
    MAIN,
    r"timer_tt_2msl_1:[\s\S]{0,300}?sock' = tcp_close h\.arch sock",
    "timer_tt_2msl_1 close",
)
must(AUX, r"tcp_close arch sock =", "tcp_close definition")
# Timer rules added for ticket 1adf977178. These assertions tie each scenario
# to the pinned rule text rather than to a D-generated trace.
must(
    MAIN,
    r"\ntimer_tt_fin_wait_2_1: forall h socks sid sock sock' d tcp_sock",
    "timer_tt_fin_wait_2_1 header",
)
must(
    MAIN,
    r"timer_tt_fin_wait_2_1:[\s\S]{0,220}?tt_fin_wait_2 = Some \(Timed\(\(\),d\)\)",
    "timer_tt_fin_wait_2_1 timer guard",
)
must(
    MAIN,
    r"\ntimer_tt_rexmt_1: forall h socks sid sock sock' sock'' cb cb' cb'' oq oq' shift d",
    "timer_tt_rexmt_1 header",
)
must(
    MAIN,
    r"tcp_sock\.cb\.tt_rexmt = Some \(Timed\(\(Rexmt,shift\),d\)\)",
    "timer_tt_rexmt_1 timer guard",
)
must(
    MAIN,
    r"if shift\+1 > \(if tcp_sock\.st = SYN_RECEIVED",
    "timer_tt_rexmt_1 exhaustion guard",
)
must(
    MAIN,
    r"\ntimer_tt_persist_1: forall h socks sid sock sock' sock'' outsegs' shift oq oq' d tcp_sock tcp_sock'",
    "timer_tt_persist_1 header",
)
must(
    MAIN,
    r"tcp_sock\.cb\.tt_rexmt = Some \(Timed\(\(Persist,shift\),d\)\)",
    "timer_tt_persist_1 timer guard",
)
must(
    MAIN,
    r"tcp_output_really h\.arch T",
    "timer_tt_persist_1 window probe",
)
must(AUX, r"start_tt_persist \(shift:nat\)", "start_tt_persist definition")
must(
    PARAMS,
    r"TCPTV_MAXIDLE = real_mult_time \(real_of_num 8\) TCPTV_KEEPINTVL",
    "TCPTV_MAXIDLE definition",
)
# Model-driven output rules (ticket 531cc82d4b traces): the delayed-ACK
# timer runs the BSD output function and the router; the keep-alive timer
# builds its probe segment from the rule text.
must(
    MAIN,
    r"\ntimer_tt_delack_1: forall h socks sid sock sock' sock'' oq outsegs' oq'",
    "timer_tt_delack_1 header",
)
must(
    MAIN,
    r"tcp_sock\.cb\.tt_delack = Some \(Timed\(\(\),d\)\)",
    "timer_tt_delack_1 timer guard",
)
must(
    MAIN,
    r"let sock0 = <\| sock with  pr  = TCP_PROTO\(<\| tcp_sock with  cb  ="
    r" <\| tcp_sock\.cb with  tt_delack  = None",
    "timer_tt_delack_1 sock0 pre-state",
)
must(
    MAIN,
    r"tcp_output_really h\.arch F \(ticks_of h\.ticks\) h\.ifds sock0 \(sock',outsegs'\)",
    "timer_tt_delack_1 output premise",
)
must(
    MAIN,
    r"enqueue_or_fail_sock \(tcp_sock'\.st IN \{CLOSED;LISTEN;SYN_SENT\}\) h\.arch"
    r" h\.rttab h\.ifds\n +outsegs' oq sock0 sock' \(sock'',oq'\)",
    "timer_tt_delack_1 enqueue premise",
)
must(
    MAIN,
    r"\ntimer_tt_keep_1: forall h socks oq oq' seg d",
    "timer_tt_keep_1 header",
)
must(MAIN, r"cb\.tt_keep = Some \(Timed\(\(\),d\)\)", "timer_tt_keep_1 timer guard")
must(
    MAIN,
    r"w2n win_ = \(shift_right cb\.rcv_wnd cb\.rcv_scale\)",
    "timer_tt_keep_1 window field",
)
must(
    MAIN,
    r"seq   = cb\.snd_una - 1\)",
    "timer_tt_keep_1 probe sequence number",
)
must(
    MAIN,
    r"enqueue_and_ignore_fail h\.arch h\.rttab h\.ifds \[TCP seg\] oq oq'",
    "timer_tt_keep_1 enqueue premise",
)
must(
    MAIN,
    r"tt_keep  = Some \(Timed\(\(\),slow_timer TCPTV_KEEPINTVL\)\)",
    "timer_tt_keep_1 timer rearm",
)
must(
    AUX,
    r"tcp_output_really arch window_probe ts_val' ifds0 sock \(sock',outsegs'\)",
    "tcp_output_really definition",
)
must(
    AUX,
    r"enqueue_or_fail_sock rcvdsyn arch rttab ifds outsegs oq sock0 sock \(sock',oq'\)",
    "enqueue_or_fail_sock definition",
)
must(AUX, r"calculate_bsd_rcv_wnd sf tcp_sock =", "calculate_bsd_rcv_wnd definition")
must(AUX, r"computed_rxtcur \(ri:rttinf\) \(arch: arch\)", "computed_rxtcur definition")

# ---------------------------------------------------------------------------
# Values
# ---------------------------------------------------------------------------
# A value is one of:
#   ("num", int) ("bool", bool) ("atom", name)
#   ("ctor", name, (v,...))            applied constructor
#   ("rec", ((name, v), ...))          record, any order
#   ("map", [(k, v), ...])             finite map, insertion order
#   ("list", [v, ...])                 list


def num(n):
    return ("num", int(n))


def boo(b):
    return ("bool", bool(b))


def atom(n):
    return ("atom", n)


def ctor(n, *args):
    return ("ctor", n, tuple(args))


def rec(**fields):
    return ("rec", tuple(sorted(fields.items())))


def lst(*items):
    return ("list", list(items))


def fmap(*pairs):
    return ("map", list(pairs))


NONE = atom("None")


def some(v):
    return ctor("Some", v)


def fmt(v):
    """Canonical prefix rendering shared with the D trace reader."""
    k = v[0]
    if k == "num":
        return str(v[1])
    if k == "bool":
        return "true" if v[1] else "false"
    if k == "atom":
        return v[1]
    if k == "ctor":
        if not v[2]:
            return v[1]
        return "(" + v[1] + "".join(" " + fmt(a) for a in v[2]) + ")"
    if k == "rec":
        return (
            "(R"
            + "".join(f" ({n} {fmt(x)})" for n, x in sorted(v[1], key=lambda p: p[0]))
            + ")"
        )
    if k == "map":
        return "(M" + "".join(f" (P {fmt(a)} {fmt(b)})" for a, b in v[1]) + ")"
    if k == "list":
        return "(L" + "".join(" " + fmt(x) for x in v[1]) + ")"
    raise ValueError(v)


def get(v, field):
    """Record field access."""
    assert v[0] == "rec", v
    for n, x in v[1]:
        if n == field:
            return x
    raise KeyError(field)


def map_get(m, k):
    for a, b in m[1]:
        if fmt(a) == fmt(k):
            return b
    raise KeyError(k)


def map_has(m, k):
    return any(fmt(a) == fmt(k) for a, _ in m[1])


def map_set(m, k, v):
    out = [(fmt(a), a, b) for a, b in m[1] if fmt(a) != fmt(k)]
    return fmap(*[(a, b) for _, a, b in out] + [(k, v)])


def map_del(m, k):
    return fmap(*[(a, b) for a, b in m[1] if fmt(a) != fmt(k)])


def map_dom(m):
    return lst(*[a for a, _ in m[1]])


# ---------------------------------------------------------------------------
# Derived constants (from the pinned text)
# ---------------------------------------------------------------------------


def initial_cb():
    """TCP1_auxFns.lem initial_cb."""
    return rec(
        bsd_cantconnect=boo(False),
        irs=num(0),
        iss=num(0),
        last_ack_sent=num(0),
        rcv_adv=num(0),
        rcv_nxt=num(0),
        rcv_scale=num(0),
        rcv_up=num(0),
        rcv_wnd=num(0),
        request_r_scale=NONE,
        snd_cwnd=num(65535 << 14),
        snd_cwnd_prev=num(0),
        snd_max=num(0),
        snd_nxt=num(0),
        snd_recover=num(0),
        snd_scale=num(0),
        snd_ssthresh=num(65535 << 14),
        snd_ssthresh_prev=num(0),
        snd_una=num(0),
        snd_wl1=num(0),
        snd_wl2=num(0),
        snd_wnd=num(0),
        t_advmss=NONE,
        t_dupacks=num(0),
        t_idletime=num(0),
        t_maxseg=num(CB_MAXSEG),
        t_rttinf=rec(
            t_lastrtt=num(0),
            t_lastshift=num(0),
            t_rttmin=num(CB_RTTMIN),
            t_rttupdated=num(0),
            t_rttvar=num(0),
            t_srtt=num(3),
            t_wassyn=boo(False),
            tf_srtt_valid=boo(False),
        ),
        t_rttseg=NONE,
        t_segq=lst(),
        t_softerror=NONE,
        tf_doing_tstmp=boo(False),
        tf_doing_ws=boo(False),
        tf_needfin=boo(False),
        tf_req_tstmp=boo(False),
        tf_rxwin0sent=boo(False),
        tf_shouldacknow=boo(False),
        ts_recent=atom("TimeWindowClosed"),
        tt_2msl=NONE,
        tt_conn_est=NONE,
        tt_delack=NONE,
        tt_fin_wait_2=NONE,
        tt_keep=NONE,
        tt_rexmt=NONE,
    )


def proto_of(pr):
    assert pr[0] == "ctor" and pr[1] == "TCP_PROTO"
    return atom("PROTO_TCP")


def ephemeral_ports(pr, socks):
    """autobind's port pool: range minus same-protocol bound ports."""
    taken = []
    for _, s in socks[1]:
        p1v = s[2][3]  # Sock.p1
        if p1v[0] == "ctor" and p1v[1] == "Some":
            taken.append(p1v[2])
    return (
        "EphemeralRange",
        num(MIN_EPH),
        num(MAX_EPH),
        proto_of(pr),
        fmap(*[]),
    ), taken


def autobind(ps1, pr, socks):
    """TCP1_auxFns.lem autobind."""
    if ps1[0] == "ctor" and ps1[1] == "Some":
        return lst(*ps1[2]), []
    return ephemeral_ports(pr, socks)


def in_set(p, s, taken):
    """Membership for the port sets, including autobind's singleton list."""
    assert p[0] == "ctor" and p[1] == "Port", p
    n = p[2][0][1]
    if s[0] == "list":
        return any(fmt(t) == fmt(p) for t in s[1])
    if s == "PrivilegedPorts":
        return n < 1024
    kind, lo, hi, _, _ = s
    assert kind == "EphemeralRange"
    if not (lo[1] <= n <= hi[1]):
        return False
    return not any(fmt(t) == fmt(p) for t in taken)


# ---------------------------------------------------------------------------
# Host state
# ---------------------------------------------------------------------------


def new_host(arch, privs):
    return {
        "ts": fmap(
            (ctor("TID", num(1)), ctor("Timed", atom("Run"), atom("never_timer")))
        ),
        "socks": fmap(),
        "fds": fmap(),
        "files": fmap(),
        "iq": lst(),
        "oq": lst(),
        "ifds": fmap(),
        "rttab": fmap(),
        "ticks": num(0),
        "listen": lst(),  # listen : list sid (TCP1_hostTypes.lem 447)
        "bound": lst(),
        "bndlm": lst(),
        "params": rec(min_eph_port=num(MIN_EPH), max_eph_port=num(MAX_EPH)),
        "arch": atom(arch),
        "privs": boo(privs == "Privileged"),
    }


def next_free(map_, prefix):
    """Smallest numeric key under `prefix` absent from the map."""
    n = 0
    while map_has(map_, ctor(prefix, num(n))):
        n += 1
    return ctor(prefix, num(n))


def sf_default(arch, socktype):
    return ctor("SF_DEFAULT", arch, socktype)


def step_socket(h, tid, socktype, lines):
    """Socket-create glue: the socket_1 equations, evaluated directly."""
    assert not map_has(h["fds"], ctor("FD", num(0))), "scenario limit"
    # socket_1 guard: NOTIN fid (FDOM files) && NOTIN sid (FDOM socks)
    # && nextfd h.arch fds fd. Fresh ids are the least unused.
    fd = next_free(h["fds"], "FD")
    fid = next_free(h["files"], "FID")
    sid = next_free(h["socks"], "SID")
    assert not map_has(h["files"], fid) and not map_has(h["socks"], sid)
    sock = ctor(
        "Sock",
        some(fid),
        sf_default(h["arch"], socktype),
        NONE,
        NONE,
        NONE,
        NONE,
        NONE,
        boo(False),
        boo(False),
        ctor("TCP_PROTO", tcp_sock_closed())
        if socktype == atom("SOCK_STREAM")
        else ctor("UDP_PROTO", ctor("UDP_Sock", lst())),
    )
    h["ts"] = map_set(
        h["ts"],
        tid,
        ctor("Timed", ctor("Ret", ctor("OK'_fd", fd)), atom("sched_timer")),
    )
    h["fds"] = map_set(h["fds"], fd, fid)
    h["files"] = map_set(
        h["files"],
        fid,
        # TCP1_params.lem ff_default = <| b = ff_default_b |>; the
        # predicate is false for both filebflags, so the encoded flag
        # set is empty.
        ctor("File", ctor("FT_Socket", sid), rec(b=lst())),
    )
    h["socks"] = map_set(h["socks"], sid, sock)
    lines.append(f"ev sock {fmt(tid)} {fmt(socktype)}")
    lines.append(f"expect socket_1 (OK'_fd {fmt(fd)})")
    for field in ("ts", "fds", "files", "socks", "bound"):
        lines.append(f"snap {field}={fmt(h[field])}")


def tcp_sock_closed():
    """TCP_Sock0(CLOSED, initial_cb, None, [], None, [], None, NO_OOBDATA)."""
    return ctor(
        "TCP_Sock",
        atom("CLOSED"),
        initial_cb(),
        NONE,
        lst(),
        NONE,
        lst(),
        NONE,
        atom("NO_OOBDATA"),
    )


def step_bind(h, tid, fd, is1, ps1, chosen_port, lines):
    """bind_1 on an unbound stream socket, evaluated from the rule text."""
    fid = map_get(h["fds"], fd)
    file_ = map_get(h["files"], fid)
    assert file_[0] == "ctor" and file_[1] == "File", file_
    sid = file_[2][0][2][0]  # File(FT_Socket(sid), ff)
    ff = file_[2][1]
    sock = map_get(h["socks"], sid)
    # Sock(fid, sf, is1, p1, is2, p2, es, cantsndmore, cantrcvmore, pr)
    assert sock[0] == "ctor" and sock[1] == "Sock" and len(sock[2]) == 10
    sf = sock[2][1]
    es = sock[2][6]
    pr = sock[2][9]
    cs = sock[2][7]
    cr = sock[2][8]
    # Freshness witness: socks0 is the sock map without this socket.
    socks0 = map_del(h["socks"], sid)
    assert not map_has(socks0, sid)
    # p1 from autobind(ps1, proto_of pr, h, socks0).
    p1 = chosen_port
    pool, taken = autobind(ps1, pr, socks0)
    assert in_set(p1, pool, taken), f"witness port {fmt(p1)} not in pool"
    # Privilege guard: privs || NOTIN p1 privileged_ports.
    if not h["privs"][1]:
        assert not in_set(p1, "PrivilegedPorts", [])
    # bound_port_allowed: FreeBSD rejects only exact address/port clashes
    # on the same protocol; no other socket is bound here.
    for s, v in socks0[1]:
        assert fmt(s) != fmt(sid)
    bound_new = lst(*([sid] + h["bound"][1]))
    # Materialise the post-state.
    h["ts"] = map_set(
        h["ts"],
        tid,
        ctor("Timed", ctor("Ret", ctor("OK'_one", atom("unit"))), atom("sched_timer")),
    )
    h["socks"] = map_set(
        h["socks"],
        sid,
        ctor("Sock", some(fid), sf, is1, some(p1), NONE, NONE, es, cs, cr, pr),
    )
    h["bound"] = bound_new
    # Witness lines for the rule-local existentials.
    for name, val in [
        ("d", ctor("bind", fd, is1, ps1)),
        ("sid", sid),
        ("fid", fid),
        ("sf", sf),
        ("es", es),
        ("cantsndmore", cs),
        ("cantrcvmore", cr),
        ("cb", initial_cb()),
        ("pr", pr),
        ("socks", socks0),
        ("bound", bound_new),
        ("p1", p1),
    ]:
        lines.append(f"wit {name} {fmt(val)}")
    lines.append(f"ev call {fmt(tid)} bind {fmt(fd)} {fmt(is1)} {fmt(ps1)}")
    lines.append("expect bind_1 (OK'_one unit)")
    for field in ("ts", "socks", "bound", "fds", "files"):
        lines.append(f"snap {field}={fmt(h[field])}")


OK_ONE = ctor("OK'_one", atom("unit"))
SCHED = atom("sched_timer")


def timed_ret(v):
    return ctor("Timed", ctor("Ret", v), SCHED)


def sock_parts(sock):
    """Positional Sock record: fid sf is1 p1 is2 p2 es cantsndmore cr pr."""
    assert sock[0] == "ctor" and sock[1] == "Sock" and len(sock[2]) == 10, sock
    fid, sf, is1, p1, is2, p2, es, cs, cr, pr = sock[2]
    return dict(
        fid=fid, sf=sf, is1=is1, p1=p1, is2=is2, p2=p2, es=es, cs=cs, cr=cr, pr=pr
    )


def sock_build(p, **over):
    f = dict(p)
    f.update(over)
    return ctor(
        "Sock",
        f["fid"],
        f["sf"],
        f["is1"],
        f["p1"],
        f["is2"],
        f["p2"],
        f["es"],
        f["cs"],
        f["cr"],
        f["pr"],
    )


def tcp_sock_parts(pr):
    """TCP_PROTO(TCP_Sock st cb lis sndq sndurp rcvq rcvurp iobc) positional
    (TCP1_hostLTS.lem 2817)."""
    assert pr[0] == "ctor" and pr[1] == "TCP_PROTO" and len(pr[2]) == 1, pr
    t = pr[2][0]
    assert t[0] == "ctor" and t[1] == "TCP_Sock" and len(t[2]) == 8, t
    st, cb, lis, sndq, sndurp, rcvq, rcvurp, iobc = t[2]
    return dict(
        st=st,
        cb=cb,
        lis=lis,
        sndq=sndq,
        sndurp=sndurp,
        rcvq=rcvq,
        rcvurp=rcvurp,
        iobc=iobc,
    )


def tcp_sock_build(t, **over):
    f = dict(t)
    f.update(over)
    return ctor(
        "TCP_PROTO",
        ctor(
            "TCP_Sock",
            f["st"],
            f["cb"],
            f["lis"],
            f["sndq"],
            f["sndurp"],
            f["rcvq"],
            f["rcvurp"],
            f["iobc"],
        ),
    )


def sid_of_fd(h, fd):
    """fd -> (fid, sid, ff) through the host file tables."""
    fid = map_get(h["fds"], fd)
    file_ = map_get(h["files"], fid)
    assert file_[0] == "ctor" and file_[1] == "File", file_
    sid = file_[2][0][2][0]  # File(FT_Socket(sid), ff)
    ff = file_[2][1]
    return fid, sid, ff


def step_listen(h, tid, fd, n, p1, lines):
    """listen_1 from the pinned rule text (BSD architecture)."""
    fid, sid, _ff = sid_of_fd(h, fd)
    p = sock_parts(map_get(h["socks"], sid))
    t = tcp_sock_parts(p["pr"])
    # p1 IN autobind(ps1, PROTO_TCP, h, DOMSUB socks sid): the socket
    # itself is removed from the exclusion domain.
    socks0 = map_del(h["socks"], sid)
    pool, taken = autobind(p["p1"], p["pr"], socks0)
    assert in_set(p1, pool, taken), f"witness port {fmt(p1)} not in pool"
    # if ps1 = None then bound = sid::h.bound else bound = h.bound
    bound = lst(sid, *h["bound"][1]) if p["p1"][1] == "None" else h["bound"]
    listen0 = h["listen"]
    # lis = <| q0 = []; q = []; qlimit = n |>
    lis = rec(q0=lst(), q=lst(), qlimit=num(n))
    d = ctor("listen", fd, num(n))
    # h1/h2 materialisation.
    h["ts"] = map_set(h["ts"], tid, timed_ret(OK_ONE))
    h["socks"] = map_set(
        h["socks"],
        sid,
        sock_build(
            p,
            p1=some(p1),
            pr=tcp_sock_build(t, st=atom("LISTEN"), lis=some(lis)),
        ),
    )
    h["listen"] = lst(sid, *listen0[1])
    h["bound"] = bound
    for name, val in [
        ("sid", sid),
        ("fid", fid),
        ("sf", p["sf"]),
        ("es", p["es"]),
        ("cb", t["cb"]),
        ("cantrcvmore", p["cr"]),
        ("is1", p["is1"]),
        ("is2", p["is2"]),
        ("ps1", p["p1"]),
        ("ps2", p["p2"]),
        ("p1", p1),
        ("n", num(n)),
        ("listen0", listen0),
        ("bound", bound),
        ("d", d),
    ]:
        lines.append(f"wit {name} {fmt(val)}")
    lines.append(f"ev call {fmt(tid)} listen {fmt(fd)}")
    lines.append("expect listen_1 (OK'_one unit)")
    for field in ("ts", "socks", "bound", "listen"):
        lines.append(f"snap {field}={fmt(h[field])}")
    return p, t, lis


def step_return(h, tid, lines):
    """return_1: deliver the parked result, resume Run with never_timer."""
    v, d = map_get(h["ts"], tid)[2][0], map_get(h["ts"], tid)[2][1]
    assert v[1] == "Ret", v
    h["ts"] = map_set(h["ts"], tid, ctor("Timed", atom("Run"), atom("never_timer")))
    lines.append(f"wit v {fmt(v[2][0])}")
    lines.append(f"wit d {fmt(d)}")
    lines.append(f"ev call {fmt(tid)} return")
    lines.append("expect return_1")
    lines.append(f"snap ts={fmt(h['ts'])}")


def least_fd(fds, n):
    """FD (LEAST { n' | n <= n' && FD n' < OPEN_MAX_FD && NOTIN (FD n')
    (FDOM fds) }) (dupfd_1, TCP1_hostLTS.lem)."""
    k = n
    while k < OPEN_MAX and map_has(fds, ctor("FD", num(k))):
        k += 1
    assert k < OPEN_MAX, "no free descriptor below OPEN_MAX_FD"
    return ctor("FD", num(k))


def step_dupfd(h, tid, fd, n, lines):
    """dupfd_1: duplicate fd to the least free descriptor >= n."""
    assert h["arch"][1] in ("Linux_2_4_20_8", "FreeBSD_4_6_RELEASE"), h["arch"]
    fid = map_get(h["fds"], fd)
    fd2 = least_fd(h["fds"], n)
    h["fds"] = map_set(h["fds"], fd2, fid)
    lines.append(f"wit n {n}")
    lines.append(f"wit fd' {fmt(fd2)}")
    lines.append(f"wit fds' {fmt(h['fds'])}")
    lines.append(f"wit d (dupfd {fmt(fd)} {n})")
    lines.append(f"ev call {fmt(tid)} dupfd {fmt(fd)} {n}")
    lines.append(f"expect dupfd_1 (OK'_fd {fmt(fd2)})")
    lines.append(f"snap fds={fmt(h['fds'])}")
    return fd2


def step_close(h, tid, fd, lines):
    """close_1: close one descriptor of a shared file description."""
    fid = map_get(h["fds"], fd)
    refs = sum(1 for _, v in h["fds"][1] if fmt(v) == fmt(fid))
    assert refs > 1, "close_1 needs fid_ref_count > 1"
    h["fds"] = map_del(h["fds"], fd)
    lines.append(f"wit fds' {fmt(h['fds'])}")
    lines.append(f"wit d (close {fmt(fd)})")
    lines.append(f"ev call {fmt(tid)} close {fmt(fd)}")
    lines.append("expect close_1 (OK'_one unit)")
    lines.append(f"snap fds={fmt(h['fds'])}")


def step_connect_listening(h, tid, fd, i2, p2, lines):
    """connect_5, LISTEN arm: EINVAL on WinXP, EOPNOTSUPP on BSD."""
    assert h["arch"][1] == "FreeBSD_4_6_RELEASE", h["arch"]
    _fid, sid, _ff = sid_of_fd(h, fd)
    p = sock_parts(map_get(h["socks"], sid))
    t = tcp_sock_parts(p["pr"])
    assert t["st"][1] == "LISTEN", t["st"]
    h["ts"] = map_set(h["ts"], tid, timed_ret(ctor("FAIL'", atom("EOPNOTSUPP"))))
    lines.append(f"wit i2 {fmt(i2)}")
    lines.append(f"wit p2 {fmt(p2)}")
    lines.append(f"ev call {fmt(tid)} connect {fmt(fd)} {fmt(i2)} {fmt(some(p2))}")
    lines.append("expect connect_5 (FAIL' EOPNOTSUPP)")
    lines.append(f"snap ts={fmt(h['ts'])}")


def step_dup_emfile(h, tid, fd, lines):
    """dup_2: (CARD (FDOM fds) + 1) >= OPEN_MAX fails with EMFILE."""
    assert h["arch"][1] in ("Linux_2_4_20_8", "FreeBSD_4_6_RELEASE")
    assert len(h["fds"][1]) + 1 >= OPEN_MAX
    assert map_has(h["fds"], fd)
    lines.append(f"set fds={fmt(h['fds'])}")
    lines.append(f"wit d (dup {fmt(fd)})")
    lines.append(f"ev call {fmt(tid)} dup {fmt(fd)}")
    lines.append("expect dup_2 (FAIL' EMFILE)")
    h["ts"] = map_set(h["ts"], tid, timed_ret(ctor("FAIL'", atom("EMFILE"))))
    lines.append(f"snap ts={fmt(h['ts'])}")


def step_timer_2msl(h, tid, t_expiry, lines):
    """timer_tt_2msl_1: the 2MSL timer expiry runs tcp_close (BSD)."""
    assert h["arch"][1] == "FreeBSD_4_6_RELEASE", h["arch"]
    sid, sock = h["socks"][1][0]
    assert sock[0] == "rec", sock
    pr = get(sock, "pr")
    assert pr[0] == "ctor" and pr[1] == "TCP_PROTO" and pr[2][0][0] == "rec", pr
    tcp = pr[2][0]
    assert get(tcp, "st")[1] == "TIME_WAIT", tcp
    cb = get(tcp, "cb")
    tm = get(cb, "tt_2msl")
    assert tm[0] == "ctor" and tm[1] == "Some", tm
    timed = tm[2][0]
    assert timed[0] == "ctor" and timed[1] == "Timed", timed
    d = timed[2][1]
    assert d == num(t_expiry), (d, t_expiry)
    # timer_expires d holds once the tick counter reaches d.
    lines.append(f"set socks={fmt(h['socks'])}")
    lines.append(f"ev time {t_expiry}")
    lines.append("expect timer_tt_2msl_1")
    # tcp_close (TCP1_auxFns.lem, BSD): cantrcvmore and cantsndmore become
    # T, is1/ps1 clear, and the protocol record becomes st = CLOSED with
    # sndq = [] and cb = initial_cb (bsd_cantconnect T): every planted
    # timer reads None afterwards.
    clear_cb = rec(**{k: NONE for k, _ in sorted(cb[1])})
    tcp_view = rec(cb=clear_cb, sndq=lst(), st=atom("CLOSED"))
    fields = [
        ("cantrcvmore", boo(True)),
        ("cantsndmore", boo(True)),
        ("is1", NONE),
        ("ps1", NONE),
        ("pr", ctor("TCP_PROTO", tcp_view)),
    ]
    lines.append(
        "snap socks=(M (P "
        + fmt(sid)
        + " (R"
        + "".join(f" ({k} {fmt(v)})" for k, v in sorted(fields, key=lambda p: p[0]))
        + ")))"
    )


def step_timer_fin_wait_2(h, tid, d, lines):
    """timer_tt_fin_wait_2_1: expiry runs tcp_close on BSD."""
    assert h["arch"][1] == "FreeBSD_4_6_RELEASE", h["arch"]
    sid, sock = h["socks"][1][0]
    pr = get(sock, "pr")
    assert pr[0] == "ctor" and pr[1] == "TCP_PROTO" and pr[2][0][0] == "rec", pr
    tcp = pr[2][0]
    assert get(tcp, "st")[1] == "FIN_WAIT_2", tcp
    cb = get(tcp, "cb")
    tm = get(cb, "tt_fin_wait_2")
    assert tm[0] == "ctor" and tm[1] == "Some", tm
    timed = tm[2][0]
    assert timed[0] == "ctor" and timed[1] == "Timed", timed
    assert timed[2][0] == atom("unit"), timed
    assert timed[2][1] == num(d), timed
    lines.append(f"set socks={fmt(h['socks'])}")
    lines.append(f"ev time {d}")
    lines.append("expect timer_tt_fin_wait_2_1")
    # tcp_close (TCP1_auxFns.lem 2244): BSD clears the local quad, closes
    # the protocol record, empties sndq, and resets every timer.
    clear_cb = rec(**{k: NONE for k, _ in sorted(cb[1])})
    tcp_view = rec(cb=clear_cb, sndq=lst(), st=atom("CLOSED"))
    fields = [
        ("cantrcvmore", boo(True)),
        ("cantsndmore", boo(True)),
        ("is1", NONE),
        ("ps1", NONE),
        ("pr", ctor("TCP_PROTO", tcp_view)),
    ]
    lines.append(
        "snap socks=(M (P "
        + fmt(sid)
        + " (R"
        + "".join(f" ({k} {fmt(v)})" for k, v in sorted(fields, key=lambda p: p[0]))
        + ")))"
    )


def step_timer_conn_est(h, tid, d, lines):
    """timer_tt_conn_est_1: the connect timer expiry drops and closes."""
    assert h["arch"][1] == "FreeBSD_4_6_RELEASE", h["arch"]
    sid, sock = h["socks"][1][0]
    assert sock[0] == "rec", sock
    pr = get(sock, "pr")
    assert pr[0] == "ctor" and pr[1] == "TCP_PROTO" and pr[2][0][0] == "rec", pr
    tcp = pr[2][0]
    assert get(tcp, "st")[1] == "SYN_SENT", tcp
    cb = get(tcp, "cb")
    tm = get(cb, "tt_conn_est")
    assert tm[0] == "ctor" and tm[1] == "Some", tm
    timed = tm[2][0]
    assert timed[0] == "ctor" and timed[1] == "Timed", timed
    assert timed[2][0] == atom("unit"), timed
    assert timed[2][1] == num(d), timed
    # timer_expires d holds once the tick counter reaches d.
    lines.append(f"set socks={fmt(h['socks'])}")
    lines.append(f"ev time {d}")
    lines.append("expect timer_tt_conn_est_1")
    # tcp_drop_and_close (TCP1_auxFns.lem): the state is SYN_SENT, so
    # outsegs = []; t_softerror = None makes es' = Some ETIMEDOUT.
    # tcp_close (BSD) then yields st = CLOSED, a cleared quad
    # (is1/ps1 = None), sndq = [], and cb = initial_cb with
    # bsd_cantconnect = T: every planted timer reads None afterwards.
    timer_keys = [k for k, _ in sorted(cb[1]) if k.startswith("tt_")]
    cb_view = rec(**{k: NONE for k in timer_keys}, bsd_cantconnect=boo(True))
    tcp_view = rec(cb=cb_view, sndq=lst(), st=atom("CLOSED"))
    fields = [
        ("cantrcvmore", boo(True)),
        ("cantsndmore", boo(True)),
        ("es", some(atom("ETIMEDOUT"))),
        ("is1", NONE),
        ("pr", ctor("TCP_PROTO", tcp_view)),
        ("ps1", NONE),
    ]
    lines.append(
        "snap socks=(M (P "
        + fmt(sid)
        + " (R"
        + "".join(f" ({k} {fmt(v)})" for k, v in fields)
        + ")))"
    )


def step_timer_rexmtsyn(h, tid, shift, d, lines):
    """timer_tt_rexmtsyn_1 drop branch: exhaustion of SYN retransmits."""
    assert h["arch"][1] == "FreeBSD_4_6_RELEASE", h["arch"]
    assert shift + 1 >= MAX_RXTSHIFT, shift  # the drop branch
    sid, sock = h["socks"][1][0]
    assert sock[0] == "rec", sock
    pr = get(sock, "pr")
    assert pr[0] == "ctor" and pr[1] == "TCP_PROTO" and pr[2][0][0] == "rec", pr
    tcp = pr[2][0]
    assert get(tcp, "st")[1] == "SYN_SENT", tcp
    cb = get(tcp, "cb")
    tm = get(cb, "tt_rexmt")
    assert tm[0] == "ctor" and tm[1] == "Some", tm
    timed = tm[2][0]
    assert timed[0] == "ctor" and timed[1] == "Timed", timed
    mode_shift = timed[2][0]
    assert mode_shift[0] == "list" and len(mode_shift[1]) == 2, mode_shift
    assert mode_shift[1][0] == atom("RexmtSyn"), mode_shift
    assert mode_shift[1][1] == num(shift), mode_shift
    assert timed[2][1] == num(d), timed
    lines.append(f"set socks={fmt(h['socks'])}")
    # Witness lines instantiate the forall witnesses the checker
    # instantiates at this step: shift and d bind through the timer
    # pattern, and oq' through oq' = oq (oq is empty: this branch
    # emits no segment).
    lines.append(f"wit shift {shift}")
    lines.append(f"wit d {d}")
    lines.append(f"wit oq' {fmt(lst())}")
    lines.append(f"ev time {d}")
    lines.append("expect timer_tt_rexmtsyn_1")
    # tcp_drop_and_close, SYN_SENT: outsegs = [] and es' = Some
    # ETIMEDOUT (t_softerror = None); tcp_close replaces the protocol
    # record as in step_timer_conn_est. The timers never advance
    # further: the socket leaves SYN_SENT for CLOSED.
    timer_keys = [k for k, _ in sorted(cb[1]) if k.startswith("tt_")]
    cb_view = rec(**{k: NONE for k in timer_keys}, bsd_cantconnect=boo(True))
    tcp_view = rec(cb=cb_view, sndq=lst(), st=atom("CLOSED"))
    fields = [
        ("cantrcvmore", boo(True)),
        ("cantsndmore", boo(True)),
        ("es", some(atom("ETIMEDOUT"))),
        ("is1", NONE),
        ("pr", ctor("TCP_PROTO", tcp_view)),
        ("ps1", NONE),
    ]
    lines.append(
        "snap socks=(M (P "
        + fmt(sid)
        + " (R"
        + "".join(f" ({k} {fmt(v)})" for k, v in fields)
        + ")))"
    )


def raw_fields(r):
    """Record value -> dict. Numbers and booleans unwrap to Python values;
    composites keep their value spelling."""
    return {k: (v[1] if v[0] in ("num", "bool") else v) for k, v in r[1]}


def computed_rxtcur(ri):
    """computed_rxtcur (TCP1_auxFns.lem 676) in the integer-time model:
    max(t_rttmin, min TCPTV_REXMTMAX (backoff t_lastshift * max(t_rttmin,
    t_srtt + 4 t_rttvar))). The FreeBSD pin uses the BSD lists
    (TCP1_params.lem 746 and 765); TCPTV_REXMTMAX is 64 (line 697)."""
    d = raw_fields(ri)
    backoffs = SYN_FULL_BACKOFFS if d["t_wassyn"] else BSD_BACKOFFS
    shift = d["t_lastshift"]
    mult = backoffs[shift] if shift < len(backoffs) else 0
    base = max(d["t_rttmin"], d["t_srtt"] + 4 * d["t_rttvar"])
    return max(d["t_rttmin"], min(TCPTV_REXMTMAX, mult * base))


def rto_at(ri, shift):
    """computed_rto with the BSD backoff list (TCP1_auxFns.lem 670) in the
    integer clock: max(t_rttmin, min TCPTV_REXMTMAX (backoff * (srtt + 4 var)))."""
    d = raw_fields(ri)
    base = max(d["t_rttmin"], d["t_srtt"] + 4 * d["t_rttvar"])
    return max(d["t_rttmin"], min(TCPTV_REXMTMAX, BSD_BACKOFFS[shift] * base))


def start_tt_rexmt(ri, ticks, shift=0):
    """start_tt_rexmt arch shift F ri (TCP1_auxFns.lem 705) in the integer clock.

    The retransmit timer is armed at ticks + rxtcur with the requested shift.
    """
    return some(
        ctor("Timed", lst(atom("Rexmt"), num(shift)), num(ticks + rto_at(ri, shift)))
    )


def timer_mode(t):
    """mode_of (TCP1_timers.lem): the payload of Some (Timed (x,d)).
    Returns None for None and the payload value otherwise."""
    if t == NONE:
        return None
    assert t[0] == "ctor" and t[1] == "Some", t
    return t[2][0][2][0]


def is_localnet(ifds, ip):
    """is_localnet (TCP1_preHostTypes.lem 421): the address shares a masked
    subnet with some interface's primary address."""
    a = ip[2][0][1]
    for _, ifd in ifds[1]:
        nm = get(ifd, "netmask")[2][0][1]
        pri = get(ifd, "primary")[2][0][1]
        if (a & nm) == (pri & nm):
            return True
    return False


def step_timer_output(h, lines, rule, timer_field, probe, cb0_overrides=None):
    """Run one timer-driven tcp_output_really/enqueue relation.

    The delayed-ACK and persist rules share the pinned output function. The
    caller supplies the timer field, rule name, probe flag, and the control
    block changes made by the rule before calling that function.
    """
    assert h["arch"][1] == "FreeBSD_4_6_RELEASE", h["arch"]
    sid, sock = h["socks"][1][0]
    p = sock_parts(sock)
    t = tcp_sock_parts(p["pr"])
    cbd = raw_fields(t["cb"])
    tm = cbd[timer_field]
    assert tm[0] == "ctor" and tm[1] == "Some" and tm[2][0][1] == "Timed", tm
    d = tm[2][0][2][1][1]
    ticks = h["ticks"][1]
    assert d >= ticks, (d, ticks)  # timer_expires in the integer clock
    # test_outroute (TCP1_preHostTypes.lem 539) needs one route and one up
    # interface, so the segment can actually leave the host.
    ifid = ctor("ETH", num(0))
    i1 = p["is1"][2][0]
    i2 = p["is2"][2][0]
    h["ifds"] = fmap(
        (
            ifid,
            rec(
                ipset=lst(i1),
                primary=i1,
                netmask=ctor("NETMASK", num(0xFF000000)),
                up=boo(True),
            ),
        )
    )
    h["rttab"] = lst(
        rec(
            destination_ip=i2,
            destination_netmask=ctor("NETMASK", num(0xFFFFFFFF)),
            ifid=ifid,
        )
    )
    if d != ticks:
        h["ticks"] = num(d)
        ticks = d
    # The rule installs its pre-output control block before calling the
    # output function. Keep both the raw calculation view and the value view.
    cb0 = dict(cbd)
    cb0_values = dict(t["cb"][1])
    for key, value in (cb0_overrides or {}).items():
        cb0_values[key] = value
        cb0[key] = value[1] if value[0] in ("num", "bool") else value
    # --- tcp_output_really (TCP1_auxFns.lem 1718) ------------------------
    st = t["st"]
    sndq = t["sndq"][1]
    sndurp = t["sndurp"]
    una, mx, nxt, iss = cb0["snd_una"], cb0["snd_max"], cb0["snd_nxt"], cb0["iss"]
    # Idle slow start (lines 1729-1737).
    if mx == una and cb0["t_idletime"] >= computed_rxtcur(cb0["t_rttinf"]):
        cwnd = cb0["t_maxseg"] * (
            SS_FLTSZ_LOCAL_V if is_localnet(h["ifds"], i2) else SS_FLTSZ_V
        )
    else:
        cwnd = cb0["snd_cwnd"]
    win0 = min(cb0["snd_wnd"], cwnd)
    win = 1 if probe and win0 == 0 else win0
    diff = (nxt - una) & 0xFFFFFFFF  # seq32_diff snd_nxt snd_una
    unused = win - diff
    drop_n = diff if diff < len(sndq) else len(sndq)
    data_p = sndq[drop_n:]
    take = min(max(unused, 0), cb0["t_maxseg"])  # clip_int_to_num
    data = data_p[:take]
    last_seq = (una + len(sndq)) & 0xFFFFFFFF  # last_sndq_data_seq (line 1748)
    fin_req = p["cs"][1] and st not in (atom("FIN_WAIT_2"), atom("TIME_WAIT"))
    fin = fin_req and ((nxt + len(data)) & 0xFFFFFFFF) >= last_seq
    ack_flag = not (fin and st == atom("SYN_SENT"))  # BSD quirk (line 1759)
    nxt_p = nxt
    if fin and (
        (
            ((nxt + len(data)) & 0xFFFFFFFF) == ((last_seq + 1) & 0xFFFFFFFF)
            and una != iss
        )
        or ((nxt - iss) & 0xFFFFFFFF) == 2
    ):
        nxt_p = (nxt - 1) & 0xFFFFFFFF  # retransmit the FIN (line 1767)
    psh = len(data) > 0 and ((nxt + len(data)) & 0xFFFFFFFF) == last_seq
    urg, urp = False, 0
    if sndurp[0] == "ctor" and sndurp[1] == "Some":
        urp_n = (una + sndurp[2][0][1] - nxt - 1) & 0xFFFFFFFF
        if urp_n >= 1:
            urg = True
            urp = urp_n if urp_n < 65536 else 65535
    # Receive-window advertisement (lines 1786-1803).
    rcvq = t["rcvq"][1]
    rcv_buf = sf_default_n(h["arch"], atom("SOCK_STREAM"), "SO_RCVBUF")
    rcv_wnd_pp = max(
        (cb0["rcv_adv"] - cb0["rcv_nxt"]) & 0xFFFFFFFF, rcv_buf - len(rcvq)
    )  # calculate_bsd_rcv_wnd (auxFns 445)
    avoid = (
        0 if rcv_wnd_pp < rcv_buf // 4 and rcv_wnd_pp < cb0["t_maxseg"] else rcv_wnd_pp
    )
    rcv_wnd_p = max(
        (cb0["rcv_adv"] - cb0["rcv_nxt"]) & 0xFFFFFFFF,
        min(TCP_MAXWIN_V << cb0["rcv_scale"], avoid),
    )
    adv_win = rcv_wnd_p >> cb0["rcv_scale"]
    assert adv_win <= 0xFFFF, adv_win  # w2n assertion (line 1804)
    ts = NONE  # tf_doing_tstmp = F here (do_tcp_options, auxFns 356)
    seg = rec(
        is1=p["is1"],
        is2=p["is2"],
        ps1=p["p1"],
        ps2=p["p2"],
        seq=num(nxt_p),
        ack=num(cb0["rcv_nxt"]),
        URG=boo(urg),
        ACK=boo(ack_flag),
        PSH=boo(psh),
        RST=boo(False),
        SYN=boo(False),
        FIN=boo(fin),
        win=num(adv_win),
        ws=NONE,
        urp=num(urp),
        mss=NONE,
        tcpSegment_ts=ts,
        data=lst(*data),
    )
    # Post-output bookkeeping (lines 1845-1895).
    nxt_pp = (nxt_p + len(data) + (1 if fin else 0)) & 0xFFFFFFFF
    mx_p = max(cb0["snd_max"], nxt_pp)
    tt_rexmt = cb0["tt_rexmt"]
    mode = timer_mode(tt_rexmt)
    persist = lst(atom("Persist"), num(0))
    if (mode is None or (mode == persist and not probe)) and nxt_pp > una:
        tt_rexmt = start_tt_rexmt(cb0["t_rttinf"], ticks)
    elif (probe or sndurp != NONE) and win0 != 0 and mode == persist:
        tt_rexmt = NONE
    t_rttseg_p = cb0["t_rttseg"]
    if (
        cb0["t_rttseg"] == NONE
        and (len(data) > 0 or fin)
        and nxt_pp > cb0["snd_max"]
        and not probe
    ):
        t_rttseg_p = some(lst(num(ticks), num(nxt_p)))
    st_p = st
    if fin and st == atom("ESTABLISHED"):
        st_p = atom("FIN_WAIT_1")
    elif fin and st == atom("CLOSE_WAIT"):
        st_p = atom("LAST_ACK")
    cb_p = rec(
        **{
            **cb0_values,
            "tt_rexmt": tt_rexmt,
            "snd_cwnd": num(cwnd),
            "rcv_wnd": num(rcv_wnd_p),
            "tf_rxwin0sent": boo(rcv_wnd_p == 0),
            "tf_shouldacknow": boo(False),
            "t_rttseg": t_rttseg_p,
            "snd_max": num(mx_p),
            "snd_nxt": num(nxt_pp),
            "tt_delack": NONE,
            "last_ack_sent": num(cb0["rcv_nxt"]),
            "rcv_adv": num((cb0["rcv_nxt"] + rcv_wnd_p) & 0xFFFFFFFF),
        }
    )
    sock_p = sock_build(p, pr=tcp_sock_build(t, st=st_p, cb=cb_p))
    outsegs = lst(ctor("TCP", seg))
    # --- enqueue_or_fail_sock (TCP1_auxFns.lem 2074) ---------------------
    # The segment routes (one host route, one up interface) and is not a
    # loopback frame on the wire, so INFINITE_RESOURCES queues it with the
    # flag T: cb'' = cb_in and oq' = oq ++ [Timed (msg, ticks + doqmax)].
    oq_p = lst(*[*h["oq"][1], ctor("Timed", ctor("TCP", seg), num(ticks + 1))])
    lines += [
        f"set ifds={fmt(h['ifds'])}",
        f"set rttab={fmt(h['rttab'])}",
        f"ev time {d}",
        f"expect {rule}",
    ]
    lines.append(f"snap socks={fmt(map_set(h['socks'], sid, sock_p))}")
    lines.append(f"snap oq={fmt(oq_p)}")
    h["socks"] = map_set(h["socks"], sid, sock_p)
    h["oq"] = oq_p


def step_timer_delack(h, lines):
    """timer_tt_delack_1 clears its timer before the shared output step."""
    step_timer_output(
        h, lines, "timer_tt_delack_1", "tt_delack", False, {"tt_delack": NONE}
    )


def step_timer_persist(h, lines):
    """timer_tt_persist_1 rearms Persist and probes a zero send window."""
    assert h["arch"][1] == "FreeBSD_4_6_RELEASE", h["arch"]
    sid, sock = h["socks"][1][0]
    p = sock_parts(sock)
    t = tcp_sock_parts(p["pr"])
    cbd = raw_fields(t["cb"])
    tm = cbd["tt_rexmt"]
    assert tm[0] == "ctor" and tm[1] == "Some" and tm[2][0][1] == "Timed", tm
    timed = tm[2][0]
    mode_shift = timed[2][0]
    assert mode_shift[0] == "list" and len(mode_shift[1]) == 2, mode_shift
    assert mode_shift[1][0] == atom("Persist"), mode_shift
    shift = mode_shift[1][1][1]
    d = timed[2][1][1]
    # start_tt_persist (TCP1_auxFns.lem 725): computed_rto with the BSD
    # backoff list, clamped to TCPTV_PERSMIN/PERSMAX. The integer clock keeps
    # the nominal slow_timer deadline, as in the existing reference model.
    cur = max(TCPTV_PERSMIN, min(TCPTV_PERSMAX, rto_at(cbd["t_rttinf"], shift + 1)))
    rearmed = some(
        ctor(
            "Timed",
            lst(atom("Persist"), num(shift + 1)),
            num(d + cur),
        )
    )
    step_timer_output(
        h,
        lines,
        "timer_tt_persist_1",
        "tt_rexmt",
        True,
        {"tt_rexmt": rearmed},
    )


def rexmt_cb_prime(t, d, shift):
    """Compute cb' from timer_tt_rexmt_1 for a later retransmit."""
    next_shift = shift + 1
    assert next_shift <= MAX_RXTSHIFT, next_shift
    # The first-retransmit branch would construct a new kern_timer TimeWindow.
    assert next_shift != 1
    assert next_shift <= 3  # no RTT invalidation in this scenario
    ri = get(t["cb"], "t_rttinf")
    cb_values = dict(t["cb"][1])
    cb_values.setdefault("t_badrxtwin", atom("TimeWindowClosed"))
    cb_values["tt_rexmt"] = start_tt_rexmt(ri, d, next_shift)
    cb_values["t_rttinf"] = rec(
        **{
            **dict(ri[1]),
            "t_lastshift": num(next_shift),
            "t_wassyn": boo(False),
        }
    )
    cb_values["snd_nxt"] = get(t["cb"], "snd_una")
    cb_values["snd_recover"] = get(t["cb"], "snd_max")
    cb_values["t_rttseg"] = NONE
    maxseg = get(t["cb"], "t_maxseg")[1]
    snd_wnd = get(t["cb"], "snd_wnd")[1]
    snd_cwnd = get(t["cb"], "snd_cwnd")[1]
    cb_values["snd_cwnd"] = get(t["cb"], "t_maxseg")
    cb_values["snd_ssthresh"] = num(
        maxseg * max(2, min(snd_wnd, snd_cwnd) // (2 * maxseg))
    )
    cb_values["t_dupacks"] = num(0)
    return cb_values


def step_timer_rexmt_listen(h, lines):
    """timer_tt_rexmt_1 emits the BSD LISTEN phantom segment."""
    assert h["arch"][1] == "FreeBSD_4_6_RELEASE", h["arch"]
    sid, sock = h["socks"][1][0]
    p = sock_parts(sock)
    t = tcp_sock_parts(p["pr"])
    assert t["st"] == atom("LISTEN"), t["st"]
    cbd = raw_fields(t["cb"])
    tm = cbd["tt_rexmt"]
    timed = tm[2][0]
    mode_shift = timed[2][0]
    assert mode_shift[1][0] == atom("Rexmt"), mode_shift
    shift = mode_shift[1][1][1]
    d = timed[2][1][1]
    cb_prime = rexmt_cb_prime(t, d, shift)
    cb_final = dict(cb_prime)
    # cantsndmore = F makes FIN = F, so the phantom branch clears tt_rexmt.
    cb_final["tt_rexmt"] = NONE
    quad = lst(p["is1"][2][0], p["is2"][2][0], p["p1"][2][0], p["p2"][2][0])
    win = cbd["rcv_wnd"] >> cbd["rcv_scale"]
    assert win <= 0xFFFF
    seg = rec(
        is1=some(quad[1][1]),
        is2=some(quad[1][0]),
        ps1=some(quad[1][3]),
        ps2=some(quad[1][2]),
        seq=get(t["cb"], "snd_max"),
        ack=get(t["cb"], "rcv_nxt"),
        URG=boo(False),
        ACK=boo(False),
        PSH=boo(False),
        RST=boo(False),
        SYN=boo(False),
        FIN=boo(False),
        win=num(win),
        ws=NONE,
        urp=num(0),
        mss=NONE,
        tcpSegment_ts=NONE,
        data=lst(),
    )
    sock_p = sock_build(p, pr=tcp_sock_build(t, cb=rec(**cb_final)))
    outsegs = lst(ctor("TCP", seg))
    h["ticks"] = num(d)
    oq_p = lst(*[*h["oq"][1], ctor("Timed", ctor("TCP", seg), num(d + 1))])
    lines += [
        f"wit shift {shift}",
        f"wit d {d}",
        f"wit cb' {fmt(rec(**cb_prime))}",
        f"wit sock' {fmt(sock_p)}",
        f"wit sock'' {fmt(sock_p)}",
        f"wit cb'' {fmt(rec(**cb_final))}",
        f"wit seg' {fmt(seg)}",
        f"wit outsegs' {fmt(outsegs)}",
        f"wit oq' {fmt(oq_p)}",
    ]
    ifid = ctor("ETH", num(0))
    i1 = p["is1"][2][0]
    i2 = p["is2"][2][0]
    h["ifds"] = fmap(
        (
            ifid,
            rec(
                ipset=lst(i1),
                primary=i1,
                netmask=ctor("NETMASK", num(0xFF000000)),
                up=boo(True),
            ),
        )
    )
    h["rttab"] = lst(
        rec(
            destination_ip=i1,
            destination_netmask=ctor("NETMASK", num(0xFFFFFFFF)),
            ifid=ifid,
        )
    )
    lines += [
        f"set ifds={fmt(h['ifds'])}",
        f"set rttab={fmt(h['rttab'])}",
        f"ev time {d}",
        "expect timer_tt_rexmt_1",
        f"snap socks={fmt(map_set(h['socks'], sid, sock_p))}",
        f"snap oq={fmt(oq_p)}",
    ]
    h["socks"] = map_set(h["socks"], sid, sock_p)
    h["oq"] = oq_p


def step_timer_keep(h, lines):
    """timer_tt_keep_1: the keep-alive timer probes an idle connection and
    rearms itself at TCPTV_KEEPINTVL."""
    assert h["arch"][1] == "FreeBSD_4_6_RELEASE", h["arch"]
    sid, sock = h["socks"][1][0]
    p = sock_parts(sock)
    t = tcp_sock_parts(p["pr"])
    cbd = raw_fields(t["cb"])
    tm = cbd["tt_keep"]
    assert tm[0] == "ctor" and tm[1] == "Some" and tm[2][0][1] == "Timed", tm
    d = tm[2][0][2][1][1]
    ticks = h["ticks"][1]
    assert d > ticks, (d, ticks)
    # The probe segment is the rule's exists witness (hostLTS 17163-17186):
    # its window is the scaled receive window, its sequence number sits one
    # below snd_una on purpose, and it carries no data. The witness lines
    # precede the step: the trace reader binds them as the step starts.
    win_ = cbd["rcv_wnd"] >> cbd["rcv_scale"]
    assert win_ <= 0xFFFF, win_  # w2n win_ = shift_right rcv_wnd rcv_scale
    ts = NONE  # tf_doing_tstmp = F: the else arm of the ts let-binding
    seg = rec(
        is1=p["is2"],
        is2=p["is1"],
        ps1=p["p2"],
        ps2=p["p1"],
        seq=num((cbd["snd_una"] - 1) & 0xFFFFFFFF),
        ack=num(cbd["rcv_nxt"]),
        URG=boo(False),
        ACK=boo(True),
        PSH=boo(False),
        RST=boo(False),
        SYN=boo(False),
        FIN=boo(False),
        win=num(win_),
        ws=NONE,
        urp=num(0),
        mss=NONE,
        tcpSegment_ts=ts,
        data=lst(),
    )
    lines += [f"wit win_ {fmt(num(win_))}", f"wit ts {fmt(ts)}", f"wit seg {fmt(seg)}"]
    lines.append(f"ev time {d}")
    lines.append("expect timer_tt_keep_1")
    h["ticks"] = num(d)
    ticks = d
    # cb' (hostLTS 17188): the timer rearms at slow_timer TCPTV_KEEPINTVL
    # and last_ack_sent follows the probe's acknowledgement number.
    cb_p = rec(
        **{
            **dict(t["cb"][1]),
            "tt_keep": some(ctor("Timed", atom("unit"), num(TCPTV_KEEPINTVL_V))),
            "last_ack_sent": num(cbd["rcv_nxt"]),
        }
    )
    sock_p = sock_build(p, pr=tcp_sock_build(t, cb=cb_p))
    oq_p = lst(*[*h["oq"][1], ctor("Timed", ctor("TCP", seg), num(ticks + 1))])
    lines.append(f"snap socks={fmt(map_set(h['socks'], sid, sock_p))}")
    lines.append(f"snap oq={fmt(oq_p)}")
    h["socks"] = map_set(h["socks"], sid, sock_p)
    h["oq"] = oq_p


def step_deliver_martian(h, tid, lines):
    """deliver_in_4: drop a segment whose source address is None."""
    i2 = ctor("IP", num(10))
    ifid = ctor("ETH", num(0))
    ifd = rec(
        ipset=lst(i2),
        primary=i2,
        netmask=ctor("NETMASK", num(0xFF000000)),
        up=boo(True),
    )
    h["ifds"] = map_set(h["ifds"], ifid, ifd)
    seg = rec(is1=NONE, is2=some(i2))
    dgram = ctor("TCP", seg)
    h["iq"] = lst(ctor("Timed", dgram, SCHED))
    lines.append(f"set ifds={fmt(h['ifds'])}")
    lines.append(f"set iq={fmt(h['iq'])}")
    # Guard derivation: dequeue_iq takes the head; is2 = Some i2 with
    # i2 IN local_ips(h.ifds); the martian disjunct holds because
    # is1 = None makes `not (is1 = None)` false.
    assert i2 in get(map_get(h["ifds"], ifid), "ipset")[1]
    h["iq"] = lst()
    lines.append("ev deliver")
    lines.append("expect deliver_in_4")
    lines.append(f"snap iq={fmt(h['iq'])}")


# ---------------------------------------------------------------------------
# Scenario corpus
# ---------------------------------------------------------------------------


def scenario_socket_bind():
    lines = [
        "# Pinned trace: create a stream socket, then bind it to an ephemeral port.",
        "# Generated by tools/reference/lemref.py from the pinned Lem sources.",
        "# The D model replays it through netkraft.net.tcp.runTrace.",
        "arch FreeBSD_4_6_RELEASE",
        "privs Unprivileged",
        "holes forall",
        "init",
        "",
        "# socket(SOCK_STREAM) on thread 1: rule socket_1",
    ]
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    step_socket(h, ctor("TID", num(1)), atom("SOCK_STREAM"), lines)
    lines += [
        "",
        "# bind(fd 0, None, None): rule bind_1. The witnesses below instantiate",
        "# the rule-local existentials; the Python reference derives each of them.",
    ]
    step_bind(
        h,
        ctor("TID", num(1)),
        ctor("FD", num(0)),
        NONE,
        NONE,
        ctor("Port", num(2000)),
        lines,
    )
    return "\n".join(lines) + "\n"


def header(comment, holes="forall"):
    return [
        f"# {comment}",
        "# Generated by tools/reference/lemref.py from the pinned Lem sources.",
        "# The D model replays it through netkraft.net.tcp.runTrace.",
        "arch FreeBSD_4_6_RELEASE",
        "privs Unprivileged",
        f"holes {holes}",
        "init",
        "",
    ]


def scenario_socket_listen():
    lines = header(
        "Pinned trace: create a stream socket, then listen_1 with backlog 128."
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    lines.append("# socket(SOCK_STREAM) on thread 1: rule socket_1")
    step_socket(h, tid, atom("SOCK_STREAM"), lines)
    lines += [
        "",
        "# listen(fd 0, 128): rule listen_1. p1 comes from the autobind pool;",
        "# the fresh socket binds no address, so ps1 = None and bound grows.",
    ]
    step_listen(h, tid, ctor("FD", num(0)), 128, ctor("Port", num(MIN_EPH)), lines)
    lines += ["", "# return(): rule return_1 resumes the thread."]
    step_return(h, tid, lines)
    return "\n".join(lines) + "\n"


def scenario_thread_return():
    lines = header(
        "Pinned trace: create a stream socket, then return_1 resumes the thread."
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    lines.append("# socket(SOCK_STREAM) on thread 1: rule socket_1")
    step_socket(h, tid, atom("SOCK_STREAM"), lines)
    lines += [
        "",
        "# return(): rule return_1. The parked value (OK'_fd fd) moves the",
        "# thread from Ret back to Run with never_timer.",
    ]
    step_return(h, tid, lines)
    return "\n".join(lines) + "\n"


def scenario_dupfd_close():
    lines = header(
        "Pinned trace: dupfd_1 duplicates a descriptor; close_1 closes one of them."
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    lines.append("# socket(SOCK_STREAM) on thread 1: rule socket_1")
    step_socket(h, tid, atom("SOCK_STREAM"), lines)
    lines += [
        "",
        "# dupfd(fd 0, 0): rule dupfd_1. fd' is the least free number >= 0",
        "# below OPEN_MAX_FD; both descriptors now share file description 0.",
    ]
    step_dupfd(h, tid, ctor("FD", num(0)), 0, lines)
    lines += [
        "",
        "# close(fd 0): rule close_1. fid_ref_count(fds, FID 0) = 2 > 1, so",
        "# the call succeeds and only removes the fd 0 entry (DOMSUB).",
    ]
    step_close(h, tid, ctor("FD", num(0)), lines)
    return "\n".join(lines) + "\n"


def scenario_connect_listening():
    lines = header(
        "Pinned trace: connect_5 on a LISTEN socket fails EOPNOTSUPP (BSD arm)."
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    lines.append("# socket(SOCK_STREAM) on thread 1: rule socket_1")
    step_socket(h, tid, atom("SOCK_STREAM"), lines)
    lines += ["", "# listen(fd 0, 128): rule listen_1 puts the socket in LISTEN."]
    step_listen(h, tid, ctor("FD", num(0)), 128, ctor("Port", num(MIN_EPH)), lines)
    lines += [
        "",
        "# connect(fd 0, None, Some (Port 9999)): rule connect_5, LISTEN arm.",
        "# FreeBSD maps LISTEN to EOPNOTSUPP (WinXP would give EINVAL).",
    ]
    step_connect_listening(
        h, tid, ctor("FD", num(0)), NONE, ctor("Port", num(9999)), lines
    )
    return "\n".join(lines) + "\n"


def scenario_dup_emfile():
    lines = header(
        "Pinned trace: dup_2 fails EMFILE once the descriptor table is full."
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    # Fill FD 0 .. OPEN_MAX - 2: CARD (FDOM fds) + 1 = OPEN_MAX >= OPEN_MAX.
    # dupfd_1 cannot fire here because its fresh-fd equation relies on the
    # unvendored nextfd relation for the table-full case, and dup_2's guard
    # holds outright.
    h["fds"] = fmap(
        *[(ctor("FD", num(k)), ctor("FID", num(0))) for k in range(OPEN_MAX - 1)]
    )
    assert len(h["fds"][1]) + 1 == OPEN_MAX
    lines.append(
        f"# fds holds OPEN_MAX - 1 = {OPEN_MAX - 1} descriptors (all -> FID 0)."
    )
    step_dup_emfile(h, tid, ctor("FD", num(0)), lines)
    return "\n".join(lines) + "\n"


def scenario_timer_2msl():
    lines = header("Pinned trace: timer_tt_2msl_1 closes a TIME_WAIT socket at expiry.")
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    expiry = 300
    cb = rec(
        tt_2msl=some(ctor("Timed", atom("unit"), num(expiry))),
        tt_delack=NONE,
        tt_keep=NONE,
        tt_rexmt=NONE,
    )
    sock = rec(
        pr=ctor("TCP_PROTO", rec(st=atom("TIME_WAIT"), cb=cb)),
        cantrcvmore=boo(False),
        cantsndmore=boo(False),
    )
    h["socks"] = fmap((ctor("SID", num(0)), sock))
    lines.append("# A TIME_WAIT socket with the 2MSL timer planted at tick 300.")
    step_timer_2msl(h, tid, expiry, lines)
    return "\n".join(lines) + "\n"


def scenario_handshake_timeout():
    lines = header(
        "Pinned trace: timer_tt_conn_est_1 closes a SYN_SENT socket at"
        " expiry (connect timeout)."
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    expiry = 90
    cb = rec(
        tt_conn_est=some(ctor("Timed", atom("unit"), num(expiry))),
        tt_2msl=NONE,
        tt_delack=NONE,
        tt_keep=NONE,
        tt_rexmt=NONE,
    )
    sock = rec(
        pr=ctor("TCP_PROTO", rec(st=atom("SYN_SENT"), cb=cb)),
        cantrcvmore=boo(False),
        cantsndmore=boo(False),
    )
    h["socks"] = fmap((ctor("SID", num(0)), sock))
    lines.append(
        "# A SYN_SENT socket: the connection-establishment timer is planted at tick 90."
    )
    step_timer_conn_est(h, tid, expiry, lines)
    return "\n".join(lines) + "\n"


def scenario_rexmtsyn_exhausted():
    lines = header(
        "Pinned trace: timer_tt_rexmtsyn_1 gives up after TCP_MAXRXTSHIFT"
        " SYN retransmits."
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    shift = MAX_RXTSHIFT - 1  # the 12th expiry exhausts the backoff list
    expiry = 90
    rttinf = rec(
        **{**dict(get(initial_cb(), "t_rttinf")[1]), "t_lastshift": num(shift)}
    )
    cb = rec(
        tt_rexmt=some(ctor("Timed", lst(atom("RexmtSyn"), num(shift)), num(expiry))),
        tt_conn_est=NONE,
        t_rttinf=rttinf,
    )
    sock = rec(
        pr=ctor("TCP_PROTO", rec(st=atom("SYN_SENT"), cb=cb)),
        cantrcvmore=boo(False),
        cantsndmore=boo(False),
    )
    h["socks"] = fmap((ctor("SID", num(0)), sock))
    lines.append(
        "# A SYN_SENT socket whose tt_rexmt carries shift = 11: the"
        " expiry reaches TCP_MAXRXTSHIFT and takes the drop branch."
    )
    step_timer_rexmtsyn(h, tid, shift, expiry, lines)
    return "\n".join(lines) + "\n"


def scenario_deliver_drop():
    lines = header("Pinned trace: deliver_in_4 drops a segment with a martian source.")
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    lines.append(
        "# One inbound TCP segment addressed to local IP 10 whose source"
        " address is None."
    )
    step_deliver_martian(h, tid, lines)
    return "\n".join(lines) + "\n"


# Independent translations of the pinned rule text, used by the
# connect_active scenario. TCP1_params.lem socket_buf_limits and
# TCPTV_KEEP_INIT feed the receive window and the connect timeout.
must(
    PARAMS,
    r"FreeBSD_4_6_RELEASE,SOCK_STREAM,SO_RCVBUF\s*\)\s*-> 57344",
    "socket_buf_limits SO_RCVBUF",
)
must(PARAMS, r"TCPTV_KEEP_INIT = time \(real_of_num 75\)", "TCPTV_KEEP_INIT")
must(PARAMS, r"TCPTV_REXMTMAX = time \(real_of_num 64\)", "TCPTV_REXMTMAX")
must(
    PARAMS,
    r"TCP_SYN_BSD_BACKOFFS = \(\[ 1; 1; 1; 1; 1; 2; 4; 8; 16; 32; 64; 64; 64 \]",
    "TCP_SYN_BSD_BACKOFFS",
)
must(
    MAIN,
    r"connect_1: forall h h0 h' ts_ socks tid d oq oq' cb' cb'' cb'''",
    "connect_1 header",
)
must(
    MAIN,
    r"i1' IN auto_outroute\(i2,is1,h\.rttab,h\.ifds\)",
    "connect_1 route premise",
)
must(
    MAIN,
    r"tt_rexmt\s*=\s*start_tt_rexmtsyn h\.arch 0 F cb\.t_rttinf",
    "connect_1 tt_rexmt premise",
)
must(
    MAIN,
    r"tt_conn_est\s*=\s*SOME \(Timed \(\(\),slow_timer TCPTV_KEEP_INIT\)\)",
    "connect_1 tt_conn_est premise",
)
must(MAIN, r"rcv_wnd <= sf\.n\(SO_RCVBUF\)", "connect_1 rcv_wnd bound")
must(
    AUX,
    r"start_tt_rexmt_gen \(mode:rexmtmode\) \(backoffs:list nat\)",
    "start_tt_rexmt_gen",
)
must(
    AUX,
    r"\(real_MAX ri\.t_rttmin \(real_plus ri\.t_srtt\s+\(real_times \(real_of_num 4\) ri\.t_rttvar\)\)\)",
    "computed_rto base",
)
must(
    PRE,
    r"\(i2',Just i2,rttab,ifds\) -> \{i2\}",
    "auto_outroute Some case",
)

SO_RCVBUF_STREAM = {
    "FreeBSD_4_6_RELEASE": 57344,
    "Linux_2_4_20_8": 43689,
    "WinXP_Prof_SP1": 8192,
}
TCPTV_KEEP_INIT = checked_constant(
    PARAMS,
    r"TCPTV_KEEP_INIT = time \(real_of_num (\d+)\)",
    1,
    why="TCPTV_KEEP_INIT",
)
TCPTV_REXMTMAX = checked_constant(
    PARAMS,
    r"TCPTV_REXMTMAX = time \(real_of_num (\d+)\)",
    1,
    why="TCPTV_REXMTMAX",
)
TCPTV_PERSMIN = checked_constant(
    PARAMS,
    r"TCPTV_PERSMIN = time \(real_of_num (\d+)\)",
    1,
    why="TCPTV_PERSMIN",
)
TCPTV_PERSMAX = checked_constant(
    PARAMS,
    r"TCPTV_PERSMAX = time \(real_of_num (\d+)\)",
    1,
    why="TCPTV_PERSMAX",
)
SYN_BACKOFFS = (1, 1, 1, 1, 1, 2, 4, 8, 16, 32, 64, 64)  # first twelve
# Full BSD backoff lists for the output-function timers.
BSD_BACKOFFS = (1, 2, 4, 8, 16, 32, 64, 64, 64, 64, 64, 64, 64)  # params 746
SYN_FULL_BACKOFFS = (1, 1, 1, 1, 1, 2, 4, 8, 16, 32, 64, 64, 64)  # params 765
SS_FLTSZ_V = checked_constant(PARAMS, r"SS_FLTSZ = \((\d+) : nat\)", 1, why="SS_FLTSZ")
SS_FLTSZ_LOCAL_V = checked_constant(
    PARAMS, r"SS_FLTSZ_LOCAL = \((\d+) : nat\)", 1, why="SS_FLTSZ_LOCAL"
)
TCP_MAXWIN_V = checked_constant(
    PARAMS, r"TCP_MAXWIN = \((\d+):nat\)", 1, why="TCP_MAXWIN"
)
TCPTV_KEEPINTVL_V = checked_constant(
    PARAMS,
    r"TCPTV_KEEPINTVL = time \(real_of_num (\d+)\)",
    1,
    why="TCPTV_KEEPINTVL",
)


def sf_default_n(arch, socktype, flag):
    """sf_default_n (TCP1_params.lem 461): numeric socket-flag defaults."""
    table = {
        ("FreeBSD_4_6_RELEASE", "SOCK_STREAM"): dict(
            SO_SNDBUF=32 * 1024, SO_RCVBUF=57344, SO_SNDLOWAT=2048, SO_RCVLOWAT=1
        ),
        ("Linux_2_4_20_8", "SOCK_STREAM"): dict(
            SO_SNDBUF=16384, SO_RCVBUF=43689, SO_SNDLOWAT=1, SO_RCVLOWAT=1
        ),
        ("WinXP_Prof_SP1", "SOCK_STREAM"): dict(
            SO_SNDBUF=8192, SO_RCVBUF=8192, SO_SNDLOWAT=1, SO_RCVLOWAT=1
        ),
    }
    return table[(fmt(arch), fmt(socktype))][flag]


def start_tt_rexmtsyn(ri, shift, wantmin, ticks):
    """start_tt_rexmt_gen RexmtSyn (tcp_syn_backoffs FreeBSD) (auxFns 705),
    integer time model: slow_timer is the identity on exact deadlines."""
    base = max(ri["t_rttmin"][1], ri["t_srtt"][1] + 4 * ri["t_rttvar"][1])
    rto = min(TCPTV_REXMTMAX, SYN_BACKOFFS[shift] * base)
    a = max(ri["t_rttmin"][1], ri["t_lastrtt"][1]) if wantmin else ri["t_rttmin"][1]
    rxtcur = max(a, rto)
    return some(ctor("Timed", lst(atom("RexmtSyn"), num(shift)), num(ticks + rxtcur)))


def step_connect_active(h, tid, fd, i2, p2, iss, lines):
    """connect_1 (blocking BSD branch) evaluated from the pinned rule text."""
    fid, sid, ff = sid_of_fd(h, fd)
    # ff.b(O_NONBLOCK): the file-flag set is empty on this socket.
    assert dict(ff[1])["b"] == lst(), "blocking socket only"
    p = sock_parts(map_get(h["socks"], sid))
    t = tcp_sock_parts(p["pr"])
    assert t["st"] == atom("CLOSED") and p["is2"] == NONE and p["p2"] == NONE
    assert p["es"] == NONE and p["cs"] == boo(False)
    cb = t["cb"]
    # i1' IN auto_outroute(i2, is1, rttab, ifds): the socket carries a
    # source address, so the set is its singleton and no route is consulted.
    assert p["is1"][0] == "ctor" and p["is1"][1] == "Some"
    i1 = p["is1"][2][0]
    # p1' IN autobind(ps1, PROTO_TCP, h, socks): ps1 = SOME p1.
    assert p["p1"][0] == "ctor" and p["p1"][1] == "Some"
    p1 = p["p1"][2][0]
    # The address quad must be unique among the other TCP sockets.
    socks_pre = map_del(h["socks"], sid)
    for _s, other in socks_pre[1]:
        q = sock_parts(other)
        assert not (
            q["is1"] == some(i1)
            and q["p1"] == some(p1)
            and q["is2"] == some(i2)
            and q["ps2"] == some(p2)
            and q["pr"][1] == "TCP_PROTO"
        ), "address quad clash"
    # iss IN { n | T }: the nondeterministic choice, pinned by the trace.
    assert iss[0] == "num"
    # request_r_scale IN {None} union {SOME n | 0 <= n <= TCP_MAXWINSCALE}.
    request_r_scale = NONE
    scale = 0  # option_case 0 I request_r_scale
    # rcv_wnd IN { n | 0 < n <= TCP_MAXWIN << scale } && rcv_wnd <= sf.n(SO_RCVBUF)
    rcv_wnd = num(sf_default_n(h["arch"], atom("SOCK_STREAM"), "SO_RCVBUF"))
    assert 0 < rcv_wnd[1] <= (65535 << scale) and rcv_wnd[1] <= sf_default_n(
        h["arch"], atom("SOCK_STREAM"), "SO_RCVBUF"
    )
    # advmss IN { n | 1 <= n <= 65535 - 40 }; advmss' IN {None; SOME advmss}.
    advmss = num(1460)
    assert 1 <= advmss[1] <= 65535 - 40
    advmss_ = some(advmss)
    tf_req_tstmp_ = boo(False)  # tf_req_tstmp' IN {F; T}
    # cb' = <| cb with ... |>, per the rule text.
    ri = dict(get(cb, "t_rttinf")[1])
    cbd = dict(cb[1])
    t_rttseg_ = (
        some(lst(num(h["ticks"][1]), iss))
        if cbd["t_rttseg"] == NONE
        else cbd["t_rttseg"]
    )

    def seq32_plus(a, b):
        return num((a[1] + b[1]) & 0xFFFFFFFF)

    cb_ = rec(
        **{
            **dict(cb[1]),
            "tt_rexmt": start_tt_rexmtsyn(ri, 0, False, h["ticks"][1]),
            "tt_conn_est": some(ctor("Timed", atom("unit"), num(TCPTV_KEEP_INIT))),
            "snd_una": iss,
            "snd_nxt": seq32_plus(iss, num(1)),
            "snd_max": seq32_plus(iss, num(1)),
            "iss": iss,
            "rcv_wnd": rcv_wnd,
            "rcv_adv": seq32_plus(cbd["rcv_nxt"], rcv_wnd),
            "tf_rxwin0sent": boo(rcv_wnd == num(0)),
            "request_r_scale": request_r_scale,
            "t_advmss": advmss_,
            "tf_req_tstmp": tf_req_tstmp_,
            "last_ack_sent": num(0),  # tcp_seq_foreign word_zero
            "t_rttseg": t_rttseg_,
        }
    )
    # make_syn_segment / rollback_tcp_output / enqueue_oq_list_qinfo form one
    # nondeterministic hole: the trace pins oq' = [] and the success branch
    # (es' = None, cb''' = cb'), exactly as a HOL checker witness would.
    es_ = NONE
    cb___ = cb_
    oq_ = lst()
    # Blocking BSD branch: t' = Timed(Connect2(sid), never_timer), rc = block.
    t_ = ctor("Timed", ctor("Connect2", sid), atom("never_timer"))
    st_ = atom("SYN_SENT")
    es___ = es_
    # Materialise the post-state exactly as h' is written.
    h["ts"] = map_set(h["ts"], tid, t_)
    h["socks"] = map_set(
        h["socks"],
        sid,
        sock_build(
            p,
            is1=some(i1),
            p1=some(p1),
            is2=some(i2),
            p2=some(p2),
            es=es___,
            cs=boo(False),
            cr=boo(False),
            pr=tcp_sock_build(t, st=st_, cb=cb___),
        ),
    )
    h["oq"] = oq_
    for name, val in [
        ("d", atom("never_timer")),
        ("sid", sid),
        ("fid", fid),
        ("sf", p["sf"]),
        ("es", p["es"]),
        ("cantsndmore", p["cs"]),
        ("cantrcvmore", p["cr"]),
        ("cb", cb),
        ("socks", socks_pre),
        ("bound", h["bound"]),
        ("is1", p["is1"]),
        ("ps1", p["p1"]),
        ("is2", p["is2"]),
        ("ps2", p["p2"]),
        ("st", t["st"]),
        ("iss", iss),
        ("request_r_scale", request_r_scale),
        ("rcv_wnd", rcv_wnd),
        ("advmss", advmss),
        ("advmss'", advmss_),
        ("tf_req_tstmp'", tf_req_tstmp_),
        ("i1'", i1),
        ("p1'", p1),
        ("t'", t_),
        ("rc", atom("block")),
        ("es''", es___),
        ("is2'", some(i2)),
        ("ps2'", some(p2)),
        ("st'", st_),
        ("oq'", oq_),
        ("cb'''", cb___),
    ]:
        lines.append(f"wit {name} {fmt(val)}")
    lines.append(
        f"ev call {fmt(tid)} connect {fmt(fd)} {fmt(some(i2))} {fmt(some(p2))}"
    )
    lines.append("expect connect_1")
    for field in ("ts", "socks", "bound", "oq"):
        lines.append(f"snap {field}={fmt(h[field])}")


# ---------------------------------------------------------------------------
# deliver_in_2 / deliver_in_3: complete the active open, then deliver data.
#
# Source pin checks (TCP1_hostLTS.lem 14999 deliver_in_2, 15516 deliver_in_3).
# ---------------------------------------------------------------------------

must(
    MAIN,
    r"deliver_in_2: forall h socks iq iq' oq oq' seg sid fid sf i1 p1 i2 p2 cb",
    "deliver_in_2 header",
)
must(
    MAIN,
    r"ACK --> \(cb\.iss < ack && ack <= cb\.snd_max\)",
    "deliver_in_2 acceptable-ack premise",
)
must(
    MAIN,
    r"rcv_scale' = rs &&\s+snd_scale' = ss &&\s+tf_doing_ws' = T",
    "deliver_in_2 window-scale negotiation",
)
must(
    MAIN,
    r"tf_rcvd_tstmp' = is_Some ts &&\s+tf_doing_tstmp' = \(tf_rcvd_tstmp' && cb\.tf_req_tstmp\)",
    "deliver_in_2 timestamp negotiation",
)
must(
    MAIN,
    r"\(rcvbufsize',sndbufsize',t_maxseg'',snd_cwnd'\) =\s+if mss <> None \|\| not \(bsd_arch h\.arch\)",
    "deliver_in_2 buffer-size branch",
)
must(
    MAIN,
    r"\(sf\.n\(SO_RCVBUF\),sf\.n\(SO_SNDBUF\),cb\.t_maxseg,cb\.snd_cwnd\)",
    "deliver_in_2 BSD buffer-size arm",
)
must(
    MAIN,
    r"sf' = <\| sf with  n  = funupd_list sf\.n \[\(SO_RCVBUF,rcvbufsize'\);\s+"
    r"\(SO_SNDBUF,sndbufsize'\)\]",
    "deliver_in_2 socket-flag update",
)
must(
    MAIN,
    r"rcv_window = calculate_bsd_rcv_wnd sf' tcp_sock",
    "deliver_in_2 advertised window",
)
must(MAIN, r"if ack = cb\.snd_max then", "deliver_in_2 retransmit stop")
must(
    MAIN,
    r"update_rtt \(real_of_int \(seq32_diff \(ticks_of h\.ticks\) \(THE emission_time\)\) / HZ\)",
    "deliver_in_2 RTT sample",
)
must(
    MAIN,
    r"rcv_up' = seq \+ 1 \(\* pull along with window \*\)",
    "deliver_in_2 non-urgent rcv_up",
)
must(
    MAIN,
    r"rcv_nxt' = seq \+ \(n2s 1\) \(\* for SYN \*\)",
    "deliver_in_2 rcv_nxt advance",
)
must(MAIN, r"rcv_wnd' = rcv_window - LENGTH data'", "deliver_in_2 rcv_wnd")
must(MAIN, r"irs          = seq;", "deliver_in_2 irs")
must(MAIN, r"snd_wl1      = if ACK then seq \+ 1 else seq;", "deliver_in_2 snd_wl1")
must(MAIN, r"snd_wnd      = win", "deliver_in_2 snd_wnd")
must(
    MAIN,
    r"rcv_adv      = rcv_nxt' \+ \(n2s\(shift_left \(shift_right rcv_wnd' rcv_scale'\) rcv_scale'\)\)",
    "deliver_in_2 rcv_adv",
)
must(MAIN, r"last_ack_sent  = rcv_nxt'", "deliver_in_2 last_ack_sent")
must(
    MAIN,
    r"make_ack_segment cb''' F\(\* do not emit FIN yet\*\) \(i1,i2,p1,p2\) \(ticks_of h\.ticks\)",
    "deliver_in_2 BSD ACK emission",
)
must(
    MAIN,
    r"enqueue_or_fail T h\.arch h\.rttab h\.ifds \[TCP seg'\] oq",
    "deliver_in_2 enqueue",
)
must(
    MAIN,
    r"deliver_in_3: forall h socks socks' iq iq' oq oq' seg sid sock sock' outsegs bndlm bndlm'",
    "deliver_in_3 header",
)
must(
    MAIN,
    r"let seq  = tcp_seq_local_to_foreign seg\.seq \+ \(\(\*i2f\*\)\(if seg\.SYN then 1 else 0\)\) in",
    "deliver_in_3 segment seq",
)
must(
    MAIN,
    r"let win  = shift_left \(w2n seg\.win\) \(tcp_sock_0\)\.cb\.snd_scale in",
    "deliver_in_3 window scaling",
)
must(
    MAIN,
    r"let update_send_window = \(not bsd_fast_path && seg\.ACK",
    "deliver_in_3 window update",
)
must(
    MAIN,
    r"let rcv_wnd' = cb\.rcv_wnd - LENGTH data_reass",
    "di3_datastuff in-order rcv_wnd",
)
must(MAIN, r"let rcvq' = APPEND tcp_sock\.rcvq data_reass", "di3_datastuff rcvq append")
must(MAIN, r"let rcv_nxt' = seq32_plus cb\.rcv_nxt len_reass", "di3_datastuff rcv_nxt")
must(
    MAIN,
    r"tt_delack = updated_by_onlywhen s\.cb\.tt_delack \(SOME \(Timed\(\(\),fast_timer TCPTV_DELACK\)\)\) delay_ack",
    "di3_datastuff delayed ACK timer",
)
must(
    MAIN,
    r"tf_shouldacknow = updated_by_onlywhen s\.cb\.tf_shouldacknow \(not delay_ack\) have_stuff_to_ack",
    "di3_datastuff tf_shouldacknow",
)
must(
    MAIN,
    r"let delay_ack = \(tcp_sock\.st IN \{ESTABLISHED;",
    "di3_datastuff delay_ack guard",
)
must(
    MAIN, r"enqueue_oq_list_qinfo\(oq,outsegs,oq'\)", "deliver_in_3 output queue append"
)
must(AUX, r"update_rtt \(rtt:duration\) \(ri:rttinf\)", "update_rtt header")
must(
    AUX,
    r"let t_srtt' = rtt\s+in let t_rttvar' = rtt / 2\s+in\s+\(t_srtt',t_rttvar'\)",
    "update_rtt first measurement",
)
must(
    AUX,
    r"t_rttupdated  = ri\.t_rttupdated \+ 1;\s+tf_srtt_valid = T;",
    "update_rtt bookkeeping",
)
must(
    AUX,
    r"calculate_bsd_rcv_wnd sf tcp_sock =\s+num_MAX \(num_of_int \(seq32_diff tcp_sock\.cb\.rcv_adv tcp_sock\.cb\.rcv_nxt\)\)\s+"
    r"\(sf\.n\(SO_RCVBUF\) - LENGTH tcp_sock\.rcvq\)",
    "calculate_bsd_rcv_wnd",
)
must(
    AUX,
    r"make_ack_segment cb FIN \(i1,i2,p1,p2\) ts_val' seg'",
    "make_ack_segment header",
)
must(
    AUX, r"let win = n2w16 \(cb\.rcv_wnd >> cb\.rcv_scale\)", "make_ack_segment window"
)
must(
    AUX,
    r"TCP1_netTypes\.seq  = \(if FIN then cb\.snd_una else cb\.snd_nxt\);",
    "make_ack_segment sequence",
)
must(AUX, r"TCP1_netTypes\.ack  = cb\.rcv_nxt;", "make_ack_segment acknowledgement")
must(
    AUX,
    r"do_tcp_options cb_tf_doing_tstmp cb_ts_recent cb_ts_val\s+=\s+if cb_tf_doing_tstmp then",
    "do_tcp_options gate",
)
must(
    AUX,
    r"update_idle tcp_sock =\s+let t_idletime' = stopwatch_zero",
    "update_idle header",
)
must(
    AUX,
    r"tt_keep' = \(if not \(tcp_sock\.st = SYN_RECEIVED && tcp_sock\.cb\.tf_needfin\) then\s+"
    r"\(\*: reset keepalive timer to 2 hours\. :\*\)\s+Some \(Timed\(\(\),slow_timer TCPTV_KEEP_IDLE\)\)",
    "update_idle keepalive restart",
)
must(
    PARAMS,
    r"TCPTV_DELACK = time \(real_div \(real_of_num 1\) \(real_of_num 10\)\)",
    "TCPTV_DELACK",
)
must(PARAMS, r"TCPTV_KEEP_IDLE = time \(real_of_num \(120\*60\)\)", "TCPTV_KEEP_IDLE")
must(PARAMS, r"HZ = \(real_of_num 100\)", "HZ")
must(PARAMS, r"doqmax = time \(real_div 1000 1000\)", "doqmax")
must(PARAMS, r"stopwatch_zero = Stopwatch\(real_zero", "stopwatch_zero")
must(PRE, r"outqueue_timer  = upper_timer doqmax", "outqueue_timer")
must(PRE, r"enqueue_oq = enqueue outqueue_timer", "enqueue_oq")
must(
    PRE,
    r"enqueue_oq_list_qinfo = enqueue_list_qinfo outqueue_timer",
    "enqueue_oq_list_qinfo",
)

TCPTV_KEEP_IDLE_V = 120 * 60  # TCP1_params.lem 720
TCPTV_DELACK_V = 0  # TCP1_params.lem 673: 1/10 s; the model clock is integral
DOQMAX_V = 1  # TCP1_params.lem 218: 1000/1000 s -> output deadline ticks + 1
HZ_V = 100  # TCP1_params.lem 250


def seq32(x):
    return num(int(x) & 0xFFFFFFFF)


def uwo(cur, new, cond):
    """updated_by_onlywhen (TCP1_utils.lem 189)."""
    return new if cond else cur


def update_rtt_ref(rtt, ri):
    """update_rtt (TCP1_auxFns.lem 760) on the integral clock: the first
    measurement sets t_srtt' = rtt and t_rttvar' = rtt / 2."""
    ri_d = dict(ri[1])
    assert ri_d["tf_srtt_valid"] == boo(False), "first measurement only"
    out = dict(ri_d)
    out["t_srtt"] = num(rtt[1])
    out["t_rttvar"] = num(rtt[1] // 2)
    out["t_rttupdated"] = num(ri_d["t_rttupdated"][1] + 1)
    out["tf_srtt_valid"] = boo(True)
    out["t_lastrtt"] = rtt
    out["t_lastshift"] = num(0)
    out["t_wassyn"] = boo(False)
    return rec(**out)


def calculate_bsd_rcv_wnd_ref(sf_n, cb, rcvq_len):
    """calculate_bsd_rcv_wnd (TCP1_auxFns.lem 445)."""
    cbd = dict(cb[1])
    adv = (cbd["rcv_adv"][1] - cbd["rcv_nxt"][1]) & 0xFFFFFFFF
    return num(max(adv, sf_n["SO_RCVBUF"] - rcvq_len))


def sf_n_defaults(arch):
    st = atom("SOCK_STREAM")
    return {
        "SO_SNDBUF": sf_default_n(arch, st, "SO_SNDBUF"),
        "SO_RCVBUF": sf_default_n(arch, st, "SO_RCVBUF"),
        "SO_SNDLOWAT": sf_default_n(arch, st, "SO_SNDLOWAT"),
        "SO_RCVLOWAT": sf_default_n(arch, st, "SO_RCVLOWAT"),
    }


def sf_expanded(arch):
    """SF_DEFAULT as a record, matching the deliver_in_2 funupd_list rewrite
    of the sockflags defaults (TCP1_params.lem 115)."""
    n = sf_n_defaults(arch)
    return rec(
        b1=fmap(),
        n=fmap(*[(atom(k), num(v)) for k, v in sorted(n.items())]),
        t=fmap(),
    )


def do_tcp_options_ref(tf_doing_tstmp):
    """do_tcp_options (TCP1_auxFns.lem 356): Nothing unless negotiating."""
    assert tf_doing_tstmp == boo(False), "no timestamp option in this trace"
    return NONE


def make_ack_segment_ref(cb, fin, quad):
    """make_ack_segment (TCP1_auxFns.lem 1385). The urp_garbage mychoose is
    pinned to 0, the HOL-checker witness style used across this corpus."""
    cbd = dict(cb[1])
    win = (cbd["rcv_wnd"][1] >> cbd["rcv_scale"][1]) & 0xFFFF  # n2w16
    i1, i2, p1, p2 = quad
    ts = do_tcp_options_ref(cbd["tf_doing_tstmp"])
    return rec(
        is1=some(i1),
        is2=some(i2),
        ps1=some(p1),
        ps2=some(p2),
        seq=cbd["snd_una"] if fin else cbd["snd_nxt"],
        ack=cbd["rcv_nxt"],
        URG=boo(False),
        ACK=boo(True),
        PSH=boo(False),
        RST=boo(False),
        SYN=boo(False),
        FIN=boo(bool(fin)),
        win=num(win),
        ws=NONE,
        urp=num(0),
        mss=NONE,
        tcpSegment_ts=ts,
        data=lst(),
    )


def step_deliver_in2(h, tid, peer_iss, peer_win, lines):
    """deliver_in_2 (TCP1_hostLTS.lem 14999): the SYN,ACK completing an
    active open. Every value below is evaluated from the pinned rule text."""
    sid = h["socks"][1][0][0]
    p = sock_parts(map_get(h["socks"], sid))
    t = tcp_sock_parts(p["pr"])
    cb = t["cb"]
    cbd = dict(cb[1])
    assert t["st"] == atom("SYN_SENT"), "active open completion only"
    ticks = h["ticks"][1]

    # Segment premise: the quad is matched exactly (hostLTS 15038 note);
    # RST = F; ack is acceptable, iss < ack <= snd_max (15008).
    i1, p1, i2, p2 = p["is1"][2][0], p["p1"][2][0], p["is2"][2][0], p["p2"][2][0]
    seg = rec(
        is1=some(i2),
        is2=some(i1),
        ps1=some(p2),
        ps2=some(p1),
        seq=peer_iss,
        ack=cbd["snd_max"],
        URG=boo(False),
        ACK=boo(True),
        PSH=boo(False),
        RST=boo(False),
        SYN=boo(True),
        FIN=boo(False),
        win=num(peer_win),
        ws=NONE,
        urp=num(0),
        mss=NONE,
        tcpSegment_ts=NONE,
        data=lst(),
    )
    h["iq"] = lst(ctor("Timed", ctor("TCP", seg), SCHED))
    lines.append(f"set iq={fmt(h['iq'])}")

    seq_, ack = peer_iss, cbd["snd_max"]
    assert cbd["iss"][1] < ack[1] and ack[1] <= cbd["snd_max"][1], "acceptable ack"
    win_ = peer_win  # w2n seg.win
    win = win_ << cbd["snd_scale"][1]  # snd_scale resolves to 0 below

    # Scale/timestamp resolution (15045-15055): request_r_scale is None and
    # the segment carries neither option, so both negotiations take the
    # zero arm: rcv_scale' = snd_scale' = 0, tf_doing_ws' = F, and
    # tf_doing_tstmp' = (is_Some ts && cb.tf_req_tstmp) = F.
    assert cbd["request_r_scale"] == NONE
    rcv_scale_, snd_scale_, doing_ws_ = num(0), num(0), boo(False)
    doing_tstmp_ = boo(False)

    # Buffer sizes (15061-15071): mss = None on a BSD architecture takes
    # the else arm (SO_RCVBUF, SO_SNDBUF, cb.t_maxseg, cb.snd_cwnd).
    assert seg_mss(seg) == NONE
    sfn = sf_n_defaults(h["arch"])
    rcvbufsize_, sndbufsize_ = sfn["SO_RCVBUF"], sfn["SO_SNDBUF"]
    t_maxseg__, snd_cwnd_ = cbd["t_maxseg"][1], cbd["snd_cwnd"][1]
    sf_ = sf_expanded(h["arch"])  # funupd_list writes the same numbers back

    # Advertised window: rcv_window = calculate_bsd_rcv_wnd sf' tcp_sock
    # (15129, auxFns 445). The receive queue is empty.
    rcv_window = calculate_bsd_rcv_wnd_ref(sfn, cb, 0)

    # Urgent block (15201-15229): URG = F takes the else arm in full.
    rcv_up_ = seq32(seq_[1] + 1)
    rcvurp_, iobc_, data_deoobed = NONE, atom("NO_OOBDATA"), lst()

    # Data processing (15235-15241): no payload rides on the SYN,ACK.
    data_ = lst()
    rcv_nxt_ = seq32(seq_[1] + 1 + len(data_[1]))  # +1 for the SYN
    rcv_wnd_ = num(rcv_window[1] - len(data_[1]))

    # RTT sample and timers (15131-15197): connect_1 stamped
    # t_rttseg = Some (L ts0 seq0). ack > seq0 selects the sample branch:
    # emission_time = Some ts0, t_rttseg' = None, and
    # t_rttinf' = update_rtt (real_of_int (ticks - ts0) / HZ). The ack
    # covers snd_max, so tt_rexmt' = None.
    tr = cbd["t_rttseg"]
    assert tr[0] == "ctor" and tr[1] == "Some", "connect_1 stamped t_rttseg"
    ts0, seq0 = tr[2][0][1][0], tr[2][0][1][1]
    assert ack[1] > seq0[1], "emission_time = Some ts0"
    rtt = num((ticks - ts0[1]) // HZ_V)  # real_of_int truncates
    t_rttinf_ = update_rtt_ref(rtt, cbd["t_rttinf"])
    t_rttseg_, t_softerror_ = NONE, NONE
    assert ack[1] == cbd["snd_max"][1], "acked everything"
    tt_rexmt_ = NONE

    # Conclusion record update (15243-15287), field by field.
    c2 = dict(cb[1])
    c2.update(
        tt_rexmt=tt_rexmt_,
        t_idletime=num(0),  # stopwatch_zero (params 277): real part 0
        tt_keep=some(ctor("Timed", atom("unit"), num(ticks + TCPTV_KEEP_IDLE_V))),
        tt_conn_est=NONE,
        tt_delack=NONE,
        snd_una=uwo(cbd["snd_una"], ack, True),
        snd_nxt=uwo(cbd["snd_nxt"], ack, p["cs"] == boo(True)),
        snd_max=uwo(
            cbd["snd_max"], ack, p["cs"] == boo(True) and ack[1] > cbd["snd_max"][1]
        ),
        snd_wl1=seq32(seq_[1] + 1),  # ACK holds (15255)
        snd_wl2=uwo(cbd["snd_wl2"], ack, True),
        snd_wnd=num(win),  # 15257: scaling ignored on a SYN segment
        rcv_scale=rcv_scale_,
        snd_scale=snd_scale_,
        tf_doing_ws=doing_ws_,
        irs=seq_,
        rcv_nxt=rcv_nxt_,
        rcv_wnd=rcv_wnd_,
        tf_rxwin0sent=boo(rcv_wnd_[1] == 0),
        rcv_adv=seq32(rcv_nxt_[1] + (((rcv_wnd_[1] >> 0) << 0) & 0xFFFFFFFF)),
        rcv_up=rcv_up_,
        t_maxseg=num(t_maxseg__),
        ts_recent=cbd["ts_recent"],  # ts = None arm (15276-15278)
        last_ack_sent=rcv_nxt_,
        t_softerror=t_softerror_,
        t_rttseg=t_rttseg_,
        t_rttinf=t_rttinf_,
        tf_req_tstmp=doing_tstmp_,
        tf_doing_tstmp=doing_tstmp_,
    )
    # snd_cwnd (15259-15264): the clamp applies only when ack > iss + 1.
    c2["snd_cwnd"] = (
        num(min(snd_cwnd_, (65535 << snd_scale_[1])))
        if ack[1] > cbd["iss"][1] + 1
        else num(snd_cwnd_)
    )
    cb_ = rec(**c2)

    # seg' and oq': make_ack_segment cb''' F on the BSD arm (15318; the
    # cb''' rewrite at 15306-15311 only fires on Linux), then
    # enqueue_or_fail (15333) appends Timed (TCP seg') (ticks + 1): the
    # outqueue_timer deadline (PRE 694/845, doqmax = 1 s, params 218).
    # The success branch is the pinned witness: es' = es, cb'' = cb'''.
    seg_ = make_ack_segment_ref(cb_, False, (i1, i2, p1, p2))
    oq_ = lst(ctor("Timed", ctor("TCP", seg_), num(ticks + DOQMAX_V)))
    cb__ = cb_

    # SYN_SENT + SYN,ACK: the state moves to ESTABLISHED (state transition
    # diagram encoding in di3_ststuff/deliver_in_2); cantrcvmore' follows
    # FIN_discard = F; es' = es (no error).
    st_ = atom("ESTABLISHED")
    cantrcvmore_ = boo(False)

    lines += [
        f"wit win_ {fmt(num(win_))}",
        f"wit ws_ {fmt(NONE)}",
        f"wit urp_ {fmt(num(0))}",
        f"wit mss_ {fmt(NONE)}",
        f"wit PSH_discard {fmt(boo(False))}",
        f"wit win {fmt(num(win))}",
        f"wit ws {fmt(NONE)}",
        f"wit urp {fmt(num(0))}",
        f"wit mss {fmt(NONE)}",
        f"wit seq {fmt(seq_)}",
        f"wit ack {fmt(ack)}",
        f"wit URG {fmt(boo(False))}",
        f"wit ACK {fmt(boo(True))}",
        f"wit FIN {fmt(boo(False))}",
        f"wit ts {fmt(NONE)}",
        f"wit data {fmt(lst())}",
        f"wit rcv_up' {fmt(rcv_up_)}",
        f"wit rcvurp' {fmt(NONE)}",
        f"wit iobc' {fmt(iobc_)}",
        f"wit data_deoobed {fmt(data_deoobed)}",
        f"wit seg' {fmt(seg_)}",
        f"wit cb'' {fmt(cb__)}",
        f"wit oq' {fmt(oq_)}",
        f"wit tt_rexmt' {fmt(tt_rexmt_)}",
        f"wit st' {fmt(st_)}",
        f"wit cantrcvmore' {fmt(cantrcvmore_)}",
    ]
    lines.append("ev deliver")
    lines.append("expect deliver_in_2")

    # Post-state: socks' = socks |++ (sid, sock'); iq' is the dequeued
    # tail; the action rebuilds the socket from the bound names.
    sock2 = sock_build(
        p,
        sf=sf_,
        cs=p["cs"],
        cr=cantrcvmore_,
        es=p["es"],
        pr=tcp_sock_build(t, st=st_, cb=cb__, rcvq=data_),
    )
    h["socks"] = map_set(h["socks"], sid, sock2)
    h["iq"] = lst()
    h["oq"] = oq_
    for field in ("socks", "iq", "oq"):
        lines.append(f"snap {field}={fmt(h[field])}")


def seg_mss(seg):
    for k, v in seg[1]:
        if k == "mss":
            return v
    raise KeyError("mss")


def step_deliver_in3(h, tid, lines):
    """deliver_in_3 (TCP1_hostLTS.lem 15516): one in-order in-window data
    segment in ESTABLISHED. The relational-monad chain di3_topstuff **>
    di3_ackstuff **> di3_datastuff **> di3_ststuff composes under a
    dynamic head; the trace's holes line trusts it, in the HOL-witness
    class used for the nondet holes elsewhere, and this reference derives
    the chain output from the helper definitions themselves."""
    sid = h["socks"][1][0][0]
    p = sock_parts(map_get(h["socks"], sid))
    t = tcp_sock_parts(p["pr"])
    cb = t["cb"]
    cbd = dict(cb[1])
    ticks = h["ticks"][1]
    assert t["st"] == atom("ESTABLISHED")

    # The segment: in-order payload (65 66) at rcv_nxt, acknowledging
    # nothing new, window open, no options, URG and FIN clear.
    i1, p1, i2, p2 = p["is1"][2][0], p["p1"][2][0], p["is2"][2][0], p["p2"][2][0]
    data = lst(num(65), num(66))
    seq_ = cbd["rcv_nxt"]  # seq = seg.seq (+0, SYN = F) per hostLTS 889
    ack = cbd["snd_una"]
    win_ = cbd["rcv_wnd"][1]  # the peer advertises our full window back
    seg = rec(
        is1=some(i2),
        is2=some(i1),
        ps1=some(p2),
        ps2=some(p1),
        seq=seq_,
        ack=ack,
        URG=boo(False),
        ACK=boo(True),
        PSH=boo(True),
        RST=boo(False),
        SYN=boo(False),
        FIN=boo(False),
        win=num(win_),
        ws=NONE,
        urp=num(0),
        mss=NONE,
        tcpSegment_ts=NONE,
        data=data,
    )
    h["iq"] = lst(ctor("Timed", ctor("TCP", seg), SCHED))
    lines.append(f"set iq={fmt(h['iq'])}")

    win = win_ << cbd["snd_scale"][1]  # hostLTS 892: scaled by snd_scale = 0

    # di3_ackstuff: ack = snd_una acknowledges nothing new, so snd_una,
    # snd_cwnd, tt_rexmt and t_dupacks are unchanged (hostLTS 442+ only
    # moves them when snd_una < ack <= snd_max).

    # di3_datastuff header (hostLTS 905-941):
    # bsd_fast_path needs cb.snd_wnd = win; the peer window differs, so the
    # fast path is not taken and the window-update premise is examined.
    fast_path = cbd["snd_wnd"] == num(win)
    seq_trimmed = seq32(
        max(seq_[1], min(cbd["rcv_nxt"][1], (seq_[1] + len(data[1])) & 0xFFFFFFFF))
    )
    update_send_window = (
        not fast_path
        and True  # seg.ACK
        and seq_[1] <= ((cbd["rcv_nxt"][1] + cbd["rcv_wnd"][1]) & 0xFFFFFFFF)
        and (
            cbd["snd_wl1"][1] < seq_[1]
            or (
                cbd["snd_wl1"][1] == seq_[1]
                and (
                    cbd["snd_wl2"][1] < ack[1]
                    or (cbd["snd_wl2"][1] == ack[1] and win > cbd["snd_wnd"][1])
                )
            )
        )
    )

    # Case (1) in di3_datastuff_really (hostLTS 705-770): in-order,
    # in-window, window open.
    assert seq_trimmed == cbd["rcv_nxt"]
    assert (seq_[1] + len(data[1])) > cbd["rcv_nxt"][1]
    assert cbd["rcv_wnd"][1] > 0
    have_stuff = len(data[1]) > 0
    delay_ack = (
        t["st"] == atom("ESTABLISHED")  # ESTABLISHED is in the delay set
        and have_stuff
        and True  # not FIN_trimmed
        and cbd["t_segq"] == lst()
        and cbd["tf_rxwin0sent"] == boo(False)
        and cbd["tt_delack"] == NONE
    )
    assert delay_ack, "connected, new data, no FIN, empty reassembly queue"
    rcvq3 = lst(*[*t["rcvq"][1], *data[1]])  # APPEND tcp_sock.rcvq data_reass
    rcv_nxt3 = seq32(cbd["rcv_nxt"][1] + len(data[1]))  # len_reass = 2
    rcv_wnd3 = num(cbd["rcv_wnd"][1] - len(data[1]))  # rcv_wnd - LENGTH data_reass

    c3 = dict(cb[1])
    # The window write-back (hostLTS 953-955) with updated_by_onlywhen:
    c3["snd_wnd"] = uwo(cbd["snd_wnd"], num(win), update_send_window)
    c3["snd_wl1"] = uwo(cbd["snd_wl1"], seq_trimmed, update_send_window)
    c3["snd_wl2"] = uwo(cbd["snd_wl2"], ack, update_send_window)
    # No urgent data: rcv_up, rcvurp and iobc are pulled along unchanged
    # (hostLTS 629-706 fast-path arm requires bsd_fast_path or URG).
    c3["rcv_nxt"] = rcv_nxt3
    c3["rcv_wnd"] = rcv_wnd3
    c3["t_segq"] = lst()  # tcp_reass_prune leaves nothing (hostLTS 748)
    c3["tt_delack"] = uwo(
        cbd["tt_delack"],
        some(ctor("Timed", atom("unit"), num(ticks + TCPTV_DELACK_V))),
        delay_ack,
    )
    c3["tf_shouldacknow"] = uwo(cbd["tf_shouldacknow"], boo(False), have_stuff)
    # update_idle (auxFns 2133) in di3_topstuff: the idle clock resets to
    # stopwatch_zero and the keep-alive restarts for ESTABLISHED.
    c3["t_idletime"] = num(0)
    c3["tt_keep"] = some(ctor("Timed", atom("unit"), num(ticks + TCPTV_KEEP_IDLE_V)))
    # di3_ststuff: ESTABLISHED with FIN_reass = F and ourfinisacked = F
    # leaves the state alone (hostLTS 971+).

    sock3 = sock_build(
        p, pr=tcp_sock_build(t, st=atom("ESTABLISHED"), cb=rec(**c3), rcvq=rcvq3)
    )
    outsegs = lst()  # delay_ack holds, so the chain emits no segment
    bndlm_ = h["bndlm"]  # nothing binds
    oq2 = lst(*[*h["oq"][1], *outsegs[1]])  # enqueue_oq_list_qinfo (15666)
    lines += [
        f"wit win_ {fmt(num(win_))}",
        f"wit ws_discard {fmt(NONE)}",
        f"wit mss_discard {fmt(NONE)}",
        f"wit urp_ {fmt(num(0))}",
        f"wit win {fmt(num(win))}",
        f"wit urp {fmt(num(0))}",
        f"wit seq {fmt(seq_)}",
        f"wit ack {fmt(ack)}",
        f"wit SYN {fmt(boo(False))}",
        f"wit URG {fmt(boo(False))}",
        f"wit ACK {fmt(boo(True))}",
        f"wit PSH {fmt(boo(True))}",
        f"wit FIN {fmt(boo(False))}",
        f"wit ts {fmt(NONE)}",
        f"wit data {fmt(data)}",
        f"wit sock' {fmt(sock3)}",
        f"wit outsegs {fmt(outsegs)}",
        f"wit bndlm' {fmt(bndlm_)}",
        f"wit oq' {fmt(oq2)}",
    ]
    lines.append("ev deliver")
    lines.append("expect deliver_in_3")
    h["socks"] = map_set(h["socks"], sid, sock3)
    h["iq"] = lst()
    h["oq"] = oq2
    for field in ("socks", "iq", "oq"):
        lines.append(f"snap {field}={fmt(h[field])}")


def scenario_data_transfer():
    lines = header(
        "Pinned trace: data transfer over an established connection. The"
        " connect_1 prefix opens the connection; deliver_in_2 completes it"
        " on the SYN,ACK; deliver_in_3 delivers one in-window data segment"
        " on the delay-ACK arm. deliver_in_2's exists holes (segment"
        " destructuring, urgent block) and its nondet make_ack_segment/"
        " enqueue_or_fail block are trusted HOL-style: the trace pins their"
        " witnesses, each derived from the pinned rule text here. The"
        " deliver_in_3 relational-monad chain (di3_topstuff, di3_ackstuff,"
        " di3_datastuff, di3_ststuff) composes under a dynamic head; the"
        " nondet trust covers it, and its output sock' is derived from the"
        " helper definitions. The integral clock model truncates"
        " TCPTV_DELACK (1/10 s) to 0 and reads outqueue_timer as ticks + 1"
        " (doqmax = 1 s). The ticket title names this scenario"
        " deliver_in_1; in the pinned Lem the completing step is"
        " deliver_in_2 (SYN,ACK in SYN_SENT) and the data step is"
        " deliver_in_3.",
        holes="forall exists nondet",
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    lines.append("# socket(SOCK_STREAM) on thread 1: rule socket_1")
    step_socket(h, tid, atom("SOCK_STREAM"), lines)
    lines += ["", "# bind(fd 0, Some (IP 10), Some (Port 2000)): rule bind_1."]
    step_bind(
        h,
        tid,
        ctor("FD", num(0)),
        some(ctor("IP", num(10))),
        some(ctor("Port", num(2000))),
        ctor("Port", num(2000)),
        lines,
    )
    lines += ["", "# return(): rule return_1 resumes the thread."]
    step_return(h, tid, lines)
    lines += [
        "",
        "# connect(fd 0, Some (IP 9), Some (Port 80)): rule connect_1,",
        "# blocking branch. iss = 1000 is the pinned nondeterministic choice.",
    ]
    step_connect_active(
        h,
        tid,
        ctor("FD", num(0)),
        ctor("IP", num(9)),
        ctor("Port", num(80)),
        num(1000),
        lines,
    )
    lines += [
        "",
        "# deliver_in_2: the peer answers with SYN,ACK from ISN 0 and window",
        "# 2048, carrying neither the window-scale nor the timestamp option.",
        "# The rule destructures the segment inside an exists hole and its",
        "# make_ack_segment/enqueue_or_fail block is the nondet hole whose",
        "# output witnesses seg', cb'' and oq' the trace pins.",
    ]
    step_deliver_in2(h, tid, num(0), 2048, lines)
    lines += [
        "",
        "# deliver_in_3: one in-order in-window data segment (65 66) at seq",
        "# 1, acknowledging nothing new. The chain is trusted; the reference",
        "# derives sock' from di3_datastuff case (1) and update_idle:",
        "# rcv_nxt 3, rcv_wnd 57344 - 2, snd_wnd 57344 through the",
        "# window-update premise, tt_delack on, tf_shouldacknow off, and a",
        "# restarted tt_keep at TCPTV_KEEP_IDLE.",
    ]
    step_deliver_in3(h, tid, lines)
    return "\n".join(lines) + "\n"


def scenario_connect_active():
    lines = header(
        "Pinned trace: connect_1 opens an active connection: socket_1, bind_1,"
        " then the SYN_SENT transition on a blocking FreeBSD socket. The"
        " make_syn_segment / rollback_tcp_output / enqueue_oq_list_qinfo chain"
        " is one nondeterministic hole: the trace pins its witnesses (oq' = [],"
        " es' = None, cb''' = cb'), matching the HOL checker witness style; the"
        " SYN segment bytes are not derived here. The forall trust covers the"
        " no-address-clash premise; the exists trust covers the enqueue clause.",
        holes="forall exists nondet",
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    lines.append("# socket(SOCK_STREAM) on thread 1: rule socket_1")
    step_socket(h, tid, atom("SOCK_STREAM"), lines)
    lines += [
        "",
        "# bind(fd 0, Some (IP 10), Some (Port 2000)): rule bind_1.",
    ]
    step_bind(
        h,
        tid,
        ctor("FD", num(0)),
        some(ctor("IP", num(10))),
        some(ctor("Port", num(2000))),
        ctor("Port", num(2000)),
        lines,
    )
    lines += ["", "# return(): rule return_1 resumes the thread."]
    step_return(h, tid, lines)
    lines += [
        "",
        "# connect(fd 0, Some (IP 9), Some (Port 80)): rule connect_1, blocking",
        "# branch. iss = 1000 is the pinned nondeterministic choice; rcv_wnd =",
        "# 57344 is sf_default_n SO_RCVBUF for FreeBSD (the upper bound).",
    ]
    step_connect_active(
        h,
        tid,
        ctor("FD", num(0)),
        ctor("IP", num(9)),
        ctor("Port", num(80)),
        num(1000),
        lines,
    )
    return "\n".join(lines) + "\n"


def _prefix_established(h, tid, lines):
    """The connect_1 / deliver_in_2 / deliver_in_3 prefix shared by the timer
    scenarios: it ends in ESTABLISHED with one queued acknowledgement."""
    lines.append("# socket(SOCK_STREAM) on thread 1: rule socket_1")
    step_socket(h, tid, atom("SOCK_STREAM"), lines)
    lines += ["", "# bind(fd 0, Some (IP 10), Some (Port 2000)): rule bind_1."]
    step_bind(
        h,
        tid,
        ctor("FD", num(0)),
        some(ctor("IP", num(10))),
        some(ctor("Port", num(2000))),
        ctor("Port", num(2000)),
        lines,
    )
    lines += ["", "# return(): rule return_1 resumes the thread."]
    step_return(h, tid, lines)
    lines += [
        "",
        "# connect(fd 0, Some (IP 9), Some (Port 80)): rule connect_1,",
        "# blocking branch. iss = 1000 is the pinned nondeterministic choice.",
    ]
    step_connect_active(
        h,
        tid,
        ctor("FD", num(0)),
        ctor("IP", num(9)),
        ctor("Port", num(80)),
        num(1000),
        lines,
    )
    lines += [
        "",
        "# deliver_in_2: the peer answers with SYN,ACK from ISN 0 and window",
        "# 2048. Its exists holes are trusted and its witnesses pinned.",
    ]
    step_deliver_in2(h, tid, num(0), 2048, lines)
    lines += [
        "",
        "# deliver_in_3: one in-order in-window data segment (65 66) at seq 1.",
        "# The chain is trusted; sock' comes from di3_datastuff case (1) and",
        "# update_idle. The arm takes the delayed-ACK path, so tt_delack and",
        "# tt_keep are planted and no segment is emitted here.",
    ]
    step_deliver_in3(h, tid, lines)


def _plant_direct_timer(h, lines, updates, sndq, state=atom("ESTABLISHED")):
    """Plant a complete connected socket without a socket-call prefix."""
    cb_values = dict(initial_cb()[1])
    cb_values.update(updates)
    tcp = ctor(
        "TCP_Sock",
        state,
        rec(**cb_values),
        NONE,
        sndq,
        NONE,
        lst(),
        NONE,
        atom("NO_OOBDATA"),
    )
    sock = ctor(
        "Sock",
        some(ctor("FID", num(0))),
        sf_default(h["arch"], atom("SOCK_STREAM")),
        some(ctor("IP", num(10))),
        some(ctor("Port", num(2000))),
        some(ctor("IP", num(9))),
        some(ctor("Port", num(80))),
        NONE,
        boo(False),
        boo(False),
        ctor("TCP_PROTO", tcp),
    )
    h["socks"] = fmap((ctor("SID", num(0)), sock))
    h["oq"] = lst()
    h["ticks"] = num(0)
    lines += [f"set socks={fmt(h['socks'])}", "set oq=(L)"]


def scenario_timer_delack():
    lines = header(
        "Pinned trace: the delayed-ACK timer emits its acknowledgement from"
        " the model. The connect/deliver prefix ends in ESTABLISHED with"
        " tt_delack planted; timer_tt_delack_1 then calls tcp_output_really"
        " (TCP1_auxFns.lem 1718), which derives the segment and the post-state"
        " control block inside the rule, and enqueue_or_fail_sock routes it"
        " through test_outroute and queue it. No output witness is pinned:"
        " the D model computes the segment itself. The host gets one up"
        " interface and one host route so the routing test succeeds.",
        holes="forall exists nondet",
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    _prefix_established(h, tid, lines)
    lines += [
        "",
        "# timer_tt_delack_1: the delayed-ACK timer expires at tick 0",
        "# (TCPTV_DELACK truncates to 0). The model derives the ACK segment:",
        "# seq = snd_nxt 1001, ack = rcv_nxt 3, win = 57342, no data.",
    ]
    step_timer_delack(h, lines)
    return "\n".join(lines) + "\n"


def scenario_timer_keep():
    lines = header(
        "Pinned trace: the keep-alive timer probes an idle connection. The"
        " delayed-ACK step first clears tt_delack, which would otherwise win"
        " the same tick; then timer_tt_keep_1 fires at TCPTV_KEEP_IDLE and"
        " rearms tt_keep at TCPTV_KEEPINTVL. The probe segment is the rule's"
        " exists witness: the trace pins it with the fields the rule text"
        " fixes (seq = snd_una - 1, ack = rcv_nxt, ACK only, win = rcv_wnd >>"
        " rcv_scale, no data, no timestamp option), and the model derives the"
        " queue entry from enqueue_and_ignore_fail.",
        holes="forall exists nondet",
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    _prefix_established(h, tid, lines)
    lines += [
        "",
        "# timer_tt_delack_1 first: it clears tt_delack, which is armed at",
        "# tick 0 and would win the dispatch at this tick.",
    ]
    step_timer_delack(h, lines)
    lines += [
        "",
        "# timer_tt_keep_1: the keep-alive timer expires at tick 7200",
        "# (TCPTV_KEEP_IDLE). The probe carries no data; tt_keep rearms at",
        "# slow_timer TCPTV_KEEPINTVL = 75 and last_ack_sent follows the probe.",
    ]
    step_timer_keep(h, lines)
    return "\n".join(lines) + "\n"


def scenario_timer_fin_wait_2():
    lines = header(
        "Pinned trace: timer_tt_fin_wait_2_1 closes a FIN_WAIT_2 socket at"
        " the TCPTV_MAXIDLE expiry. The BSD tcp_close action clears the local"
        " quad, closes the protocol record, empties sndq, and resets timers."
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    expiry = 8 * TCPTV_KEEPINTVL_V  # TCPTV_MAXIDLE = 8 * 75 = 600
    cb = rec(
        tt_fin_wait_2=some(ctor("Timed", atom("unit"), num(expiry))),
        tt_2msl=NONE,
        tt_conn_est=NONE,
        tt_delack=NONE,
        tt_keep=NONE,
        tt_rexmt=NONE,
    )
    sock = rec(
        pr=ctor("TCP_PROTO", rec(st=atom("FIN_WAIT_2"), cb=cb)),
        cantrcvmore=boo(False),
        cantsndmore=boo(False),
    )
    h["socks"] = fmap((ctor("SID", num(0)), sock))
    lines.append(f"# A FIN_WAIT_2 socket with tt_fin_wait_2 planted at tick {expiry}.")
    step_timer_fin_wait_2(h, tid, expiry, lines)
    return "\n".join(lines) + "\n"


def scenario_timer_rexmt():
    lines = header(
        "Pinned trace: timer_tt_rexmt_1 emits the BSD LISTEN phantom segment."
        " The planted Rexmt shift is 1, so the next shift is 2. The reference"
        " derives the backoff, congestion-control updates, segment, and enqueue"
        " result from the Lem rule text.",
        holes="forall exists nondet",
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    ri = rec(
        **{
            **dict(get(initial_cb(), "t_rttinf")[1]),
            "tf_srtt_valid": boo(True),
            "t_srtt": num(3),
            "t_rttvar": num(0),
            "t_rttmin": num(1),
            "t_lastshift": num(1),
        }
    )
    updates = {
        "t_badrxtwin": atom("TimeWindowClosed"),
        "t_rttinf": ri,
        "tt_2msl": NONE,
        "tt_conn_est": NONE,
        "tt_delack": NONE,
        "tt_fin_wait_2": NONE,
        "tt_keep": NONE,
        "tt_rexmt": some(ctor("Timed", lst(atom("Rexmt"), num(1)), num(20))),
        "snd_una": num(1001),
        "snd_nxt": num(1005),
        "snd_max": num(1005),
        "snd_wnd": num(57344),
        "rcv_nxt": num(3),
        "rcv_adv": num(57345),
        "rcv_wnd": num(57344),
        "rcv_up": num(1),
        "last_ack_sent": num(1),
        "iss": num(1000),
        "t_advmss": some(num(1460)),
        "t_idletime": num(0),
        "t_rttseg": NONE,
    }
    _plant_direct_timer(h, lines, updates, lst(), atom("LISTEN"))
    lines += [
        "",
        "# timer_tt_rexmt_1 at tick 20: shift 1 -> 2. The BSD LISTEN branch",
        "# emits a no-flag phantom segment and clears tt_rexmt because FIN = F.",
    ]
    step_timer_rexmt_listen(h, lines)
    return "\n".join(lines) + "\n"


def scenario_timer_persist():
    lines = header(
        "Pinned trace: timer_tt_persist_1 probes a zero send window. The"
        " reference rearms Persist with start_tt_persist and derives the"
        " one-byte window probe, post-output control block, and queue entry"
        " from the pinned output and enqueue relations.",
        holes="forall exists nondet",
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    tid = ctor("TID", num(1))
    ri = rec(
        **{
            **dict(get(initial_cb(), "t_rttinf")[1]),
            "tf_srtt_valid": boo(True),
            "t_srtt": num(3),
            "t_rttvar": num(0),
            "t_rttmin": num(1),
            "t_lastshift": num(0),
        }
    )
    updates = {
        "t_badrxtwin": atom("TimeWindowClosed"),
        "t_rttinf": ri,
        "tt_2msl": NONE,
        "tt_conn_est": NONE,
        "tt_delack": NONE,
        "tt_fin_wait_2": NONE,
        "tt_keep": NONE,
        "tt_rexmt": some(ctor("Timed", lst(atom("Persist"), num(0)), num(10))),
        "snd_una": num(1001),
        "snd_nxt": num(1001),
        "snd_max": num(1001),
        "snd_wnd": num(0),
        "t_idletime": num(0),
        "t_rttseg": NONE,
    }
    _plant_direct_timer(h, lines, updates, lst(num(1), num(2), num(3), num(4)))
    lines += [
        "",
        "# timer_tt_persist_1 at tick 10: win0 = 0 makes the probe window 1,",
        "# so one queued byte is emitted and Persist shifts from 0 to 1.",
    ]
    step_timer_persist(h, lines)
    return "\n".join(lines) + "\n"


def scenario_output_data():
    lines = header(
        "Pinned trace: deliver_out_1 emits and queues an established data segment.",
        holes="forall exists",
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    sid = ctor("SID", num(0))
    i1 = ctor("IP", num(10))
    i2 = ctor("IP", num(9))
    cb0 = initial_cb()
    cb0 = rec(
        **{
            **dict(cb0[1]),
            "iss": num(1000),
            "snd_una": num(1001),
            "snd_nxt": num(1001),
            "snd_max": num(2000),
            "snd_wnd": num(1024),
            "rcv_nxt": num(3),
            "rcv_adv": num(57344),
            "rcv_wnd": num(57341),
            "last_ack_sent": num(1),
            "rcv_scale": num(0),
            "tf_shouldacknow": boo(False),
            "tt_rexmt": NONE,
            "tt_delack": NONE,
            "tt_keep": some(ctor("Timed", atom("unit"), num(0))),
        }
    )
    t = tcp_sock_parts(ctor("TCP_PROTO", tcp_sock_closed()))
    t.update(
        st=atom("ESTABLISHED"),
        cb=cb0,
        lis=NONE,
        sndq=lst(num(1), num(2), num(3)),
        sndurp=NONE,
        rcvq=lst(),
        rcvurp=NONE,
        iobc=atom("NO_OOBDATA"),
    )
    p = dict(
        fid=some(ctor("FID", num(0))),
        sf=sf_default(h["arch"], atom("SOCK_STREAM")),
        is1=some(i1),
        p1=some(ctor("Port", num(2000))),
        is2=some(i2),
        p2=some(ctor("Port", num(80))),
        es=NONE,
        cs=boo(False),
        cr=boo(False),
        pr=tcp_sock_build(t),
    )
    h["socks"] = fmap((sid, sock_build(p)))
    h["oq"] = lst()
    lines.append(f"set socks={fmt(h['socks'])}")
    lines.append("set oq=(L)")
    # Reuse the independent output calculation. Its timer-driven event is
    # replaced by the deliver_out_1 driver after the route is installed.
    step_timer_output(h, lines, "deliver_out_1", "tt_keep", False)
    lines = ["ev output" if line == "ev time 0" else line for line in lines]
    return "\n".join(lines) + "\n"


def scenario_output_persist():
    lines = header(
        "Pinned trace: deliver_out_1 starts a persist timer without output.",
        holes="forall exists",
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    sid = ctor("SID", num(0))
    i1 = ctor("IP", num(10))
    i2 = ctor("IP", num(9))
    cb0 = initial_cb()
    cb0 = rec(
        **{
            **dict(cb0[1]),
            "iss": num(1000),
            "snd_una": num(1001),
            "snd_nxt": num(1001),
            "snd_max": num(2000),
            "snd_wnd": num(0),
            "rcv_nxt": num(3),
            "rcv_adv": num(57344),
            "rcv_wnd": num(57341),
            "last_ack_sent": num(1),
            "rcv_scale": num(0),
            "tf_shouldacknow": boo(False),
            "tt_rexmt": NONE,
            "tt_delack": NONE,
        }
    )
    t = tcp_sock_parts(ctor("TCP_PROTO", tcp_sock_closed()))
    t.update(
        st=atom("ESTABLISHED"),
        cb=cb0,
        lis=NONE,
        sndq=lst(num(1), num(2), num(3)),
        sndurp=NONE,
        rcvq=lst(),
        rcvurp=NONE,
        iobc=atom("NO_OOBDATA"),
    )
    p = dict(
        fid=some(ctor("FID", num(0))),
        sf=sf_default(h["arch"], atom("SOCK_STREAM")),
        is1=some(i1),
        p1=some(ctor("Port", num(2000))),
        is2=some(i2),
        p2=some(ctor("Port", num(80))),
        es=NONE,
        cs=boo(False),
        cr=boo(False),
        pr=tcp_sock_build(t),
    )
    h["socks"] = fmap((sid, sock_build(p)))
    h["ifds"] = fmap()
    h["rttab"] = lst()
    h["oq"] = lst()

    # No data fits in the zero send window. There is no window update,
    # urgent data, or immediate ACK, so do_output is false. A nonempty
    # send queue and no retransmit timer select the persist mutator.
    cbd = raw_fields(cb0)
    unused = min(cbd["snd_wnd"], cbd["snd_cwnd"]) - (
        (cbd["snd_nxt"] - cbd["snd_una"]) & 0xFFFFFFFF
    )
    have_data = cbd["snd_nxt"] < ((cbd["snd_una"] + len(t["sndq"][1])) & 0xFFFFFFFF)
    rcv_buf = sf_default_n(h["arch"], atom("SOCK_STREAM"), "SO_RCVBUF")
    window_delta = min(TCP_MAXWIN_V << cbd["rcv_scale"], rcv_buf) - (
        (cbd["rcv_adv"] - cbd["rcv_nxt"]) & 0xFFFFFFFF
    )
    need_update = window_delta >= 2 * cbd["t_maxseg"] or 2 * window_delta >= rcv_buf
    do_output = (have_data and unused > 0) or need_update or cbd["tf_shouldacknow"]
    assert not do_output and unused == 0 and have_data
    assert timer_mode(cbd["tt_rexmt"]) is None

    # start_tt_persist 0 uses the initial RTT estimate and clamps to 5.
    ri = raw_fields(cbd["t_rttinf"])
    base = max(ri["t_rttmin"], ri["t_srtt"] + 4 * ri["t_rttvar"])
    deadline = max(5, min(60, base))
    cb_final = rec(
        **{
            **dict(cb0[1]),
            "tt_rexmt": some(
                ctor("Timed", lst(atom("Persist"), num(0)), num(deadline))
            ),
        }
    )
    sock_final = sock_build(p, pr=tcp_sock_build(t, cb=cb_final))
    socks_final = map_set(h["socks"], sid, sock_final)
    lines += [
        f"set socks={fmt(h['socks'])}",
        "set ifds=(M)",
        "set rttab=(L)",
        "set oq=(L)",
        "ev output",
        "expect deliver_out_1",
        "snap oq=(L)",
        f"snap socks={fmt(socks_final)}",
    ]
    return "\n".join(lines) + "\n"


def scenario_output_route_rollback():
    lines = header(
        "Pinned trace: deliver_out_1 rolls back a SYN_SENT FIN after routing failure.",
        holes="forall exists",
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    sid = ctor("SID", num(0))
    i1 = ctor("IP", num(10))
    i2 = ctor("IP", num(9))
    cb0 = initial_cb()
    cb0 = rec(
        **{
            **dict(cb0[1]),
            "iss": num(1000),
            "snd_una": num(1001),
            "snd_nxt": num(1001),
            "snd_max": num(2000),
            "snd_wnd": num(1024),
            "rcv_nxt": num(3),
            "rcv_adv": num(57344),
            "rcv_wnd": num(57341),
            "last_ack_sent": num(1),
            "rcv_scale": num(0),
            "tf_shouldacknow": boo(True),
            "tf_rxwin0sent": boo(False),
            "t_rttseg": NONE,
            "t_softerror": NONE,
            "tt_delack": some(ctor("Timed", atom("unit"), num(0))),
            "tt_rexmt": some(ctor("Timed", lst(atom("Rexmt"), num(0)), num(20))),
        }
    )
    t = tcp_sock_parts(ctor("TCP_PROTO", tcp_sock_closed()))
    t.update(
        st=atom("SYN_SENT"),
        cb=cb0,
        lis=NONE,
        sndq=lst(),
        sndurp=NONE,
        rcvq=lst(),
        rcvurp=NONE,
        iobc=atom("NO_OOBDATA"),
    )
    p = dict(
        fid=some(ctor("FID", num(0))),
        sf=sf_default(h["arch"], atom("SOCK_STREAM")),
        is1=some(i1),
        p1=some(ctor("Port", num(2000))),
        is2=some(i2),
        p2=some(ctor("Port", num(80))),
        es=NONE,
        cs=boo(True),
        cr=boo(False),
        pr=tcp_sock_build(t),
    )
    sock = sock_build(p)
    h["socks"] = fmap((sid, sock))
    h["ifds"] = fmap()
    h["rttab"] = lst()
    h["oq"] = lst()

    # tcp_output_required (auxFns 1569-1660), evaluated independently.
    cbd = raw_fields(cb0)
    una, mx, nxt, iss = cbd["snd_una"], cbd["snd_max"], cbd["snd_nxt"], cbd["iss"]
    if mx == una and cbd["t_idletime"] >= computed_rxtcur(cbd["t_rttinf"]):
        cwnd = cbd["t_maxseg"] * (
            SS_FLTSZ_LOCAL_V if is_localnet(h["ifds"], i2) else SS_FLTSZ_V
        )
    else:
        cwnd = cbd["snd_cwnd"]
    win = min(cbd["snd_wnd"], cwnd)
    unused = win - ((nxt - una) & 0xFFFFFFFF)
    st = t["st"]
    fin_req = p["cs"][1] and st not in (atom("FIN_WAIT_2"), atom("TIME_WAIT"))
    syn_not_acked = st in (atom("SYN_SENT"), atom("SYN_RECEIVED"))
    last_seq = (una + len(t["sndq"][1])) & 0xFFFFFFFF
    last_fin_seq = (
        last_seq + (1 if fin_req else 0) + (1 if syn_not_acked else 0)
    ) & 0xFFFFFFFF
    have_data = nxt < last_seq
    have_data_or_fin = nxt < last_fin_seq
    rcv_buf = sf_default_n(h["arch"], atom("SOCK_STREAM"), "SO_RCVBUF")
    max_win = TCP_MAXWIN_V << cbd["rcv_scale"]
    first_edge = min(max_win, rcv_buf - len(t["rcvq"][1]))
    window_delta = first_edge - ((cbd["rcv_adv"] - cbd["rcv_nxt"]) & 0xFFFFFFFF)
    need_update = window_delta >= 2 * cbd["t_maxseg"] or 2 * window_delta >= rcv_buf
    do_output = (
        (have_data_or_fin and (not have_data or unused > 0))
        or need_update
        or t["sndurp"] != NONE
        or cbd["tf_shouldacknow"]
    )
    assert do_output
    assert not (not do_output and t["sndq"][1] and timer_mode(cbd["tt_rexmt"]) is None)

    # tcp_output_really (auxFns 1718-1898) for the empty send queue.
    sndq = t["sndq"][1]
    diff = (nxt - una) & 0xFFFFFFFF
    drop_n = diff if diff < len(sndq) else len(sndq)
    data_p = sndq[drop_n:]
    take = min(max(unused, 0), cbd["t_maxseg"])
    data = data_p[:take]
    fin = fin_req and ((nxt + len(data)) & 0xFFFFFFFF) >= last_seq
    ack_flag = not (fin and st == atom("SYN_SENT"))
    nxt_p = nxt
    if fin and (
        (
            ((nxt + len(data)) & 0xFFFFFFFF) == ((last_seq + 1) & 0xFFFFFFFF)
            and una != iss
        )
        or ((nxt - iss) & 0xFFFFFFFF) == 2
    ):
        nxt_p = (nxt - 1) & 0xFFFFFFFF
    psh = len(data) > 0 and ((nxt + len(data)) & 0xFFFFFFFF) == last_seq
    rcv_wnd_pp = max(
        (cbd["rcv_adv"] - cbd["rcv_nxt"]) & 0xFFFFFFFF,
        rcv_buf - len(t["rcvq"][1]),
    )
    avoid = (
        0 if rcv_wnd_pp < rcv_buf // 4 and rcv_wnd_pp < cbd["t_maxseg"] else rcv_wnd_pp
    )
    rcv_wnd_p = max(
        (cbd["rcv_adv"] - cbd["rcv_nxt"]) & 0xFFFFFFFF,
        min(max_win, avoid),
    )
    adv_win = rcv_wnd_p >> cbd["rcv_scale"]
    seg = rec(
        is1=p["is1"],
        is2=p["is2"],
        ps1=p["p1"],
        ps2=p["p2"],
        seq=num(nxt_p),
        ack=num(cbd["rcv_nxt"]),
        URG=boo(False),
        ACK=boo(ack_flag),
        PSH=boo(psh),
        RST=boo(False),
        SYN=boo(False),
        FIN=boo(fin),
        win=num(adv_win),
        ws=NONE,
        urp=num(0),
        mss=NONE,
        tcpSegment_ts=NONE,
        data=lst(*data),
    )
    assert fin and not ack_flag and adv_win == 57344

    # Post-output state, followed by rollback_tcp_output f0 and f1.
    nxt_pp = (nxt_p + len(data) + (1 if fin else 0)) & 0xFFFFFFFF
    mx_p = max(mx, nxt_pp)
    cb_post = rec(
        **{
            **dict(cb0[1]),
            "snd_cwnd": num(cwnd),
            "rcv_wnd": num(rcv_wnd_p),
            "tf_rxwin0sent": boo(rcv_wnd_p == 0),
            "tf_shouldacknow": boo(False),
            "snd_max": num(mx_p),
            "snd_nxt": num(nxt_pp),
            "tt_delack": NONE,
            "last_ack_sent": num(cbd["rcv_nxt"]),
            "rcv_adv": num((cbd["rcv_nxt"] + rcv_wnd_p) & 0xFFFFFFFF),
        }
    )
    cb_final = rec(
        **{
            **dict(cb_post[1]),
            "snd_nxt": num(una),
            "tt_delack": dict(cb0[1])["tt_delack"],
            "last_ack_sent": num(cbd["last_ack_sent"]),
            "rcv_adv": num(cbd["rcv_adv"]),
            "t_softerror": some(atom("EHOSTUNREACH")),
        }
    )
    sock_final = sock_build(p, pr=tcp_sock_build(t, st=st, cb=cb_final))
    socks_final = map_set(h["socks"], sid, sock_final)
    lines += [
        "# Empty rttab gives EHOSTUNREACH on FreeBSD. rcvdsyn is true",
        "# because the BSD SYN_SENT FIN leaves the state unchanged.",
        f"set socks={fmt(h['socks'])}",
        "set ifds=(M)",
        "set rttab=(L)",
        "set oq=(L)",
        "ev output",
        "expect deliver_out_1",
        "snap oq=(L)",
        f"snap socks={fmt(socks_final)}",
    ]
    return "\n".join(lines) + "\n"


def scenario_output_nonlocal():
    lines = header(
        "Pinned trace: deliver_out_99 emits a nonlocal UDP datagram.",
        holes="forall exists",
    )
    h = new_host("FreeBSD_4_6_RELEASE", "Unprivileged")
    i1 = ctor("IP", num(10))
    i2 = ctor("IP", num(9))
    ifid = ctor("ETH", num(0))
    ifd = rec(
        ipset=lst(i1),
        primary=i1,
        netmask=ctor("NETMASK", num(0xFF000000)),
        up=boo(True),
    )
    h["ifds"] = fmap((ifid, ifd))
    h["rttab"] = lst()
    h["ticks"] = num(0)
    udp = rec(
        udp_data=lst(),
        udp_is1=some(i1),
        udp_is2=some(i2),
        udp_ps1=some(ctor("Port", num(2000))),
        udp_ps2=some(ctor("Port", num(80))),
    )
    msg = ctor("UDP", udp)
    # The executable corpus uses a flattened list of Timed entries for
    # iq/oq. This is the established host encoding, not a literal HOL proof
    # of the timed(list msg) type declaration.
    h["oq"] = lst(ctor("Timed", msg, atom("sched_timer")))
    lines += [
        "# IP 9 is outside the interface ipset containing only IP 10.",
        f"set ifds={fmt(h['ifds'])}",
        "set rttab=(L)",
        f"set oq={fmt(h['oq'])}",
        "ev emit",
        f"expect deliver_out_99 {fmt(msg)}",
        "snap oq=(L)",
    ]
    return "\n".join(lines) + "\n"


SCENARIOS = {
    "output_data.trace": scenario_output_data,
    "output_persist.trace": scenario_output_persist,
    "output_route_rollback.trace": scenario_output_route_rollback,
    "output_nonlocal.trace": scenario_output_nonlocal,
    "socket_bind.trace": scenario_socket_bind,
    "socket_listen.trace": scenario_socket_listen,
    "thread_return.trace": scenario_thread_return,
    "dupfd_close.trace": scenario_dupfd_close,
    "connect_listening.trace": scenario_connect_listening,
    "dup_emfile.trace": scenario_dup_emfile,
    "timer_2msl.trace": scenario_timer_2msl,
    "handshake_timeout.trace": scenario_handshake_timeout,
    "rexmtsyn_exhausted.trace": scenario_rexmtsyn_exhausted,
    "deliver_drop.trace": scenario_deliver_drop,
    "connect_active.trace": scenario_connect_active,
    "data_transfer.trace": scenario_data_transfer,
    "timer_delack.trace": scenario_timer_delack,
    "timer_keep.trace": scenario_timer_keep,
    "timer_fin_wait_2.trace": scenario_timer_fin_wait_2,
    "timer_rexmt.trace": scenario_timer_rexmt,
    "timer_persist.trace": scenario_timer_persist,
}


def main(argv):
    if argv and argv[0] == "--check":
        bad = 0
        for name, fn in sorted(SCENARIOS.items()):
            want = fn()
            path = TRACES / name
            got = path.read_text() if path.exists() else ""
            if got != want:
                print(f"OUT OF DATE: {path}")
                bad += 1
            else:
                print(f"ok {path}")
        return 1 if bad else 0
    if argv and argv[0] == "emit":
        for name, fn in sorted(SCENARIOS.items()):
            sys.stdout.write(fn())
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

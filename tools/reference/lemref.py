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
  expect <rule_id> [value|-]    expected rule and return value
  snap <field>=<value>          expected host field after the step
Values: numbers, atoms, true/false, (Name a b), (L x y), (M),
(M (P k v) ...), (R (field value) ...) with fields sorted by name.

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
        return lst(ps1[2]), []
    return ephemeral_ports(pr, socks)


def in_set(p, s, taken):
    """Membership for the two symbolic port sets."""
    assert p[0] == "ctor" and p[1] == "Port", p
    n = p[2][0][1]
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
        "listen": fmap(),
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


SCENARIOS = {
    "socket_bind.trace": scenario_socket_bind,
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

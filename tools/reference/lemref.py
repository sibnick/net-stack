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
  set <field>=<value>          host configuration before the step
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
    """TCP_PROTO(TCP_Sock st cb lis rcvq isn sndq iss oo) positional."""
    assert pr[0] == "ctor" and pr[1] == "TCP_PROTO" and len(pr[2]) == 1, pr
    t = pr[2][0]
    assert t[0] == "ctor" and t[1] == "TCP_Sock" and len(t[2]) == 8, t
    st, cb, lis, rcvq, isn, sndq, iss, oo = t[2]
    return dict(st=st, cb=cb, lis=lis, rcvq=rcvq, isn=isn, sndq=sndq, iss=iss, oo=oo)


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
            f["rcvq"],
            f["isn"],
            f["sndq"],
            f["iss"],
            f["oo"],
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


def step_deliver_martian(h, tid, lines):
    """deliver_in_4: drop a segment whose source address is None."""
    i2 = ctor("IP", num(10))
    h["ifds"] = map_set(h["ifds"], i2, NONE)
    seg = rec(is1=NONE, is2=some(i2))
    dgram = ctor("TCP", seg)
    h["iq"] = lst(ctor("Timed", dgram, SCHED))
    lines.append(f"set ifds={fmt(h['ifds'])}")
    lines.append(f"set iq={fmt(h['iq'])}")
    # Guard derivation: dequeue_iq takes the head; is2 = Some i2 with
    # i2 IN local_ips(h.ifds); the martian disjunct holds because
    # is1 = None makes `not (is1 = None)` false.
    assert map_has(h["ifds"], i2)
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
SYN_BACKOFFS = (1, 1, 1, 1, 1, 2, 4, 8, 16, 32, 64, 64)  # first twelve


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


SCENARIOS = {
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

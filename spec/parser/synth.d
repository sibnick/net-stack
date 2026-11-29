/**
 * spec.parser.synth — Executable-semantics lowering for the NetKraft meta
 * compiler.
 *
 * Runs at Lem-parser runtime (not CTFE). Lowers the span-free synthesis
 * slice (built by spec.parser.ir) into flat integer tables and emits them
 * as D source text (spec/ast/synth_data.d). The CTFE compiler
 * (src/netkraft/meta/compiler.d) decodes integer tables only; it never parses JSON.
 * See ticket 2f97899685.
 *
 * Table model
 * -----------
 *   Strings   SYNTH_STRS      interned symbol/string pool
 *   Nodes     N_OP/A/B/S/CS/CL expression DAG node arena (parallel arrays);
 *             children of a node are SYNTH_KIDS[CS .. CS+CL]
 *   Kids      SYNTH_KIDS      shared child-id pool
 *   HoleVars  SYNTH_HV        free-variable string ids per hole node
 *   Guards    SYNTH_GUARDS    per-rule guard node ids (flat)
 *   Actions   A_KIND/A_FIELD/A_ROOT
 *   Mutations M_NAME/M_CTX/M_ROOT
 *   Rules     R_*             per-rule records (parallel arrays)
 *
 * SYNTH_ABI is the layout version; bump it on any change.
 */
module spec.parser.synth;

import std.array : Appender, appender;
import std.format : format, formattedWrite;
import std.json : JSONType, JSONValue;

enum uint SYNTH_ABI = 1;

// ---------------------------------------------------------------------------
// Node opcodes (names mirrored by src/netkraft/meta/compiler.d)
// ---------------------------------------------------------------------------

enum : ubyte
{
    N_FALSE = 0, // constant-false guard leaf
    N_TRUE, // constant-true leaf
    N_LIT, // A = raw text, B = sort (string pool ids)
    N_BOUND, // A = bound variable name
    N_FREE, // A = unbound free variable (never survives synthesis)
    N_CLOSED, // A = closed-world symbol (ctor/param/basis/tcpstate)
    N_OPAQUE, // A = head outside the extracted vocabulary (runtime callback)
    N_APP, // kids = [head, args...]
    N_BINOP, // S = op; kids = [left, right]
    N_UNOP, // S = op; kids = [operand]
    N_ITE, // kids = [cond, then, else]
    N_FIELD, // S = field name; kids = [target]
    N_RECORD, // kids = (name, value) pairs
    N_RECUP, // kids = [base, (name, value) pairs...]
    N_NAME, // A = field name marker (record / pat_record pairing)
    N_TUPLE, // kids = elems
    N_LIST, // kids = elems
    N_SET, // kids = elems
    N_LET, // kids = [pat, value, body]
    N_MATCH, // kids = [scrutinee, arms...]
    N_ARM, // kids = [pat, body]
    N_HOLE, // S = hole kind; A/B = SYNTH_HV range of free vars
    // patterns
    N_PCON, // S = constructor name; kids = args
    N_PBOUND, // A = binder name
    N_PWILD,
    N_PPLIT, // A = literal text, B = sort
    N_PTUPLE, // kids = elems
    N_PCONS, // kids = [head, tail]
    N_PRECORD, // kids = (name, pat) pairs
    N_PBIND, // kids = [sub] ; A = binder name
    N_SETCOMP // A = comp var name; kids = [pred]; bounded integer set
}

/// Record field names the runtime model and the Python reference need
/// for values built outside the rule text (initial_cb, Timer, host
/// params, tcpSegment). They must exist in SYNTH_STRS so record
/// field-name arenas can reference them.
enum string[] AUX_NAMES = [
        // tcpcb fields (TCP1_hostTypes.lem; initial_cb in TCP1_auxFns.lem)
        "t_segq", "tf_needfin", "tf_shouldacknow", "snd_una", "snd_max",
        "snd_nxt", "snd_wl1", "snd_wl2", "iss", "snd_wnd",
        "snd_cwnd", "snd_ssthresh", "rcv_wnd", "tf_rxwin0sent", "rcv_nxt",
        "rcv_up", "irs", "rcv_adv", "snd_recover", "t_maxseg", "t_advmss",
        "t_rttseg", "t_rttinf", "t_dupacks", "t_idletime", "t_softerror",
        "snd_scale", "rcv_scale", "request_r_scale", "tf_doing_ws",
        "ts_recent", "tf_req_tstmp", "tf_doing_tstmp", "last_ack_sent",
        "bsd_cantconnect", "snd_cwnd_prev", "snd_ssthresh_prev",
        "t_badrxtwin",
        // tcp_rttinf fields
        "t_rttupdated", "tf_srtt_valid", "t_srtt", "t_rttvar", "t_rttmin",
        "t_lastrtt", "t_lastshift", "t_wassyn",
        // Timer / Ticker fields (TCP1_timers.lem)
        "early", "deadline_min", "deadline_max", "remdr", "intvlmin", "intvlmax",
        // host params fields used by autobind (TCP1_hostTypes.lem)
        "min_eph_port", "max_eph_port", "params",
        // tcpSegment fields (TCP1_netTypes.lem)
        "tcpSegment_ts", "urp", "seq", "ack", "URG", "ACK", "PSH", "RST",
        "SYN", "FIN",
        // listener record (listen_1)
        "q0", "q", "qlimit",
        // routing table + interface descriptor fields
        // (TCP1_preHostTypes.lem 132-142) and the control-block clock
        // fields, needed by the timer output rules (ticket 531cc82d4b).
        "destination_ip", "destination_netmask", "ipset", "primary", "netmask",
        "t_rttclock", "t_rcvtime",
    ];

// Hole kinds (string pool values in S).
enum string HOLE_EXISTS = "exists";
enum string HOLE_FORALL = "forall";
enum string HOLE_FUN = "fun";
enum string HOLE_SETCOMP = "set_comp";
enum string HOLE_NONDET = "nondet";
enum string HOLE_DYNAMIC_APP = "dynamic_app";

// Rule dispositions.
enum : ubyte
{
    DISP_EXECUTABLE = 0,
    DISP_EXCLUDED = 1,
}

// Exclusion reason prefixes (full reason = prefix ":" detail).
enum string EX_EVENT = "event_unclassifiable";
enum string EX_FREEVAR = "unbound_free_variable";
enum string EX_UNSUPPORTED = "unsupported_construct";

// ---------------------------------------------------------------------------
// Interner + node arena
// ---------------------------------------------------------------------------

private final class Lower
{
    string[] strs;
    int[string] strIdx;
    int[] op, a, b, s; // node fields (parallel)
    int[] cstart, clen; // child span in kids
    int[] kids;
    int[] hv;

    int str(string x)
    {
        if (auto p = x in strIdx)
            return *p;
        int id = cast(int) strs.length;
        strs ~= x;
        strIdx[x] = id;
        return id;
    }

    int node(ubyte kind, int ia = -1, int ib = -1, int sym = -1, const int[] kidsArg = null)
    {
        int id = cast(int) op.length;
        op ~= kind;
        a ~= ia;
        b ~= ib;
        s ~= sym;
        if (kidsArg.length == 0)
        {
            cstart ~= -1;
            clen ~= 0;
        }
        else
        {
            cstart ~= cast(int) kids.length;
            clen ~= cast(int) kidsArg.length;
            kids ~= kidsArg;
        }
        return id;
    }

    int holeVars(const int[] varStrIds)
    {
        int start = cast(int) hv.length;
        hv ~= varStrIds;
        return start;
    }
}

// ---------------------------------------------------------------------------
// Vocabulary
// ---------------------------------------------------------------------------

private struct Vocab
{
    bool[string] closed;
}

private Vocab makeVocab(const JSONValue synthIr)
{
    Vocab v;
    auto voc = synthIr["vocabulary"];
    void addTable(string t)
    {
        foreach (name, _; voc[t].object)
            v.closed[name] = true;
    }

    addTable("ctors");
    addTable("params");
    addTable("basis");
    foreach (s; synthIr["data_model"]["tcp_states"].array)
        v.closed[s.str] = true;
    v.closed["T"] = true; // bool constructors
    v.closed["F"] = true;
    return v;
}

// ---------------------------------------------------------------------------
// Binder collection (global per rule; mirrors the parser's scoping)
// ---------------------------------------------------------------------------

private void addBinder(ref string[] binds, string n)
{
    if (n.length == 0)
        return;
    foreach (b; binds)
        if (b == n)
            return;
    binds ~= n;
}

private void collectBinders(const JSONValue x, ref string[] binds)
{
    if (x.type == JSONType.array)
    {
        foreach (item; x.array)
            collectBinders(item, binds);
        return;
    }
    if (x.type != JSONType.object)
        return;
    auto obj = x.object;
    string kind = "kind" in obj ? obj["kind"].str : "";
    if (kind == "pat_var" || kind == "pat_bind")
        addBinder(binds, obj["name"].str);
    if ((kind == "forall" || kind == "exists") && "vars" in obj)
        foreach (v; obj["vars"].array)
            addBinder(binds, v.str);
    if (kind == "set_comp" && "comp_var" in obj)
        addBinder(binds, obj["comp_var"].str);
    foreach (k, val; obj)
    {
        if (k != "span")
            collectBinders(val, binds);
    }
}

private bool isBound(ref string[] binds, string n)
{
    foreach (b; binds)
        if (b == n)
            return true;
    return false;
}

private bool isFail(string reason, string prefix)
{
    return reason.length >= prefix.length && reason[0 .. prefix.length] == prefix;
}

// ---------------------------------------------------------------------------
// Expression lowering
// ---------------------------------------------------------------------------

private struct Sink
{
    bool ok = true;
    string reason;
}

private int low(Lower L, ref const Vocab V, const JSONValue e, ref string[] binds, ref Sink snk)
{
    if (!snk.ok)
        return -1;
    if (e.type != JSONType.object)
    {
        snk.ok = false;
        snk.reason = EX_UNSUPPORTED ~ ":non_object";
        return -1;
    }
    auto obj = e.object;
    string kind = "kind" in obj ? obj["kind"].str : "";

    switch (kind)
    {
    case "lit":
        {
            string raw = "value" in obj ? obj["value"].str : "";
            string sort = "lit_type" in obj ? obj["lit_type"].str : "";
            if (sort == "bool")
                return raw == "T" ? L.node(N_TRUE) : L.node(N_FALSE);
            return L.node(N_LIT, L.str(raw), L.str(sort));
        }
    case "var":
        {
            string n = obj["name"].str;
            if (n == "T")
                return L.node(N_TRUE);
            if (n == "F")
                return L.node(N_FALSE);
            if (isBound(binds, n))
                return L.node(N_BOUND, L.str(n));
            if (n in V.closed)
                return L.node(N_CLOSED, L.str(n));
            snk.ok = false;
            snk.reason = EX_FREEVAR ~ ":" ~ n;
            return L.node(N_FREE, L.str(n));
        }
    case "app":
        {
            // Flatten the curried application spine: head-last collection.
            JSONValue[] args;
            JSONValue fn = obj["fn"];
            args ~= obj["arg"];
            while (fn.type == JSONType.object && "kind" in fn.object
                    && fn.object["kind"].str == "app")
            {
                args ~= fn.object["arg"];
                fn = fn.object["fn"];
            }
            int head;
            if (fn.type == JSONType.object && "kind" in fn.object && fn.object["kind"].str == "var")
            {
                string hn = fn.object["name"].str;
                if (hn == "mychoose" || hn == "ARB")
                    return hole(L, HOLE_NONDET, args, binds, snk);
                // An application head never constrains the environment: bind
                // name, closed symbol, or opaque runtime-callback symbol.
                if (isBound(binds, hn))
                    head = L.node(N_BOUND, L.str(hn));
                else if (hn in V.closed)
                    head = L.node(N_CLOSED, L.str(hn));
                else
                    head = L.node(N_OPAQUE, L.str(hn));
            }
            else if (fn.type == JSONType.object && "kind" in fn.object
                    && fn.object["kind"].str == "field")
            {
                // Field selection in function position, e.g. ff.b(O_NONBLOCK):
                // evaluate the field, then apply its value. A set-valued
                // field applied to an element is set membership (Lem).
                head = low(L, V, fn, binds, snk);
                if (!snk.ok)
                    return -1;
            }
            else
            {
                // dynamic head (lambda, partial application): opaque hole
                head = hole(L, HOLE_DYNAMIC_APP, [fn], binds, snk);
                if (!snk.ok)
                    return -1;
            }
            int[] kds = [head];
            foreach_reverse (x; args)
            {
                int n = low(L, V, x, binds, snk);
                if (!snk.ok)
                    return -1;
                kds ~= n;
            }
            return L.node(N_APP, -1, -1, -1, kds);
        }
    case "binop":
        {
            int l = low(L, V, obj["left"], binds, snk);
            if (!snk.ok)
                return -1;
            int r = low(L, V, obj["right"], binds, snk);
            if (!snk.ok)
                return -1;
            string op = obj["op"].str;
            if (op == "&&")
            {
                if (L.op[l] == N_FALSE || L.op[r] == N_FALSE)
                    return L.node(N_FALSE);
                if (L.op[l] == N_TRUE)
                    return r;
                if (L.op[r] == N_TRUE)
                    return l;
            }
            else if (op == "||")
            {
                if (L.op[l] == N_TRUE || L.op[r] == N_TRUE)
                    return L.node(N_TRUE);
                if (L.op[l] == N_FALSE)
                    return r;
                if (L.op[r] == N_FALSE)
                    return l;
            }
            return L.node(N_BINOP, -1, -1, L.str(op), [l, r]);
        }
    case "unop":
        {
            int x = low(L, V, obj["operand"], binds, snk);
            if (!snk.ok)
                return -1;
            if (obj["op"].str == "not")
            {
                if (L.op[x] == N_TRUE)
                    return L.node(N_FALSE);
                if (L.op[x] == N_FALSE)
                    return L.node(N_TRUE);
            }
            return L.node(N_UNOP, -1, -1, L.str(obj["op"].str), [x]);
        }
    case "if":
        {
            int c = low(L, V, obj["cond"], binds, snk);
            if (!snk.ok)
                return -1;
            int t = low(L, V, obj["then"], binds, snk);
            if (!snk.ok)
                return -1;
            int f = low(L, V, obj["else"], binds, snk);
            if (!snk.ok)
                return -1;
            return L.node(N_ITE, -1, -1, -1, [c, t, f]);
        }
    case "field":
        {
            int t = low(L, V, obj["target"], binds, snk);
            if (!snk.ok)
                return -1;
            return L.node(N_FIELD, -1, -1, L.str(obj["field"].str), [t]);
        }
    case "record":
    case "record_update":
        {
            int[] kds;
            if ("base" in obj)
            {
                int base = low(L, V, obj["base"], binds, snk);
                if (!snk.ok)
                    return -1;
                kds ~= base;
            }
            foreach (ref f; obj["fields"].array)
            {
                int v = low(L, V, f["value"], binds, snk);
                if (!snk.ok)
                    return -1;
                kds ~= L.node(N_NAME, L.str(f["name"].str));
                kds ~= v;
            }
            return L.node(kind == "record_update" ? N_RECUP : N_RECORD, -1, -1, -1, kds);
        }
    case "tuple":
        return lowList(L, V, obj["elems"], N_TUPLE, binds, snk);
    case "list":
        return lowList(L, V, obj["elems"], N_LIST, binds, snk);
    case "set":
        return lowList(L, V, obj["elems"], N_SET, binds, snk);
    case "set_comp":
        {
            // { v | P } lowers to a decidable comprehension when the body
            // is the variable itself: LEAST-style least-element queries can
            // then enumerate the predicate (guarded by its own bounds).
            if ("comp_var" in obj && "comp_pred" in obj
                    && obj["elems"].array.length == 1
                    && obj["elems"][0]["kind"].str == "var"
                    && obj["elems"][0]["name"].str == obj["comp_var"].str)
            {
                string cv = obj["comp_var"].str;
                addBinder(binds, cv);
                int p = low(L, V, obj["comp_pred"], binds, snk);
                if (!snk.ok)
                    return -1;
                int[1] kds = [p];
                return L.node(N_SETCOMP, L.str(cv), -1, -1, kds[]);
            }
            JSONValue[] parts = obj["elems"].array.dup;
            if ("comp_pred" in obj)
                parts ~= obj["comp_pred"];
            return hole(L, HOLE_SETCOMP, parts, binds, snk);
        }
    case "let":
        {
            int pv = low(L, V, obj["value"], binds, snk);
            if (!snk.ok)
                return -1;
            int p = lowPat(L, V, obj["pat"], snk);
            if (!snk.ok)
                return -1;
            int bd = low(L, V, obj["body"], binds, snk);
            if (!snk.ok)
                return -1;
            return L.node(N_LET, -1, -1, -1, [p, pv, bd]);
        }
    case "match":
        {
            int scr = low(L, V, obj["scrutinee"], binds, snk);
            if (!snk.ok)
                return -1;
            int[] kds = [scr];
            foreach (ref arm; obj["arms"].array)
            {
                int p = lowPat(L, V, arm["pat"], snk);
                if (!snk.ok)
                    return -1;
                int bd = low(L, V, arm["body"], binds, snk);
                if (!snk.ok)
                    return -1;
                kds ~= L.node(N_ARM, -1, -1, -1, [p, bd]);
            }
            return L.node(N_MATCH, -1, -1, -1, kds);
        }
    case "fun":
        return hole(L, HOLE_FUN, [obj["body"]], binds, snk);
    case "forall":
        return hole(L, HOLE_FORALL, [obj["body"]], binds, snk);
    case "exists":
        return hole(L, HOLE_EXISTS, [obj["body"]], binds, snk);
    case "typed":
        return low(L, V, obj["expr"], binds, snk);
    default:
        snk.ok = false;
        snk.reason = EX_UNSUPPORTED ~ ":" ~ kind;
        return -1;
    }
}

private int lowList(Lower L, ref const Vocab V, const JSONValue elems, ubyte kind,
        ref string[] binds, ref Sink snk)
{
    int[] kds;
    foreach (x; elems.array)
    {
        int n = low(L, V, x, binds, snk);
        if (!snk.ok)
            return -1;
        kds ~= n;
    }
    return L.node(kind, -1, -1, -1, kds);
}

/// A hole records its kind plus every free variable inside the subtree.
/// Every such variable must be bound, or the rule is excluded.
private int hole(Lower L, string kind, const JSONValue[] nodes, ref string[] binds, ref Sink snk)
{
    string[] freeVars;
    void scan(const JSONValue x)
    {
        if (x.type == JSONType.array)
        {
            foreach (item; x.array)
                scan(item);
            return;
        }
        if (x.type != JSONType.object)
            return;
        auto obj = x.object;
        if ("kind" in obj && obj["kind"].str == "var")
        {
            string n = obj["name"].str;
            if (n != "T" && n != "F" && !isBound(binds, n))
                addBinder(freeVars, n);
            return;
        }
        foreach (k, val; obj)
        {
            if (k != "span")
                scan(val);
        }
    }

    foreach (n; nodes)
        scan(n);
    int[] vs;
    foreach (v; freeVars)
        vs ~= L.str(v);
    int start = L.holeVars(vs);
    return L.node(N_HOLE, start, cast(int) vs.length, L.str(kind));
}

// ---------------------------------------------------------------------------
// Pattern lowering
// ---------------------------------------------------------------------------

private int lowPat(Lower L, ref const Vocab V, const JSONValue p, ref Sink snk)
{
    if (!snk.ok)
        return -1;
    if (p.type != JSONType.object)
    {
        snk.ok = false;
        snk.reason = EX_UNSUPPORTED ~ ":non_object_pat";
        return -1;
    }
    auto obj = p.object;
    string kind = "kind" in obj ? obj["kind"].str : "";
    switch (kind)
    {
    case "pat_wild":
        return L.node(N_PWILD);
    case "pat_var":
        return L.node(N_PBOUND, L.str(obj["name"].str));
    case "pat_lit":
        return L.node(N_PPLIT, "value" in obj ? L.str(obj["value"].str) : -1,
                "lit_type" in obj ? L.str(obj["lit_type"].str) : -1);
    case "pat_con":
    case "pat_app":
        {
            int[] kds;
            if ("args" in obj)
                foreach (ref x; obj["args"].array)
                {
                    int n = lowPat(L, V, x, snk);
                    if (!snk.ok)
                        return -1;
                    kds ~= n;
                }
            return L.node(N_PCON, -1, -1, L.str(obj["name"].str), kds);
        }
    case "pat_tuple":
    case "pat_list":
    case "pat_carray":
        {
            int[] kds;
            const(JSONValue)[] items = "elems" in obj ? obj["elems"].array() : null;
            foreach (ref const(JSONValue) x; items)
            {
                int n = lowPat(L, V, x, snk);
                if (!snk.ok)
                    return -1;
                kds ~= n;
            }
            return L.node(kind == "pat_tuple" ? N_PTUPLE : N_PCONS, -1, -1, -1, kds);
        }
    case "pat_cons":
        {
            int h = lowPat(L, V, obj["head"], snk);
            if (!snk.ok)
                return -1;
            int t = lowPat(L, V, obj["tail"], snk);
            if (!snk.ok)
                return -1;
            return L.node(N_PCONS, -1, -1, -1, [h, t]);
        }
    case "pat_record":
        {
            int[] kds;
            foreach (name, pat; obj["fields"].object)
            {
                int n = lowPat(L, V, pat, snk);
                if (!snk.ok)
                    return -1;
                kds ~= L.node(N_NAME, L.str(name));
                kds ~= n;
            }
            return L.node(N_PRECORD, -1, -1, -1, kds);
        }
    case "pat_typed":
        return lowPat(L, V, obj["pat"], snk);
    case "pat_bind":
        {
            int sub = lowPat(L, V, obj["sub"], snk);
            if (!snk.ok)
                return -1;
            return L.node(N_PBIND, L.str(obj["name"].str), -1, -1, [sub]);
        }
    default:
        snk.ok = false;
        snk.reason = EX_UNSUPPORTED ~ ":" ~ kind;
        return -1;
    }
}

// ---------------------------------------------------------------------------
// Next-state evidence: st' = S or st' = (if cond then S1 else S2)
// ---------------------------------------------------------------------------

private int stateIndexOf(const JSONValue[] states, string name)
{
    foreach (i, s; states)
        if (s.str == name)
            return cast(int) i;
    return -1;
}

// ---------------------------------------------------------------------------
// Event classification
// ---------------------------------------------------------------------------

private bool startsWithS(string s, string pre)
{
    return s.length >= pre.length && s[0 .. pre.length] == pre;
}

private string classifyEvent(const JSONValue r)
{
    string ev = "label_event" in r.object ? r["label_event"].str : "";
    string id = r["rule_id"].str;

    switch (ev)
    {
    case "socket":
    case "return":
    case "connect":
    case "close":
    case "bind":
    case "listen":
    case "accept":
    case "send":
    case "recv":
    case "shutdown":
    case "disconnect":
    case "getsockname":
    case "getpeername":
    case "getsockbopt":
    case "getsocknopt":
    case "getsocktopt":
    case "getsockerr":
    case "setsocknopt":
    case "setsocktopt":
    case "setsockbopt":
    case "getsocklistening":
    case "pselect":
    case "dup":
    case "dupfd":
    case "sockatmark":
    case "deliver_in":
    case "deliver_out":
        return ev;
    default:
        break;
    }

    bool p(string pre)
    {
        return startsWithS(id, pre);
    }

    if (p("deliver_in_udp_"))
        return "deliver_in_udp";
    if (p("deliver_in_icmp_"))
        return "deliver_in_icmp";
    if (p("deliver_in"))
        return "deliver_in";
    if (p("deliver_out"))
        return "deliver_out";
    if (p("timer_tt_rexmtsyn"))
        return "timer_tt_rexmtsyn";
    if (p("timer_tt_rexmt"))
        return "timer_tt_rexmt";
    if (p("timer_tt_persist"))
        return "timer_tt_persist";
    if (p("timer_tt_2msl"))
        return "timer_tt_2msl";
    if (p("timer_tt_delack"))
        return "timer_tt_delack";
    if (p("timer_tt_keep"))
        return "timer_tt_keep";
    if (p("timer_tt_conn_est"))
        return "timer_tt_conn_est";
    if (p("timer_tt_fin_wait_2"))
        return "timer_tt_fin_wait_2";
    if (p("epsilon"))
        return "tau";
    if (p("connect"))
        return "connect";
    if (p("close"))
        return "close";
    if (p("bind"))
        return "bind";
    if (p("listen"))
        return "listen";
    if (p("accept"))
        return "accept";
    if (p("send"))
        return "send";
    if (p("recv"))
        return "recv";
    if (p("shutdown"))
        return "shutdown";
    if (p("disconnect"))
        return "disconnect";
    if (p("dupfd"))
        return "dupfd";
    if (p("dup"))
        return "dup";
    if (p("pselect"))
        return "pselect";
    return "";
}

/// Rule-level architecture gating: the symbol must be the guard conjunct
/// itself (`bsd_arch h.arch`) or joined only by `&&`. A symbol that sits
/// inside an `if`, a `not`, or any other subterm is a value-level test
/// that the runtime architecture atoms evaluate; it does not restrict
/// which architectures the rule applies to. (Before this, the guard scan
/// found `not (linux_arch h.arch)` inside the `timer_tt_rexmtsyn_1`
/// retransmit `if` and locked the rule out of the FreeBSD target.)
private bool archFlag(const JSONValue x, string sym)
{
    if (x.type == JSONType.array)
    {
        foreach (item; x.array)
            if (archFlag(item, sym))
                return true;
        return false;
    }
    if (x.type != JSONType.object)
        return false;
    auto obj = x.object;
    string kind = "kind" in obj && obj["kind"].type == JSONType.string ? obj["kind"].str : "";
    if (kind == "app")
    {
        if ("fn" !in obj || obj["fn"].type != JSONType.object)
            return false;
        auto fn = obj["fn"].object;
        return "kind" in fn && fn["kind"].type == JSONType.string
            && fn["kind"].str == "var" && "name" in fn
            && fn["name"].type == JSONType.string && fn["name"].str == sym;
    }
    if (kind == "binop" && "op" in obj && obj["op"].type == JSONType.string && obj["op"].str == "&&")
        return archFlag(obj["left"], sym) || archFlag(obj["right"], sym);
    return false;
}

private bool ndetScan(const JSONValue x)
{
    if (x.type == JSONType.array)
    {
        foreach (item; x.array)
            if (ndetScan(item))
                return true;
        return false;
    }
    if (x.type != JSONType.object)
        return false;
    auto obj = x.object;
    if ("kind" in obj && obj["kind"].str == "var" && "name" in obj)
    {
        string n = obj["name"].str;
        if (n == "mychoose" || n == "ARB")
            return true;
    }
    foreach (k, val; obj)
    {
        if (k != "span" && ndetScan(val))
            return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Top-level lowering
// ---------------------------------------------------------------------------

/// Lowers the synthesis slice; returns the D module text for
/// spec/ast/synth_data.d.
string emitSynthData(const JSONValue synthIr)
{
    auto L = new Lower();
    // Auxiliary vocabulary: record field names that the runtime model
    // (src/netkraft/net/tcp/package.d) and the Python reference
    // (tools/reference/lemref.py) read from records they build from the
    // pinned helper definitions in spec/upstream/support: TCPCB fields of
    // initial_cb, Timer fields, host params fields, tcpSegment fields.
    foreach (aux; AUX_NAMES)
        L.str(aux);
    auto V = makeVocab(synthIr);
    auto rules = synthIr["rules"].array;
    auto states = synthIr["data_model"]["tcp_states"].array;

    L.node(N_FALSE); // id 0 reserved

    int[] rId, rLine, rRp, rEvent, rInMask, rOutMask, rDisp, rReason;
    int[] rGStart, rGCount, rAStart, rACount, rMStart, rMCount;
    int[] rOCStart, rOCCount, rNdet, rArch; // kept =0: out state comes from masks
    int[] guards, aKind, aField, aRoot, mName, mCtx, mRoot;

    foreach (ref r; rules)
    {
        string id = r["rule_id"].str;
        string ev = classifyEvent(r);

        string[] binds;
        foreach (v; r["forall_vars"].array)
            addBinder(binds, v.str);
        addBinder(binds, "h1");
        addBinder(binds, "lbl");
        addBinder(binds, "h2");
        addBinder(binds, "rp");
        addBinder(binds, "rc");
        foreach (part; [
            "guards", "host_in", "host_out", "actions", "tcpcb_mutations"
        ])
        collectBinders(r[part], binds);

        Sink snk;
        bool excluded = ev.length == 0;
        string reason = ev.length == 0 ? EX_EVENT : "";

        int gStart = cast(int) guards.length;
        foreach (ref g; r["guards"].array)
        {
            int n = low(L, V, g, binds, snk);
            if (!snk.ok)
            {
                if (!excluded)
                {
                    excluded = true;
                    reason = snk.reason;
                }
                break;
            }
            guards ~= n;
        }

        rId ~= L.str(id);
        rLine ~= cast(int) r["source_line"].integer;
        rRp ~= L.str(r["rp"].str);
        rEvent ~= L.str(ev.length ? ev : EX_EVENT);

        if (excluded)
        {
            rInMask ~= 0;
            rOutMask ~= 0;
            rDisp ~= DISP_EXCLUDED;
            rReason ~= L.str(reason);
            rGStart ~= gStart;
            rGCount ~= 0;
            rAStart ~= cast(int) aKind.length;
            rACount ~= 0;
            rMStart ~= cast(int) mName.length;
            rMCount ~= 0;
            rOCStart ~= 0;
            rOCCount ~= 0;
            rArch ~= 0;
            rNdet ~= 0;
            continue;
        }

        int inMask = 0, outMask = 0;
        foreach (ref sp; r["patterns"]["tcp_states_in"].array)
        {
            int si = stateIndexOf(states, sp.str);
            if (si >= 0)
                inMask |= 1 << si;
        }
        foreach (ref sp; r["patterns"]["tcp_states_out"].array)
        {
            int si = stateIndexOf(states, sp.str);
            if (si >= 0)
                outMask |= 1 << si;
        }
        rInMask ~= inMask;
        rOutMask ~= outMask;
        rDisp ~= DISP_EXECUTABLE;
        rReason ~= -1;
        rGStart ~= gStart;
        rGCount ~= cast(int)(guards.length - gStart);

        int aStart = cast(int) aKind.length;
        foreach (ref act; r["actions"].array)
        {
            string kind = act["kind"].str;
            const JSONValue* src = "expr" in act.object
                ? &act.object["expr"] : ("value" in act.object ? &act.object["value"] : null);
            int root = -1;
            if (src !is null)
            {
                Sink asnk;
                root = low(L, V, *src, binds, asnk);
                if (!asnk.ok)
                {
                    int[] vs = [L.str(asnk.reason)];
                    root = L.node(N_HOLE, L.holeVars(vs), 1, L.str(EX_UNSUPPORTED));
                }
            }
            aKind ~= L.str(kind);
            aField ~= "field" in act.object ? L.str(act.object["field"].str) : -1;
            aRoot ~= root;
        }
        rAStart ~= aStart;
        rACount ~= cast(int)(aKind.length - aStart);

        int mStart = cast(int) mName.length;
        foreach (ref m; r["tcpcb_mutations"].array)
        {
            foreach (ref f; m["fields"].array)
            {
                Sink msnk;
                int root = low(L, V, f["value"], binds, msnk);
                mName ~= L.str(f["name"].str);
                mCtx ~= L.str(m["context"].str);
                mRoot ~= msnk.ok ? root : -1;
            }
        }
        rMStart ~= mStart;
        rMCount ~= cast(int)(mName.length - mStart);

        // Next-state attribution is complete in R_OUTMASK (typed patterns).
        // An empty mask means the rule preserves the connection state.
        rOCStart ~= 0;
        rOCCount ~= 0;

        int archBits = (archFlag(r["guards"], "bsd_arch") ? 1 : 0) | (archFlag(r["guards"],
                "linux_arch") ? 2 : 0) | (archFlag(r["guards"], "windows_arch") ? 4 : 0);
        rArch ~= archBits;
        rNdet ~= ndetScan(r["guards"]) ? 1 : 0;
    }

    // ---- module text ----
    auto w = appender!string();
    w.reserve(1 << 22);
    w.put("// Generated by `make lem-parser` (spec/parser/synth.d).\n");
    w.put("// Do not edit. Executable-semantics tables for the CTFE\n");
    w.put("// compiler src/netkraft/meta/compiler.d, ticket 2f97899685.\n\n");
    formattedWrite(w, "enum uint SYNTH_ABI = %d;\n", SYNTH_ABI);

    w.put("\nimmutable string[] SYNTH_STRS = [\n");
    foreach (s; L.strs)
        formattedWrite(w, "%s,\n", dstr(s));
    w.put("];\n");

    emitInts(w, "SYNTH_N_OP", L.op);
    emitInts(w, "SYNTH_N_A", L.a);
    emitInts(w, "SYNTH_N_B", L.b);
    emitInts(w, "SYNTH_N_S", L.s);
    emitInts(w, "SYNTH_N_CS", L.cstart);
    emitInts(w, "SYNTH_N_CL", L.clen);
    emitInts(w, "SYNTH_KIDS", L.kids);
    emitInts(w, "SYNTH_HV", L.hv);
    emitInts(w, "SYNTH_GUARDS", guards);
    emitInts(w, "SYNTH_A_KIND", aKind);
    emitInts(w, "SYNTH_A_FIELD", aField);
    emitInts(w, "SYNTH_A_ROOT", aRoot);
    emitInts(w, "SYNTH_M_NAME", mName);
    emitInts(w, "SYNTH_M_CTX", mCtx);
    emitInts(w, "SYNTH_M_ROOT", mRoot);
    emitInts(w, "SYNTH_R_ID", rId);
    emitInts(w, "SYNTH_R_LINE", rLine);
    emitInts(w, "SYNTH_R_RP", rRp);
    emitInts(w, "SYNTH_R_EVENT", rEvent);
    emitInts(w, "SYNTH_R_INMASK", rInMask);
    emitInts(w, "SYNTH_R_OUTMASK", rOutMask);
    emitInts(w, "SYNTH_R_DISP", rDisp);
    emitInts(w, "SYNTH_R_REASON", rReason);
    emitInts(w, "SYNTH_R_GSTART", rGStart);
    emitInts(w, "SYNTH_R_GCOUNT", rGCount);
    emitInts(w, "SYNTH_R_ASTART", rAStart);
    emitInts(w, "SYNTH_R_ACOUNT", rACount);
    emitInts(w, "SYNTH_R_MSTART", rMStart);
    emitInts(w, "SYNTH_R_MCOUNT", rMCount);
    emitInts(w, "SYNTH_R_OCSTART", rOCStart);
    emitInts(w, "SYNTH_R_OCCOUNT", rOCCount);
    emitInts(w, "SYNTH_R_ARCH", rArch);
    emitInts(w, "SYNTH_R_NDET", rNdet);
    formattedWrite(w, "\nenum uint SYNTH_RULE_COUNT = %d;\n", cast(int) rules.length);
    return w.data;
}

private void emitInts(ref Appender!string w, string name, const int[] xs)
{
    formattedWrite(w, "\nimmutable int[] %s = [", name);
    foreach (i, x; xs)
    {
        if (i % 16 == 0)
            w.put("\n");
        if (i)
            w.put(",");
        formattedWrite(w, "%d", x);
    }
    w.put("];\n");
}

private string dstr(string s)
{
    string result = "\"";
    foreach (c; s)
    {
        if (c == '"')
            result ~= "\\\"";
        else if (c == '\\')
            result ~= "\\\\";
        else if (c == '\n')
            result ~= "\\n";
        else if (c == '\r')
            result ~= "\\r";
        else if (c == '\t')
            result ~= "\\t";
        else
            result ~= c;
    }
    return result ~ "\"";
}

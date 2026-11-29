/// Lowering from typed Lem AST to versioned, byte-stable Protocol IR (JSON).
module spec.parser.ir;

import std.algorithm : canFind, sort, startsWith;
import std.array : Appender;
import std.conv : to;
import std.format : format;
import std.json : JSONType, JSONValue;
import std.string : indexOf;

import spec.parser.ast;
import spec.parser.errors;
import spec.parser.typecheck;

enum string IR_VERSION = "1.1.0";
enum string UPSTREAM_REPO = "https://github.com/rems-project/netsem";
enum string UPSTREAM_COMMIT = "0b02450eee334fc42f74ad3da09d3ce1a0698a48";
enum string UPSTREAM_SUBDIR = "unmaintained/TCP-LEM/Spec1/";

private immutable string[] TIMER_FIELDS = [
    "tt_rexmt", "tt_2msl", "tt_delack", "tt_keep", "tt_conn_est", "tt_fin_wait_2",
    "t_idletime",
];

// ---------------------------------------------------------------------------
// Deterministic canonical JSON serializer (sorted keys, 2-space indent)
// ---------------------------------------------------------------------------

string toCanonicalJson(const JSONValue val)
{
    Appender!string buf;
    writeCanonical(buf, val, 0);
    buf.put('\n');
    return buf.data;
}

private void writeCanonical(ref Appender!string buf, const JSONValue val, size_t indent)
{
    final switch (val.type)
    {
    case JSONType.null_:
        buf.put("null");
        break;
    case JSONType.true_:
        buf.put("true");
        break;
    case JSONType.false_:
        buf.put("false");
        break;
    case JSONType.integer:
        buf.put(to!string(val.integer));
        break;
    case JSONType.uinteger:
        buf.put(to!string(val.uinteger));
        break;
    case JSONType.float_:
        buf.put(to!string(val.floating));
        break;
    case JSONType.string:
        writeJsonString(buf, val.str);
        break;
    case JSONType.array:
        auto arr = val.array;
        if (arr.length == 0)
        {
            buf.put("[]");
            break;
        }
        buf.put("[\n");
        foreach (i, ref item; arr)
        {
            writeIndent(buf, indent + 2);
            writeCanonical(buf, item, indent + 2);
            if (i + 1 < arr.length)
                buf.put(',');
            buf.put('\n');
        }
        writeIndent(buf, indent);
        buf.put(']');
        break;
    case JSONType.object:
        auto obj = val.object;
        if (obj.length == 0)
        {
            buf.put("{}");
            break;
        }
        string[] keys = obj.keys;
        keys.sort();
        buf.put("{\n");
        foreach (i, k; keys)
        {
            writeIndent(buf, indent + 2);
            writeJsonString(buf, k);
            buf.put(": ");
            writeCanonical(buf, obj[k], indent + 2);
            if (i + 1 < keys.length)
                buf.put(',');
            buf.put('\n');
        }
        writeIndent(buf, indent);
        buf.put('}');
        break;
    }
}

private void writeIndent(ref Appender!string buf, size_t n) pure nothrow @safe
{
    for (size_t i = 0; i < n; i++)
        buf.put(' ');
}

private void writeJsonString(ref Appender!string buf, string s) pure nothrow @safe
{
    buf.put('"');
    foreach (char c; s)
    {
        switch (c)
        {
        case '"':
            buf.put("\\\"");
            break;
        case '\\':
            buf.put("\\\\");
            break;
        case '\b':
            buf.put("\\b");
            break;
        case '\f':
            buf.put("\\f");
            break;
        case '\n':
            buf.put("\\n");
            break;
        case '\r':
            buf.put("\\r");
            break;
        case '\t':
            buf.put("\\t");
            break;
        default:
            if (cast(ubyte) c < 0x20)
            {
                enum hex = "0123456789abcdef";
                ubyte b = cast(ubyte) c;
                buf.put("\\u00");
                buf.put(hex[(b >> 4) & 0xf]);
                buf.put(hex[b & 0xf]);
            }
            else
                buf.put(c);
            break;
        }
    }
    buf.put('"');
}

// ---------------------------------------------------------------------------
// AST -> Typed IR lowering
// ---------------------------------------------------------------------------

JSONValue patToIr(const Pat p)
{
    JSONValue j = JSONValue.emptyObject;
    j["span"] = p.span.toJson();

    if (cast(const PatWild) p)
    {
        j["kind"] = "pat_wild";
        return j;
    }
    if (auto pv = cast(const PatVar) p)
    {
        j["kind"] = "pat_var";
        j["name"] = pv.name;
        return j;
    }
    if (auto pl = cast(const PatLit) p)
    {
        j["kind"] = "pat_lit";
        j["lit_type"] = pl.litType;
        j["value"] = pl.rawValue;
        return j;
    }
    if (auto pc = cast(const PatCon) p)
    {
        j["kind"] = "pat_con";
        j["name"] = pc.name;
        JSONValue[] args;
        foreach (a; pc.args)
            args ~= patToIr(a);
        j["args"] = JSONValue(args);
        return j;
    }
    if (auto pt = cast(const PatTuple) p)
    {
        j["kind"] = "pat_tuple";
        JSONValue[] elems;
        foreach (el; pt.elems)
            elems ~= patToIr(el);
        j["elems"] = JSONValue(elems);
        return j;
    }
    if (auto plist = cast(const PatList) p)
    {
        j["kind"] = "pat_list";
        JSONValue[] elems;
        foreach (el; plist.elems)
            elems ~= patToIr(el);
        j["elems"] = JSONValue(elems);
        return j;
    }
    if (auto pcons = cast(const PatCons) p)
    {
        j["kind"] = "pat_cons";
        j["head"] = patToIr(pcons.head);
        j["tail"] = patToIr(pcons.tail);
        return j;
    }
    if (auto prec = cast(const PatRecord) p)
    {
        j["kind"] = "pat_record";
        JSONValue fields = JSONValue.emptyObject;
        foreach (ref f; prec.fields)
            fields[f.name] = patToIr(f.pat);
        j["fields"] = fields;
        return j;
    }
    if (auto pty = cast(const PatTyped) p)
    {
        j["kind"] = "pat_typed";
        j["pat"] = patToIr(pty.pat);
        j["ty"] = pty.ty.describe();
        return j;
    }
    throw new LemLowerException("Unsupported Pat node in IR lowering", p.span);
}

JSONValue exprToIr(const Expr e)
{
    JSONValue j = JSONValue.emptyObject;
    j["span"] = e.span.toJson();
    j["ty"] = e.inferredTy.length > 0 ? e.inferredTy : "any";

    if (auto ev = cast(const ExprVar) e)
    {
        j["kind"] = "var";
        j["name"] = ev.name;
        return j;
    }
    if (auto el = cast(const ExprLit) e)
    {
        j["kind"] = "lit";
        j["lit_type"] = el.litType;
        j["value"] = el.rawValue;
        return j;
    }
    if (auto ea = cast(const ExprApp) e)
    {
        j["kind"] = "app";
        j["fn"] = exprToIr(ea.fn);
        j["arg"] = exprToIr(ea.arg);
        return j;
    }
    if (auto eb = cast(const ExprBinOp) e)
    {
        j["kind"] = "binop";
        j["op"] = eb.op;
        j["left"] = exprToIr(eb.left);
        j["right"] = exprToIr(eb.right);
        return j;
    }
    if (auto eu = cast(const ExprUnOp) e)
    {
        j["kind"] = "unop";
        j["op"] = eu.op;
        j["operand"] = exprToIr(eu.operand);
        return j;
    }
    if (auto ef = cast(const ExprField) e)
    {
        j["kind"] = "field";
        j["target"] = exprToIr(ef.target);
        j["field"] = ef.fieldName;
        return j;
    }
    if (auto er = cast(const ExprRecord) e)
    {
        j["kind"] = er.base !is null ? "record_update" : "record";
        if (er.base !is null)
            j["base"] = exprToIr(er.base);
        JSONValue[] flds;
        foreach (ref f; er.fields)
        {
            JSONValue fj = JSONValue.emptyObject;
            fj["name"] = f.name;
            fj["value"] = exprToIr(f.value);
            flds ~= fj;
        }
        j["fields"] = JSONValue(flds);
        return j;
    }
    if (auto et = cast(const ExprTuple) e)
    {
        j["kind"] = "tuple";
        JSONValue[] elems;
        foreach (item; et.elems)
            elems ~= exprToIr(item);
        j["elems"] = JSONValue(elems);
        return j;
    }
    if (auto elist = cast(const ExprList) e)
    {
        j["kind"] = "list";
        JSONValue[] elems;
        foreach (item; elist.elems)
            elems ~= exprToIr(item);
        j["elems"] = JSONValue(elems);
        return j;
    }
    if (auto eset = cast(const ExprSet) e)
    {
        j["kind"] = eset.comprehensionPred !is null ? "set_comp" : "set";
        JSONValue[] elems;
        foreach (item; eset.elems)
            elems ~= exprToIr(item);
        j["elems"] = JSONValue(elems);
        if (eset.comprehensionVar !is null)
            j["comp_var"] = eset.comprehensionVar;
        if (eset.comprehensionPred !is null)
            j["comp_pred"] = exprToIr(eset.comprehensionPred);
        return j;
    }
    if (auto eif = cast(const ExprIf) e)
    {
        j["kind"] = "if";
        j["cond"] = exprToIr(eif.cond);
        j["then"] = exprToIr(eif.thenBr);
        j["else"] = exprToIr(eif.elseBr);
        return j;
    }
    if (auto elet = cast(const ExprLet) e)
    {
        j["kind"] = "let";
        j["is_rec"] = elet.isRec;
        j["pat"] = patToIr(elet.pat);
        JSONValue[] ps;
        foreach (p; elet.params)
            ps ~= patToIr(p);
        j["params"] = JSONValue(ps);
        j["value"] = exprToIr(elet.value);
        j["body"] = exprToIr(elet.body);
        return j;
    }
    if (auto em = cast(const ExprMatch) e)
    {
        j["kind"] = "match";
        j["scrutinee"] = exprToIr(em.scrutinee);
        JSONValue[] arms;
        foreach (ref arm; em.arms)
        {
            JSONValue aj = JSONValue.emptyObject;
            aj["pat"] = patToIr(arm.pat);
            aj["body"] = exprToIr(arm.body);
            aj["span"] = arm.span.toJson();
            arms ~= aj;
        }
        j["arms"] = JSONValue(arms);
        return j;
    }
    if (auto efun = cast(const ExprFun) e)
    {
        j["kind"] = "fun";
        JSONValue[] ps;
        foreach (p; efun.params)
            ps ~= patToIr(p);
        j["params"] = JSONValue(ps);
        j["body"] = exprToIr(efun.body);
        return j;
    }
    if (auto eq = cast(const ExprQuant) e)
    {
        j["kind"] = eq.kind;
        JSONValue[] vs;
        foreach (v; eq.vars)
            vs ~= JSONValue(v);
        j["vars"] = JSONValue(vs);
        j["body"] = exprToIr(eq.body);
        return j;
    }
    if (auto ety = cast(const ExprTyped) e)
    {
        j["kind"] = "typed";
        j["expr"] = exprToIr(ety.expr);
        j["declared_ty"] = ety.ty.describe();
        return j;
    }
    throw new LemLowerException("Unsupported Expr node in IR lowering", e.span);
}

// ---------------------------------------------------------------------------
// Rule semantic extraction helpers (operating on typed AST, not regexes!)
// ---------------------------------------------------------------------------

private void splitAndGuards(const Expr e, ref const(Expr)[] outGuards)
{
    if (e is null)
        return;
    if (auto bo = cast(const ExprBinOp) e)
    {
        if (bo.op == "&&")
        {
            splitAndGuards(bo.left, outGuards);
            splitAndGuards(bo.right, outGuards);
            return;
        }
    }
    outGuards ~= e;
}

private void collectTcpStates(const Expr e, const TypeChecker tc, ref string[] states)
{
    if (e is null)
        return;
    if (auto ev = cast(const ExprVar) e)
    {
        if (ev.name in tc.tcpStates && !states.canFind(ev.name))
            states ~= ev.name;
        return;
    }
    if (auto ea = cast(const ExprApp) e)
    {
        collectTcpStates(ea.fn, tc, states);
        collectTcpStates(ea.arg, tc, states);
    }
    else if (auto eb = cast(const ExprBinOp) e)
    {
        collectTcpStates(eb.left, tc, states);
        collectTcpStates(eb.right, tc, states);
    }
    else if (auto eu = cast(const ExprUnOp) e)
    {
        collectTcpStates(eu.operand, tc, states);
    }
    else if (auto ef = cast(const ExprField) e)
    {
        collectTcpStates(ef.target, tc, states);
    }
    else if (auto er = cast(const ExprRecord) e)
    {
        collectTcpStates(er.base, tc, states);
        foreach (ref f; er.fields)
            collectTcpStates(f.value, tc, states);
    }
    else if (auto et = cast(const ExprTuple) e)
    {
        foreach (el; et.elems)
            collectTcpStates(el, tc, states);
    }
    else if (auto el = cast(const ExprList) e)
    {
        foreach (item; el.elems)
            collectTcpStates(item, tc, states);
    }
    else if (auto ei = cast(const ExprIf) e)
    {
        collectTcpStates(ei.cond, tc, states);
        collectTcpStates(ei.thenBr, tc, states);
        collectTcpStates(ei.elseBr, tc, states);
    }
    else if (auto eq = cast(const ExprQuant) e)
    {
        collectTcpStates(eq.body, tc, states);
    }
    else if (auto em = cast(const ExprMatch) e)
    {
        collectTcpStates(em.scrutinee, tc, states);
        foreach (ref arm; em.arms)
            collectTcpStates(arm.body, tc, states);
    }
    else if (auto ety = cast(const ExprTyped) e)
    {
        collectTcpStates(ety.expr, tc, states);
    }
}

private void collectTcpcbMutations(const Expr e, const TypeChecker tc,
        ref JSONValue[] mutations, string context)
{
    if (e is null)
        return;
    if (auto er = cast(const ExprRecord) e)
    {
        bool isTcpcb = (er.inferredTy == "tcpcb");
        if (!isTcpcb && er.fields.length > 0 && "tcpcb" in tc.recordFields)
        {
            auto cbFields = tc.recordFields["tcpcb"];
            bool allMatch = true;
            foreach (ref f; er.fields)
            {
                string bare = f.name;
                auto dotIdx = bare.indexOf('.');
                if (dotIdx >= 0)
                    bare = bare[dotIdx + 1 .. $];
                if (bare !in cbFields)
                {
                    allMatch = false;
                    break;
                }
            }
            if (allMatch)
                isTcpcb = true;
        }
        if (isTcpcb)
        {
            JSONValue m = JSONValue.emptyObject;
            m["context"] = context;
            m["span"] = er.span.toJson();
            if (er.base !is null)
                m["base"] = exprToIr(er.base);
            JSONValue[] flds;
            foreach (ref f; er.fields)
            {
                JSONValue fj = JSONValue.emptyObject;
                fj["name"] = f.name;
                fj["value"] = exprToIr(f.value);
                if ("tcpcb" in tc.recordFields && f.name in tc.recordFields["tcpcb"])
                    fj["field_ty"] = tc.recordFields["tcpcb"][f.name].describe();
                flds ~= fj;
            }
            m["fields"] = JSONValue(flds);
            mutations ~= m;
        }
        collectTcpcbMutations(er.base, tc, mutations, context);
        foreach (ref f; er.fields)
            collectTcpcbMutations(f.value, tc, mutations, context);
        return;
    }

    if (auto ea = cast(const ExprApp) e)
    {
        collectTcpcbMutations(ea.fn, tc, mutations, context);
        collectTcpcbMutations(ea.arg, tc, mutations, context);
    }
    else if (auto eb = cast(const ExprBinOp) e)
    {
        collectTcpcbMutations(eb.left, tc, mutations, context);
        collectTcpcbMutations(eb.right, tc, mutations, context);
    }
    else if (auto eu = cast(const ExprUnOp) e)
    {
        collectTcpcbMutations(eu.operand, tc, mutations, context);
    }
    else if (auto et = cast(const ExprTuple) e)
    {
        foreach (el; et.elems)
            collectTcpcbMutations(el, tc, mutations, context);
    }
    else if (auto el = cast(const ExprList) e)
    {
        foreach (item; el.elems)
            collectTcpcbMutations(item, tc, mutations, context);
    }
    else if (auto ei = cast(const ExprIf) e)
    {
        collectTcpcbMutations(ei.cond, tc, mutations, context);
        collectTcpcbMutations(ei.thenBr, tc, mutations, context);
        collectTcpcbMutations(ei.elseBr, tc, mutations, context);
    }
    else if (auto elet = cast(const ExprLet) e)
    {
        collectTcpcbMutations(elet.value, tc, mutations, context);
        collectTcpcbMutations(elet.body, tc, mutations, context);
    }
    else if (auto ef = cast(const ExprFun) e)
    {
        collectTcpcbMutations(ef.body, tc, mutations, context);
    }
    else if (auto em = cast(const ExprMatch) e)
    {
        collectTcpcbMutations(em.scrutinee, tc, mutations, context);
        foreach (ref arm; em.arms)
            collectTcpcbMutations(arm.body, tc, mutations, context);
    }
}

private void collectActions(const Expr h2, const Expr premise, ref JSONValue[] actions)
{
    void addAction(string kind, const Expr node)
    {
        JSONValue a = JSONValue.emptyObject;
        a["kind"] = kind;
        a["span"] = node.span.toJson();
        a["expr"] = exprToIr(node);
        actions ~= a;
    }

    void walk(const Expr e)
    {
        if (e is null)
            return;
        if (auto ea = cast(const ExprApp) e)
        {
            if (auto hv = cast(const ExprVar) ea.fn)
            {
                if (hv.name == "enqueue_oq" || hv.name == "enqueue_iq"
                        || hv.name == "dequeue_iq" || hv.name == "enqueue_oq_list")
                {
                    addAction(hv.name, ea);
                }
                else if (hv.name.startsWith("OK"))
                {
                    addAction("return_ok", ea);
                }
                else if (hv.name.startsWith("FAIL"))
                {
                    addAction("return_fail", ea);
                }
            }
            walk(ea.fn);
            walk(ea.arg);
        }
        else if (auto er = cast(const ExprRecord) e)
        {
            foreach (ref f; er.fields)
            {
                if (f.name == "oq" || f.name == "iq" || f.name == "ts"
                        || f.name == "fds" || f.name == "files" || f.name == "socks"
                        || f.name == "ifds" || f.name == "rttab" || f.name == "listen"
                        || f.name == "bound" || f.name == "bndlm" || TIMER_FIELDS.canFind(f.name))
                {
                    JSONValue a = JSONValue.emptyObject;
                    a["kind"] = TIMER_FIELDS.canFind(f.name) ? "timer_update" : "host_field_update";
                    a["field"] = f.name;
                    a["span"] = er.span.toJson();
                    a["value"] = exprToIr(f.value);
                    actions ~= a;
                }
                walk(f.value);
            }
            walk(er.base);
        }
        else if (auto eb = cast(const ExprBinOp) e)
        {
            walk(eb.left);
            walk(eb.right);
        }
        else if (auto et = cast(const ExprTuple) e)
        {
            foreach (el; et.elems)
                walk(el);
        }
        else if (auto el = cast(const ExprList) e)
        {
            foreach (item; el.elems)
                walk(item);
        }
        else if (auto ei = cast(const ExprIf) e)
        {
            walk(ei.cond);
            walk(ei.thenBr);
            walk(ei.elseBr);
        }
        else if (auto elet = cast(const ExprLet) e)
        {
            walk(elet.value);
            walk(elet.body);
        }
    }

    walk(h2);
    walk(premise);
}

private JSONValue extractLabelIr(Expr lblExpr, string ruleId)
{
    JSONValue j = JSONValue.emptyObject;
    string kind = "other";
    string event = "unknown";

    // Unwrap Lh_* constructor
    Expr head = lblExpr;
    Expr[] args;
    while (auto ea = cast(ExprApp) head)
    {
        args ~= ea.arg;
        head = ea.fn;
    }
    if (auto hv = cast(ExprVar) head)
    {
        if (hv.name.startsWith("Lh_"))
        {
            kind = hv.name;
            if (hv.name == "Lh_tau")
                event = "tau";
            else if (hv.name == "Lh_epsilon")
                event = "epsilon";
            else if (hv.name == "Lh_return")
                event = "return";
            else if (hv.name == "Lh_call" && args.length > 0)
            {
                if (auto tup = cast(ExprTuple) args[0])
                {
                    if (tup.elems.length >= 2)
                    {
                        Expr callHead = tup.elems[1];
                        while (auto ca = cast(ExprApp) callHead)
                            callHead = ca.fn;
                        if (auto cv = cast(ExprVar) callHead)
                            event = cv.name;
                    }
                }
            }
            else if (hv.name == "Lh_recvdatagram")
                event = "deliver_in";
            else if (hv.name == "Lh_senddatagram")
                event = "deliver_out";
        }
    }

    if (event == "unknown")
    {
        if (ruleId.startsWith("timer_tt_"))
            event = ruleId[0 .. ruleId.lastIndexOf('_')];
        else if (ruleId.startsWith("deliver_in_udp"))
            event = "deliver_in_udp";
        else if (ruleId.startsWith("deliver_in_icmp"))
            event = "deliver_in_icmp";
        else if (ruleId.startsWith("deliver_in"))
            event = "deliver_in";
        else if (ruleId.startsWith("deliver_out"))
            event = "deliver_out";
    }

    j["kind"] = kind;
    j["event"] = event;
    j["expr"] = exprToIr(lblExpr);
    return j;
}

private size_t lastIndexOf(string s, char ch) pure nothrow @safe @nogc
{
    for (size_t i = s.length; i > 0; i--)
        if (s[i - 1] == ch)
            return i - 1;
    return s.length;
}

/// Serializes a JSON tree as compact canonical JSON (sorted keys, no
/// whitespace). Used only for the synthesis slice, which is embedded into
/// the CTFE compiler with `import()`; minification keeps the compile-time
/// parse inside the ldc memory budget.
string toCompactJson(const JSONValue val)
{
    Appender!string buf;
    writeCompact(buf, val);
    buf.put('\n');
    return buf.data;
}

private void writeCompact(ref Appender!string buf, const JSONValue val)
{
    final switch (val.type)
    {
    case JSONType.null_:
        buf.put("null");
        break;
    case JSONType.true_:
        buf.put("true");
        break;
    case JSONType.false_:
        buf.put("false");
        break;
    case JSONType.integer:
        buf.put(to!string(val.integer));
        break;
    case JSONType.uinteger:
        buf.put(to!string(val.uinteger));
        break;
    case JSONType.float_:
        buf.put(to!string(val.floating));
        break;
    case JSONType.string:
        writeJsonString(buf, val.str);
        break;
    case JSONType.array:
        auto arr = val.array;
        buf.put('[');
        foreach (i, ref item; arr)
        {
            if (i != 0)
                buf.put(',');
            writeCompact(buf, item);
        }
        buf.put(']');
        break;
    case JSONType.object:
        auto obj = val.object;
        string[] keys = obj.keys;
        keys.sort();
        buf.put('{');
        foreach (i, k; keys)
        {
            if (i != 0)
                buf.put(',');
            writeJsonString(buf, k);
            buf.put(':');
            writeCompact(buf, obj[k]);
        }
        buf.put('}');
        break;
    }
}

// ---------------------------------------------------------------------------
// Span-free lowering for the CTFE synthesis slice
// ---------------------------------------------------------------------------

/// Deep-copies a JSON tree, dropping every `span` key.
/// The synthesis slice consumed by `src/netkraft/meta` carries no source spans, so its
/// byte size stays inside the CTFE budget.
JSONValue stripSpans(const JSONValue val)
{
    final switch (val.type)
    {
    case JSONType.object:
        JSONValue copied = JSONValue.emptyObject;
        foreach (k, ref item; val.object)
        {
            if (k == "span")
                continue;
            copied[k] = stripSpans(item);
        }
        return copied;
    case JSONType.array:
        JSONValue[] arr;
        foreach (ref item; val.array)
            arr ~= stripSpans(item);
        return JSONValue(arr);
    case JSONType.null_:
    case JSONType.true_:
    case JSONType.false_:
    case JSONType.integer:
    case JSONType.uinteger:
    case JSONType.float_:
    case JSONType.string:
        return val;
    }
}

// ---------------------------------------------------------------------------
// Closed-world symbol vocabulary
// ---------------------------------------------------------------------------

/// Lem prelude and unvendored-support symbols that resolve to named runtime
/// primitives in CTFE synthesis. This table is the only hand-maintained part
/// of the synthesis vocabulary; everything else is extracted from the pinned
/// modules.
private immutable string[][string] LEM_BASIS_VOCAB = [
    // Option and list basis
    "Some": ["1"], "None": ["0"], "some": ["1"], "none": ["0"], "NIL": ["0"],
    "CONS": ["2"], "APPEND": ["2"],
    // Set and map basis
    "SET_EMPTY": ["0"], "SET_UNION": ["2"], "SET_INTER": ["2"],
    "SET_DIFFERENCE": ["2"], "SET_INSERT": ["2"], "SET_DELETE": ["2"],
    "SET_MEM": ["2"], "MAP_EMPTY": ["0"], "MAP_UPDATE": ["3"],
    "FD_EMPTY": ["0"], "DOMAIN_EMPTY": ["0"], "EMPTY": ["0"], "UNIV": ["0"],
    "UNION": ["1"], "INTER": ["1"], "DIFFERENCE": ["1"],
    "EMPTY_TO_UNIV": ["0"],
    // Combinators and quotum operator
    "I": ["1"], "K": ["2"], "o": ["2"], "CURRY": ["1"], "UNCURRY": ["1"],
    "FST": ["1"], "SND": ["1"], "THE": ["1"],
    // Numeric and time basis
    "num_MAX": ["0"], "num_MIN": ["0"], "word_zero": ["0"], "word_one": ["0"],
    "word16_zero": ["0"], "word32_zero": ["0"], "time_zero": ["0"],
    "time_infty": ["0"], "stopwatch_zero": ["0"],
    // Initial control block: TCP1_auxFns.lem 1008 is not a vendored
    // synthesis module; the model resolves the name to the closed initial
    // tcpcb (Model.initialCb).
    "initial_cb": ["0"],
    // Lem sort coercions
    "ORD": ["1"], "CARD": ["1"],
    // Host labelled-transition-system labels (TCP1_hostTypes port)
    "Lh_tau": ["0"], "Lh_epsilon": ["0"], "Lh_return": ["1"],
    "Lh_trace": ["1"], "Lh_interface": ["1"], "Lh_call": ["2"],
    "Lh_recvdatagram": ["1"], "Lh_senddatagram": ["1"], "Lh_appdatagram": ["1"],
];

/// Collects the closed-world symbol vocabulary from the pinned modules:
/// variant constructors, top-level value bindings, the labelled-transition
/// label constructors, and the documented Lem basis table.
JSONValue buildVocabulary(ModuleAst[] modules, const TypeChecker tc)
{
    string[][string] ctors;
    string[][string] valueDefs;

    foreach (ref m; modules)
    {
        foreach (d; m.decls)
        {
            if (auto td = cast(TypeDecl) d)
            {
                if (td.body.kind == TypeBodyKind.variant)
                {
                    foreach (ref c; td.body.ctors)
                        ctors[c.name] = [c.argTy is null ? "0": "1"];
                }
            }
            else if (auto ld = cast(LetDecl) d)
            {
                foreach (ref b; ld.bindings)
                {
                    string arity = to!string(b.params.length);
                    // Keep the first (curried outermost) arity seen upstream.
                    if (b.name !in valueDefs)
                        valueDefs[b.name] = [arity];
                }
            }
        }
    }

    JSONValue ctorObj = JSONValue.emptyObject;
    foreach (k, v; ctors)
        ctorObj[k] = JSONValue(v);
    JSONValue paramObj = JSONValue.emptyObject;
    foreach (k, v; valueDefs)
        paramObj[k] = JSONValue(v);
    JSONValue basisObj = JSONValue.emptyObject;
    foreach (k, v; LEM_BASIS_VOCAB)
        basisObj[k] = JSONValue(v.dup);

    JSONValue vocab = JSONValue.emptyObject;
    vocab["ctors"] = ctorObj;
    vocab["params"] = paramObj;
    vocab["basis"] = basisObj;
    JSONValue[] labelList;
    foreach (k; [
        "Lh_tau", "Lh_call", "Lh_return", "Lh_epsilon", "Lh_trace",
        "Lh_interface", "Lh_recvdatagram", "Lh_senddatagram"
    ])
    labelList ~= JSONValue(k);
    vocab["labels"] = JSONValue(labelList);
    return vocab;
}

// ---------------------------------------------------------------------------
// Top-level IR builder
// ---------------------------------------------------------------------------

JSONValue buildProtocolIr(ModuleAst[] modules, const TypeChecker tc)
{
    JSONValue root = JSONValue.emptyObject;
    root["ir_version"] = IR_VERSION;

    // 1. Upstream pin
    JSONValue pin = JSONValue.emptyObject;
    pin["repository"] = UPSTREAM_REPO;
    pin["source_commit"] = UPSTREAM_COMMIT;
    pin["subdir"] = UPSTREAM_SUBDIR;
    JSONValue[] modInfos;
    foreach (ref m; modules)
    {
        JSONValue mj = JSONValue.emptyObject;
        mj["name"] = m.name;
        mj["path"] = m.path;
        mj["sha256"] = m.sha256;
        mj["line_count"] = cast(long) m.lineCount;
        mj["decl_count"] = cast(long) m.decls.length;
        modInfos ~= mj;
    }
    pin["modules"] = JSONValue(modInfos);
    root["upstream_pin"] = pin;

    // 2. Data model
    JSONValue dm = JSONValue.emptyObject;
    JSONValue[] typeDeclsJson;
    JSONValue[] tcpStates;
    JSONValue[] errorCodes;
    JSONValue[] ruleIdsJson;
    JSONValue[] rexmtModes;
    JSONValue[] tcpcbFields;
    JSONValue[] tcpSegFields;

    foreach (ref m; modules)
    {
        foreach (d; m.decls)
        {
            if (auto td = cast(TypeDecl) d)
            {
                JSONValue tj = JSONValue.emptyObject;
                tj["name"] = td.name;
                tj["module"] = m.name;
                tj["span"] = td.span.toJson();
                JSONValue[] pArr;
                foreach (p; td.params)
                    pArr ~= JSONValue(p);
                tj["params"] = JSONValue(pArr);

                final switch (td.body.kind)
                {
                case TypeBodyKind.variant:
                    tj["kind"] = "variant";
                    JSONValue[] ctors;
                    foreach (ref c; td.body.ctors)
                    {
                        JSONValue cj = JSONValue.emptyObject;
                        cj["name"] = c.name;
                        cj["span"] = c.span.toJson();
                        if (c.argTy !is null)
                            cj["arg_ty"] = c.argTy.describe();
                        ctors ~= cj;

                        if (td.name == "tcpstate")
                            tcpStates ~= JSONValue(c.name);
                        else if (td.name == "error")
                            errorCodes ~= JSONValue(c.name);
                        else if (td.name == "rule_ids")
                            ruleIdsJson ~= JSONValue(c.name);
                        else if (td.name == "rexmtmode")
                            rexmtModes ~= JSONValue(c.name);
                    }
                    tj["ctors"] = JSONValue(ctors);
                    break;
                case TypeBodyKind.record:
                    tj["kind"] = "record";
                    JSONValue[] flds;
                    foreach (ref f; td.body.fields)
                    {
                        JSONValue fj = JSONValue.emptyObject;
                        fj["name"] = f.name;
                        fj["ty"] = f.ty.describe();
                        fj["span"] = f.span.toJson();
                        flds ~= fj;

                        if (td.name == "tcpcb")
                            tcpcbFields ~= fj;
                        else if (td.name == "tcpSegment")
                            tcpSegFields ~= fj;
                    }
                    tj["fields"] = JSONValue(flds);
                    break;
                case TypeBodyKind.alias_:
                    tj["kind"] = "alias";
                    tj["target"] = td.body.aliasTarget.describe();
                    break;
                case TypeBodyKind.abstract_:
                    tj["kind"] = "abstract";
                    break;
                }
                typeDeclsJson ~= tj;
            }
        }
    }

    JSONValue[] timerList;
    foreach (tf; TIMER_FIELDS)
        timerList ~= JSONValue(tf);

    dm["tcp_states"] = JSONValue(tcpStates);
    dm["error_codes"] = JSONValue(errorCodes);
    dm["rule_ids"] = JSONValue(ruleIdsJson);
    dm["rexmt_modes"] = JSONValue(rexmtModes);
    dm["timers"] = JSONValue(timerList);
    dm["tcpcb_fields"] = JSONValue(tcpcbFields);
    dm["tcp_segment_fields"] = JSONValue(tcpSegFields);
    dm["types"] = JSONValue(typeDeclsJson);
    root["data_model"] = dm;

    // 3. Transition rules (host_redn0)
    JSONValue[] rulesJson;
    foreach (ref m; modules)
    {
        foreach (d; m.decls)
        {
            if (auto id = cast(IndrelnDecl) d)
            {
                foreach (ref cl; id.clauses)
                {
                    if (cl.relation != "host_redn0" || cl.name == "r1")
                        continue;

                    JSONValue rj = JSONValue.emptyObject;
                    rj["rule_id"] = cl.name;
                    rj["source_loc"] = cl.span.toJson();
                    rj["summary"] = cl.docComment !is null ? cl.docComment : "";
                    rj["rp"] = exprToIr(cl.args[1]);
                    rj["rc"] = exprToIr(cl.args[2]);

                    JSONValue[] fv;
                    foreach (v; cl.forallVars)
                        fv ~= JSONValue(v);
                    rj["forall_vars"] = JSONValue(fv);

                    rj["label"] = extractLabelIr(cl.args[4], cl.name);

                    const(Expr)[] guardExprs;
                    splitAndGuards(cl.premise, guardExprs);
                    JSONValue[] guardsJson;
                    foreach (g; guardExprs)
                        guardsJson ~= exprToIr(g);
                    rj["guards"] = JSONValue(guardsJson);

                    rj["host_in"] = exprToIr(cl.args[3]);
                    rj["host_out"] = exprToIr(cl.args[5]);

                    string[] statesIn;
                    string[] statesOut;
                    collectTcpStates(cl.args[3], tc, statesIn);
                    collectTcpStates(cl.premise, tc, statesIn);
                    collectTcpStates(cl.args[5], tc, statesOut);
                    JSONValue patterns = JSONValue.emptyObject;
                    JSONValue[] sInJson;
                    foreach (s; statesIn)
                        sInJson ~= JSONValue(s);
                    JSONValue[] sOutJson;
                    foreach (s; statesOut)
                        sOutJson ~= JSONValue(s);
                    patterns["tcp_states_in"] = JSONValue(sInJson);
                    patterns["tcp_states_out"] = JSONValue(sOutJson);
                    rj["patterns"] = patterns;

                    JSONValue[] mutations;
                    collectTcpcbMutations(cl.args[3], tc, mutations, "host_in");
                    collectTcpcbMutations(cl.premise, tc, mutations, "guard");
                    collectTcpcbMutations(cl.args[5], tc, mutations, "host_out");
                    rj["tcpcb_mutations"] = JSONValue(mutations);

                    JSONValue[] actions;
                    collectActions(cl.args[5], cl.premise, actions);
                    rj["actions"] = JSONValue(actions);

                    rulesJson ~= rj;
                }
            }
        }
    }
    root["rule_count"] = cast(long) rulesJson.length;
    root["rules"] = JSONValue(rulesJson);

    // 4. Documented semantic gaps
    JSONValue[] gaps;
    void addGap(string id, string cat, string desc)
    {
        JSONValue g = JSONValue.emptyObject;
        g["id"] = id;
        g["category"] = cat;
        g["description"] = desc;
        gaps ~= g;
    }

    addGap("external_lem_support", "unvendored_modules", "External Lem support modules (Pervasives_extra, TCP1_lemSupport, TCP1_utils, TCP1_signals, TCP1_evalSupport) are not vendored; their helper symbols are typed as external/any.");
    addGap("hol_remnants_in_comments", "upstream_port_status", "HOL4/HOL98 tactic and overload blocks in the unmaintained Spec1 Lem port are commented out in upstream sources and excluded from AST.");
    addGap("nondeterministic_choice", "relational_semantics", "Universal/existential quantifiers, ARB, and relational set/map constraints in rule guards require determinisation or symbolic evaluation in CTFE synthesis (Ticket 2f97899685).");
    addGap("monadic_helper_functions", "inlining", "Helper functions in TCP1_hostLTS.lem (e.g. di3_stuff, deliver_in_3_helper) are parsed as LetDecl ASTs; full inlining into rule bodies is deferred to CTFE lowering.");
    addGap("upstream_wip_block", "upstream_port_status", "TCP1_hostLTS.lem lines 14873-18451 (43 rules from deliver_in_1b to epsilon_2) are wrapped in a (** ... **) WIP block upstream, with one unmatched ')' at line 17179 and a HOL4 export_theory() footer at line 18446. The parser unwraps this block to emit all 192 rules.");
    root["semantic_gaps"] = JSONValue(gaps);

    return root;
}

/// Builds the span-free synthesis slice consumed by the CTFE compiler in
/// `src/netkraft/meta`. It carries the rule bodies, the closed-world symbol
/// vocabulary, and the data-model subsets the compiler resolves names
/// against. Rule ordering matches `buildProtocolIr` (source order).
JSONValue buildSynthesisIr(ModuleAst[] modules, const TypeChecker tc)
{
    JSONValue ir = buildProtocolIr(modules, tc);

    JSONValue[] ruleIds;
    foreach (ref m; modules)
    {
        foreach (d; m.decls)
        {
            if (auto td = cast(TypeDecl) d)
            {
                if (td.name == "rule_ids" && td.body.kind == TypeBodyKind.variant)
                {
                    foreach (ref c; td.body.ctors)
                        ruleIds ~= JSONValue(c.name);
                }
            }
        }
    }

    JSONValue dm = ir["data_model"];
    JSONValue smallDm = JSONValue.emptyObject;
    smallDm["tcp_states"] = dm["tcp_states"];
    smallDm["error_codes"] = dm["error_codes"];
    smallDm["timers"] = dm["timers"];

    JSONValue pin = ir["upstream_pin"];

    JSONValue[] synthRules;
    foreach (ref r; ir["rules"].array)
    {
        JSONValue sr = stripSpans(r);
        sr.object.remove("summary");

        JSONValue lbl = sr["label"];
        sr["label_kind"] = lbl["kind"];
        sr["label_event"] = lbl["event"];
        sr.object.remove("label");

        sr["source_line"] = sr["source_loc"]["start_line"];
        sr.object.remove("source_loc");

        // Flatten rp/rc to their constructor or category names.
        JSONValue rp = sr["rp"];
        sr["rp"] = (rp.type == JSONType.object && "name" in rp.object) ? rp["name"] : JSONValue(
                "dynamic");
        JSONValue rc = sr["rc"];
        sr["rc"] = (rc.type == JSONType.object && "name" in rc.object) ? rc["name"] : JSONValue(
                "dynamic");

        synthRules ~= sr;
    }

    JSONValue root = JSONValue.emptyObject;
    root["ir_version"] = ir["ir_version"];
    root["source_commit"] = pin["source_commit"];
    root["rule_count"] = ir["rule_count"];
    root["rule_ids"] = JSONValue(ruleIds);
    root["data_model"] = smallDm;
    root["vocabulary"] = buildVocabulary(modules, tc);
    root["rules"] = JSONValue(synthRules);
    return root;
}

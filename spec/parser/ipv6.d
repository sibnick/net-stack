/// IPv6 Lem specification lowering and CTFE table emitter (`Ticket d21d4dbca4`).
///
/// Parses and typechecks `spec/ipv6/*.lem` using the NetKraft Lem frontend,
/// validates determinism and coverage of `ndp_step`, `dad_step`, `exthdr_step`,
/// and `opt_action_step`, and emits canonical JSON IR (`spec/ast/ipv6_ir.json`)
/// plus flat integer tables (`spec/ast/ipv6_synth_data.d`) for CTFE import.
module spec.parser.ipv6;

import std.array : Appender;
import std.format : format, formattedWrite;
import std.json : JSONValue;

import spec.parser.ast;
import spec.parser.errors;
import spec.parser.ir : toCanonicalJson;
import spec.parser.parser : parseLemFile;
import spec.parser.typecheck : TypeChecker;

enum uint IPV6_SYNTH_ABI = 1;

immutable string[] IPV6_MODULES = [
    "spec/ipv6/IPv6_baseTypes.lem",
    "spec/ipv6/NDP_hostLTS.lem",
    "spec/ipv6/IPv6_extHdr.lem",
];

struct Ipv6ParseResult
{
    ModuleAst[] modules;
    TypeChecker checker;
    JSONValue ir;
    string canonicalJson;
    string synthData;
    size_t ndpRuleCount;
    size_t dadRuleCount;
    size_t extHdrRuleCount;
    size_t optActionRuleCount;
}

private string[] extractVariantCtors(ModuleAst[] mods, string typeName) @safe
{
    foreach (ref m; mods)
    {
        foreach (d; m.decls)
        {
            if (auto td = cast(TypeDecl) d)
            {
                if (td.name == typeName && td.body.kind == TypeBodyKind.variant)
                {
                    string[] names;
                    foreach (ref c; td.body.ctors)
                        names ~= c.name;
                    return names;
                }
            }
        }
    }
    throw new LemTypeException(format("Missing IPv6 variant type '%s'", typeName), SourceSpan.init);
}

private size_t[string] indexMap(const string[] names) @safe
{
    size_t[string] idx;
    foreach (i, n; names)
        idx[n] = i;
    return idx;
}

private string extractAtomName(Expr e, string context) @safe
{
    if (auto v = cast(ExprVar) e)
        return v.name;
    if (auto b = cast(ExprLit) e)
        if (b.litType == "bool")
            return b.rawValue;
    throw new LemTypeException(format("Expected constructor or bool in %s", context), e.span);
}

private bool extractBoolAtom(Expr e, string context) @safe
{
    if (auto b = cast(ExprLit) e)
    {
        if (b.litType == "bool")
            return b.rawValue == "true" || b.rawValue == "T";
    }
    if (auto v = cast(ExprVar) e)
    {
        if (v.name == "true" || v.name == "T")
            return true;
        if (v.name == "false" || v.name == "F")
            return false;
    }
    throw new LemTypeException(format("Expected boolean literal in %s", context), e.span);
}

private size_t lookupCtor(const size_t[string] map, string name, string expectedType, SourceSpan sp) @safe
{
    if (auto p = name in map)
        return *p;
    throw new LemTypeException(
        format("Constructor '%s' is not in '%s'", name, expectedType), sp
    );
}

Ipv6ParseResult runIpv6Pipeline()
{
    ModuleAst[] mods;
    foreach (path; IPV6_MODULES)
        mods ~= parseLemFile(path, path);

    auto tc = new TypeChecker();
    tc.checkModules(mods);

    auto ndpStates = extractVariantCtors(mods, "ndp_state");
    auto ndpEvents = extractVariantCtors(mods, "ndp_event");
    auto ndpActions = extractVariantCtors(mods, "ndp_action");
    auto dadStates = extractVariantCtors(mods, "dad_state");
    auto dadEvents = extractVariantCtors(mods, "dad_event");
    auto dadActions = extractVariantCtors(mods, "dad_action");
    auto extKinds = extractVariantCtors(mods, "exthdr_kind");
    auto optActions = extractVariantCtors(mods, "exthdr_opt_action");
    auto extVerdicts = extractVariantCtors(mods, "exthdr_verdict");

    auto ndpStateIdx = indexMap(ndpStates);
    auto ndpEventIdx = indexMap(ndpEvents);
    auto ndpActionIdx = indexMap(ndpActions);
    auto dadStateIdx = indexMap(dadStates);
    auto dadEventIdx = indexMap(dadEvents);
    auto dadActionIdx = indexMap(dadActions);
    auto extKindIdx = indexMap(extKinds);
    auto optActionIdx = indexMap(optActions);
    auto extVerdictIdx = indexMap(extVerdicts);

    immutable size_t ndpCells = ndpStates.length * ndpEvents.length;
    auto ndpNext = new ubyte[ndpCells];
    auto ndpAct = new ubyte[ndpCells];
    auto ndpDef = new bool[ndpCells];
    foreach (s; 0 .. ndpStates.length)
        foreach (ev; 0 .. ndpEvents.length)
            ndpNext[s * ndpEvents.length + ev] = cast(ubyte) s;

    immutable size_t dadCells = dadStates.length * dadEvents.length;
    auto dadNext = new ubyte[dadCells];
    auto dadAct = new ubyte[dadCells];
    auto dadDef = new bool[dadCells];
    foreach (s; 0 .. dadStates.length)
        foreach (ev; 0 .. dadEvents.length)
            dadNext[s * dadEvents.length + ev] = cast(ubyte) s;

    immutable size_t extCells = extKinds.length * 2;
    auto extVerdict = new ubyte[extCells];
    auto extDef = new bool[extCells];

    immutable size_t optCells = optActions.length * 2;
    auto optVerdict = new ubyte[optCells];
    auto optDef = new bool[optCells];

    JSONValue[] ndpRulesJson;
    JSONValue[] dadRulesJson;
    JSONValue[] extRulesJson;
    JSONValue[] optRulesJson;

    foreach (ref m; mods)
    {
        foreach (d; m.decls)
        {
            auto id = cast(IndrelnDecl) d;
            if (id is null)
                continue;

            foreach (ref cl; id.clauses)
            {
                if (cl.relation == "ndp_step")
                {
                    if (cl.args.length != 4)
                        throw new LemTypeException("ndp_step requires 4 arguments", cl.span);
                    string s1 = extractAtomName(cl.args[0], "ndp_step");
                    string ev = extractAtomName(cl.args[1], "ndp_step");
                    string s2 = extractAtomName(cl.args[2], "ndp_step");
                    string act = extractAtomName(cl.args[3], "ndp_step");
                    size_t i1 = lookupCtor(ndpStateIdx, s1, "ndp_state", cl.args[0].span);
                    size_t ie = lookupCtor(ndpEventIdx, ev, "ndp_event", cl.args[1].span);
                    size_t i2 = lookupCtor(ndpStateIdx, s2, "ndp_state", cl.args[2].span);
                    size_t ia = lookupCtor(ndpActionIdx, act, "ndp_action", cl.args[3].span);
                    size_t cell = i1 * ndpEvents.length + ie;
                    if (ndpDef[cell])
                        throw new LemTypeException(
                            format("Conflicting ndp_step rule '%s' for (%s, %s)", cl.name, s1, ev),
                            cl.span
                        );
                    ndpDef[cell] = true;
                    ndpNext[cell] = cast(ubyte) i2;
                    ndpAct[cell] = cast(ubyte) ia;
                    ndpRulesJson ~= JSONValue([
                        "name": JSONValue(cl.name),
                        "state": JSONValue(s1),
                        "event": JSONValue(ev),
                        "next_state": JSONValue(s2),
                        "action": JSONValue(act),
                    ]);
                }
                else if (cl.relation == "dad_step")
                {
                    if (cl.args.length != 4)
                        throw new LemTypeException("dad_step requires 4 arguments", cl.span);
                    string s1 = extractAtomName(cl.args[0], "dad_step");
                    string ev = extractAtomName(cl.args[1], "dad_step");
                    string s2 = extractAtomName(cl.args[2], "dad_step");
                    string act = extractAtomName(cl.args[3], "dad_step");
                    size_t i1 = lookupCtor(dadStateIdx, s1, "dad_state", cl.args[0].span);
                    size_t ie = lookupCtor(dadEventIdx, ev, "dad_event", cl.args[1].span);
                    size_t i2 = lookupCtor(dadStateIdx, s2, "dad_state", cl.args[2].span);
                    size_t ia = lookupCtor(dadActionIdx, act, "dad_action", cl.args[3].span);
                    size_t cell = i1 * dadEvents.length + ie;
                    if (dadDef[cell])
                        throw new LemTypeException(
                            format("Conflicting dad_step rule '%s' for (%s, %s)", cl.name, s1, ev),
                            cl.span
                        );
                    dadDef[cell] = true;
                    dadNext[cell] = cast(ubyte) i2;
                    dadAct[cell] = cast(ubyte) ia;
                    dadRulesJson ~= JSONValue([
                        "name": JSONValue(cl.name),
                        "state": JSONValue(s1),
                        "event": JSONValue(ev),
                        "next_state": JSONValue(s2),
                        "action": JSONValue(act),
                    ]);
                }
                else if (cl.relation == "exthdr_step")
                {
                    if (cl.args.length != 3)
                        throw new LemTypeException("exthdr_step requires 3 arguments", cl.span);
                    string k = extractAtomName(cl.args[0], "exthdr_step");
                    bool isFirst = extractBoolAtom(cl.args[1], "exthdr_step");
                    string v = extractAtomName(cl.args[2], "exthdr_step");
                    size_t ik = lookupCtor(extKindIdx, k, "exthdr_kind", cl.args[0].span);
                    size_t iv = lookupCtor(extVerdictIdx, v, "exthdr_verdict", cl.args[2].span);
                    size_t cell = ik * 2 + (isFirst ? 1 : 0);
                    if (extDef[cell])
                        throw new LemTypeException(
                            format("Conflicting exthdr_step rule '%s' for (%s, %s)", cl.name, k, isFirst),
                            cl.span
                        );
                    extDef[cell] = true;
                    extVerdict[cell] = cast(ubyte) iv;
                    extRulesJson ~= JSONValue([
                        "name": JSONValue(cl.name),
                        "kind": JSONValue(k),
                        "is_first": JSONValue(isFirst),
                        "verdict": JSONValue(v),
                    ]);
                }
                else if (cl.relation == "opt_action_step")
                {
                    if (cl.args.length != 3)
                        throw new LemTypeException("opt_action_step requires 3 arguments", cl.span);
                    string oa = extractAtomName(cl.args[0], "opt_action_step");
                    bool isMcast = extractBoolAtom(cl.args[1], "opt_action_step");
                    string v = extractAtomName(cl.args[2], "opt_action_step");
                    size_t io = lookupCtor(optActionIdx, oa, "exthdr_opt_action", cl.args[0].span);
                    size_t iv = lookupCtor(extVerdictIdx, v, "exthdr_verdict", cl.args[2].span);
                    size_t cell = io * 2 + (isMcast ? 1 : 0);
                    if (optDef[cell])
                        throw new LemTypeException(
                            format("Conflicting opt_action_step rule '%s' for (%s, %s)", cl.name, oa, isMcast),
                            cl.span
                        );
                    optDef[cell] = true;
                    optVerdict[cell] = cast(ubyte) iv;
                    optRulesJson ~= JSONValue([
                        "name": JSONValue(cl.name),
                        "opt_action": JSONValue(oa),
                        "is_multicast": JSONValue(isMcast),
                        "verdict": JSONValue(v),
                    ]);
                }
            }
        }
    }

    // Enforce total coverage on exthdr_step and opt_action_step.
    foreach (i, defined; extDef)
        if (!defined)
            throw new LemTypeException(
                format("Incomplete exthdr_step coverage at cell %s", i), SourceSpan.init
            );
    foreach (i, defined; optDef)
        if (!defined)
            throw new LemTypeException(
                format("Incomplete opt_action_step coverage at cell %s", i), SourceSpan.init
            );

    JSONValue ir = JSONValue([
        "abi": JSONValue(IPV6_SYNTH_ABI),
        "ndp_states": JSONValue(ndpStates),
        "ndp_events": JSONValue(ndpEvents),
        "ndp_actions": JSONValue(ndpActions),
        "ndp_rule_count": JSONValue(ndpRulesJson.length),
        "ndp_rules": JSONValue(ndpRulesJson),
        "dad_states": JSONValue(dadStates),
        "dad_events": JSONValue(dadEvents),
        "dad_actions": JSONValue(dadActions),
        "dad_rule_count": JSONValue(dadRulesJson.length),
        "dad_rules": JSONValue(dadRulesJson),
        "exthdr_kinds": JSONValue(extKinds),
        "exthdr_verdicts": JSONValue(extVerdicts),
        "exthdr_rule_count": JSONValue(extRulesJson.length),
        "exthdr_rules": JSONValue(extRulesJson),
        "opt_actions": JSONValue(optActions),
        "opt_action_rule_count": JSONValue(optRulesJson.length),
        "opt_action_rules": JSONValue(optRulesJson),
    ]);

    string jsonStr = toCanonicalJson(ir);
    string synthD = emitIpv6SynthData(
        ndpStates.length, ndpEvents.length, ndpActions.length, ndpRulesJson.length,
        ndpNext, ndpAct, ndpDef,
        dadStates.length, dadEvents.length, dadActions.length, dadRulesJson.length,
        dadNext, dadAct, dadDef,
        extKinds.length, extVerdicts.length, extRulesJson.length, extVerdict,
        optActions.length, optRulesJson.length, optVerdict
    );

    return Ipv6ParseResult(
        mods, tc, ir, jsonStr, synthD,
        ndpRulesJson.length, dadRulesJson.length,
        extRulesJson.length, optRulesJson.length
    );
}

private void writeUbyteArray(ref Appender!string buf, string name, const ubyte[] arr) @safe
{
    buf.formattedWrite("enum ubyte[%s] %s = [", arr.length, name);
    foreach (i, v; arr)
    {
        if (i > 0)
            buf.put(", ");
        buf.formattedWrite("%s", v);
    }
    buf.put("];\n");
}

private void writeBoolArray(ref Appender!string buf, string name, const bool[] arr) @safe
{
    buf.formattedWrite("enum bool[%s] %s = [", arr.length, name);
    foreach (i, v; arr)
    {
        if (i > 0)
            buf.put(", ");
        buf.put(v ? "true" : "false");
    }
    buf.put("];\n");
}

private string emitIpv6SynthData(
    size_t ndpStates, size_t ndpEvents, size_t ndpActions, size_t ndpRules,
    const ubyte[] ndpNext, const ubyte[] ndpAct, const bool[] ndpDef,
    size_t dadStates, size_t dadEvents, size_t dadActions, size_t dadRules,
    const ubyte[] dadNext, const ubyte[] dadAct, const bool[] dadDef,
    size_t extKinds, size_t extVerdicts, size_t extRules, const ubyte[] extVerdict,
    size_t optActions, size_t optRules, const ubyte[] optVerdict
) @safe
{
    Appender!string buf;
    buf.put("// Generated by spec/parser/ipv6.d from spec/ipv6/*.lem. Do not edit by hand.\n");
    buf.formattedWrite("enum uint IPV6_SYNTH_ABI = %s;\n", IPV6_SYNTH_ABI);
    buf.formattedWrite("enum size_t NDP_NUM_STATES = %s;\n", ndpStates);
    buf.formattedWrite("enum size_t NDP_NUM_EVENTS = %s;\n", ndpEvents);
    buf.formattedWrite("enum size_t NDP_NUM_ACTIONS = %s;\n", ndpActions);
    buf.formattedWrite("enum size_t NDP_RULE_COUNT = %s;\n", ndpRules);
    writeUbyteArray(buf, "NDP_NEXT_STATE", ndpNext);
    writeUbyteArray(buf, "NDP_ACTION", ndpAct);
    writeBoolArray(buf, "NDP_DEFINED", ndpDef);

    buf.formattedWrite("enum size_t DAD_NUM_STATES = %s;\n", dadStates);
    buf.formattedWrite("enum size_t DAD_NUM_EVENTS = %s;\n", dadEvents);
    buf.formattedWrite("enum size_t DAD_NUM_ACTIONS = %s;\n", dadActions);
    buf.formattedWrite("enum size_t DAD_RULE_COUNT = %s;\n", dadRules);
    writeUbyteArray(buf, "DAD_NEXT_STATE", dadNext);
    writeUbyteArray(buf, "DAD_ACTION", dadAct);
    writeBoolArray(buf, "DAD_DEFINED", dadDef);

    buf.formattedWrite("enum size_t EXTHDR_NUM_KINDS = %s;\n", extKinds);
    buf.formattedWrite("enum size_t EXTHDR_NUM_VERDICTS = %s;\n", extVerdicts);
    buf.formattedWrite("enum size_t EXTHDR_RULE_COUNT = %s;\n", extRules);
    writeUbyteArray(buf, "EXTHDR_VERDICT", extVerdict);

    buf.formattedWrite("enum size_t OPT_ACTION_NUM = %s;\n", optActions);
    buf.formattedWrite("enum size_t OPT_ACTION_RULE_COUNT = %s;\n", optRules);
    writeUbyteArray(buf, "OPT_ACTION_VERDICT", optVerdict);
    return buf.data;
}

unittest
{
    auto r1 = runIpv6Pipeline();
    assert(r1.modules.length == 3);
    assert(r1.ndpRuleCount == 53);
    assert(r1.dadRuleCount == 8);
    assert(r1.extHdrRuleCount == 20);
    assert(r1.optActionRuleCount == 8);

    auto r2 = runIpv6Pipeline();
    assert(r1.canonicalJson == r2.canonicalJson, "IPv6 IR must be byte-stable");
    assert(r1.synthData == r2.synthData, "IPv6 synth data must be byte-stable");
}

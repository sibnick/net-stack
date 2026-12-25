/// CLI entry point and corpus tests for the NetKraft D Lem parser.
module spec.parser.main;

import std.algorithm : canFind, canFind;

private bool canFind2(string needle, string hay) { return hay.length >= needle.length && hay.canFind(needle); }
import std.file : exists, readText, write;
import std.json : JSONType, JSONValue;
import std.stdio : writeln, stderr;
import std.string : split;

import spec.parser.ast;
import spec.parser.errors;
import spec.parser.ipv6;
import spec.parser.ir;
import spec.parser.lexer;
import spec.parser.parser;
import spec.parser.synth;
import spec.parser.typecheck;

immutable string[] UPSTREAM_MODULES = [
    "spec/upstream/TCP1_errors.lem",
    "spec/upstream/TCP1_baseTypes.lem", "spec/upstream/TCP1_netTypes.lem",
    "spec/upstream/TCP1_preHostTypes.lem", "spec/upstream/TCP1_params.lem",
    "spec/upstream/TCP1_timers.lem", "spec/upstream/TCP1_hostTypes.lem",
    "spec/upstream/TCP1_ruleids.lem", "spec/upstream/TCP1_hostLTS.lem",
];

struct ParseResult
{
    ModuleAst[] modules;
    TypeChecker checker;
    JSONValue ir;
    string canonicalJson;
    JSONValue synthesisIr;
    string synthesisJson;
    string synthData;
}

ParseResult runFullPipeline()
{
    ModuleAst[] mods;
    foreach (path; UPSTREAM_MODULES)
        mods ~= parseLemFile(path, path);

    auto tc = new TypeChecker();
    tc.checkModules(mods);

    JSONValue ir = buildProtocolIr(mods, tc);
    string jsonStr = toCanonicalJson(ir);
    JSONValue synth = buildSynthesisIr(mods, tc);
    string synthStr = toCompactJson(synth);
    string data = emitSynthData(synth);
    return ParseResult(mods, tc, ir, jsonStr, synth, synthStr, data);
}

private string synthesisPathFor(string protocolPath)
{
    import std.path : dirName, buildPath;

    return buildPath(dirName(protocolPath), "synthesis_ir.json");
}

private string synthDataPathFor(string protocolPath)
{
    import std.path : dirName, buildPath;

    return buildPath(dirName(protocolPath), "synth_data.d");
}

version (unittest)
{
}
else
    int main(string[] args)
{
    string outPath = "spec/ast/protocol_ir.json";
    bool verifyOnly = false;
    bool ipv6Mode = false;

    for (size_t i = 1; i < args.length; i++)
    {
        if (args[i] == "--verify")
        {
            verifyOnly = true;
        }
        else if (args[i] == "--ipv6")
        {
            ipv6Mode = true;
        }
        else if (args[i] == "--out" && i + 1 < args.length)
        {
            outPath = args[++i];
        }
        else
        {
            stderr.writefln("Usage: %s [--ipv6] [--out <path>] [--verify]", args[0]);
            return 2;
        }
    }

    try
    {
        if (ipv6Mode)
        {
            import std.path : buildPath, dirName;

            if (outPath == "spec/ast/protocol_ir.json")
                outPath = "spec/ast/ipv6_ir.json";
            string dataPath = buildPath(dirName(outPath), "ipv6_synth_data.d");
            auto res = runIpv6Pipeline();
            if (verifyOnly)
            {
                if (!exists(outPath) || readText(outPath) != res.canonicalJson)
                {
                    stderr.writefln("Verification failed: %s is missing or out of date", outPath);
                    return 1;
                }
                if (!exists(dataPath) || readText(dataPath) != res.synthData)
                {
                    stderr.writefln("Verification failed: %s is missing or out of date", dataPath);
                    return 1;
                }
                writeln("Verified ", res.modules.length, " IPv6 Lem modules -> ",
                        res.ndpRuleCount, " ndp_step, ", res.dadRuleCount, " dad_step, ",
                        res.extHdrRuleCount, " exthdr_step, ", res.optActionRuleCount,
                        " opt_action_step rules (byte-identical).");
                return 0;
            }
            write(outPath, res.canonicalJson);
            write(dataPath, res.synthData);
            writeln("Wrote ", outPath, " and ", dataPath, " (", res.modules.length,
                    " IPv6 modules, ", res.ndpRuleCount, " ndp_step, ",
                    res.dadRuleCount, " dad_step, ", res.extHdrRuleCount,
                    " exthdr_step, ", res.optActionRuleCount, " opt_action_step rules).");
            return 0;
        }

        auto res = runFullPipeline();
        string synthPath = synthesisPathFor(outPath);
        string dataPath = synthDataPathFor(outPath);
        if (verifyOnly)
        {
            if (!exists(outPath))
            {
                stderr.writefln("Verification failed: %s does not exist", outPath);
                return 1;
            }
            string existing = readText(outPath);
            if (existing != res.canonicalJson)
            {
                stderr.writefln("Verification failed: %s is out of date (not byte-identical)",
                        outPath);
                return 1;
            }
            if (!exists(synthPath))
            {
                stderr.writefln("Verification failed: %s does not exist", synthPath);
                return 1;
            }
            if (readText(synthPath) != res.synthesisJson)
            {
                stderr.writefln("Verification failed: %s is out of date (not byte-identical)",
                        synthPath);
                return 1;
            }
            writeln("Verified ", res.modules.length, " Lem modules -> ",
                    res.ir["rule_count"].integer, " host_redn0 rules (byte-identical).");
            writeln("Verified synthesis slice ", synthPath, " (",
                    res.synthesisJson.length, " bytes).");
            if (!exists(dataPath))
            {
                stderr.writefln("Verification failed: %s does not exist", dataPath);
                return 1;
            }
            if (readText(dataPath) != res.synthData)
            {
                stderr.writefln("Verification failed: %s is out of date (not byte-identical)",
                        dataPath);
                return 1;
            }
            writeln("Verified synthesis tables ", dataPath, " (",
                    res.synthData.length, " bytes).");
            return 0;
        }
        else
        {
            write(outPath, res.canonicalJson);
            writeln("Wrote ", outPath, " (", res.modules.length, " modules, ",
                    res.ir["rule_count"].integer, " host_redn0 rules, ",
                    res.canonicalJson.length, " bytes).");
            write(synthPath, res.synthesisJson);
            writeln("Wrote ", synthPath, " (", res.synthesisJson.length, " synthesis bytes).");
            write(dataPath, res.synthData);
            writeln("Wrote ", dataPath, " (", res.synthData.length, " table bytes).");
            return 0;
        }
    }
    catch (LemException ex)
    {
        stderr.writefln("Lem error: %s", ex.msg);
        return 1;
    }
}

// ---------------------------------------------------------------------------
// Parser Corpus Unit Tests (Positive, Negative, and Byte-Stability)
// ---------------------------------------------------------------------------

unittest
{
    // 1. Positive full-corpus test across all 9 vendored Lem modules
    auto res1 = runFullPipeline();
    assert(res1.modules.length == 9, "Expected 9 vendored Lem modules");
    assert(res1.ir["ir_version"].str == IR_VERSION);
    assert(res1.ir["rule_count"].integer == 192, "Expected all 192 host_redn0 rules");
    assert(res1.ir["rules"].array.length == 192);

    // Verify every rule has structured guards (no opaque strings), source_loc, label, patterns, actions
    foreach (r; res1.ir["rules"].array)
    {
        assert("rule_id" in r && r["rule_id"].str.length > 0);
        assert("source_loc" in r && r["source_loc"]["start_line"].integer > 0);
        assert("label" in r && r["label"]["expr"].type == JSONType.object);
        assert("guards" in r && r["guards"].type == JSONType.array);
        foreach (g; r["guards"].array)
        {
            assert(g.type == JSONType.object,
                    "Guard must be structured IR object, not opaque string");
            assert("kind" in g && "span" in g && "ty" in g);
        }
        assert("patterns" in r && r["patterns"].type == JSONType.object);
        assert("tcpcb_mutations" in r && r["tcpcb_mutations"].type == JSONType.array);
        assert("actions" in r && r["actions"].type == JSONType.array);
    }

    // Verify byte-stability across repeated runs
    auto res2 = runFullPipeline();
    assert(res1.canonicalJson == res2.canonicalJson, "Generated IR must be byte-stable");
}

unittest
{
    // 1b. Executable-semantics lowering (ticket 2f97899685): the integer
    // tables must cover every parsed rule exactly once.
    auto res = runFullPipeline();
    string d = res.synthData;
    assert(d.length > 10_000, "synth_data.d payload too small");
    assert("SYNTH_ABI = 1;".canFind2(d));

    // Every parsed rule id appears in the string pool.
    foreach (r; res.synthesisIr["rules"].array)
        assert(r["rule_id"].str.canFind2(d), "missing rule " ~ r["rule_id"].str);

    // Key evidence symbols survive into the pool.
    assert("deliver_in_2".canFind2(d) && "SYN_SENT".canFind2(d) && "ESTABLISHED".canFind2(d));
    assert("event_unclassifiable".canFind2(d));

    // Byte-stable lowering.
    assert(res.synthData == runFullPipeline().synthData);
}

unittest
{
    // 1b. Synthesis slice: span-free, byte-stable, vocabulary complete.
    auto res = runFullPipeline();
    JSONValue synth = res.synthesisIr;
    assert(synth["rule_count"].integer == 192);
    assert(synth["rules"].array.length == 192);
    assert(synth["ir_version"].str == IR_VERSION);
    assert(synth["source_commit"].str == UPSTREAM_COMMIT);

    // No spans and no summaries survive in the slice.
    import std.string : indexOf;

    string sjson = res.synthesisJson;
    assert(sjson.indexOf("\"span\"") < 0, "Synthesis slice must drop spans");

    // Every rule field the CTFE compiler needs is present.
    foreach (r; synth["rules"].array)
    {
        foreach (key; [
            "rule_id", "source_line", "rp", "rc", "label_kind", "label_event",
            "forall_vars", "patterns", "guards", "host_in", "host_out",
            "tcpcb_mutations", "actions"
        ])
        assert(key in r, "Missing synthesis rule field: " ~ key);
    }

    // Vocabulary covers constructors and params extracted from the modules.
    JSONValue vocab = synth["vocabulary"];
    assert("ctors" in vocab && "params" in vocab && "basis" in vocab);
    assert("ESTABLISHED" in vocab["ctors"].object);
    assert("LISTEN" in vocab["ctors"].object);
    assert("TCPTV_MSL" in vocab["params"].object);
    assert("Some" in vocab["basis"].object);

    // Byte stability of the slice.
    auto res2 = runFullPipeline();
    assert(res.synthesisJson == res2.synthesisJson, "Synthesis slice must be byte-stable");

    // Rule order matches the protocol IR.
    foreach (i, r; synth["rules"].array)
        assert(r["rule_id"].str == res.ir["rules"].array[i]["rule_id"].str);
}

unittest
{
    // 2. Negative lexing tests
    import std.exception : assertThrown;

    assertThrown!LemLexException(parseLemSource("(* unterminated (* nested *) comment", "neg1.lem"));
    assertThrown!LemLexException(parseLemSource("let x = \"unterminated", "neg2.lem"));
    assertThrown!LemLexException(parseLemSource("let x = `bad`", "neg3.lem"));
}

unittest
{
    // 3. Negative grammar / parse tests
    import std.exception : assertThrown;

    assertThrown!LemParseException(parseLemSource("bogus_keyword x = 1", "neg4.lem"));
    assertThrown!LemParseException(parseLemSource("let x = <| a = 1; b = 2", "neg5.lem"));
    assertThrown!LemParseException(parseLemSource("let x = let y = 1 2", "neg6.lem"));
    assertThrown!LemParseException(parseLemSource("indreln bad : 1 ==> 2", "neg7.lem"));
}

unittest
{
    // 4. Negative type-checking tests
    import std.exception : assertThrown;

    // Duplicate type
    auto mDup = parseLemSource("type foo = A | B\ntype foo = C | D\n", "dup.lem");
    auto tc1 = new TypeChecker();
    assertThrown!LemTypeException(tc1.checkModules([mDup]));

    // Unknown type in val declaration
    auto mUnkTy = parseLemSource("val f : nonexistent_type -> bool\n", "unkty.lem");
    auto tc2 = new TypeChecker();
    assertThrown!LemTypeException(tc2.checkModules([mUnkTy]));

    // Unknown rule_id in host_redn0
    auto mBadRule = parseLemSource("type rule_ids = accept_1\n" ~ "type rule_proto = rp_tcp\n" ~ "indreln\n"
            ~ "unknown_rule_99 : forall h1 h2. true ==> host_redn0 unknown_rule_99 rp_tcp fast_succeed h1 Lh_tau h2\n",
            "badrule.lem");
    auto tc3 = new TypeChecker();
    assertThrown!LemTypeException(tc3.checkModules([mBadRule]));

    // Unknown tcpcb field in record update
    auto mBadField = parseLemSource("type rule_ids = accept_1\n" ~ "type rule_proto = rp_tcp\n" ~ "type tcpcb = <| snd_nxt : nat |>\n" ~ "indreln\n" ~ "accept_1 : forall cb h1 h2. cb.nonexistent_field = 1 ==> host_redn0 accept_1 rp_tcp fast_succeed h1 Lh_tau h2\n",
            "badfield.lem");
    auto tc4 = new TypeChecker();
    assertThrown!LemTypeException(tc4.checkModules([mBadField]));
}

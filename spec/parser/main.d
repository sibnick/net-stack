/// CLI entry point and corpus tests for the NetKraft D Lem parser.
module spec.parser.main;

import std.algorithm : canFind;
import std.file : exists, readText, write;
import std.json : JSONType, JSONValue;
import std.stdio : writeln, stderr;
import std.string : split;

import spec.parser.ast;
import spec.parser.errors;
import spec.parser.ir;
import spec.parser.lexer;
import spec.parser.parser;
import spec.parser.typecheck;

immutable string[] UPSTREAM_MODULES = [
    "spec/upstream/TCP1_errors.lem",
    "spec/upstream/TCP1_baseTypes.lem",
    "spec/upstream/TCP1_netTypes.lem",
    "spec/upstream/TCP1_preHostTypes.lem",
    "spec/upstream/TCP1_params.lem",
    "spec/upstream/TCP1_timers.lem",
    "spec/upstream/TCP1_hostTypes.lem",
    "spec/upstream/TCP1_ruleids.lem",
    "spec/upstream/TCP1_hostLTS.lem",
];

struct ParseResult
{
    ModuleAst[] modules;
    TypeChecker checker;
    JSONValue ir;
    string canonicalJson;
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
    return ParseResult(mods, tc, ir, jsonStr);
}

version (unittest) {} else
int main(string[] args)
{
    string outPath = "spec/ast/protocol_ir.json";
    bool verifyOnly = false;

    for (size_t i = 1; i < args.length; i++)
    {
        if (args[i] == "--verify")
        {
            verifyOnly = true;
        }
        else if (args[i] == "--out" && i + 1 < args.length)
        {
            outPath = args[++i];
        }
        else
        {
            stderr.writefln("Usage: %s [--out <path>] [--verify]", args[0]);
            return 2;
        }
    }

    try
    {
        auto res = runFullPipeline();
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
                stderr.writefln("Verification failed: %s is out of date (not byte-identical)", outPath);
                return 1;
            }
            writeln("Verified ", res.modules.length, " Lem modules -> ",
                res.ir["rule_count"].integer, " host_redn0 rules (byte-identical).");
            return 0;
        }
        else
        {
            write(outPath, res.canonicalJson);
            writeln("Wrote ", outPath, " (", res.modules.length, " modules, ",
                res.ir["rule_count"].integer, " host_redn0 rules, ",
                res.canonicalJson.length, " bytes).");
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
            assert(g.type == JSONType.object, "Guard must be structured IR object, not opaque string");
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
    auto mBadRule = parseLemSource(
        "type rule_ids = accept_1\n" ~
        "type rule_proto = rp_tcp\n" ~
        "indreln\n" ~
        "unknown_rule_99 : forall h1 h2. true ==> host_redn0 unknown_rule_99 rp_tcp fast_succeed h1 Lh_tau h2\n",
        "badrule.lem"
    );
    auto tc3 = new TypeChecker();
    assertThrown!LemTypeException(tc3.checkModules([mBadRule]));

    // Unknown tcpcb field in record update
    auto mBadField = parseLemSource(
        "type rule_ids = accept_1\n" ~
        "type rule_proto = rp_tcp\n" ~
        "type tcpcb = <| snd_nxt : nat |>\n" ~
        "indreln\n" ~
        "accept_1 : forall cb h1 h2. cb.nonexistent_field = 1 ==> host_redn0 accept_1 rp_tcp fast_succeed h1 Lh_tau h2\n",
        "badfield.lem"
    );
    auto tc4 = new TypeChecker();
    assertThrown!LemTypeException(tc4.checkModules([mBadField]));
}

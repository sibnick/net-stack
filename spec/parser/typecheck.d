/// Type environment and strict semantic/type checker for parsed Lem modules.
module spec.parser.typecheck;

import std.algorithm : canFind;
import std.format : format;
import std.string : indexOf, split;

import spec.parser.ast;
import spec.parser.errors;

private immutable string[] EXTERNAL_TYPES = [
    "bool", "int", "nat", "num", "real", "string", "char", "unit",
    "word32", "word16", "word8",
    "list", "maybe", "option", "set", "fmap", "bag", "order", "ordering",
    "signal", // from unvendored TCP1_signals.lem
    "Lhost0"  // from unvendored TCP1_host0.lem
];

private immutable string[] EXTERNAL_MODULES = [
    "Pervasives", "Pervasives_extra", "Basic_classes", "Bool", "Num", "Int",
    "List", "Maybe", "Set", "Fmap", "Map", "String", "Word",
    "TCP1_lemSupport", "TCP1_utils", "TCP1_signals", "TCP1_evalSupport",
    "TCP1_errors", "TCP1_baseTypes", "TCP1_netTypes", "TCP1_preHostTypes",
    "TCP1_params", "TCP1_timers", "TCP1_hostTypes", "TCP1_ruleids", "TCP1_hostLTS",
    "IPv6_baseTypes", "NDP_hostLTS", "IPv6_extHdr"
];

/// Validates type declarations, constructors, record fields, rule IDs, and expressions.
final class TypeChecker
{
    bool[string] knownTypes;
    string[string] ctorToType;
    TypeExpr[string] ctorArgTy;
    TypeExpr[string][string] recordFields; // recordType -> fieldName -> TypeExpr
    string[][string] fieldToRecords;       // fieldName -> recordType[]
    bool[string] ruleIds;
    bool[string] tcpStates;
    bool[string] errorCodes;
    string[string] valTypes;

    this() @safe
    {
        foreach (t; EXTERNAL_TYPES)
            knownTypes[t] = true;

        // Standard constructors
        ctorToType["T"] = "bool";
        ctorToType["F"] = "bool";
        ctorToType["true"] = "bool";
        ctorToType["false"] = "bool";
        ctorToType["NONE"] = "maybe";
        ctorToType["None"] = "maybe";
        ctorToType["Nothing"] = "maybe";
        ctorToType["SOME"] = "maybe";
        ctorToType["Some"] = "maybe";
        ctorToType["Just"] = "maybe";
    }

    void checkModules(ModuleAst[] modules) @safe
    {
        // Pass 1: register all type names
        foreach (ref m; modules)
        {
            foreach (d; m.decls)
            {
                if (auto td = cast(TypeDecl) d)
                {
                    if (td.name in knownTypes)
                    {
                        throw new LemTypeException(
                            format("Duplicate type declaration '%s'", td.name),
                            td.span
                        );
                    }
                    knownTypes[td.name] = true;
                }
            }
        }

        // Pass 2: validate type bodies and register constructors/fields
        foreach (ref m; modules)
        {
            foreach (d; m.decls)
            {
                if (auto td = cast(TypeDecl) d)
                {
                    checkTypeDecl(td);
                }
            }
        }

        // Pass 3: register val/let/indreln signatures & validate expressions
        foreach (ref m; modules)
        {
            foreach (d; m.decls)
            {
                if (auto vd = cast(ValDecl) d)
                {
                    checkTypeExpr(vd.ty, null);
                    valTypes[vd.name] = vd.ty.describe();
                }
                else if (auto ld = cast(LetDecl) d)
                {
                    foreach (ref b; ld.bindings)
                    {
                        if (b.retTy !is null)
                            checkTypeExpr(b.retTy, null);
                        valTypes[b.name] = b.retTy !is null ? b.retTy.describe() : "any";
                        string[string] env;
                        annotateExpr(b.body, env);
                    }
                }
                else if (auto id = cast(IndrelnDecl) d)
                {
                    foreach (ref sig; id.signatures)
                        checkTypeExpr(sig.ty, null);
                    foreach (ref cl; id.clauses)
                    {
                        if (cl.relation == "host_redn0")
                            checkHostRednClause(cl);
                    }
                }
            }
        }
    }

    private void checkTypeDecl(TypeDecl td) @safe
    {
        bool[string] tvars;
        foreach (p; td.params)
            tvars[p] = true;

        final switch (td.body.kind)
        {
            case TypeBodyKind.variant:
                foreach (ref c; td.body.ctors)
                {
                    if (c.argTy !is null)
                        checkTypeExpr(c.argTy, tvars);
                    ctorToType[c.name] = td.name;
                    ctorArgTy[c.name] = c.argTy;
                    if (td.name == "rule_ids")
                        ruleIds[c.name] = true;
                    else if (td.name == "tcpstate")
                        tcpStates[c.name] = true;
                    else if (td.name == "error")
                        errorCodes[c.name] = true;
                }
                break;

            case TypeBodyKind.record:
                TypeExpr[string] fMap;
                foreach (ref f; td.body.fields)
                {
                    if (f.name in fMap)
                    {
                        throw new LemTypeException(
                            format("Duplicate field '%s' in record '%s'", f.name, td.name),
                            f.span
                        );
                    }
                    checkTypeExpr(f.ty, tvars);
                    fMap[f.name] = f.ty;
                    fieldToRecords[f.name] ~= td.name;
                }
                recordFields[td.name] = fMap;
                break;

            case TypeBodyKind.alias_:
                checkTypeExpr(td.body.aliasTarget, tvars);
                break;

            case TypeBodyKind.abstract_:
                break;
        }
    }

    private void checkTypeExpr(TypeExpr ty, bool[string] tvars) @safe
    {
        if (auto tv = cast(TyVar) ty)
        {
            // Type variables in val/indreln signatures may be implicitly bound in Lem
            return;
        }
        if (auto tc = cast(TyCon) ty)
        {
            if (tc.name !in knownTypes)
            {
                throw new LemTypeException(
                    format("Unknown type '%s'", tc.name),
                    tc.span
                );
            }
            foreach (a; tc.args)
                checkTypeExpr(a, tvars);
            return;
        }
        if (auto tt = cast(TyTuple) ty)
        {
            foreach (e; tt.elems)
                checkTypeExpr(e, tvars);
            return;
        }
        if (auto tf = cast(TyFun) ty)
        {
            checkTypeExpr(tf.param, tvars);
            checkTypeExpr(tf.ret, tvars);
            return;
        }
    }

    private void checkHostRednClause(ref IndrelnClause cl) @safe
    {
        if (cl.args.length != 6)
        {
            throw new LemTypeException(
                format("host_redn0 expects 6 arguments, got %s in clause '%s'", cl.args.length, cl.name),
                cl.span
            );
        }

        // Dummy schema clause `r1: forall id proto cat h1 lbl h2. true ==> host_redn0 id proto cat h1 lbl h2`
        if (cl.name == "r1")
            return;

        // Arg 0: rule_id
        auto ruleIdVar = cast(ExprVar) cl.args[0];
        if (ruleIdVar is null || ruleIdVar.name !in ruleIds)
        {
            throw new LemTypeException(
                format("Unknown rule_id '%s' in host_redn0 clause '%s'",
                    ruleIdVar !is null ? ruleIdVar.name : "<expr>", cl.name),
                cl.args[0].span
            );
        }
        if (ruleIdVar.name != cl.name)
        {
            throw new LemTypeException(
                format("Clause name '%s' does not match rule_id '%s'", cl.name, ruleIdVar.name),
                cl.args[0].span
            );
        }

        // Arg 1: rule_proto (rp_all | rp_tcp | rp_udp)
        if (auto rpVar = cast(ExprVar) cl.args[1])
        {
            if (rpVar.name !in ctorToType || ctorToType[rpVar.name] != "rule_proto")
            {
                throw new LemTypeException(
                    format("Invalid rule_proto '%s' in rule '%s'", rpVar.name, cl.name),
                    rpVar.span
                );
            }
        }

        string[string] env;
        foreach (v; cl.forallVars)
            env[v] = "any";
        // Seed well-known host_redn0 variable types when present
        if ("h" in env) env["h"] = "host";
        if ("h1" in env) env["h1"] = "host";
        if ("h2" in env) env["h2"] = "host";
        if ("cb" in env) env["cb"] = "tcpcb";
        if ("cb'" in env) env["cb'"] = "tcpcb";
        if ("seg" in env) env["seg"] = "tcpSegment";

        if (cl.premise !is null)
            annotateExpr(cl.premise, env);
        foreach (arg; cl.args)
            annotateExpr(arg, env);
    }

    private string annotateExpr(Expr e, string[string] env) @safe
    {
        if (e is null) return "any";

        if (auto lit = cast(ExprLit) e)
        {
            e.inferredTy = lit.litType;
            return e.inferredTy;
        }
        if (auto ev = cast(ExprVar) e)
        {
            if (ev.name in ctorToType)
                e.inferredTy = ctorToType[ev.name];
            else if (ev.name in env)
                e.inferredTy = env[ev.name];
            else if (ev.name in valTypes)
                e.inferredTy = valTypes[ev.name];
            else
                e.inferredTy = "any";
            return e.inferredTy;
        }
        if (auto app = cast(ExprApp) e)
        {
            string fnTy = annotateExpr(app.fn, env);
            annotateExpr(app.arg, env);
            // If head is a constructor, propagate its result type
            Expr head = app.fn;
            while (auto inner = cast(ExprApp) head)
                head = inner.fn;
            if (auto hv = cast(ExprVar) head)
            {
                if (hv.name in ctorToType)
                {
                    e.inferredTy = ctorToType[hv.name];
                    return e.inferredTy;
                }
            }
            e.inferredTy = fnTy != "" ? fnTy : "any";
            return e.inferredTy;
        }
        if (auto bo = cast(ExprBinOp) e)
        {
            annotateExpr(bo.left, env);
            annotateExpr(bo.right, env);
            switch (bo.op)
            {
                case "&&": case "||": case "-->": case "<->":
                case "=": case "<>": case "!=":
                case "<": case "<=": case ">": case ">=":
                case "IN": case "NOTIN": case "MEM":
                case "SUBSET": case "PSUBSET":
                    e.inferredTy = "bool";
                    break;
                case "+": case "-": case "*": case "/": case "mod":
                    e.inferredTy = "int";
                    break;
                default:
                    e.inferredTy = "any";
                    break;
            }
            return e.inferredTy;
        }
        if (auto uo = cast(ExprUnOp) e)
        {
            string sub = annotateExpr(uo.operand, env);
            e.inferredTy = (uo.op == "not" || uo.op == "~") ? "bool" : sub;
            return e.inferredTy;
        }
        if (auto ef = cast(ExprField) e)
        {
            // Module-qualified identifier like Basic_classes.(<) or TCP1_preHostTypes.is
            if (auto tv = cast(ExprVar) ef.target)
            {
                if (EXTERNAL_MODULES.canFind(tv.name))
                {
                    e.inferredTy = "any";
                    return e.inferredTy;
                }
            }
            string targetTy = annotateExpr(ef.target, env);
            // Lem allows qualified record field access: expr.ModuleName.fieldName
            if (EXTERNAL_MODULES.canFind(ef.fieldName))
            {
                e.inferredTy = targetTy;
                return e.inferredTy;
            }
            if (ef.fieldName !in fieldToRecords)
            {
                throw new LemTypeException(
                    format("Unknown record field '%s'", ef.fieldName),
                    ef.span
                );
            }
            if (targetTy in recordFields)
            {
                if (ef.fieldName !in recordFields[targetTy])
                {
                    throw new LemTypeException(
                        format("Record type '%s' has no field '%s'", targetTy, ef.fieldName),
                        ef.span
                    );
                }
                e.inferredTy = recordFields[targetTy][ef.fieldName].describe();
                return e.inferredTy;
            }
            auto recs = fieldToRecords[ef.fieldName];
            e.inferredTy = recs.length == 1
                ? recordFields[recs[0]][ef.fieldName].describe()
                : "any";
            return e.inferredTy;
        }
        if (auto er = cast(ExprRecord) e)
        {
            string baseTy = er.base !is null ? annotateExpr(er.base, env) : "any";
            string inferredRec = baseTy in recordFields ? baseTy : null;

            foreach (ref f; er.fields)
            {
                annotateExpr(f.value, env);
                string bare = f.name;
                auto dotIdx = bare.indexOf('.');
                if (dotIdx >= 0)
                    bare = bare[dotIdx + 1 .. $];
                if (bare !in fieldToRecords)
                {
                    throw new LemTypeException(
                        format("Unknown record field '%s' in record literal/update", f.name),
                        er.span
                    );
                }
                if (inferredRec !is null && bare !in recordFields[inferredRec])
                {
                    throw new LemTypeException(
                        format("Record type '%s' has no field '%s'", inferredRec, bare),
                        er.span
                    );
                }
            }
            if (inferredRec is null && er.fields.length > 0)
            {
                string firstBare = er.fields[0].name;
                auto dotIdx = firstBare.indexOf('.');
                if (dotIdx >= 0) firstBare = firstBare[dotIdx + 1 .. $];
                auto cands = fieldToRecords[firstBare];
                if (cands.length == 1)
                    inferredRec = cands[0];
            }
            e.inferredTy = inferredRec !is null ? inferredRec : "record";
            return e.inferredTy;
        }
        if (auto et = cast(ExprTuple) e)
        {
            string[] parts;
            foreach (el; et.elems)
                parts ~= annotateExpr(el, env);
            e.inferredTy = parts.length > 0 ? "tuple" : "unit";
            return e.inferredTy;
        }
        if (auto el = cast(ExprList) e)
        {
            foreach (item; el.elems)
                annotateExpr(item, env);
            e.inferredTy = "list";
            return e.inferredTy;
        }
        if (auto es = cast(ExprSet) e)
        {
            foreach (item; es.elems)
                annotateExpr(item, env);
            if (es.comprehensionPred !is null)
                annotateExpr(es.comprehensionPred, env);
            e.inferredTy = "set";
            return e.inferredTy;
        }
        if (auto ei = cast(ExprIf) e)
        {
            annotateExpr(ei.cond, env);
            string t1 = annotateExpr(ei.thenBr, env);
            annotateExpr(ei.elseBr, env);
            e.inferredTy = t1;
            return e.inferredTy;
        }
        if (auto el = cast(ExprLet) e)
        {
            annotateExpr(el.value, env);
            e.inferredTy = annotateExpr(el.body, env);
            return e.inferredTy;
        }
        if (auto em = cast(ExprMatch) e)
        {
            annotateExpr(em.scrutinee, env);
            string armTy = "any";
            foreach (ref arm; em.arms)
                armTy = annotateExpr(arm.body, env);
            e.inferredTy = armTy;
            return e.inferredTy;
        }
        if (auto ef = cast(ExprFun) e)
        {
            annotateExpr(ef.body, env);
            e.inferredTy = "fun";
            return e.inferredTy;
        }
        if (auto eq = cast(ExprQuant) e)
        {
            auto subEnv = env.dup;
            foreach (v; eq.vars)
                subEnv[v] = "any";
            annotateExpr(eq.body, subEnv);
            e.inferredTy = "bool";
            return e.inferredTy;
        }
        if (auto ety = cast(ExprTyped) e)
        {
            checkTypeExpr(ety.ty, null);
            annotateExpr(ety.expr, env);
            e.inferredTy = ety.ty.describe();
            return e.inferredTy;
        }
        return "any";
    }
}

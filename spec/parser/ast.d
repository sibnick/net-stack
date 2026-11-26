/// Typed AST node definitions for the NetKraft D Lem parser.
module spec.parser.ast;

import spec.parser.errors;

// ---------------------------------------------------------------------------
// Type Expressions
// ---------------------------------------------------------------------------

abstract class TypeExpr
{
    SourceSpan span;
    this(SourceSpan sp) pure nothrow @safe @nogc { span = sp; }
    abstract string describe() const pure @safe;
}

final class TyVar : TypeExpr
{
    string name;
    this(SourceSpan sp, string n) pure nothrow @safe @nogc { super(sp); name = n; }
    override string describe() const pure @safe { return name; }
}

final class TyCon : TypeExpr
{
    string name;
    TypeExpr[] args;
    this(SourceSpan sp, string n, TypeExpr[] a = null) pure nothrow @safe @nogc
    {
        super(sp);
        name = n;
        args = a;
    }
    override string describe() const pure @safe
    {
        if (args.length == 0) return name;
        string s = name;
        foreach (a; args) s ~= " (" ~ a.describe() ~ ")";
        return s;
    }
}

final class TyTuple : TypeExpr
{
    TypeExpr[] elems;
    this(SourceSpan sp, TypeExpr[] e) pure nothrow @safe @nogc { super(sp); elems = e; }
    override string describe() const pure @safe
    {
        string s;
        foreach (i, e; elems)
        {
            if (i > 0) s ~= " * ";
            s ~= e.describe();
        }
        return s;
    }
}

final class TyFun : TypeExpr
{
    TypeExpr param;
    TypeExpr ret;
    this(SourceSpan sp, TypeExpr p, TypeExpr r) pure nothrow @safe @nogc
    {
        super(sp);
        param = p;
        ret = r;
    }
    override string describe() const pure @safe
    {
        return "(" ~ param.describe() ~ " -> " ~ ret.describe() ~ ")";
    }
}

// ---------------------------------------------------------------------------
// Patterns
// ---------------------------------------------------------------------------

abstract class Pat
{
    SourceSpan span;
    this(SourceSpan sp) pure nothrow @safe @nogc { span = sp; }
}

final class PatWild : Pat
{
    this(SourceSpan sp) pure nothrow @safe @nogc { super(sp); }
}

final class PatVar : Pat
{
    string name;
    this(SourceSpan sp, string n) pure nothrow @safe @nogc { super(sp); name = n; }
}

final class PatLit : Pat
{
    string rawValue;
    string litType; // "int" | "float" | "bool" | "string" | "unit"
    this(SourceSpan sp, string val, string lt) pure nothrow @safe @nogc
    {
        super(sp);
        rawValue = val;
        litType = lt;
    }
}

final class PatCon : Pat
{
    string name;
    Pat[] args;
    this(SourceSpan sp, string n, Pat[] a = null) pure nothrow @safe @nogc
    {
        super(sp);
        name = n;
        args = a;
    }
}

final class PatTuple : Pat
{
    Pat[] elems;
    this(SourceSpan sp, Pat[] e) pure nothrow @safe @nogc { super(sp); elems = e; }
}

final class PatList : Pat
{
    Pat[] elems;
    this(SourceSpan sp, Pat[] e) pure nothrow @safe @nogc { super(sp); elems = e; }
}

final class PatCons : Pat
{
    Pat head;
    Pat tail;
    this(SourceSpan sp, Pat h, Pat t) pure nothrow @safe @nogc
    {
        super(sp);
        head = h;
        tail = t;
    }
}

struct PatRecordField
{
    string name;
    Pat pat;
}

final class PatRecord : Pat
{
    PatRecordField[] fields;
    this(SourceSpan sp, PatRecordField[] f) pure nothrow @safe @nogc { super(sp); fields = f; }
}

final class PatTyped : Pat
{
    Pat pat;
    TypeExpr ty;
    this(SourceSpan sp, Pat p, TypeExpr t) pure nothrow @safe @nogc
    {
        super(sp);
        pat = p;
        ty = t;
    }
}

// ---------------------------------------------------------------------------
// Expressions
// ---------------------------------------------------------------------------

abstract class Expr
{
    SourceSpan span;
    string inferredTy;
    this(SourceSpan sp) pure nothrow @safe @nogc { span = sp; }
}

final class ExprVar : Expr
{
    string name;
    this(SourceSpan sp, string n) pure nothrow @safe @nogc { super(sp); name = n; }
}

final class ExprLit : Expr
{
    string rawValue;
    string litType; // "int" | "float" | "bool" | "string" | "unit"
    this(SourceSpan sp, string val, string lt) pure nothrow @safe @nogc
    {
        super(sp);
        rawValue = val;
        litType = lt;
    }
}

final class ExprApp : Expr
{
    Expr fn;
    Expr arg;
    this(SourceSpan sp, Expr f, Expr a) pure nothrow @safe @nogc
    {
        super(sp);
        fn = f;
        arg = a;
    }
}

final class ExprBinOp : Expr
{
    string op;
    Expr left;
    Expr right;
    this(SourceSpan sp, string o, Expr l, Expr r) pure nothrow @safe @nogc
    {
        super(sp);
        op = o;
        left = l;
        right = r;
    }
}

final class ExprUnOp : Expr
{
    string op;
    Expr operand;
    this(SourceSpan sp, string o, Expr e) pure nothrow @safe @nogc
    {
        super(sp);
        op = o;
        operand = e;
    }
}

final class ExprField : Expr
{
    Expr target;
    string fieldName;
    this(SourceSpan sp, Expr t, string f) pure nothrow @safe @nogc
    {
        super(sp);
        target = t;
        fieldName = f;
    }
}

struct ExprRecordField
{
    string name;
    Expr value;
}

final class ExprRecord : Expr
{
    ExprRecordField[] fields;
    Expr base; // nullable
    this(SourceSpan sp, ExprRecordField[] f, Expr b = null) pure nothrow @safe @nogc
    {
        super(sp);
        fields = f;
        base = b;
    }
}

final class ExprTuple : Expr
{
    Expr[] elems;
    this(SourceSpan sp, Expr[] e) pure nothrow @safe @nogc { super(sp); elems = e; }
}

final class ExprList : Expr
{
    Expr[] elems;
    this(SourceSpan sp, Expr[] e) pure nothrow @safe @nogc { super(sp); elems = e; }
}

final class ExprSet : Expr
{
    Expr[] elems;
    string comprehensionVar; // nullable
    Expr comprehensionPred;  // nullable
    this(SourceSpan sp, Expr[] e, string cv = null, Expr cp = null) pure nothrow @safe @nogc
    {
        super(sp);
        elems = e;
        comprehensionVar = cv;
        comprehensionPred = cp;
    }
}

final class ExprIf : Expr
{
    Expr cond;
    Expr thenBr;
    Expr elseBr;
    this(SourceSpan sp, Expr c, Expr t, Expr e) pure nothrow @safe @nogc
    {
        super(sp);
        cond = c;
        thenBr = t;
        elseBr = e;
    }
}

final class ExprLet : Expr
{
    Pat pat;
    Pat[] params;
    Expr value;
    Expr body;
    bool isRec;
    this(SourceSpan sp, Pat p, Pat[] ps, Expr v, Expr b, bool r = false) pure nothrow @safe @nogc
    {
        super(sp);
        pat = p;
        params = ps;
        value = v;
        body = b;
        isRec = r;
    }
}

struct MatchArm
{
    Pat pat;
    Expr body;
    SourceSpan span;
}

final class ExprMatch : Expr
{
    Expr scrutinee;
    MatchArm[] arms;
    this(SourceSpan sp, Expr s, MatchArm[] a) pure nothrow @safe @nogc
    {
        super(sp);
        scrutinee = s;
        arms = a;
    }
}

final class ExprFun : Expr
{
    Pat[] params;
    Expr body;
    this(SourceSpan sp, Pat[] p, Expr b) pure nothrow @safe @nogc
    {
        super(sp);
        params = p;
        body = b;
    }
}

final class ExprQuant : Expr
{
    string kind; // "forall" | "exists"
    string[] vars;
    Expr body;
    this(SourceSpan sp, string k, string[] v, Expr b) pure nothrow @safe @nogc
    {
        super(sp);
        kind = k;
        vars = v;
        body = b;
    }
}

final class ExprTyped : Expr
{
    Expr expr;
    TypeExpr ty;
    this(SourceSpan sp, Expr e, TypeExpr t) pure nothrow @safe @nogc
    {
        super(sp);
        expr = e;
        ty = t;
    }
}

// ---------------------------------------------------------------------------
// Declarations & Modules
// ---------------------------------------------------------------------------

struct VariantCtor
{
    string name;
    TypeExpr argTy; // nullable
    SourceSpan span;
}

struct RecordField
{
    string name;
    TypeExpr ty;
    SourceSpan span;
}

enum TypeBodyKind
{
    variant,
    record,
    alias_,
    abstract_,
}

struct TypeBody
{
    TypeBodyKind kind;
    VariantCtor[] ctors;
    RecordField[] fields;
    TypeExpr aliasTarget;
}

abstract class Decl
{
    SourceSpan span;
    this(SourceSpan sp) pure nothrow @safe @nogc { span = sp; }
}

final class OpenDecl : Decl
{
    string[] modules;
    bool isImport;
    this(SourceSpan sp, string[] m, bool imp) pure nothrow @safe @nogc
    {
        super(sp);
        modules = m;
        isImport = imp;
    }
}

final class TypeDecl : Decl
{
    string name;
    string[] params;
    TypeBody body;
    this(SourceSpan sp, string n, string[] p, TypeBody b) pure nothrow @safe @nogc
    {
        super(sp);
        name = n;
        params = p;
        body = b;
    }
}

final class ValDecl : Decl
{
    string name;
    TypeExpr ty;
    this(SourceSpan sp, string n, TypeExpr t) pure nothrow @safe @nogc
    {
        super(sp);
        name = n;
        ty = t;
    }
}

struct LetBinding
{
    string name;
    Pat[] params;
    TypeExpr retTy; // nullable
    Expr body;
    SourceSpan span;
}

final class LetDecl : Decl
{
    LetBinding[] bindings;
    bool isRec;
    this(SourceSpan sp, LetBinding[] b, bool r) pure nothrow @safe @nogc
    {
        super(sp);
        bindings = b;
        isRec = r;
    }
}

final class InstanceDecl : Decl
{
    string className;
    TypeExpr ty;
    LetBinding[] bindings;
    this(SourceSpan sp, string c, TypeExpr t, LetBinding[] b) pure nothrow @safe @nogc
    {
        super(sp);
        className = c;
        ty = t;
        bindings = b;
    }
}

struct IndrelnSig
{
    string name;
    TypeExpr ty;
}

struct IndrelnClause
{
    string name;
    string[] forallVars;
    Expr premise; // nullable
    string relation;
    Expr[] args;
    string docComment; // nullable
    SourceSpan span;
}

final class IndrelnDecl : Decl
{
    IndrelnSig[] signatures;
    IndrelnClause[] clauses;
    this(SourceSpan sp, IndrelnSig[] s, IndrelnClause[] c) pure nothrow @safe @nogc
    {
        super(sp);
        signatures = s;
        clauses = c;
    }
}

struct ModuleAst
{
    string name;
    string path;
    string sha256;
    size_t lineCount;
    Decl[] decls;
}

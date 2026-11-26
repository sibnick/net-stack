/// Recursive-descent and Pratt parser for Cambridge Netsem Lem modules.
module spec.parser.parser;

import std.algorithm : canFind;
import std.digest.sha : sha256Of, toHexString;
import std.file : readText;
import std.format : format;
import std.path : baseName, stripExtension;
import std.string : join;

import spec.parser.ast;
import spec.parser.errors;
import spec.parser.lexer;

private struct InfixInfo
{
    int prec;
    bool rightAssoc;
}

private InfixInfo lookupInfix(string op) pure nothrow @safe @nogc
{
    switch (op)
    {
        case "**>": return InfixInfo(5, false);
        case "<->": return InfixInfo(10, true);
        case "-->": return InfixInfo(15, true);
        case "||": return InfixInfo(20, true);
        case "&&": return InfixInfo(25, true);
        case "=": case "<>": case "!=":
        case "<": case "<=": case ">": case ">=":
        case "IN": case "NOTIN": case "MEM":
        case "SUBSET": case "PSUBSET":
            return InfixInfo(30, false);
        case "::": case "++":
            return InfixInfo(35, true);
        case "|+": case "|++":
        case "union": case "inter":
        case "UNION": case "INTER":
        case "DIFF": case "\\\\":
            return InfixInfo(35, false);
        case "+": case "-":
            return InfixInfo(40, false);
        case "*": case "/": case "mod":
        case "land": case "lor": case "lxor":
        case "lsl": case "lsr": case "asr":
        case "<<": case ">>":
            return InfixInfo(50, false);
        case "**":
            return InfixInfo(60, true);
        default:
            return InfixInfo(-1, false);
    }
}

/// Strict Lem parser producing typed ASTs with exact SourceSpans.
final class Parser
{
    private Token[] tokens;
    private DocComment[] docComments;
    private size_t pos = 0;

    this(Token[] toks, DocComment[] docs = null) pure nothrow @safe
    {
        this.tokens = toks;
        this.docComments = docs;
    }

    private Token cur() const pure nothrow @safe @nogc
    {
        return pos < tokens.length ? tokens[pos] : tokens[$ - 1];
    }

    private Token peek(size_t offset = 1) const pure nothrow @safe @nogc
    {
        size_t idx = pos + offset;
        return idx < tokens.length ? tokens[idx] : tokens[$ - 1];
    }

    private bool at(TokenKind kind, string text = null) const pure nothrow @safe @nogc
    {
        Token t = cur();
        if (t.kind != kind) return false;
        if (text !is null && t.text != text) return false;
        return true;
    }

    private Token consume() @safe
    {
        Token t = cur();
        pos++;
        return t;
    }

    private Token consume(TokenKind kind, string text = null) @safe
    {
        Token t = cur();
        if (t.kind != kind)
        {
            throw new LemParseException(
                format("Expected %s, got %s ('%s')", kind, t.kind, t.text),
                t.span
            );
        }
        if (text !is null && t.text != text)
        {
            throw new LemParseException(
                format("Expected '%s', got '%s'", text, t.text),
                t.span
            );
        }
        pos++;
        return t;
    }

    private bool match(TokenKind kind, string text = null) @safe
    {
        if (at(kind, text))
        {
            consume();
            return true;
        }
        return false;
    }

    private string docBefore(size_t line) const pure nothrow @safe @nogc
    {
        string best = null;
        foreach (ref dc; docComments)
        {
            if (dc.span.endLine <= line && line - dc.span.endLine <= 15)
                best = dc.text;
        }
        return best;
    }

    // ------------------------------------------------------------------
    // Module & Declarations
    // ------------------------------------------------------------------

    ModuleAst parseModule(string name, string path, string sha256, size_t lineCount) @safe
    {
        Decl[] decls;
        while (!at(TokenKind.eof))
        {
            decls ~= parseDecl();
        }
        return ModuleAst(name, path, sha256, lineCount, decls);
    }

    Decl parseDecl() @safe
    {
        Token t = cur();
        if (t.kind == TokenKind.keyword)
        {
            switch (t.text)
            {
                case "open": return parseOpen();
                case "type": return parseTypeDecl();
                case "val": return parseValDecl();
                case "let": return parseLetDecl();
                case "instance": return parseInstanceDecl();
                case "indreln": return parseIndrelnDecl();
                default: break;
            }
        }
        throw new LemParseException(
            format("Unsupported or unexpected top-level token '%s' (%s)", t.text, t.kind),
            t.span
        );
    }

    private OpenDecl parseOpen() @safe
    {
        Token start = consume(TokenKind.keyword, "open");
        bool isImport = match(TokenKind.keyword, "import");
        string[] mods;
        while (at(TokenKind.ident))
            mods ~= consume(TokenKind.ident).text;
        if (mods.length == 0)
            throw new LemParseException("Expected module name after 'open'", cur().span);
        return new OpenDecl(SourceSpan.join(start.span, tokens[pos - 1].span), mods, isImport);
    }

    private TypeDecl parseTypeDecl() @safe
    {
        Token start = consume(TokenKind.keyword, "type");
        Token nameTok = consume(TokenKind.ident);
        string[] params;
        while (at(TokenKind.tyvar))
            params ~= consume(TokenKind.tyvar).text;

        if (!match(TokenKind.op, "="))
        {
            TypeBody ab;
            ab.kind = TypeBodyKind.abstract_;
            return new TypeDecl(SourceSpan.join(start.span, tokens[pos - 1].span), nameTok.text, params, ab);
        }
        TypeBody body_ = parseTypeBody();
        return new TypeDecl(SourceSpan.join(start.span, tokens[pos - 1].span), nameTok.text, params, body_);
    }

    private TypeBody parseTypeBody() @safe
    {
        TypeBody tb;
        if (at(TokenKind.lrec))
        {
            consume(TokenKind.lrec);
            RecordField[] fields;
            while (!at(TokenKind.rrec))
            {
                Token fname = consume(TokenKind.ident);
                consume(TokenKind.colon);
                TypeExpr fty = parseTypeExpr();
                fields ~= RecordField(fname.text, fty, SourceSpan.join(fname.span, fty.span));
                if (!match(TokenKind.semi)) break;
            }
            consume(TokenKind.rrec);
            tb.kind = TypeBodyKind.record;
            tb.fields = fields;
            return tb;
        }

        if (at(TokenKind.bar) || looksLikeVariant())
        {
            match(TokenKind.bar);
            VariantCtor[] ctors;
            while (true)
            {
                Token cname = consume(TokenKind.ident);
                TypeExpr argTy = null;
                SourceSpan endSp = cname.span;
                if (match(TokenKind.keyword, "of"))
                {
                    argTy = parseTypeExpr();
                    endSp = argTy.span;
                }
                ctors ~= VariantCtor(cname.text, argTy, SourceSpan.join(cname.span, endSp));
                if (!match(TokenKind.bar)) break;
            }
            tb.kind = TypeBodyKind.variant;
            tb.ctors = ctors;
            return tb;
        }

        tb.kind = TypeBodyKind.alias_;
        tb.aliasTarget = parseTypeExpr();
        return tb;
    }

    private bool looksLikeVariant() const pure nothrow @safe @nogc
    {
        if (!at(TokenKind.ident)) return false;
        Token nxt = peek();
        return (nxt.kind == TokenKind.keyword && nxt.text == "of") || nxt.kind == TokenKind.bar;
    }

    // ------------------------------------------------------------------
    // Type Expressions
    // ------------------------------------------------------------------

    TypeExpr parseTypeExpr() @safe
    {
        TypeExpr left = parseTypeTuple();
        if (match(TokenKind.op, "->"))
        {
            TypeExpr right = parseTypeExpr();
            return new TyFun(SourceSpan.join(left.span, right.span), left, right);
        }
        return left;
    }

    private TypeExpr parseTypeTuple() @safe
    {
        TypeExpr first = parseTypeApp();
        if (!at(TokenKind.op, "*")) return first;
        TypeExpr[] elems = [first];
        while (match(TokenKind.op, "*"))
            elems ~= parseTypeApp();
        return new TyTuple(SourceSpan.join(elems[0].span, elems[$ - 1].span), elems);
    }

    private TypeExpr parseTypeApp() @safe
    {
        TypeExpr head = parseTypeAtom();
        if (auto tc = cast(TyCon) head)
        {
            if (tc.args.length == 0)
            {
                TypeExpr[] args;
                while (isTypeAtomStart())
                    args ~= parseTypeAtom();
                if (args.length > 0)
                    return new TyCon(SourceSpan.join(tc.span, args[$ - 1].span), tc.name, args);
            }
        }
        return head;
    }

    private bool isTypeAtomStart() const pure nothrow @safe @nogc
    {
        Token t = cur();
        return t.kind == TokenKind.tyvar || t.kind == TokenKind.lparen || t.kind == TokenKind.ident;
    }

    private TypeExpr parseTypeAtom() @safe
    {
        Token t = cur();
        if (t.kind == TokenKind.tyvar)
        {
            consume();
            return new TyVar(t.span, t.text);
        }
        if (t.kind == TokenKind.ident)
        {
            consume();
            return new TyCon(t.span, t.text);
        }
        if (t.kind == TokenKind.lparen)
        {
            Token lp = consume(TokenKind.lparen);
            TypeExpr inner = parseTypeExpr();
            Token rp = consume(TokenKind.rparen);
            inner.span = SourceSpan.join(lp.span, rp.span);
            return inner;
        }
        throw new LemParseException(
            format("Expected type expression, got '%s' (%s)", t.text, t.kind),
            t.span
        );
    }

    // ------------------------------------------------------------------
    // val / let / instance
    // ------------------------------------------------------------------

    private ValDecl parseValDecl() @safe
    {
        Token start = consume(TokenKind.keyword, "val");
        string name = parseBindingName();
        consume(TokenKind.colon);
        TypeExpr ty = parseTypeExpr();
        return new ValDecl(SourceSpan.join(start.span, ty.span), name, ty);
    }

    private string parseBindingName() @safe
    {
        if (at(TokenKind.lparen))
        {
            consume(TokenKind.lparen);
            Token t = cur();
            if (t.kind == TokenKind.op || t.kind == TokenKind.ident || t.kind == TokenKind.keyword)
            {
                consume();
                consume(TokenKind.rparen);
                return t.text;
            }
            throw new LemParseException("Expected operator name inside parens", t.span);
        }
        return consume(TokenKind.ident).text;
    }

    private LetDecl parseLetDecl() @safe
    {
        Token start = consume(TokenKind.keyword, "let");
        bool isRec = match(TokenKind.keyword, "rec");
        LetBinding[] bindings = [parseLetBinding()];
        while (match(TokenKind.keyword, "and"))
            bindings ~= parseLetBinding();
        return new LetDecl(SourceSpan.join(start.span, bindings[$ - 1].span), bindings, isRec);
    }

    private LetBinding parseLetBinding() @safe
    {
        SourceSpan startSp = cur().span;
        string name;
        if (at(TokenKind.lparen) && (peek().kind == TokenKind.op || peek().kind == TokenKind.keyword))
        {
            name = parseBindingName();
        }
        else if (at(TokenKind.ident))
        {
            name = consume(TokenKind.ident).text;
        }
        else
        {
            Pat pat = parsePat();
            TypeExpr retTy = null;
            if (match(TokenKind.colon)) retTy = parseTypeExpr();
            consume(TokenKind.op, "=");
            Expr body_ = parseExpr();
            return LetBinding("<pat>", [pat], retTy, body_, SourceSpan.join(startSp, body_.span));
        }

        Pat[] params;
        while (!at(TokenKind.op, "=") && !at(TokenKind.colon))
            params ~= parsePatAtom();
        TypeExpr retTy = null;
        if (match(TokenKind.colon)) retTy = parseTypeExpr();
        consume(TokenKind.op, "=");
        Expr body_ = parseExpr();
        return LetBinding(name, params, retTy, body_, SourceSpan.join(startSp, body_.span));
    }

    private InstanceDecl parseInstanceDecl() @safe
    {
        Token start = consume(TokenKind.keyword, "instance");
        if (match(TokenKind.keyword, "forall"))
        {
            while (!at(TokenKind.dot))
                consume(TokenKind.tyvar);
            consume(TokenKind.dot);
        }
        consume(TokenKind.lparen);
        string clsName = consume(TokenKind.ident).text;
        TypeExpr ty = parseTypeExpr();
        consume(TokenKind.rparen);
        LetBinding[] bindings;
        while (!at(TokenKind.keyword, "end"))
        {
            consume(TokenKind.keyword, "let");
            bindings ~= parseLetBinding();
        }
        Token endTok = consume(TokenKind.keyword, "end");
        return new InstanceDecl(SourceSpan.join(start.span, endTok.span), clsName, ty, bindings);
    }

    // ------------------------------------------------------------------
    // indreln
    // ------------------------------------------------------------------

    private IndrelnDecl parseIndrelnDecl() @safe
    {
        Token start = consume(TokenKind.keyword, "indreln");
        IndrelnSig[] sigs;
        while (at(TokenKind.lbrack))
        {
            consume(TokenKind.lbrack);
            string relName = consume(TokenKind.ident).text;
            consume(TokenKind.colon);
            TypeExpr relTy = parseTypeExpr();
            consume(TokenKind.rbrack);
            sigs ~= IndrelnSig(relName, relTy);
        }
        IndrelnClause[] clauses = [parseIndrelnClause()];
        while (match(TokenKind.keyword, "and"))
            clauses ~= parseIndrelnClause();
        return new IndrelnDecl(SourceSpan.join(start.span, clauses[$ - 1].span), sigs, clauses);
    }

    private IndrelnClause parseIndrelnClause() @safe
    {
        Token nameTok = consume(TokenKind.ident);
        string doc = docBefore(nameTok.span.startLine);
        consume(TokenKind.colon);

        string[] forallVars;
        if (match(TokenKind.keyword, "forall"))
        {
            while (!at(TokenKind.dot))
            {
                if (at(TokenKind.lparen))
                {
                    consume(TokenKind.lparen);
                    string v = consume(TokenKind.ident).text;
                    consume(TokenKind.colon);
                    parseTypeExpr();
                    consume(TokenKind.rparen);
                    forallVars ~= v;
                }
                else
                {
                    forallVars ~= consume(TokenKind.ident).text;
                }
            }
            consume(TokenKind.dot);
        }

        Expr first = parseExpr();
        Expr premise = null;
        Expr concl;
        if (match(TokenKind.op, "==>"))
        {
            premise = first;
            concl = parseExpr();
        }
        else
        {
            concl = first;
        }

        Expr[] args;
        Expr curExpr = concl;
        while (auto app = cast(ExprApp) curExpr)
        {
            args ~= app.arg;
            curExpr = app.fn;
        }
        // Reverse args
        for (size_t i = 0; i < args.length / 2; i++)
        {
            Expr tmp = args[i];
            args[i] = args[$ - 1 - i];
            args[$ - 1 - i] = tmp;
        }
        auto relVar = cast(ExprVar) curExpr;
        if (relVar is null)
        {
            throw new LemParseException("Expected relation application in indreln conclusion", concl.span);
        }

        return IndrelnClause(
            nameTok.text,
            forallVars,
            premise,
            relVar.name,
            args,
            doc,
            SourceSpan.join(nameTok.span, concl.span)
        );
    }

    // ------------------------------------------------------------------
    // Patterns
    // ------------------------------------------------------------------

    private Pat parsePat() @safe
    {
        Pat head = parsePatApp();
        if (match(TokenKind.op, "::"))
        {
            Pat tail = parsePat();
            return new PatCons(SourceSpan.join(head.span, tail.span), head, tail);
        }
        return head;
    }

    private Pat parsePatApp() @safe
    {
        Pat first = parsePatAtom();
        if (auto pv = cast(PatVar) first)
        {
            Pat[] args;
            while (isPatAtomStart())
                args ~= parsePatAtom();
            if (args.length > 0)
                return new PatCon(SourceSpan.join(pv.span, args[$ - 1].span), pv.name, args);
        }
        return first;
    }

    private bool isPatAtomStart() const pure nothrow @safe @nogc
    {
        Token t = cur();
        if (t.kind == TokenKind.underscore || t.kind == TokenKind.ident ||
            t.kind == TokenKind.intLit || t.kind == TokenKind.stringLit ||
            t.kind == TokenKind.lparen || t.kind == TokenKind.lbrack ||
            t.kind == TokenKind.lrec)
            return true;
        return t.kind == TokenKind.keyword && (t.text == "true" || t.text == "false");
    }

    private Pat parsePatAtom() @safe
    {
        Token t = cur();
        if (t.kind == TokenKind.underscore)
        {
            consume();
            return new PatWild(t.span);
        }
        if (t.kind == TokenKind.keyword && (t.text == "true" || t.text == "false"))
        {
            consume();
            return new PatLit(t.span, t.text, "bool");
        }
        if (t.kind == TokenKind.intLit)
        {
            consume();
            return new PatLit(t.span, t.text, "int");
        }
        if (t.kind == TokenKind.stringLit)
        {
            consume();
            return new PatLit(t.span, t.text, "string");
        }
        if (t.kind == TokenKind.ident)
        {
            consume();
            return new PatVar(t.span, t.text);
        }
        if (t.kind == TokenKind.lbrack)
        {
            Token lb = consume(TokenKind.lbrack);
            Pat[] elems;
            while (!at(TokenKind.rbrack))
            {
                elems ~= parsePat();
                if (!match(TokenKind.semi)) break;
            }
            Token rb = consume(TokenKind.rbrack);
            return new PatList(SourceSpan.join(lb.span, rb.span), elems);
        }
        if (t.kind == TokenKind.lrec)
        {
            Token lr = consume(TokenKind.lrec);
            PatRecordField[] fields;
            while (!at(TokenKind.rrec))
            {
                string fname = parseDottedIdent();
                consume(TokenKind.op, "=");
                Pat fpat = parsePat();
                fields ~= PatRecordField(fname, fpat);
                if (!match(TokenKind.semi)) break;
            }
            Token rr = consume(TokenKind.rrec);
            return new PatRecord(SourceSpan.join(lr.span, rr.span), fields);
        }
        if (t.kind == TokenKind.lparen)
        {
            Token lp = consume(TokenKind.lparen);
            if (at(TokenKind.rparen))
            {
                Token rp = consume(TokenKind.rparen);
                return new PatLit(SourceSpan.join(lp.span, rp.span), "()", "unit");
            }
            Pat first = parsePat();
            if (match(TokenKind.colon))
            {
                TypeExpr ty = parseTypeExpr();
                Token rp = consume(TokenKind.rparen);
                return new PatTyped(SourceSpan.join(lp.span, rp.span), first, ty);
            }
            if (at(TokenKind.comma))
            {
                Pat[] elems = [first];
                while (match(TokenKind.comma))
                    elems ~= parsePat();
                Token rp = consume(TokenKind.rparen);
                return new PatTuple(SourceSpan.join(lp.span, rp.span), elems);
            }
            consume(TokenKind.rparen);
            return first;
        }
        throw new LemParseException(
            format("Expected pattern, got '%s' (%s)", t.text, t.kind),
            t.span
        );
    }

    // ------------------------------------------------------------------
    // Expressions
    // ------------------------------------------------------------------

    Expr parseExpr() @safe
    {
        Token t = cur();
        if (t.kind == TokenKind.keyword)
        {
            switch (t.text)
            {
                case "if": return parseIf();
                case "let": return parseLetExpr();
                case "match": return parseMatch();
                case "fun": return parseFun();
                case "forall":
                case "exists":
                    return parseQuant();
                default: break;
            }
        }
        return parseBinop(0);
    }

    private ExprIf parseIf() @safe
    {
        Token start = consume(TokenKind.keyword, "if");
        Expr cond = parseExpr();
        consume(TokenKind.keyword, "then");
        Expr thenBr = parseExpr();
        consume(TokenKind.keyword, "else");
        Expr elseBr = parseExpr();
        return new ExprIf(SourceSpan.join(start.span, elseBr.span), cond, thenBr, elseBr);
    }

    private ExprLet parseLetExpr() @safe
    {
        Token start = consume(TokenKind.keyword, "let");
        bool isRec = match(TokenKind.keyword, "rec");
        Pat pat = parsePatAtom();
        Pat[] params;
        while (!at(TokenKind.op, "=") && !at(TokenKind.colon))
            params ~= parsePatAtom();
        if (match(TokenKind.colon))
            parseTypeExpr();
        consume(TokenKind.op, "=");
        Expr val = parseExpr();
        consume(TokenKind.keyword, "in");
        Expr body_ = parseExpr();
        return new ExprLet(SourceSpan.join(start.span, body_.span), pat, params, val, body_, isRec);
    }

    private ExprMatch parseMatch() @safe
    {
        Token start = consume(TokenKind.keyword, "match");
        Expr scrutinee = parseExpr();
        consume(TokenKind.keyword, "with");
        match(TokenKind.bar);
        MatchArm[] arms;
        while (!at(TokenKind.keyword, "end"))
        {
            Pat pat = parsePat();
            consume(TokenKind.op, "->");
            Expr armBody = parseExpr();
            arms ~= MatchArm(pat, armBody, SourceSpan.join(pat.span, armBody.span));
            if (!match(TokenKind.bar)) break;
        }
        Token endTok = consume(TokenKind.keyword, "end");
        return new ExprMatch(SourceSpan.join(start.span, endTok.span), scrutinee, arms);
    }

    private ExprFun parseFun() @safe
    {
        Token start = consume(TokenKind.keyword, "fun");
        Pat[] params;
        while (!at(TokenKind.op, "->"))
            params ~= parsePatAtom();
        consume(TokenKind.op, "->");
        Expr body_ = parseExpr();
        return new ExprFun(SourceSpan.join(start.span, body_.span), params, body_);
    }

    private ExprQuant parseQuant() @safe
    {
        Token start = consume(TokenKind.keyword);
        string[] vars;
        while (!at(TokenKind.dot))
        {
            if (at(TokenKind.lparen))
            {
                consume(TokenKind.lparen);
                string v = consume(TokenKind.ident).text;
                consume(TokenKind.colon);
                parseTypeExpr();
                consume(TokenKind.rparen);
                vars ~= v;
            }
            else
            {
                vars ~= consume(TokenKind.ident).text;
            }
        }
        consume(TokenKind.dot);
        Expr body_ = parseExpr();
        return new ExprQuant(SourceSpan.join(start.span, body_.span), start.text, vars, body_);
    }

    private string peekInfixOp() const pure nothrow @safe @nogc
    {
        Token t = cur();
        if (t.kind == TokenKind.op || t.kind == TokenKind.ident || t.kind == TokenKind.keyword)
        {
            if (lookupInfix(t.text).prec >= 0)
                return t.text;
        }
        return null;
    }

    private Expr parseBinop(int minPrec) @safe
    {
        Expr left = parseUnary();
        while (true)
        {
            string op = peekInfixOp();
            if (op is null) break;
            InfixInfo info = lookupInfix(op);
            if (info.prec < minPrec) break;
            consume();
            int nextMin = info.rightAssoc ? info.prec : info.prec + 1;
            Expr right;
            Token nxt = cur();
            if (nxt.kind == TokenKind.keyword &&
                (nxt.text == "if" || nxt.text == "let" || nxt.text == "match" ||
                 nxt.text == "fun" || nxt.text == "forall" || nxt.text == "exists"))
            {
                right = parseExpr();
            }
            else
            {
                right = parseBinop(nextMin);
            }
            left = new ExprBinOp(SourceSpan.join(left.span, right.span), op, left, right);
        }
        return left;
    }

    private Expr parseUnary() @safe
    {
        Token t = cur();
        if ((t.kind == TokenKind.keyword && t.text == "not") ||
            (t.kind == TokenKind.op && (t.text == "~" || t.text == "-")))
        {
            Token opTok = consume();
            Expr operand = parseUnary();
            return new ExprUnOp(SourceSpan.join(opTok.span, operand.span), opTok.text, operand);
        }
        return parseApp();
    }

    private Expr parseApp() @safe
    {
        Expr fn = parsePostfix();
        while (isExprAtomStart())
        {
            Expr arg = parsePostfix();
            fn = new ExprApp(SourceSpan.join(fn.span, arg.span), fn, arg);
        }
        return fn;
    }

    private bool isExprAtomStart() const pure nothrow @safe @nogc
    {
        Token t = cur();
        if (t.kind == TokenKind.intLit || t.kind == TokenKind.floatLit ||
            t.kind == TokenKind.stringLit || t.kind == TokenKind.lparen ||
            t.kind == TokenKind.lbrack || t.kind == TokenKind.lbrace ||
            t.kind == TokenKind.lrec)
            return true;
        if (t.kind == TokenKind.keyword && (t.text == "true" || t.text == "false"))
            return true;
        if (t.kind == TokenKind.ident)
            return lookupInfix(t.text).prec < 0;
        return false;
    }

    private Expr parsePostfix() @safe
    {
        Expr expr = parseAtom();
        while (match(TokenKind.dot))
        {
            if (at(TokenKind.lparen))
            {
                consume(TokenKind.lparen);
                Token opTok = consume();
                Token rp = consume(TokenKind.rparen);
                expr = new ExprField(SourceSpan.join(expr.span, rp.span), expr, opTok.text);
            }
            else
            {
                Token fieldTok = consume(TokenKind.ident);
                expr = new ExprField(SourceSpan.join(expr.span, fieldTok.span), expr, fieldTok.text);
            }
        }
        return expr;
    }

    private Expr parseAtom() @safe
    {
        Token t = cur();
        if (t.kind == TokenKind.keyword && (t.text == "true" || t.text == "false"))
        {
            consume();
            return new ExprLit(t.span, t.text, "bool");
        }
        if (t.kind == TokenKind.intLit)
        {
            consume();
            return new ExprLit(t.span, t.text, "int");
        }
        if (t.kind == TokenKind.floatLit)
        {
            consume();
            return new ExprLit(t.span, t.text, "float");
        }
        if (t.kind == TokenKind.stringLit)
        {
            consume();
            return new ExprLit(t.span, t.text, "string");
        }
        if (t.kind == TokenKind.ident)
        {
            consume();
            return new ExprVar(t.span, t.text);
        }
        if (t.kind == TokenKind.lbrack)
        {
            Token lb = consume(TokenKind.lbrack);
            Expr[] elems;
            while (!at(TokenKind.rbrack))
            {
                elems ~= parseExpr();
                if (!match(TokenKind.semi)) break;
            }
            Token rb = consume(TokenKind.rbrack);
            return new ExprList(SourceSpan.join(lb.span, rb.span), elems);
        }
        if (t.kind == TokenKind.lbrace)
        {
            return parseSetExpr();
        }
        if (t.kind == TokenKind.lrec)
        {
            return parseRecordExpr();
        }
        if (t.kind == TokenKind.lparen)
        {
            Token lp = consume(TokenKind.lparen);
            if (at(TokenKind.rparen))
            {
                Token rp = consume(TokenKind.rparen);
                return new ExprLit(SourceSpan.join(lp.span, rp.span), "()", "unit");
            }
            if ((cur().kind == TokenKind.op || cur().kind == TokenKind.keyword) &&
                peek().kind == TokenKind.rparen && cur().text != "not")
            {
                Token opTok = consume();
                Token rp = consume(TokenKind.rparen);
                return new ExprVar(SourceSpan.join(lp.span, rp.span), opTok.text);
            }
            Expr first = parseExpr();
            if (match(TokenKind.colon))
            {
                TypeExpr ty = parseTypeExpr();
                Token rp = consume(TokenKind.rparen);
                return new ExprTyped(SourceSpan.join(lp.span, rp.span), first, ty);
            }
            if (at(TokenKind.comma))
            {
                Expr[] elems = [first];
                while (match(TokenKind.comma))
                    elems ~= parseExpr();
                Token rp = consume(TokenKind.rparen);
                return new ExprTuple(SourceSpan.join(lp.span, rp.span), elems);
            }
            consume(TokenKind.rparen);
            return first;
        }
        throw new LemParseException(
            format("Expected expression, got '%s' (%s)", t.text, t.kind),
            t.span
        );
    }

    private ExprSet parseSetExpr() @safe
    {
        Token lb = consume(TokenKind.lbrace);
        if (at(TokenKind.rbrace))
        {
            Token rb = consume(TokenKind.rbrace);
            return new ExprSet(SourceSpan.join(lb.span, rb.span), null);
        }
        Expr first = parseExpr();
        if (match(TokenKind.bar))
        {
            string compVar = null;
            if (match(TokenKind.keyword, "forall"))
            {
                string[] vs;
                while (!at(TokenKind.bar))
                    vs ~= consume(TokenKind.ident).text;
                consume(TokenKind.bar);
                compVar = vs.join(",");
            }
            else if (auto ev = cast(ExprVar) first)
            {
                compVar = ev.name;
            }
            Expr pred = parseExpr();
            Token rb = consume(TokenKind.rbrace);
            return new ExprSet(SourceSpan.join(lb.span, rb.span), [first], compVar, pred);
        }

        Expr[] elems = [first];
        TokenKind sep = at(TokenKind.semi) ? TokenKind.semi : TokenKind.comma;
        while (match(sep))
        {
            if (at(TokenKind.rbrace)) break;
            elems ~= parseExpr();
        }
        Token rb = consume(TokenKind.rbrace);
        return new ExprSet(SourceSpan.join(lb.span, rb.span), elems);
    }

    private bool isRecordFieldAssign() const pure nothrow @safe @nogc
    {
        size_t idx = pos;
        if (idx >= tokens.length || tokens[idx].kind != TokenKind.ident)
            return false;
        idx++;
        while (idx + 1 < tokens.length &&
               tokens[idx].kind == TokenKind.dot &&
               tokens[idx + 1].kind == TokenKind.ident)
        {
            idx += 2;
        }
        return idx < tokens.length && tokens[idx].kind == TokenKind.op && tokens[idx].text == "=";
    }

    private string parseDottedIdent() @safe
    {
        string[] parts = [consume(TokenKind.ident).text];
        while (match(TokenKind.dot))
            parts ~= consume(TokenKind.ident).text;
        return parts.join(".");
    }

    private ExprRecord parseRecordExpr() @safe
    {
        Token lr = consume(TokenKind.lrec);
        Expr base = null;
        if (!isRecordFieldAssign())
        {
            base = parsePostfix();
            consume(TokenKind.keyword, "with");
        }
        ExprRecordField[] fields;
        while (!at(TokenKind.rrec))
        {
            string fname = parseDottedIdent();
            consume(TokenKind.op, "=");
            Expr fval = parseExpr();
            fields ~= ExprRecordField(fname, fval);
            if (!match(TokenKind.semi)) break;
        }
        Token rr = consume(TokenKind.rrec);
        return new ExprRecord(SourceSpan.join(lr.span, rr.span), fields, base);
    }
}

ModuleAst parseLemSource(string source, string filename, string moduleName = null) @safe
{
    auto lexer = new Lexer(source, filename);
    Token[] tokens = lexer.tokenize();
    auto parser = new Parser(tokens, lexer.docComments);
    string sha = toHexString(sha256Of(cast(const(ubyte)[]) source)).idup;
    // Lowercase hex for standard sha256 formatting
    import std.string : toLower;
    sha = sha.toLower();

    size_t lineCount = 0;
    foreach (char c; source)
        if (c == '\n') lineCount++;
    if (source.length > 0 && source[$ - 1] != '\n') lineCount++;

    string name = moduleName !is null ? moduleName : stripExtension(baseName(filename));
    return parser.parseModule(name, filename, sha, lineCount);
}

private string sanitizeUtf8(const(ubyte)[] bytes) pure @safe
{
    import std.array : Appender;
    Appender!string outBuf;
    outBuf.reserve(bytes.length);
    size_t i = 0;
    while (i < bytes.length)
    {
        ubyte b = bytes[i];
        if (b < 0x80)
        {
            outBuf.put(cast(char) b);
            i++;
        }
        else if ((b & 0xE0) == 0xC0 && i + 1 < bytes.length && (bytes[i + 1] & 0xC0) == 0x80)
        {
            outBuf.put(cast(char) b);
            outBuf.put(cast(char) bytes[i + 1]);
            i += 2;
        }
        else if ((b & 0xF0) == 0xE0 && i + 2 < bytes.length &&
                 (bytes[i + 1] & 0xC0) == 0x80 && (bytes[i + 2] & 0xC0) == 0x80)
        {
            outBuf.put(cast(char) b);
            outBuf.put(cast(char) bytes[i + 1]);
            outBuf.put(cast(char) bytes[i + 2]);
            i += 3;
        }
        else
        {
            // Latin-1 fallback for 2004 Netsem comments
            outBuf.put('?');
            i++;
        }
    }
    return outBuf.data;
}

ModuleAst parseLemFile(string path, string relPath = null) @safe
{
    import std.file : read;
    import std.string : toLower;

    const(ubyte)[] rawBytes = cast(const(ubyte)[]) read(path);
    string rawSha = toHexString(sha256Of(rawBytes)).idup.toLower();
    string text = sanitizeUtf8(rawBytes);

    bool isHostLts = baseName(path) == "TCP1_hostLTS.lem";
    if (isHostLts)
    {
        import std.string : replace;
        // Upstream unmaintained/TCP-LEM/Spec1/TCP1_hostLTS.lem has an unmatched ')'
        // inside the commented-out WIP block at line 17179 and a HOL4 export_theory() footer.
        text = text.replace("TCP1_netTypes.seq   = cb.snd_una - 1);",
                            "TCP1_netTypes.seq   = cb.snd_una - 1;");
        text = text.replace("val _ = export_theory();", "");
    }
    auto lexer = new Lexer(text, relPath !is null ? relPath : path, isHostLts);
    Token[] tokens = lexer.tokenize();
    auto parser = new Parser(tokens, lexer.docComments);

    size_t lineCount = 0;
    foreach (char c; text)
        if (c == '\n') lineCount++;
    if (text.length > 0 && text[$ - 1] != '\n') lineCount++;

    return parser.parseModule(
        stripExtension(baseName(path)),
        relPath !is null ? relPath : path,
        rawSha,
        lineCount
    );
}

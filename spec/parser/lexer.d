/// Strict Lem lexer with exact source spans and nested comment handling.
module spec.parser.lexer;

import std.algorithm : canFind, startsWith;
import std.ascii : isAlpha, isAlphaNum, isDigit;
import std.array : Appender;
import std.format : format;

import spec.parser.errors;

enum TokenKind
{
    eof,
    ident,
    tyvar,
    intLit,
    floatLit,
    stringLit,
    keyword,
    op,
    lparen,
    rparen,
    lbrack,
    rbrack,
    lbrace,
    rbrace,
    lrec, // <|
    rrec, // |>
    comma,
    semi,
    colon,
    dot,
    bar,
    underscore,
}

struct Token
{
    TokenKind kind;
    string text;
    SourceSpan span;
}

struct DocComment
{
    string text;
    SourceSpan span;
}

immutable string[] LEM_KEYWORDS = [
    "open", "import", "type", "val", "let", "rec", "and", "in",
    "if", "then", "else", "match", "with", "end", "fun", "function",
    "of", "indreln", "forall", "exists", "instance", "class",
    "module", "struct", "declare", "true", "false", "not",
    "mod", "land", "lor", "lxor", "lsl", "lsr", "asr"
];

immutable string[] MULTI_OPS = [
    "==>", "-->", "<->", "|++", "->", "<-", "=>", "::",
    "++", "|+", "<>", "<=", ">=", "<<", ">>", "&&", "||",
    "!=", "**>", "**", "\\\\"
];

private bool isSingleOpChar(char c) pure nothrow @safe @nogc
{
    switch (c)
    {
        case '=': case '<': case '>': case '+': case '-':
        case '*': case '/': case '~': case '!': case '@':
        case '#': case '$': case '%': case '^': case '&':
        case '\\': case '?':
            return true;
        default:
            return false;
    }
}

private bool isHexDigit(char c) pure nothrow @safe @nogc
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/// Tokenizes a Lem source string while tracking 1-based line/column spans.
final class Lexer
{
    private string src;
    private string filename;
    private size_t pos = 0;
    private size_t line = 1;
    private size_t col = 1;
    private bool allowWipBlock;
    DocComment[] docComments;

    this(string source, string filename = "<input>", bool allowWipBlock = false) pure nothrow @safe
    {
        this.src = source;
        this.filename = filename;
        this.allowWipBlock = allowWipBlock;
    }

    private char peek(size_t offset = 0) const pure nothrow @safe @nogc
    {
        size_t idx = pos + offset;
        return idx < src.length ? src[idx] : '\0';
    }

    private string advance(size_t count = 1) pure nothrow @safe
    {
        size_t end = pos + count;
        if (end > src.length) end = src.length;
        string slice = src[pos .. end];
        foreach (char c; slice)
        {
            if (c == '\n')
            {
                line++;
                col = 1;
            }
            else
            {
                col++;
            }
        }
        pos = end;
        return slice;
    }

    private SourceSpan makeSpan(size_t sl, size_t sc, size_t el, size_t ec) const pure nothrow @safe @nogc
    {
        return SourceSpan(filename, sl, sc, el, ec);
    }

    private void skipWsAndComments() @safe
    {
        while (pos < src.length)
        {
            char c = peek();
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            {
                advance();
                continue;
            }
            if (allowWipBlock && c == '(' && peek(1) == '*' && peek(2) == '*')
            {
                advance(3);
                continue;
            }
            if (allowWipBlock && c == '*' && peek(1) == '*' && peek(2) == ')')
            {
                advance(3);
                continue;
            }
            if (c == '(' && peek(1) == '*')
            {
                readComment();
                continue;
            }
            break;
        }
    }

    private void readComment() @safe
    {
        size_t sl = line;
        size_t sc = col;
        advance(2); // (*
        bool isDoc = (peek() == ':');
        if (isDoc) advance(1);

        size_t depth = 1;
        Appender!string buf;
        while (pos < src.length && depth > 0)
        {
            char c = peek();
            char nxt = peek(1);
            if (c == '(' && nxt == '*')
            {
                depth++;
                buf.put(advance(2));
            }
            else if (c == '*' && nxt == ')')
            {
                depth--;
                if (depth == 0)
                {
                    advance(2);
                    break;
                }
                buf.put(advance(2));
            }
            else
            {
                buf.put(advance(1));
            }
        }
        if (depth != 0)
        {
            throw new LemLexException("Unterminated nested comment", makeSpan(sl, sc, line, col));
        }
        if (isDoc)
        {
            import std.string : strip;
            string raw = buf.data;
            if (raw.length > 0 && raw[$ - 1] == ':')
                raw = raw[0 .. $ - 1];
            docComments ~= DocComment(strip(raw), makeSpan(sl, sc, line, col));
        }
    }

    private Token readString() @safe
    {
        size_t sl = line;
        size_t sc = col;
        advance(1); // opening "
        Appender!string buf;
        while (pos < src.length)
        {
            char c = peek();
            if (c == '\\')
            {
                buf.put(advance(1));
                if (pos >= src.length) break;
                buf.put(advance(1));
            }
            else if (c == '"')
            {
                advance(1);
                return Token(TokenKind.stringLit, buf.data, makeSpan(sl, sc, line, col));
            }
            else
            {
                buf.put(advance(1));
            }
        }
        throw new LemLexException("Unterminated string literal", makeSpan(sl, sc, line, col));
    }

    private Token readNumber() @safe
    {
        size_t sl = line;
        size_t sc = col;
        Appender!string buf;
        if (peek() == '0' && (peek(1) == 'x' || peek(1) == 'X' || peek(1) == 'b' || peek(1) == 'B'))
        {
            bool isHex = (peek(1) == 'x' || peek(1) == 'X');
            buf.put(advance(2));
            while (pos < src.length)
            {
                char c = peek();
                if ((isHex ? isHexDigit(c) : (c == '0' || c == '1')) || c == '_')
                    buf.put(advance(1));
                else
                    break;
            }
            return Token(TokenKind.intLit, buf.data, makeSpan(sl, sc, line, col));
        }

        while (pos < src.length && isDigit(peek()))
            buf.put(advance(1));

        if (peek() == '.' && isDigit(peek(1)))
        {
            buf.put(advance(1));
            while (pos < src.length && isDigit(peek()))
                buf.put(advance(1));
            return Token(TokenKind.floatLit, buf.data, makeSpan(sl, sc, line, col));
        }

        return Token(TokenKind.intLit, buf.data, makeSpan(sl, sc, line, col));
    }

    private Token readIdentOrKw() @safe
    {
        size_t sl = line;
        size_t sc = col;
        Appender!string buf;
        while (pos < src.length)
        {
            char c = peek();
            if (isAlphaNum(c) || c == '_' || c == '\'')
                buf.put(advance(1));
            else
                break;
        }
        string text = buf.data;
        TokenKind kind;
        if (text == "_")
            kind = TokenKind.underscore;
        else if (LEM_KEYWORDS.canFind(text))
            kind = TokenKind.keyword;
        else
            kind = TokenKind.ident;
        return Token(kind, text, makeSpan(sl, sc, line, col));
    }

    private Token readTyvar() @safe
    {
        size_t sl = line;
        size_t sc = col;
        Appender!string buf;
        buf.put(advance(1)); // '
        while (pos < src.length)
        {
            char c = peek();
            if (isAlphaNum(c) || c == '_')
                buf.put(advance(1));
            else
                break;
        }
        return Token(TokenKind.tyvar, buf.data, makeSpan(sl, sc, line, col));
    }

    Token[] tokenize() @safe
    {
        Token[] tokens;
        while (true)
        {
            skipWsAndComments();
            if (pos >= src.length)
            {
                tokens ~= Token(TokenKind.eof, "", makeSpan(line, col, line, col));
                return tokens;
            }

            size_t sl = line;
            size_t sc = col;
            char c = peek();
            char nxt = peek(1);

            if (c == '"')
            {
                tokens ~= readString();
                continue;
            }
            if (isDigit(c))
            {
                tokens ~= readNumber();
                continue;
            }
            if (c == '\'' && (isAlpha(nxt) || nxt == '_'))
            {
                tokens ~= readTyvar();
                continue;
            }
            if (isAlpha(c) || c == '_')
            {
                tokens ~= readIdentOrKw();
                continue;
            }
            if (c == '<' && nxt == '|')
            {
                advance(2);
                tokens ~= Token(TokenKind.lrec, "<|", makeSpan(sl, sc, line, col));
                continue;
            }
            if (c == '|' && nxt == '>')
            {
                advance(2);
                tokens ~= Token(TokenKind.rrec, "|>", makeSpan(sl, sc, line, col));
                continue;
            }

            string matchedOp = null;
            foreach (op; MULTI_OPS)
            {
                if (src[pos .. $].startsWith(op))
                {
                    matchedOp = op;
                    break;
                }
            }
            if (matchedOp !is null)
            {
                advance(matchedOp.length);
                tokens ~= Token(TokenKind.op, matchedOp, makeSpan(sl, sc, line, col));
                continue;
            }

            TokenKind singleKind;
            bool isSingleDelim = true;
            switch (c)
            {
                case '(': singleKind = TokenKind.lparen; break;
                case ')': singleKind = TokenKind.rparen; break;
                case '[': singleKind = TokenKind.lbrack; break;
                case ']': singleKind = TokenKind.rbrack; break;
                case '{': singleKind = TokenKind.lbrace; break;
                case '}': singleKind = TokenKind.rbrace; break;
                case ',': singleKind = TokenKind.comma; break;
                case ';': singleKind = TokenKind.semi; break;
                case ':': singleKind = TokenKind.colon; break;
                case '.': singleKind = TokenKind.dot; break;
                case '|': singleKind = TokenKind.bar; break;
                default: isSingleDelim = false; break;
            }
            if (isSingleDelim)
            {
                string s = advance(1);
                tokens ~= Token(singleKind, s, makeSpan(sl, sc, line, col));
                continue;
            }

            if (isSingleOpChar(c))
            {
                string s = advance(1);
                tokens ~= Token(TokenKind.op, s, makeSpan(sl, sc, line, col));
                continue;
            }

            throw new LemLexException(
                format("Unexpected character '%c' (0x%02x)", c, cast(ubyte) c),
                makeSpan(sl, sc, line, col + 1)
            );
        }
    }
}

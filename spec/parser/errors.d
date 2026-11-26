/// Error types and source location tracking for the NetKraft Lem parser.
module spec.parser.errors;

import std.format : format;
import std.json : JSONValue;

/// 1-based source location span in a Lem module.
struct SourceSpan
{
    string file;
    size_t startLine;
    size_t startCol;
    size_t endLine;
    size_t endCol;

    string formatLoc() const pure @safe
    {
        return format("%s:%s:%s", file, startLine, startCol);
    }

    JSONValue toJson() const
    {
        JSONValue obj = JSONValue.emptyObject;
        obj["end_col"] = cast(long) endCol;
        obj["end_line"] = cast(long) endLine;
        obj["file"] = file;
        obj["start_col"] = cast(long) startCol;
        obj["start_line"] = cast(long) startLine;
        return obj;
    }

    static SourceSpan join(const SourceSpan a, const SourceSpan b) pure nothrow @safe @nogc
    {
        return SourceSpan(a.file, a.startLine, a.startCol, b.endLine, b.endCol);
    }
}

/// Base exception for Lem lexing, parsing, type-checking, and lowering.
class LemException : Exception
{
    SourceSpan span;
    bool hasSpan;

    this(string msg, string file = __FILE__, size_t line = __LINE__) pure @safe
    {
        super(msg, file, line);
        hasSpan = false;
    }

    this(string msg, SourceSpan sp, string file = __FILE__, size_t line = __LINE__) pure @safe
    {
        super(sp.formatLoc() ~ ": " ~ msg, file, line);
        span = sp;
        hasSpan = true;
    }
}

/// Raised on invalid characters, unterminated strings, or unterminated comments.
class LemLexException : LemException
{
    this(string msg, SourceSpan sp, string file = __FILE__, size_t line = __LINE__) pure @safe
    {
        super(msg, sp, file, line);
    }
}

/// Raised on unsupported or malformed Lem grammar.
class LemParseException : LemException
{
    this(string msg, SourceSpan sp, string file = __FILE__, size_t line = __LINE__) pure @safe
    {
        super(msg, sp, file, line);
    }
}

/// Raised on unknown types, fields, constructors, rule IDs, or type mismatches.
class LemTypeException : LemException
{
    this(string msg, SourceSpan sp, string file = __FILE__, size_t line = __LINE__) pure @safe
    {
        super(msg, sp, file, line);
    }
}

/// Raised when lowering a typed AST node to protocol IR fails.
class LemLowerException : LemException
{
    this(string msg, SourceSpan sp, string file = __FILE__, size_t line = __LINE__) pure @safe
    {
        super(msg, sp, file, line);
    }
}

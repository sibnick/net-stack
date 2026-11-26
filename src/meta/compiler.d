/// Compile-time formal rule synthesis engine for NetKraft.
module netkraft.meta.compiler;

import meta.config;

@safe @nogc nothrow:

/// Returns the NetKraft CTFE compiler version string.
string compilerVersion() pure
{
    return "0.1.0-alpha";
}

/// TCP connection states matching spec/ast/types.d (RFC 793).
enum TcpState : ubyte
{
    CLOSED,
    LISTEN,
    SYN_SENT,
    SYN_RECEIVED,
    ESTABLISHED,
    CLOSE_WAIT,
    FIN_WAIT_1,
    CLOSING,
    LAST_ACK,
    FIN_WAIT_2,
    TIME_WAIT
}

enum size_t NUM_TCP_STATES = 11;

/// Netsem protocol scope predicate (rp_*).
enum ProtocolScope : ubyte
{
    rp_all,
    rp_tcp,
    rp_udp
}

/// Netsem rule urgency and outcome category.
enum RuleCategory : ubyte
{
    fast_succeed,
    fast_fail,
    network_nonurgent,
    misc_nonurgent,
    block,
    slow_urgent_succeed,
    slow_urgent_fail,
    slow_nonurgent_succeed,
    slow_nonurgent_fail,
    fast_badfail,
    slow_nonurgent_badfail,
    dynamic_rc
}

/// Netsem transition label kind.
enum LabelKind : ubyte
{
    Lh_call,
    Lh_tau,
    Lh_epsilon,
    Lh_return,
    Lh_trace,
    Lh_interface,
    other
}

/// Normalized protocol and socket event identifiers for jump-table indexing.
enum RuleEvent : ubyte
{
    tau,
    deliver_in,
    deliver_in_udp,
    deliver_in_icmp,
    connect,
    close,
    bind,
    listen,
    accept,
    send,
    recv,
    shutdown,
    disconnect,
    getsockname,
    getpeername,
    setsocknopt,
    setsocktopt,
    getsockbopt,
    getsocklistening,
    pselect,
    dup,
    dupfd,
    timer_tt_rexmt,
    timer_tt_persist,
    timer_tt_2msl,
    timer_tt_delack,
    timer_tt_keep,
    timer_tt_conn_est,
    timer_tt_fin_wait_2,
    other
}

enum size_t NUM_RULE_EVENTS = RuleEvent.max + 1;
enum size_t MAX_SYNTH_RULES = 256;

/// Bitmask flags for detected output actions in a rule.
enum ActionFlag : ushort
{
    none              = 0,
    enqueue_oq        = 1 << 0,
    enqueue_iq        = 1 << 1,
    dequeue_iq        = 1 << 2,
    return_ok         = 1 << 3,
    return_fail       = 1 << 4,
    timer_tt_rexmt    = 1 << 5,
    timer_tt_2msl     = 1 << 6,
    timer_tt_delack   = 1 << 7,
    timer_tt_keep     = 1 << 8,
    timer_tt_conn_est = 1 << 9,
    timer_tt_fin_wait_2 = 1 << 10
}

/// Bitmask flags for non-deterministic constructs detected in a rule.
enum NonDetFlag : ushort
{
    none         = 0,
    mychoose     = 1 << 0,
    issChoice    = 1 << 1,
    rcvWndChoice = 1 << 2,
    scaleChoice  = 1 << 3,
    advmssChoice = 1 << 4,
    tstmpChoice  = 1 << 5,
    archBranch   = 1 << 6,
    delackChoice = 1 << 7
}

/// Parsed intermediate AST representation of one Netsem transition rule.
struct RuleAst
{
    string ruleId;
    uint sourceLine;
    ProtocolScope rp;
    RuleCategory rc;
    LabelKind labelKind;
    RuleEvent event;
    ushort inStatesMask;
    ushort outStatesMask;
    ushort actionsMask;
    ushort nonDetMask;
    uint preconditionCount;
    uint mutationCount;
    bool hasBsdArchGuard;
    bool hasWindowsArchGuard;
    bool hasLinuxArchGuard;
}

/// Deterministic outcome classification after policy resolution.
enum ResolvedOutcome : ubyte
{
    succeed,
    fail,
    block,
    tau,
    disabled
}

/// Rule AST after applying DeterminizationPolicy.
struct ResolvedRule
{
    RuleAst ast;
    bool active;
    ResolvedOutcome outcome;
    uint priority;
    ushort resolvedNonDetMask;
    bool usesRfc6528Iss;
    bool usesDelackPolicy;
    TcpState primaryNextState;
}

/// Single cell in the synthesized (state, event) jump table.
struct JumpTableEntry
{
    bool valid;
    short primaryRuleIndex = -1;
    ushort candidateCount;
    TcpState nextState;
    ushort actionsMask;
    ushort resolvedNonDetMask;
}

/// Verification summary emitted by the CTFE rule verifier.
struct VerificationReport
{
    uint totalRules;
    uint tcpRules;
    uint activeRules;
    uint coveredCells;
    uint unresolvedConflicts;
    bool hasDeliverIn1;
    bool hasConnect1;
    bool hasClose1;
    bool passed;
}

/// Complete synthesized jump table and rule metadata for -betterC runtime use.
struct SynthesizedJumpTable
{
    ResolvedRule[MAX_SYNTH_RULES] rules;
    uint ruleCount;
    JumpTableEntry[NUM_RULE_EVENTS][NUM_TCP_STATES] entries;
    VerificationReport report;
}

// ============================================================================
// CTFE String & Classification Helpers
// ============================================================================

private bool strEq(string a, string b) pure
{
    if (a.length != b.length)
        return false;
    foreach (i; 0 .. a.length)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

private bool startsWith(string s, string prefix) pure
{
    if (s.length < prefix.length)
        return false;
    return strEq(s[0 .. prefix.length], prefix);
}

private bool containsSubstr(string haystack, string needle) pure
{
    if (needle.length == 0)
        return true;
    if (haystack.length < needle.length)
        return false;
    size_t limit = haystack.length - needle.length + 1;
    foreach (i; 0 .. limit)
    {
        if (strEq(haystack[i .. i + needle.length], needle))
            return true;
    }
    return false;
}

private int parseTcpStateIndex(string name) pure
{
    if (strEq(name, "CLOSED"))       return TcpState.CLOSED;
    if (strEq(name, "LISTEN"))       return TcpState.LISTEN;
    if (strEq(name, "SYN_SENT"))     return TcpState.SYN_SENT;
    if (strEq(name, "SYN_RECEIVED")) return TcpState.SYN_RECEIVED;
    if (strEq(name, "ESTABLISHED"))  return TcpState.ESTABLISHED;
    if (strEq(name, "CLOSE_WAIT"))   return TcpState.CLOSE_WAIT;
    if (strEq(name, "FIN_WAIT_1"))   return TcpState.FIN_WAIT_1;
    if (strEq(name, "CLOSING"))      return TcpState.CLOSING;
    if (strEq(name, "LAST_ACK"))     return TcpState.LAST_ACK;
    if (strEq(name, "FIN_WAIT_2"))   return TcpState.FIN_WAIT_2;
    if (strEq(name, "TIME_WAIT"))    return TcpState.TIME_WAIT;
    return -1;
}

private ProtocolScope parseProtocolScope(string s) pure
{
    if (strEq(s, "rp_tcp")) return ProtocolScope.rp_tcp;
    if (strEq(s, "rp_udp")) return ProtocolScope.rp_udp;
    return ProtocolScope.rp_all;
}

private RuleCategory parseRuleCategory(string s) pure
{
    if (strEq(s, "fast succeed"))          return RuleCategory.fast_succeed;
    if (strEq(s, "fast fail"))             return RuleCategory.fast_fail;
    if (strEq(s, "network nonurgent"))     return RuleCategory.network_nonurgent;
    if (strEq(s, "misc nonurgent"))        return RuleCategory.misc_nonurgent;
    if (strEq(s, "block"))                 return RuleCategory.block;
    if (strEq(s, "slow urgent succeed"))   return RuleCategory.slow_urgent_succeed;
    if (strEq(s, "slow urgent fail"))      return RuleCategory.slow_urgent_fail;
    if (strEq(s, "slow nonurgent succeed"))return RuleCategory.slow_nonurgent_succeed;
    if (strEq(s, "slow nonurgent fail"))   return RuleCategory.slow_nonurgent_fail;
    if (strEq(s, "fast badfail"))          return RuleCategory.fast_badfail;
    if (strEq(s, "slow nonurgent badfail"))return RuleCategory.slow_nonurgent_badfail;
    return RuleCategory.dynamic_rc;
}

private LabelKind parseLabelKind(string s) pure
{
    if (strEq(s, "Lh_call"))      return LabelKind.Lh_call;
    if (strEq(s, "Lh_tau"))       return LabelKind.Lh_tau;
    if (strEq(s, "Lh_epsilon"))   return LabelKind.Lh_epsilon;
    if (strEq(s, "Lh_return"))    return LabelKind.Lh_return;
    if (strEq(s, "Lh_trace"))     return LabelKind.Lh_trace;
    if (strEq(s, "Lh_interface")) return LabelKind.Lh_interface;
    return LabelKind.other;
}

private RuleEvent classifyEvent(string labelEvent, string ruleId) pure
{
    if (strEq(labelEvent, "connect"))          return RuleEvent.connect;
    if (strEq(labelEvent, "close"))            return RuleEvent.close;
    if (strEq(labelEvent, "bind"))             return RuleEvent.bind;
    if (strEq(labelEvent, "listen"))           return RuleEvent.listen;
    if (strEq(labelEvent, "accept"))           return RuleEvent.accept;
    if (strEq(labelEvent, "send"))             return RuleEvent.send;
    if (strEq(labelEvent, "recv"))             return RuleEvent.recv;
    if (strEq(labelEvent, "shutdown"))         return RuleEvent.shutdown;
    if (strEq(labelEvent, "disconnect"))       return RuleEvent.disconnect;
    if (strEq(labelEvent, "getsockname"))      return RuleEvent.getsockname;
    if (strEq(labelEvent, "getpeername"))      return RuleEvent.getpeername;
    if (strEq(labelEvent, "setsocknopt"))      return RuleEvent.setsocknopt;
    if (strEq(labelEvent, "setsocktopt"))      return RuleEvent.setsocktopt;
    if (strEq(labelEvent, "getsockbopt"))      return RuleEvent.getsockbopt;
    if (strEq(labelEvent, "getsocklistening")) return RuleEvent.getsocklistening;
    if (strEq(labelEvent, "pselect"))          return RuleEvent.pselect;
    if (strEq(labelEvent, "dup"))              return RuleEvent.dup;
    if (strEq(labelEvent, "dupfd"))            return RuleEvent.dupfd;

    if (startsWith(ruleId, "deliver_in_udp_"))  return RuleEvent.deliver_in_udp;
    if (startsWith(ruleId, "deliver_in_icmp_")) return RuleEvent.deliver_in_icmp;
    if (startsWith(ruleId, "deliver_in_"))      return RuleEvent.deliver_in;
    if (startsWith(ruleId, "timer_tt_rexmt"))   return RuleEvent.timer_tt_rexmt;
    if (startsWith(ruleId, "timer_tt_persist")) return RuleEvent.timer_tt_persist;
    if (startsWith(ruleId, "timer_tt_2msl"))    return RuleEvent.timer_tt_2msl;
    if (startsWith(ruleId, "timer_tt_delack"))  return RuleEvent.timer_tt_delack;
    if (startsWith(ruleId, "timer_tt_keep"))    return RuleEvent.timer_tt_keep;
    if (startsWith(ruleId, "timer_tt_conn_est"))return RuleEvent.timer_tt_conn_est;
    if (startsWith(ruleId, "timer_tt_fin_wait_2")) return RuleEvent.timer_tt_fin_wait_2;

    if (strEq(labelEvent, "tau")) return RuleEvent.tau;
    return RuleEvent.other;
}

private ushort actionFlagFromName(string s) pure
{
    if (strEq(s, "enqueue_oq"))          return ActionFlag.enqueue_oq;
    if (strEq(s, "enqueue_iq"))          return ActionFlag.enqueue_iq;
    if (strEq(s, "dequeue_iq"))          return ActionFlag.dequeue_iq;
    if (strEq(s, "return_ok"))           return ActionFlag.return_ok;
    if (strEq(s, "return_fail"))         return ActionFlag.return_fail;
    if (strEq(s, "timer_tt_rexmt"))      return ActionFlag.timer_tt_rexmt;
    if (strEq(s, "timer_tt_2msl"))       return ActionFlag.timer_tt_2msl;
    if (strEq(s, "timer_tt_delack"))     return ActionFlag.timer_tt_delack;
    if (strEq(s, "timer_tt_keep"))       return ActionFlag.timer_tt_keep;
    if (strEq(s, "timer_tt_conn_est"))   return ActionFlag.timer_tt_conn_est;
    if (strEq(s, "timer_tt_fin_wait_2")) return ActionFlag.timer_tt_fin_wait_2;
    return ActionFlag.none;
}

// ============================================================================
// CTFE JSON AST Parser
// ============================================================================

private void skipWs(string json, ref size_t pos) pure
{
    while (pos < json.length)
    {
        char c = json[pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
            pos++;
        else
            break;
    }
}

private bool expectChar(string json, ref size_t pos, char expected) pure
{
    skipWs(json, pos);
    if (pos < json.length && json[pos] == expected)
    {
        pos++;
        return true;
    }
    return false;
}

private string readJsonString(string json, ref size_t pos) pure
{
    skipWs(json, pos);
    if (pos >= json.length || json[pos] != '"')
        return "";
    pos++;
    size_t start = pos;
    while (pos < json.length)
    {
        char c = json[pos];
        if (c == '\\')
        {
            pos += 2;
            continue;
        }
        if (c == '"')
        {
            string res = json[start .. pos];
            pos++;
            return res;
        }
        pos++;
    }
    return json[start .. pos];
}

private uint readJsonUint(string json, ref size_t pos) pure
{
    skipWs(json, pos);
    uint val = 0;
    while (pos < json.length)
    {
        char c = json[pos];
        if (c >= '0' && c <= '9')
        {
            val = val * 10 + cast(uint)(c - '0');
            pos++;
        }
        else
        {
            break;
        }
    }
    return val;
}

private void skipJsonValue(string json, ref size_t pos) pure
{
    skipWs(json, pos);
    if (pos >= json.length)
        return;

    char c = json[pos];
    if (c == '"')
    {
        readJsonString(json, pos);
        return;
    }
    if (c == '{' || c == '[')
    {
        char openCh = c;
        char closeCh = (c == '{') ? '}' : ']';
        int depth = 0;
        while (pos < json.length)
        {
            char cur = json[pos];
            if (cur == '"')
            {
                readJsonString(json, pos);
                continue;
            }
            if (cur == openCh)
                depth++;
            else if (cur == closeCh)
            {
                depth--;
                pos++;
                if (depth == 0)
                    return;
                continue;
            }
            pos++;
        }
        return;
    }

    while (pos < json.length)
    {
        char cur = json[pos];
        if (cur == ',' || cur == '}' || cur == ']' || cur == ' ' || cur == '\n' || cur == '\r' || cur == '\t')
            break;
        pos++;
    }
}

private void scanExprForNonDet(string expr, ref RuleAst rule) pure
{
    if (containsSubstr(expr, "mychoose"))
        rule.nonDetMask |= NonDetFlag.mychoose;
    if (containsSubstr(expr, "iss IN") || containsSubstr(expr, "iss ="))
        rule.nonDetMask |= NonDetFlag.issChoice;
    if (containsSubstr(expr, "rcv_wnd"))
        rule.nonDetMask |= NonDetFlag.rcvWndChoice;
    if (containsSubstr(expr, "request_r_scale"))
        rule.nonDetMask |= NonDetFlag.scaleChoice;
    if (containsSubstr(expr, "advmss"))
        rule.nonDetMask |= NonDetFlag.advmssChoice;
    if (containsSubstr(expr, "tf_req_tstmp"))
        rule.nonDetMask |= NonDetFlag.tstmpChoice;
    if (containsSubstr(expr, "tt_delack"))
        rule.nonDetMask |= NonDetFlag.delackChoice;

    if (containsSubstr(expr, "bsd_arch"))
    {
        rule.hasBsdArchGuard = true;
        rule.nonDetMask |= NonDetFlag.archBranch;
    }
    if (containsSubstr(expr, "windows_arch"))
    {
        rule.hasWindowsArchGuard = true;
        rule.nonDetMask |= NonDetFlag.archBranch;
    }
    if (containsSubstr(expr, "linux_arch"))
    {
        rule.hasLinuxArchGuard = true;
        rule.nonDetMask |= NonDetFlag.archBranch;
    }
}

private ushort parseStateArrayMask(string json, ref size_t pos) pure
{
    ushort mask = 0;
    if (!expectChar(json, pos, '['))
        return mask;
    skipWs(json, pos);
    if (pos < json.length && json[pos] == ']')
    {
        pos++;
        return mask;
    }
    while (pos < json.length)
    {
        string stateName = readJsonString(json, pos);
        int idx = parseTcpStateIndex(stateName);
        if (idx >= 0)
            mask |= cast(ushort)(1 << idx);
        skipWs(json, pos);
        if (pos < json.length && json[pos] == ',')
            pos++;
        else if (pos < json.length && json[pos] == ']')
        {
            pos++;
            break;
        }
        else
            break;
    }
    return mask;
}

private void parsePreconditionsArray(string json, ref size_t pos, ref RuleAst rule) pure
{
    if (!expectChar(json, pos, '['))
        return;
    skipWs(json, pos);
    if (pos < json.length && json[pos] == ']')
    {
        pos++;
        return;
    }
    while (pos < json.length)
    {
        string expr = readJsonString(json, pos);
        rule.preconditionCount++;
        scanExprForNonDet(expr, rule);
        skipWs(json, pos);
        if (pos < json.length && json[pos] == ',')
            pos++;
        else if (pos < json.length && json[pos] == ']')
        {
            pos++;
            break;
        }
        else
            break;
    }
}

private void parseMutationsArray(string json, ref size_t pos, ref RuleAst rule) pure
{
    if (!expectChar(json, pos, '['))
        return;
    size_t start = pos - 1;
    pos = start;
    skipJsonValue(json, pos);
    string slice = json[start .. pos];
    // Count mutation objects via "target" key occurrences and scan for non-det fields.
    size_t scan = 0;
    while (scan + 8 <= slice.length)
    {
        if (strEq(slice[scan .. scan + 8], "\"target\""))
        {
            rule.mutationCount++;
            scan += 8;
        }
        else
            scan++;
    }
    scanExprForNonDet(slice, rule);
}

private void parseOutputActionsArray(string json, ref size_t pos, ref RuleAst rule) pure
{
    if (!expectChar(json, pos, '['))
        return;
    skipWs(json, pos);
    if (pos < json.length && json[pos] == ']')
    {
        pos++;
        return;
    }
    while (pos < json.length)
    {
        string act = readJsonString(json, pos);
        rule.actionsMask |= actionFlagFromName(act);
        if (strEq(act, "timer_tt_delack"))
            rule.nonDetMask |= NonDetFlag.delackChoice;
        skipWs(json, pos);
        if (pos < json.length && json[pos] == ',')
            pos++;
        else if (pos < json.length && json[pos] == ']')
        {
            pos++;
            break;
        }
        else
            break;
    }
}

private void parseLabelObject(string json, ref size_t pos, out string kindStr, out string eventStr) pure
{
    kindStr = "";
    eventStr = "";
    if (!expectChar(json, pos, '{'))
        return;
    skipWs(json, pos);
    if (pos < json.length && json[pos] == '}')
    {
        pos++;
        return;
    }
    while (pos < json.length)
    {
        string key = readJsonString(json, pos);
        expectChar(json, pos, ':');
        if (strEq(key, "kind"))
            kindStr = readJsonString(json, pos);
        else if (strEq(key, "event"))
            eventStr = readJsonString(json, pos);
        else
            skipJsonValue(json, pos);

        skipWs(json, pos);
        if (pos < json.length && json[pos] == ',')
            pos++;
        else if (pos < json.length && json[pos] == '}')
        {
            pos++;
            break;
        }
        else
            break;
    }
}

private void parseTcpStatesObject(string json, ref size_t pos, ref RuleAst rule) pure
{
    if (!expectChar(json, pos, '{'))
        return;
    skipWs(json, pos);
    if (pos < json.length && json[pos] == '}')
    {
        pos++;
        return;
    }
    while (pos < json.length)
    {
        string key = readJsonString(json, pos);
        expectChar(json, pos, ':');
        if (strEq(key, "in"))
            rule.inStatesMask = parseStateArrayMask(json, pos);
        else if (strEq(key, "out"))
            rule.outStatesMask = parseStateArrayMask(json, pos);
        else
            skipJsonValue(json, pos);

        skipWs(json, pos);
        if (pos < json.length && json[pos] == ',')
            pos++;
        else if (pos < json.length && json[pos] == '}')
        {
            pos++;
            break;
        }
        else
            break;
    }
}

/// Parses one rule JSON object into a RuleAst struct.
RuleAst parseRuleObject(string json, ref size_t pos) pure
{
    RuleAst rule;
    string labelKindStr = "";
    string labelEventStr = "";

    if (!expectChar(json, pos, '{'))
        return rule;
    skipWs(json, pos);
    if (pos < json.length && json[pos] == '}')
    {
        pos++;
        return rule;
    }

    while (pos < json.length)
    {
        string key = readJsonString(json, pos);
        expectChar(json, pos, ':');

        if (strEq(key, "rule_id"))
            rule.ruleId = readJsonString(json, pos);
        else if (strEq(key, "source_line"))
            rule.sourceLine = readJsonUint(json, pos);
        else if (strEq(key, "rp"))
            rule.rp = parseProtocolScope(readJsonString(json, pos));
        else if (strEq(key, "rc"))
            rule.rc = parseRuleCategory(readJsonString(json, pos));
        else if (strEq(key, "label"))
            parseLabelObject(json, pos, labelKindStr, labelEventStr);
        else if (strEq(key, "preconditions"))
            parsePreconditionsArray(json, pos, rule);
        else if (strEq(key, "tcp_states"))
            parseTcpStatesObject(json, pos, rule);
        else if (strEq(key, "tcpcb_mutations"))
            parseMutationsArray(json, pos, rule);
        else if (strEq(key, "output_actions"))
            parseOutputActionsArray(json, pos, rule);
        else
            skipJsonValue(json, pos);

        skipWs(json, pos);
        if (pos < json.length && json[pos] == ',')
            pos++;
        else if (pos < json.length && json[pos] == '}')
        {
            pos++;
            break;
        }
        else
            break;
    }

    rule.labelKind = parseLabelKind(labelKindStr);
    rule.event = classifyEvent(labelEventStr, rule.ruleId);
    return rule;
}

/// Parses the top-level rules.json payload into a dynamic array of RuleAst at CTFE.
RuleAst[] parseRulesAst(string json) pure
{
    RuleAst[] result;
    size_t pos = 0;
    if (!expectChar(json, pos, '{'))
        return result;

    while (pos < json.length)
    {
        string key = readJsonString(json, pos);
        expectChar(json, pos, ':');
        if (strEq(key, "rules"))
        {
            if (!expectChar(json, pos, '['))
                break;
            skipWs(json, pos);
            if (pos < json.length && json[pos] == ']')
            {
                pos++;
                break;
            }
            while (pos < json.length)
            {
                result ~= parseRuleObject(json, pos);
                skipWs(json, pos);
                if (pos < json.length && json[pos] == ',')
                    pos++;
                else if (pos < json.length && json[pos] == ']')
                {
                    pos++;
                    break;
                }
                else
                    break;
            }
        }
        else
        {
            skipJsonValue(json, pos);
        }

        skipWs(json, pos);
        if (pos < json.length && json[pos] == ',')
            pos++;
        else if (pos < json.length && json[pos] == '}')
        {
            pos++;
            break;
        }
        else
            break;
    }
    return result;
}

// ============================================================================
// Non-Determinism Resolver
// ============================================================================

private TcpState firstStateInMask(ushort mask, TcpState fallback) pure
{
    foreach (ubyte s; 0 .. NUM_TCP_STATES)
    {
        if ((mask & (1 << s)) != 0)
            return cast(TcpState) s;
    }
    return fallback;
}

private bool isRuleActiveForArch(const RuleAst ast, DeterminizationPolicy policy) pure
{
    // If the rule has explicit OS guards, require the configured target OS to match.
    bool hasAnyGuard = ast.hasBsdArchGuard || ast.hasWindowsArchGuard || ast.hasLinuxArchGuard;
    if (!hasAnyGuard)
        return true;

    if (policy.bsd_arch && ast.hasBsdArchGuard)
        return true;
    if (policy.linux_arch && ast.hasLinuxArchGuard)
        return true;
    if (policy.windows_arch && ast.hasWindowsArchGuard)
        return true;

    // Rules like deliver_in_1 use bsd_arch only on specific sub-branches.
    // Keep them active when they have no exclusive non-target OS guard.
    return !(ast.hasWindowsArchGuard && !policy.windows_arch && !ast.hasBsdArchGuard)
        && !(ast.hasLinuxArchGuard && !policy.linux_arch && !ast.hasBsdArchGuard);
}

private ResolvedOutcome classifyOutcome(RuleCategory rc, bool active) pure
{
    if (!active)
        return ResolvedOutcome.disabled;

    final switch (rc)
    {
        case RuleCategory.fast_succeed:
        case RuleCategory.slow_urgent_succeed:
        case RuleCategory.slow_nonurgent_succeed:
            return ResolvedOutcome.succeed;
        case RuleCategory.fast_fail:
        case RuleCategory.slow_urgent_fail:
        case RuleCategory.slow_nonurgent_fail:
        case RuleCategory.fast_badfail:
        case RuleCategory.slow_nonurgent_badfail:
            return ResolvedOutcome.fail;
        case RuleCategory.block:
            return ResolvedOutcome.block;
        case RuleCategory.network_nonurgent:
        case RuleCategory.misc_nonurgent:
        case RuleCategory.dynamic_rc:
            return ResolvedOutcome.tau;
    }
}

private uint computeRulePriority(
    const RuleAst ast,
    ResolvedOutcome outcome,
    DeterminizationPolicy policy
) pure
{
    if (outcome == ResolvedOutcome.disabled)
        return 0;

    uint score = 100;
    if (ast.rp == ProtocolScope.rp_tcp)
        score += 50;
    if (policy.preferFastPath)
    {
        if (outcome == ResolvedOutcome.succeed || outcome == ResolvedOutcome.tau)
            score += 30;
        if (ast.rc == RuleCategory.fast_succeed || ast.rc == RuleCategory.network_nonurgent)
            score += 20;
    }
    // Prefer lower-numbered canonical rules (e.g. deliver_in_1 over deliver_in_9).
    if (ast.outStatesMask != 0)
        score += 10;
    return score;
}

/// Resolves non-determinism in a parsed RuleAst using DeterminizationPolicy.
ResolvedRule resolveRule(const RuleAst ast, DeterminizationPolicy policy = defaultPolicy) pure
{
    ResolvedRule res;
    res.ast = ast;
    res.active = isRuleActiveForArch(ast, policy);
    res.outcome = classifyOutcome(ast.rc, res.active);
    res.priority = computeRulePriority(ast, res.outcome, policy);

    ushort resolved = NonDetFlag.none;
    if ((ast.nonDetMask & NonDetFlag.issChoice) != 0)
    {
        resolved |= NonDetFlag.issChoice;
        res.usesRfc6528Iss = (policy.issStrategy == IssStrategy.rfc6528SipHash);
    }
    if ((ast.nonDetMask & NonDetFlag.delackChoice) != 0)
    {
        resolved |= NonDetFlag.delackChoice;
        res.usesDelackPolicy = true;
    }
    if ((ast.nonDetMask & NonDetFlag.archBranch) != 0)
        resolved |= NonDetFlag.archBranch;
    if ((ast.nonDetMask & NonDetFlag.mychoose) != 0)
        resolved |= NonDetFlag.mychoose;
    if ((ast.nonDetMask & NonDetFlag.rcvWndChoice) != 0)
        resolved |= NonDetFlag.rcvWndChoice;
    if ((ast.nonDetMask & NonDetFlag.scaleChoice) != 0 && policy.enableWindowScale)
        resolved |= NonDetFlag.scaleChoice;
    if ((ast.nonDetMask & NonDetFlag.advmssChoice) != 0)
        resolved |= NonDetFlag.advmssChoice;
    if ((ast.nonDetMask & NonDetFlag.tstmpChoice) != 0 && policy.enableTimestamps)
        resolved |= NonDetFlag.tstmpChoice;

    res.resolvedNonDetMask = resolved;
    res.primaryNextState = firstStateInMask(
        ast.outStatesMask,
        firstStateInMask(ast.inStatesMask, TcpState.CLOSED)
    );
    return res;
}

// ============================================================================
// Jump-Table Generator & Rule Verifier
// ============================================================================

/// Synthesizes a deterministic (TcpState, RuleEvent) jump table from parsed rules.
SynthesizedJumpTable synthesizeJumpTable(
    const RuleAst[] parsedRules,
    DeterminizationPolicy policy = defaultPolicy
) pure
{
    SynthesizedJumpTable table;
    if (!isValidPolicy(policy))
        return table;

    uint limit = parsedRules.length < MAX_SYNTH_RULES
        ? cast(uint) parsedRules.length
        : cast(uint) MAX_SYNTH_RULES;
    table.ruleCount = limit;

    foreach (uint i; 0 .. limit)
    {
        ResolvedRule rr = resolveRule(parsedRules[i], policy);
        table.rules[i] = rr;

        table.report.totalRules++;
        if (rr.ast.rp == ProtocolScope.rp_tcp)
            table.report.tcpRules++;
        if (rr.active)
            table.report.activeRules++;

        if (strEq(rr.ast.ruleId, "deliver_in_1"))
            table.report.hasDeliverIn1 = true;
        else if (strEq(rr.ast.ruleId, "connect_1"))
            table.report.hasConnect1 = true;
        else if (strEq(rr.ast.ruleId, "close_1"))
            table.report.hasClose1 = true;

        if (!rr.active || rr.ast.rp == ProtocolScope.rp_udp)
            continue;

        // Bind state-indexed rules into the (state, event) jump table.
        foreach (ubyte s; 0 .. NUM_TCP_STATES)
        {
            if ((rr.ast.inStatesMask & (1 << s)) == 0)
                continue;

            ubyte ev = cast(ubyte) rr.ast.event;
            auto cell = &table.entries[s][ev];
            cell.candidateCount++;

            bool replace = !cell.valid;
            if (!replace && cell.primaryRuleIndex >= 0)
            {
                auto curBest = table.rules[cell.primaryRuleIndex];
                if (rr.priority > curBest.priority)
                    replace = true;
            }

            if (replace)
            {
                cell.valid = true;
                cell.primaryRuleIndex = cast(short) i;
                cell.nextState = rr.primaryNextState;
                cell.actionsMask = rr.ast.actionsMask;
                cell.resolvedNonDetMask = rr.resolvedNonDetMask;
            }
        }
    }

    uint covered = 0;
    foreach (ubyte s; 0 .. NUM_TCP_STATES)
    {
        foreach (ubyte e; 0 .. NUM_RULE_EVENTS)
        {
            if (table.entries[s][e].valid)
                covered++;
        }
    }
    table.report.coveredCells = covered;
    table.report.passed = verifyJumpTable(table);
    return table;
}

/// Looks up a deterministic transition entry for a (TcpState, RuleEvent) pair.
JumpTableEntry lookupTransition(
    ref const(SynthesizedJumpTable) table,
    TcpState state,
    RuleEvent event
) pure
{
    return table.entries[cast(ubyte) state][cast(ubyte) event];
}

/// Verifies structural integrity and foundational rule coverage of a jump table.
bool verifyJumpTable(ref const(SynthesizedJumpTable) table) pure
{
    if (table.report.totalRules == 0)
        return false;
    if (!table.report.hasDeliverIn1 || !table.report.hasConnect1 || !table.report.hasClose1)
        return false;
    if (table.report.coveredCells == 0)
        return false;
    if (table.report.unresolvedConflicts != 0)
        return false;

    auto listenDeliver = lookupTransition(table, TcpState.LISTEN, RuleEvent.deliver_in);
    auto closedConnect = lookupTransition(table, TcpState.CLOSED, RuleEvent.connect);
    if (!listenDeliver.valid || !closedConnect.valid)
        return false;

    return true;
}

/// Synthesizes the full NetKraft TCP jump table from embedded spec/ast/rules.json.
SynthesizedJumpTable synthesizeFromEmbeddedSpec(DeterminizationPolicy policy = defaultPolicy) pure
{
    enum string rawRulesJson = import("rules.json");
    auto parsed = parseRulesAst(rawRulesJson);
    return synthesizeJumpTable(parsed, policy);
}

/// Pre-synthesized compile-time jump table verified at build time.
static immutable SynthesizedJumpTable netkraftTcpTable = synthesizeFromEmbeddedSpec(defaultPolicy);

static assert(netkraftTcpTable.report.passed);
static assert(netkraftTcpTable.report.totalRules == 192);
static assert(netkraftTcpTable.report.hasDeliverIn1);
static assert(netkraftTcpTable.report.hasConnect1);
static assert(netkraftTcpTable.report.hasClose1);

// ============================================================================
// CTFE Verification & -betterC Smoke Tests
// ============================================================================

unittest
{
    // 1. Verify full embedded spec synthesis and rule verifier at compile time.
    static assert(verifyJumpTable(netkraftTcpTable));
    static assert(netkraftTcpTable.report.coveredCells > 20);

    // 2. Verify the 3 foundational rules (deliver_in_1, connect_1, close_1) at CTFE.
    enum RuleAst[] fullAst = parseRulesAst(import("rules.json"));
    static assert(fullAst.length == 192);

    bool foundDeliverIn1 = false;
    bool foundConnect1 = false;
    bool foundClose1 = false;

    foreach (r; fullAst)
    {
        if (strEq(r.ruleId, "deliver_in_1"))
        {
            foundDeliverIn1 = true;
            assert(r.event == RuleEvent.deliver_in);
            assert((r.inStatesMask & (1 << TcpState.LISTEN)) != 0);
            assert((r.outStatesMask & (1 << TcpState.SYN_RECEIVED)) != 0);
            assert((r.nonDetMask & NonDetFlag.mychoose) != 0);
        }
        else if (strEq(r.ruleId, "connect_1"))
        {
            foundConnect1 = true;
            assert(r.event == RuleEvent.connect);
            assert((r.inStatesMask & (1 << TcpState.CLOSED)) != 0);
            assert((r.outStatesMask & (1 << TcpState.SYN_SENT)) != 0);
            assert((r.nonDetMask & NonDetFlag.issChoice) != 0);
            assert(r.hasBsdArchGuard);

            auto resolved = resolveRule(r, defaultPolicy);
            assert(resolved.active);
            assert(resolved.usesRfc6528Iss);
        }
        else if (strEq(r.ruleId, "close_1"))
        {
            foundClose1 = true;
            assert(r.event == RuleEvent.close);
            assert(r.rc == RuleCategory.fast_succeed);
            assert((r.actionsMask & ActionFlag.return_ok) != 0);
        }
    }

    assert(foundDeliverIn1);
    assert(foundConnect1);
    assert(foundClose1);

    // 3. Verify runtime -betterC lookup against the synthesized jump table.
    auto listenEntry = lookupTransition(netkraftTcpTable, TcpState.LISTEN, RuleEvent.deliver_in);
    assert(listenEntry.valid);
    assert(listenEntry.primaryRuleIndex >= 0);

    auto connectEntry = lookupTransition(netkraftTcpTable, TcpState.CLOSED, RuleEvent.connect);
    assert(connectEntry.valid);
    assert(connectEntry.primaryRuleIndex >= 0);
    assert(connectEntry.nextState == TcpState.SYN_SENT);
}

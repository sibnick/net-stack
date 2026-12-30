/// Mediator scenario files for the external wire harness (ticket
/// 729b145583). A scenario is a JSON document that lists frame rules.
/// The mediator applies every matching rule, in file order, to frames
/// in the named direction.
///
/// Grammar (fixed limits, no allocation):
///
///   { "rules": [ <rule>, ... ] }
///   <rule>    keys: dir, match, action, ms, times, nth, field, value
///             dir    "in" | "out" | "both"   (default "both")
///             match  { "src": ip, "dst": ip, "proto": "arp|ip|icmp|tcp|udp|N",
///                      "sport": N, "dport": N }   (all optional)
///             action "drop" | "delay" | "duplicate" | "mutate" | "corrupt"
///             ms     delay milliseconds (delay)
///             times  total copies (duplicate, default 2)
///             nth    act only on the N-th match, 1-based; 0 or absent = every match
///             field  mutate/corrupt target, see RuleField
///             value  mutate value, decimal or 0x hex
///
/// mutate keeps the frame otherwise intact: after an IPv4 field edit
/// the mediator recomputes the IPv4 header checksum; after a transport
/// field edit it recomputes the TCP or UDP checksum. corrupt instead
/// writes a value that cannot be the correct checksum.
module netkraft.conformance.tapnet.scenario;

@safe @nogc nothrow:

/// Hard caps a scenario file may not exceed.
enum size_t MAX_RULES = 32;

/// Direction a rule watches.
enum RuleDir : ubyte
{
    inbound, // device to stack
    outbound, // stack to device
    both,
}

/// What a matching rule does to the frame.
enum RuleAction : ubyte
{
    drop,
    delay,
    duplicate,
    mutate,
    corrupt,
}

/// Header fields a mutate or corrupt rule can edit.
enum RuleField : ubyte
{
    none,
    ipTtl,
    ipId,
    ipFlags,
    ipChecksum, // corrupt only
    tcpSeq,
    tcpAck,
    tcpFlags,
    tcpWindow,
    tcpSport,
    tcpDport,
    tcpChecksum, // corrupt only
    udpSport,
    udpDport,
    udpLen,
    udpChecksum, // corrupt only
    ipv6HopLimit,
    ipv6NextHeader,
    ipv6TrafficClass,
    ipv6ExtNextHeader,
    icmpv6Type,
    icmpv6Code,
    icmpv6Checksum, // corrupt only
}

/// One parsed rule. Match fields apply only when their has flag is set.
struct Rule
{
    RuleDir dir = RuleDir.both;
    bool hasProto;
    ushort proto; // 0x0806 arp, 0x86DD ipv6, 4 ip-any, 1 icmp, 58 icmpv6, 6 tcp, 17 udp
    bool hasSrc;
    ubyte[4] srcIp;
    bool hasDst;
    ubyte[4] dstIp;
    bool hasSrc6;
    ubyte[16] srcIp6;
    bool hasDst6;
    ubyte[16] dstIp6;
    bool hasSport;
    ushort sport;
    bool hasDport;
    ushort dport;
    RuleAction action;
    uint ms; // delay length
    uint times = 2; // duplicate copy count
    uint nth; // 0 selects every match
    RuleField field = RuleField.none;
    uint value; // mutate value
}

/// A parsed scenario file.
struct Scenario
{
    Rule[MAX_RULES] rules;
    size_t count;
}

/// Parses the scenario JSON. Returns false on any syntax or semantic
/// error; errLine then names the 1-based line of the failure. String
/// values are slices into text, so text must outlive the Scenario.
bool parseScenario(const(char)[] text, ref Scenario sc, out size_t errLine)
{
    sc = Scenario.init;
    Curs c = Curs(text);
    if (!skipWs(c) || !eat(c, '{'))
        return fail(c, errLine);
    if (!skipWs(c) || !eatKey(c, "rules") || !skipWs(c) || !eat(c, '['))
        return fail(c, errLine);
    bool first = true;
    while (true)
    {
        if (!skipWs(c))
            return fail(c, errLine);
        if (eat(c, ']'))
            return true; // an empty rule list is a valid pass-through file
        if (!first && (!eat(c, ',') || !skipWs(c)))
            return fail(c, errLine);
        first = false;
        if (sc.count >= MAX_RULES)
            return fail(c, errLine);
        if (!parseRule(c, sc.rules[sc.count]))
            return fail(c, errLine);
        sc.count += 1;
    }
}

// -- parser internals ---------------------------------------------------------

private struct Curs
{
    const(char)[] t;
    size_t i;
}

/// Skips whitespace and // comments up to the next token. Returns
/// false only when the stream ends before a token.
private bool skipWs(ref Curs c)
{
    while (c.i < c.t.length)
    {
        immutable char ch = c.t[c.i];
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n')
        {
            c.i += 1;
            continue;
        }
        if (ch == '/' && c.i + 1 < c.t.length && c.t[c.i + 1] == '/')
        {
            while (c.i < c.t.length && c.t[c.i] != '\n')
                c.i += 1;
            continue;
        }
        return true;
    }
    return false;
}

private bool fail(const ref Curs c, out size_t errLine) pure @nogc nothrow
{
    errLine = 1;
    foreach (k; 0 .. c.i < c.t.length ? c.i : c.t.length)
        if (c.t[k] == '\n')
            errLine += 1;
    return false;
}

private bool at(const ref Curs c, char ch) pure @nogc nothrow
{
    return c.i < c.t.length && c.t[c.i] == ch;
}

private bool eat(ref Curs c, char ch) pure @nogc nothrow
{
    if (!at(c, ch))
        return false;
    c.i += 1;
    return true;
}

/// Consumes "key" : with surrounding whitespace allowed.
private bool eatKey(ref Curs c, string key)
{
    if (!eat(c, '"'))
        return false;
    if (c.i + key.length > c.t.length || c.t[c.i .. c.i + key.length] != key)
        return false;
    c.i += key.length;
    if (!eat(c, '"') || !skipWs(c))
        return false;
    return eat(c, ':');
}

/// Consumes one quoted string; the result slices the input.
private bool parseStr(ref Curs c, out const(char)[] str)
{
    str = null;
    if (!eat(c, '"'))
        return false;
    size_t start = c.i;
    while (c.i < c.t.length && c.t[c.i] != '"')
        c.i += 1;
    if (c.i >= c.t.length)
        return false;
    str = c.t[start .. c.i];
    c.i += 1;
    return true;
}

/// Consumes a decimal or 0x unsigned number.
private bool parseNum(ref Curs c, out uint num)
{
    num = 0;
    if (c.i + 2 < c.t.length && c.t[c.i] == '0' && (c.t[c.i + 1] == 'x' || c.t[c.i + 1] == 'X'))
    {
        size_t j = c.i + 2;
        uint v = 0;
        while (j < c.t.length)
        {
            immutable char d = c.t[j];
            immutable uint dig = d >= '0' && d <= '9'
                ? cast(uint) d - '0' : d >= 'a' && d <= 'f'
                ? cast(uint) d - 'a' + 10 : d >= 'A' && d <= 'F' ? cast(uint) d - 'A' + 10 : 16u;
            if (dig == 16u)
                break;
            if (v > (uint.max - dig) / 16)
                return false;
            v = v * 16 + dig;
            j += 1;
        }
        if (j == c.i + 2)
            return false;
        c.i = j;
        num = v;
        return true;
    }
    size_t j = c.i;
    uint v = 0;
    while (j < c.t.length && c.t[j] >= '0' && c.t[j] <= '9')
    {
        immutable uint dig = cast(uint) c.t[j] - '0';
        if (v > (uint.max - dig) / 10)
            return false;
        v = v * 10 + dig;
        j += 1;
    }
    if (j == c.i)
        return false;
    c.i = j;
    num = v;
    return true;
}

/// Number or short quoted number, the relaxed form used for port,
/// ms, and value fields.
private bool parseNumLoose(ref Curs c, out uint num)
{
    if (parseNum(c, num))
        return true;
    const(char)[] s;
    size_t mark = c.i;
    if (!parseStr(c, s) || s.length == 0)
    {
        c.i = mark;
        return false;
    }
    Curs q = Curs(s);
    if (!parseNum(q, num) || q.i != s.length)
    {
        c.i = mark;
        return false;
    }
    return true;
}

private bool parseRule(ref Curs c, out Rule r)
{
    r = Rule.init;
    bool sawAction;
    const(char)[] key;
    const(char)[] val;
    if (!eat(c, '{'))
        return false;
    while (true)
    {
        if (!skipWs(c))
            return false;
        if (eat(c, '}'))
            return sawAction && validRule(r);
        if (!parseStr(c, key) || !skipWs(c) || !eat(c, ':') || !skipWs(c))
            return false;
        if (key == "dir")
        {
            if (!parseStr(c, val))
                return false;
            if (val == "in")
                r.dir = RuleDir.inbound;
            else if (val == "out")
                r.dir = RuleDir.outbound;
            else if (val == "both")
                r.dir = RuleDir.both;
            else
                return false;
        }
        else if (key == "action")
        {
            if (!parseStr(c, val))
                return false;
            if (val == "drop")
                r.action = RuleAction.drop;
            else if (val == "delay")
                r.action = RuleAction.delay;
            else if (val == "duplicate")
                r.action = RuleAction.duplicate;
            else if (val == "mutate")
                r.action = RuleAction.mutate;
            else if (val == "corrupt")
                r.action = RuleAction.corrupt;
            else
                return false;
            sawAction = true;
        }
        else if (key == "ms" || key == "times" || key == "nth")
        {
            uint v;
            if (!parseNumLoose(c, v))
                return false;
            if (key == "ms")
                r.ms = v;
            else if (key == "times")
            {
                if (v < 2 || v > 16)
                    return false;
                r.times = v;
            }
            else
                r.nth = v;
        }
        else if (key == "value")
        {
            if (!parseNumLoose(c, r.value))
                return false;
        }
        else if (key == "field")
        {
            if (!parseStr(c, val) || !fieldName(val, r.field))
                return false;
        }
        else if (key == "match")
        {
            if (!parseMatch(c, r))
                return false;
        }
        else
            return false;
        if (!skipWs(c))
            return false;
        if (eat(c, '}'))
            return sawAction && validRule(r);
        if (!eat(c, ','))
            return false;
    }
}

private bool parseMatch(ref Curs c, ref Rule r)
{
    const(char)[] mk;
    if (!skipWs(c) || !eat(c, '{'))
        return false;
    while (true)
    {
        if (!skipWs(c) || !parseStr(c, mk) || !skipWs(c) || !eat(c, ':') || !skipWs(c))
            return false;
        if (mk == "src" || mk == "dst")
        {
            const(char)[] s;
            ubyte[4] ip;
            ubyte[16] ip6;
            if (!parseStr(c, s))
                return false;
            if (parseIp(s, ip))
            {
                if (mk == "src")
                {
                    r.srcIp = ip;
                    r.hasSrc = true;
                }
                else
                {
                    r.dstIp = ip;
                    r.hasDst = true;
                }
            }
            else if (parseIpv6(s, ip6))
            {
                if (mk == "src")
                {
                    r.srcIp6 = ip6;
                    r.hasSrc6 = true;
                }
                else
                {
                    r.dstIp6 = ip6;
                    r.hasDst6 = true;
                }
            }
            else
                return false;
        }
        else if (mk == "proto")
        {
            const(char)[] s;
            size_t mark = c.i;
            if (parseStr(c, s))
            {
                if (s == "arp")
                    r.proto = 0x0806;
                else if (s == "ip")
                    r.proto = 4;
                else if (s == "ipv6")
                    r.proto = 0x86DD;
                else if (s == "icmp")
                    r.proto = 1;
                else if (s == "icmpv6")
                    r.proto = 58;
                else if (s == "hopopts")
                    r.proto = 0;
                else if (s == "routing")
                    r.proto = 43;
                else if (s == "fragment")
                    r.proto = 44;
                else if (s == "dstopts")
                    r.proto = 60;
                else if (s == "tcp")
                    r.proto = 6;
                else if (s == "udp")
                    r.proto = 17;
                else
                    return false;
            }
            else
            {
                c.i = mark;
                uint v;
                if (!parseNum(c, v) || v > ushort.max)
                    return false;
                r.proto = cast(ushort) v;
            }
            r.hasProto = true;
        }
        else if (mk == "sport" || mk == "dport")
        {
            uint v;
            if (!parseNumLoose(c, v) || v > ushort.max)
                return false;
            if (mk == "sport")
            {
                r.sport = cast(ushort) v;
                r.hasSport = true;
            }
            else
            {
                r.dport = cast(ushort) v;
                r.hasDport = true;
            }
        }
        else
            return false;
        if (!skipWs(c))
            return false;
        if (eat(c, '}'))
            return true;
        if (!eat(c, ','))
            return false;
    }
}

private bool validRule(const ref Rule r) pure @nogc nothrow
{
    final switch (r.action)
    {
    case RuleAction.drop:
    case RuleAction.duplicate:
        return true;
    case RuleAction.delay:
        return r.ms > 0;
    case RuleAction.mutate:
        return r.field != RuleField.none
            && r.field != RuleField.ipChecksum
            && r.field != RuleField.tcpChecksum
            && r.field != RuleField.udpChecksum
            && r.field != RuleField.icmpv6Checksum;
    case RuleAction.corrupt:
        return r.field == RuleField.ipChecksum
            || r.field == RuleField.tcpChecksum
            || r.field == RuleField.udpChecksum
            || r.field == RuleField.icmpv6Checksum;
    }
}

private bool fieldName(const(char)[] s, out RuleField f) pure @nogc nothrow
{
    if (s == "ip.ttl")
        f = RuleField.ipTtl;
    else if (s == "ip.id")
        f = RuleField.ipId;
    else if (s == "ip.flags")
        f = RuleField.ipFlags;
    else if (s == "ip.checksum")
        f = RuleField.ipChecksum;
    else if (s == "tcp.seq")
        f = RuleField.tcpSeq;
    else if (s == "tcp.ack")
        f = RuleField.tcpAck;
    else if (s == "tcp.flags")
        f = RuleField.tcpFlags;
    else if (s == "tcp.window")
        f = RuleField.tcpWindow;
    else if (s == "tcp.sport")
        f = RuleField.tcpSport;
    else if (s == "tcp.dport")
        f = RuleField.tcpDport;
    else if (s == "tcp.checksum")
        f = RuleField.tcpChecksum;
    else if (s == "udp.sport")
        f = RuleField.udpSport;
    else if (s == "udp.dport")
        f = RuleField.udpDport;
    else if (s == "udp.len")
        f = RuleField.udpLen;
    else if (s == "udp.checksum")
        f = RuleField.udpChecksum;
    else if (s == "ipv6.hlim" || s == "ipv6.hop_limit")
        f = RuleField.ipv6HopLimit;
    else if (s == "ipv6.nh" || s == "ipv6.next_header")
        f = RuleField.ipv6NextHeader;
    else if (s == "ipv6.tc")
        f = RuleField.ipv6TrafficClass;
    else if (s == "ipv6.ext_nh")
        f = RuleField.ipv6ExtNextHeader;
    else if (s == "icmpv6.type")
        f = RuleField.icmpv6Type;
    else if (s == "icmpv6.code")
        f = RuleField.icmpv6Code;
    else if (s == "icmpv6.checksum")
        f = RuleField.icmpv6Checksum;
    else
        return false;
    return true;
}

/// Dotted-quad parser, same accept rules as the .pkt traces.
bool parseIp(const(char)[] s, out ubyte[4] ip) pure @nogc nothrow
{
    ip = [0, 0, 0, 0];
    size_t part, i;
    while (true)
    {
        if (part == 4)
            return false;
        size_t j = i;
        uint v = 0;
        while (j < s.length && s[j] != '.')
        {
            if (s[j] < '0' || s[j] > '9' || j > i + 2)
                return false;
            v = v * 10 + cast(uint)(s[j] - '0');
            if (v > 255)
                return false;
            j += 1;
        }
        if (j == i)
            return false;
        ip[part] = cast(ubyte) v;
        part += 1;
        if (j == s.length)
            break;
        i = j + 1;
    }
    return part == 4;
}

private int hexDigit(char ch) pure @nogc nothrow
{
    if (ch >= '0' && ch <= '9')
        return cast(int)(ch - '0');
    if (ch >= 'a' && ch <= 'f')
        return cast(int)(ch - 'a') + 10;
    if (ch >= 'A' && ch <= 'F')
        return cast(int)(ch - 'A') + 10;
    return -1;
}

/// Parses an RFC 4291 IPv6 address (with optional :: zero compression).
/// Allocation-free and rejects malformed or oversized inputs.
bool parseIpv6(const(char)[] s, out ubyte[16] ip) pure @nogc nothrow
{
    ip = (ubyte[16]).init;
    if (s.length < 2)
        return false;

    ushort[8] head;
    ushort[8] tail;
    size_t headLen;
    size_t tailLen;
    bool seenDouble;
    size_t i;

    if (s[0] == ':')
    {
        if (s[1] != ':')
            return false;
        seenDouble = true;
        i = 2;
        if (i == s.length)
            return true; // "::"
    }

    while (i < s.length)
    {
        uint val;
        size_t digits;
        while (i < s.length && s[i] != ':')
        {
            immutable int d = hexDigit(s[i]);
            if (d < 0 || digits >= 4)
                return false;
            val = (val << 4) | cast(uint) d;
            digits += 1;
            i += 1;
        }
        if (digits == 0)
            return false;
        if (!seenDouble)
        {
            if (headLen >= 8)
                return false;
            head[headLen++] = cast(ushort) val;
        }
        else
        {
            if (headLen + tailLen >= 7)
                return false;
            tail[tailLen++] = cast(ushort) val;
        }
        if (i == s.length)
            break;
        // s[i] == ':'
        i += 1;
        if (i == s.length)
            return false; // stray trailing ':'
        if (s[i] == ':')
        {
            if (seenDouble)
                return false; // multiple "::"
            seenDouble = true;
            i += 1;
            if (i == s.length)
                break; // trailing "::"
        }
    }

    if (!seenDouble && headLen != 8)
        return false;
    if (seenDouble && headLen + tailLen >= 8)
        return false;

    foreach (k; 0 .. headLen)
    {
        ip[k * 2] = cast(ubyte)(head[k] >> 8);
        ip[k * 2 + 1] = cast(ubyte)(head[k] & 0xFF);
    }
    immutable size_t tailStart = 8 - tailLen;
    foreach (k; 0 .. tailLen)
    {
        ip[(tailStart + k) * 2] = cast(ubyte)(tail[k] >> 8);
        ip[(tailStart + k) * 2 + 1] = cast(ubyte)(tail[k] & 0xFF);
    }
    return true;
}

unittest
{
    static immutable string good = `{
        "rules": [
            { "dir": "in", "match": { "proto": "tcp", "dport": 7 },
              "action": "drop" },
            { "dir": "both", "action": "delay", "ms": 40, "nth": 3 },
            { "dir": "out", "match": { "src": "10.88.0.2", "proto": 6 },
              "action": "duplicate", "times": 2 },
            { "dir": "out", "action": "mutate", "field": "ip.ttl", "value": 7 },
            { "dir": "in", "match": { "sport": "54321" },
              "action": "corrupt", "field": "tcp.checksum" }
        ]
    }`;
    Scenario sc;
    size_t line;
    assert(parseScenario(good[], sc, line), "good scenario must parse");
    assert(sc.count == 5);
    assert(sc.rules[0].dir == RuleDir.inbound && sc.rules[0].action == RuleAction.drop);
    assert(sc.rules[0].hasProto && sc.rules[0].proto == 6 && sc.rules[0].hasDport);
    assert(sc.rules[0].dport == 7);
    assert(sc.rules[1].action == RuleAction.delay && sc.rules[1].ms == 40
            && sc.rules[1].nth == 3 && sc.rules[1].dir == RuleDir.both);
    assert(sc.rules[2].dir == RuleDir.outbound
            && sc.rules[2].action == RuleAction.duplicate
            && sc.rules[2].times == 2 && sc.rules[2].hasSrc && sc.rules[2].srcIp == [
                10, 88, 0, 2
            ]);
    assert(sc.rules[3].action == RuleAction.mutate
            && sc.rules[3].field == RuleField.ipTtl && sc.rules[3].value == 7);
    assert(sc.rules[4].action == RuleAction.corrupt && sc.rules[4].hasSport
            && sc.rules[4].sport == 54321 && sc.rules[4].field == RuleField.tcpChecksum);

    // An empty rule list parses as a pass-through scenario.
    static immutable string empty = `{ "rules": [ ] }`;
    Scenario none;
    assert(parseScenario(empty[], none, line) && none.count == 0);

    // Semantic refusals: corrupt needs a checksum field, delay needs
    // ms, proto names are closed-world, the rules key is required.
    static immutable string[] bad = [
        `{ "rules": [ { "action": "corrupt", "field": "ip.ttl" } ] }`,
        `{ "rules": [ { "action": "delay" } ] }`,
        `{ "rules": [ { "action": "explode" } ] }`,
        `{ "rules": [ { "action": "drop", "match": { "proto": "sctp" } } ] }`,
        `{ "clauses": [] }`, `{ "rules": [ { "action": "drop" ", } ] }`,
    ];
    foreach (badText; bad)
    {
        Scenario junk;
        assert(!parseScenario(badText[], junk, line), badText);
    }

    ubyte[4] ip;
    assert(parseIp("10.88.0.2", ip) && ip == [10, 88, 0, 2]);
    assert(!parseIp("256.0.0.1", ip));
    assert(!parseIp("1.2.3", ip));

    ubyte[16] ip6;
    assert(parseIpv6("::", ip6) && ip6 == (ubyte[16]).init);
    assert(parseIpv6("::1", ip6) && ip6[15] == 1 && ip6[0 .. 15] == (ubyte[15]).init);
    assert(parseIpv6("fd00:88::2", ip6) && ip6[0] == 0xfd && ip6[3] == 0x88 && ip6[15] == 2);
    assert(parseIpv6("2001:DB8::", ip6) && ip6[0] == 0x20 && ip6[1] == 0x01
            && ip6[2] == 0x0d && ip6[3] == 0xb8 && ip6[15] == 0);
    assert(parseIpv6("2001:0db8:0000:0000:0000:0000:0000:0001", ip6)
            && ip6[0] == 0x20 && ip6[15] == 1);
    static immutable string[] badV6 = [
        "", ":", ":::", "1::2::3", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7",
        "12345::", "fd00:xyz::1", ":1:2", "1:2:", "1:2:3:4:5:6:7:8::"
    ];
    foreach (s; badV6)
        assert(!parseIpv6(s, ip6), s);

    static immutable string goodV6 = `{
        "rules": [
            { "dir": "in", "match": { "src": "fd00::1", "dst": "fd00::2", "proto": "icmpv6" },
              "action": "drop" },
            { "dir": "in", "match": { "proto": "ipv6", "dport": 7 },
              "action": "mutate", "field": "ipv6.hlim", "value": 254 },
            { "dir": "in", "match": { "proto": "dstopts" },
              "action": "mutate", "field": "ipv6.ext_nh", "value": 6 },
            { "dir": "in", "match": { "proto": "icmpv6" },
              "action": "mutate", "field": "icmpv6.type", "value": 128 },
            { "dir": "in", "match": { "proto": "icmpv6" },
              "action": "corrupt", "field": "icmpv6.checksum" }
        ]
    }`;
    assert(parseScenario(goodV6[], sc, line));
    assert(sc.count == 5);
    assert(sc.rules[0].hasSrc6 && sc.rules[0].hasDst6 && sc.rules[0].proto == 58);
    assert(sc.rules[1].proto == 0x86DD && sc.rules[1].field == RuleField.ipv6HopLimit);
    assert(sc.rules[2].proto == 60 && sc.rules[2].field == RuleField.ipv6ExtNextHeader);
    assert(sc.rules[3].field == RuleField.icmpv6Type);
    assert(sc.rules[4].action == RuleAction.corrupt && sc.rules[4].field == RuleField.icmpv6Checksum);

    static immutable string badMutCsum6 = `{ "rules": [ { "action": "mutate", "field": "icmpv6.checksum", "value": 1 } ] }`;
    assert(!parseScenario(badMutCsum6[], sc, line));
    static immutable string badCorHlim = `{ "rules": [ { "action": "corrupt", "field": "ipv6.hlim" } ] }`;
    assert(!parseScenario(badCorHlim[], sc, line));
}

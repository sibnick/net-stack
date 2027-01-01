/// Flat JSON config file reader for the host platform (ticket 014f621ccc).
///
/// NETKRAFT_CONFIG names one flat JSON object. The reader accepts
/// strings, unsigned integers, booleans, and arrays of strings or
/// integers. It rejects nesting. Each key mirrors one NETKRAFT_*
/// environment knob. The runtime applies a file value below the
/// built-in default, and the environment value wins over the file
/// value for each key. envFileDefault shows that precedence.
///
/// The reader is strict. An unknown key, a duplicate key, a wrong
/// type, trailing garbage, an oversized file, or malformed JSON
/// rejects the whole file. Host init then fails, so the preload shim
/// passes every call to glibc. That is the same failure shape a
/// malformed NETKRAFT_* entry produces today.
///
/// Grammar subset. Whitespace is space, tab, CR, and LF. A number is
/// a plain unsigned decimal without a leading zero, no minus, and no
/// fraction. A string holds printable ASCII. The escapes \" \\ \/
/// \b \f \n \r \t decode; any other escape, including \u, fails. A
/// string value is at most NK_CFG_MAX_STR - 1 bytes. An array holds
/// at most 64 entries. Port elements must be 1..65535.
module netkraft.plat.host.config_file;

import core.sys.posix.fcntl : O_CLOEXEC, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY, open;
import core.sys.posix.unistd : close, read, unlink, write;

@safe @nogc nothrow:

/// Largest accepted config file in bytes.
enum size_t NK_CFG_FILE_CAP = 64 * 1024;
/// Largest accepted ports array. Matches the runtime and shim caps.
enum uint NK_CFG_MAX_PORTS = 64;
/// Largest accepted connect_targets array. Matches the shim cap.
enum uint NK_CFG_MAX_TARGETS = 64;
/// Storage slot for one string value, including the closing NUL.
enum uint NK_CFG_MAX_STR = 64;

/// One parsed config file. Each has* flag says the key was present.
/// The runtime validates the stored values against its own rules.
struct JsonConfig
{
    bool hasBackend;
    char[NK_CFG_MAX_STR] backend;
    size_t backendLen;
    bool hasDev;
    char[NK_CFG_MAX_STR] dev;
    size_t devLen;
    bool hasIp;
    char[NK_CFG_MAX_STR] ip;
    size_t ipLen;
    bool hasMask;
    char[NK_CFG_MAX_STR] mask;
    size_t maskLen;
    bool hasGw;
    char[NK_CFG_MAX_STR] gw;
    size_t gwLen;
    bool hasMac;
    char[NK_CFG_MAX_STR] mac;
    size_t macLen;
    bool hasIp6;
    char[NK_CFG_MAX_STR] ip6;
    size_t ip6Len;
    bool hasQueues;
    uint queues;
    bool hasSpinUs;
    uint spinUs;
    bool hasRingKb;
    uint ringKb;
    bool hasPorts;
    ushort[NK_CFG_MAX_PORTS] ports;
    uint portCount;
    bool hasConnectTargets;
    char[NK_CFG_MAX_TARGETS][NK_CFG_MAX_STR] connectTargets;
    ubyte[NK_CFG_MAX_TARGETS] connectTargetLens;
    uint connectTargetCount;
    bool hasMtu;
    uint mtu;
    bool hasTxCsum;
    bool txCsum;
    bool hasCc;
    char[NK_CFG_MAX_STR] cc;
    size_t ccLen;
    bool hasConnectTimeoutMs;
    uint connectTimeoutMs;
    bool hasBpfObj;
    char[NK_CFG_MAX_STR] bpfObj;
    size_t bpfLen;
    bool hasStatsPath;
    char[NK_CFG_MAX_STR] statsPath;
    size_t statsPathLen;
    bool hasPcap;
    char[NK_CFG_MAX_STR] pcap;
    size_t pcapLen;
    bool hasPcapSnaplen;
    uint pcapSnaplen;
    bool hasPcapMaxMb;
    uint pcapMaxMb;
}

/// Per-key precedence helper: an environment value wins over a file
/// value, and a file value wins over the built-in default.
T envFileDefault(T)(bool envSet, T envVal, bool fileSet, T fileVal, T deflt) pure
{
    if (envSet)
        return envVal;
    if (fileSet)
        return fileVal;
    return deflt;
}

/// Init-path read buffer. netkraft_host_init_from_env owns one parse
/// at a time, so this buffer needs no lock.
private __gshared ubyte[NK_CFG_FILE_CAP + 1] s_fileBuf;

/// Reads a file with read(2) into a fixed buffer and parses it. The
/// file must exist, fit NK_CFG_FILE_CAP bytes, and parse cleanly.
/// The path must carry a closing NUL.
bool loadJsonConfigFile(const(char)[] path, ref JsonConfig cfg) @trusted
{
    if (path.length == 0)
        return false;
    immutable int fd = open(path.ptr, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    scope (exit)
        close(fd);
    size_t total = 0;
    while (total < s_fileBuf.length)
    {
        immutable long n = read(fd, s_fileBuf.ptr + total, s_fileBuf.length - total);
        if (n < 0)
            return false;
        if (n == 0)
            break;
        total += cast(size_t) n;
    }
    if (total > NK_CFG_FILE_CAP)
        return false; // oversized
    return parseJsonConfig(cast(const(char)[]) s_fileBuf[0 .. total], cfg);
}

/// Parses one flat JSON object. Trailing garbage after the closing
/// brace rejects the text. cfg starts empty.
bool parseJsonConfig(const(char)[] text, ref JsonConfig cfg)
{
    cfg = JsonConfig.init;
    JsonParser p = JsonParser(text, 0);
    skipWs(p);
    if (!eatChar(p, '{'))
        return false;
    skipWs(p);
    if (eatChar(p, '}'))
    {
        skipWs(p);
        return p.i >= p.text.length;
    }
    while (true)
    {
        if (!parseMember(p, cfg))
            return false;
        skipWs(p);
        if (eatChar(p, ','))
        {
            skipWs(p);
            continue;
        }
        if (eatChar(p, '}'))
        {
            skipWs(p);
            return p.i >= p.text.length;
        }
        return false; // missing comma or brace
    }
}

private struct JsonParser
{
    const(char)[] text;
    size_t i;
}

private void skipWs(ref JsonParser p)
{
    while (p.i < p.text.length)
    {
        const char c = p.text[p.i];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
            break;
        p.i += 1;
    }
}

private bool eatChar(ref JsonParser p, const char c)
{
    if (p.i < p.text.length && p.text[p.i] == c)
    {
        p.i += 1;
        return true;
    }
    return false;
}

/// Parses one string into dst and closes it with NUL. A control byte
/// or an unsupported escape fails. dst.length - 1 is the longest
/// accepted value.
private bool parseJsonString(ref JsonParser p, char[] dst, out size_t outLen)
{
    outLen = 0;
    if (!eatChar(p, '"'))
        return false;
    while (true)
    {
        if (p.i >= p.text.length)
            return false; // unterminated
        const char c = p.text[p.i];
        char decoded;
        if (c == '"')
        {
            p.i += 1;
            if (outLen >= dst.length)
                return false; // no room for NUL
            dst[outLen] = '\0';
            return true;
        }
        if (c == '\\')
        {
            p.i += 1;
            if (p.i >= p.text.length)
                return false;
            const char e = p.text[p.i];
            if (e == '"')
                decoded = '"';
            else if (e == '\\')
                decoded = '\\';
            else if (e == '/')
                decoded = '/';
            else if (e == 'b')
                decoded = '\b';
            else if (e == 'f')
                decoded = '\f';
            else if (e == 'n')
                decoded = '\n';
            else if (e == 'r')
                decoded = '\r';
            else if (e == 't')
                decoded = '\t';
            else
                return false; // unsupported escape, including \u
            p.i += 1;
        }
        else
        {
            if (c < ' ')
                return false; // raw control byte
            decoded = c;
            p.i += 1;
        }
        if (outLen >= dst.length - 1)
            return false; // oversized value
        dst[outLen] = decoded;
        outLen += 1;
    }
}

/// Parses one unsigned decimal. A leading zero, a minus, a fraction,
/// or an exponent fails.
private bool parseJsonUint(ref JsonParser p, out uint val)
{
    val = 0;
    uint v = 0;
    size_t digits = 0;
    while (p.i < p.text.length)
    {
        const char c = p.text[p.i];
        if (c < '0' || c > '9')
            break;
        immutable uint d = cast(uint)(c - '0');
        if (digits == 0 && d == 0)
        {
            // "0" alone is fine; "01" is not.
            if (p.i + 1 < p.text.length && p.text[p.i + 1] >= '0' && p.text[p.i + 1] <= '9')
                return false;
        }
        if (v > (uint.max - d) / 10)
            return false; // overflow
        v = v * 10 + d;
        digits += 1;
        p.i += 1;
    }
    if (digits == 0)
        return false;
    val = v;
    return true;
}

private bool parseJsonBool(ref JsonParser p, out bool val)
{
    if (p.text.length - p.i >= 4 && p.text[p.i .. p.i + 4] == "true")
    {
        p.i += 4;
        val = true;
        return true;
    }
    if (p.text.length - p.i >= 5 && p.text[p.i .. p.i + 5] == "false")
    {
        p.i += 5;
        val = false;
        return true;
    }
    return false;
}

/// Parses an array of unsigned decimals. The empty array is allowed.
/// Elements must be 1..65535.
private bool parseJsonUintArray(ref JsonParser p, ushort[] outVals, out uint count)
{
    count = 0;
    if (!eatChar(p, '['))
        return false;
    skipWs(p);
    if (eatChar(p, ']'))
        return true;
    while (true)
    {
        uint v;
        if (!parseJsonUint(p, v) || v == 0 || v > 65535)
            return false;
        if (count >= outVals.length)
            return false; // oversized array
        outVals[count] = cast(ushort) v;
        count += 1;
        skipWs(p);
        if (eatChar(p, ','))
        {
            skipWs(p);
            continue;
        }
        return eatChar(p, ']');
    }
}

/// Parses an array of strings into fixed rows. The empty array is
/// allowed.
private bool parseJsonStringArray(ref JsonParser p, ref char[NK_CFG_MAX_STR][NK_CFG_MAX_TARGETS] rows,
        ref ubyte[NK_CFG_MAX_TARGETS] lens, out uint count)
{
    count = 0;
    if (!eatChar(p, '['))
        return false;
    skipWs(p);
    if (eatChar(p, ']'))
        return true;
    while (true)
    {
        if (count >= rows.length)
            return false; // oversized array
        size_t n;
        if (!parseJsonString(p, rows[count][], n))
            return false;
        lens[count] = cast(ubyte) n;
        count += 1;
        skipWs(p);
        if (eatChar(p, ','))
        {
            skipWs(p);
            continue;
        }
        return eatChar(p, ']');
    }
}

private bool strMember(ref JsonParser p, ref char[NK_CFG_MAX_STR] slot,
        ref size_t len, ref bool present)
{
    if (present)
        return false; // duplicate key
    if (p.i >= p.text.length || p.text[p.i] != '"')
        return false; // wrong type
    if (!parseJsonString(p, slot[], len))
        return false;
    present = true;
    return true;
}

private bool uintMember(ref JsonParser p, ref uint val, ref bool present)
{
    if (present)
        return false; // duplicate key
    if (p.i >= p.text.length || p.text[p.i] < '0' || p.text[p.i] > '9')
        return false; // wrong type
    if (!parseJsonUint(p, val))
        return false;
    present = true;
    return true;
}

private bool boolMember(ref JsonParser p, ref bool val, ref bool present)
{
    if (present)
        return false; // duplicate key
    if (!parseJsonBool(p, val))
        return false; // wrong type or malformed
    present = true;
    return true;
}

/// Parses one "key" : value member. An unknown key fails.
private bool parseMember(ref JsonParser p, ref JsonConfig cfg)
{
    char[NK_CFG_MAX_STR] key;
    size_t keyLen;
    if (!parseJsonString(p, key[], keyLen))
        return false;
    const(char)[] k = key[0 .. keyLen];
    skipWs(p);
    if (!eatChar(p, ':'))
        return false;
    skipWs(p);
    if (k == "backend")
        return strMember(p, cfg.backend, cfg.backendLen, cfg.hasBackend);
    if (k == "dev")
        return strMember(p, cfg.dev, cfg.devLen, cfg.hasDev);
    if (k == "ip")
        return strMember(p, cfg.ip, cfg.ipLen, cfg.hasIp);
    if (k == "mask")
        return strMember(p, cfg.mask, cfg.maskLen, cfg.hasMask);
    if (k == "gw")
        return strMember(p, cfg.gw, cfg.gwLen, cfg.hasGw);
    if (k == "mac")
        return strMember(p, cfg.mac, cfg.macLen, cfg.hasMac);
    if (k == "ip6")
        return strMember(p, cfg.ip6, cfg.ip6Len, cfg.hasIp6);
    if (k == "cc")
        return strMember(p, cfg.cc, cfg.ccLen, cfg.hasCc);
    if (k == "bpf_obj")
        return strMember(p, cfg.bpfObj, cfg.bpfLen, cfg.hasBpfObj);
    if (k == "stats_path")
        return strMember(p, cfg.statsPath, cfg.statsPathLen, cfg.hasStatsPath);
    if (k == "pcap")
        return strMember(p, cfg.pcap, cfg.pcapLen, cfg.hasPcap);
    if (k == "queues")
        return uintMember(p, cfg.queues, cfg.hasQueues);
    if (k == "spin_us")
        return uintMember(p, cfg.spinUs, cfg.hasSpinUs);
    if (k == "ring_kb")
        return uintMember(p, cfg.ringKb, cfg.hasRingKb);
    if (k == "mtu")
        return uintMember(p, cfg.mtu, cfg.hasMtu);
    if (k == "connect_timeout_ms")
        return uintMember(p, cfg.connectTimeoutMs, cfg.hasConnectTimeoutMs);
    if (k == "pcap_snaplen")
        return uintMember(p, cfg.pcapSnaplen, cfg.hasPcapSnaplen);
    if (k == "pcap_max_mb")
        return uintMember(p, cfg.pcapMaxMb, cfg.hasPcapMaxMb);
    if (k == "tx_csum")
        return boolMember(p, cfg.txCsum, cfg.hasTxCsum);
    if (k == "ports")
    {
        if (cfg.hasPorts)
            return false; // duplicate key
        if (!parseJsonUintArray(p, cfg.ports[], cfg.portCount))
            return false;
        cfg.hasPorts = true;
        return true;
    }
    if (k == "connect_targets")
    {
        if (cfg.hasConnectTargets)
            return false; // duplicate key
        if (!parseJsonStringArray(p, cfg.connectTargets,
                cfg.connectTargetLens, cfg.connectTargetCount))
            return false;
        cfg.hasConnectTargets = true;
        return true;
    }
    return false; // unknown key
}

// ---------------------------------------------------------------------------
// Unittests
// ---------------------------------------------------------------------------

// Shared fixtures. @nogc unittests keep every literal here.
static immutable string CFG_FULL = `{"backend": "tap", "dev": "nktap0",`
    ~ ` "ip": "10.88.0.2", "mask": "255.255.255.0", "gw": "10.88.0.1",`
    ~ ` "mac": "02:00:00:00:00:02", "ip6": "fd00::2",`
    ~ ` "queues": 3, "spin_us": 120, "ring_kb": 256,`
    ~ ` "ports": [3000, 3001, 3005], "connect_targets": ["10.88.0.0/24", "2001:db8::/32"],`
    ~ ` "mtu": 9000, "tx_csum": true, "cc": "bbr", "connect_timeout_ms": 1500,`
    ~ ` "bpf_obj": "/tmp/steer.bpf.o", "stats_path": "/tmp/stats.bin",`
    ~ ` "pcap": "/tmp/cap.pcap", "pcap_snaplen": 96, "pcap_max_mb": 7}`;

static immutable string CFG_MINIMAL = `{}`;

@("config_file: full flat document parses every key type")
unittest
{
    JsonConfig cfg;
    assert(parseJsonConfig(CFG_FULL, cfg));
    assert(cfg.hasBackend && cfg.backend[0 .. cfg.backendLen] == "tap");
    assert(cfg.hasDev && cfg.dev[0 .. cfg.devLen] == "nktap0");
    assert(cfg.hasIp && cfg.ip[0 .. cfg.ipLen] == "10.88.0.2");
    assert(cfg.hasMask && cfg.mask[0 .. cfg.maskLen] == "255.255.255.0");
    assert(cfg.hasGw && cfg.gw[0 .. cfg.gwLen] == "10.88.0.1");
    assert(cfg.hasMac && cfg.mac[0 .. cfg.macLen] == "02:00:00:00:00:02");
    assert(cfg.hasIp6 && cfg.ip6[0 .. cfg.ip6Len] == "fd00::2");
    assert(cfg.hasQueues && cfg.queues == 3);
    assert(cfg.hasSpinUs && cfg.spinUs == 120);
    assert(cfg.hasRingKb && cfg.ringKb == 256);
    assert(cfg.hasPorts && cfg.portCount == 3);
    assert(cfg.ports[0] == 3000 && cfg.ports[1] == 3001 && cfg.ports[2] == 3005);
    assert(cfg.hasConnectTargets && cfg.connectTargetCount == 2);
    assert(cfg.connectTargets[0][0 .. cfg.connectTargetLens[0]] == "10.88.0.0/24");
    assert(cfg.connectTargets[1][0 .. cfg.connectTargetLens[1]] == "2001:db8::/32");
    assert(cfg.hasMtu && cfg.mtu == 9000);
    assert(cfg.hasTxCsum && cfg.txCsum == true);
    assert(cfg.hasCc && cfg.cc[0 .. cfg.ccLen] == "bbr");
    assert(cfg.hasConnectTimeoutMs && cfg.connectTimeoutMs == 1500);
    assert(cfg.hasBpfObj && cfg.bpfObj[0 .. cfg.bpfLen] == "/tmp/steer.bpf.o");
    assert(cfg.hasStatsPath && cfg.statsPath[0 .. cfg.statsPathLen] == "/tmp/stats.bin");
    assert(cfg.hasPcap && cfg.pcap[0 .. cfg.pcapLen] == "/tmp/cap.pcap");
    assert(cfg.hasPcapSnaplen && cfg.pcapSnaplen == 96);
    assert(cfg.hasPcapMaxMb && cfg.pcapMaxMb == 7);
}

@("config_file: empty object parses, whitespace is ignored, absent keys stay unset")
unittest
{
    JsonConfig cfg;
    assert(parseJsonConfig(CFG_MINIMAL, cfg));
    assert(!cfg.hasBackend && !cfg.hasQueues && !cfg.hasPorts);
    assert(parseJsonConfig("  { \t\n\r}  ", cfg));
    assert(parseJsonConfig(" { \"queues\" : 2 } ", cfg));
    assert(cfg.hasQueues && cfg.queues == 2);
}

@("config_file: escapes decode, an unsupported escape or raw control byte fails")
unittest
{
    JsonConfig cfg;
    static immutable string ESC = `{"dev": "a\tb\\c\"d/e\f"}`;
    assert(parseJsonConfig(ESC, cfg));
    assert(cfg.devLen == 10);
    assert(cfg.dev[0] == 'a' && cfg.dev[1] == '\t' && cfg.dev[2] == 'b');
    assert(cfg.dev[3] == '\\' && cfg.dev[4] == 'c' && cfg.dev[5] == '"');
    assert(cfg.dev[6] == 'd' && cfg.dev[7] == '/' && cfg.dev[8] == 'e');
    assert(cfg.dev[9] == '\f');
    static immutable string UESC = `{"dev": "\u0041"}`;
    assert(!parseJsonConfig(UESC, cfg));
    static immutable string XESC = `{"dev": "\x41"}`;
    assert(!parseJsonConfig(XESC, cfg));
    static immutable ubyte[13] RAW = [
        '{', '"', 'd', 'e', 'v', '"', ':', '"', 'a', '\n', 'b', '"', '}'
    ];
    assert(!parseJsonConfig(cast(const(char)[]) RAW[], cfg));
}

@("config_file: unknown keys and duplicate keys are rejected")
unittest
{
    JsonConfig cfg;
    static immutable string UNKNOWN = `{"backend": "tap", "nope": 1}`;
    assert(!parseJsonConfig(UNKNOWN, cfg));
    static immutable string DUP = `{"queues": 2, "queues": 3}`;
    assert(!parseJsonConfig(DUP, cfg));
    static immutable string EMPTYKEY = `{"": 1}`;
    assert(!parseJsonConfig(EMPTYKEY, cfg));
}

@("config_file: a wrong type per key is rejected")
unittest
{
    JsonConfig cfg;
    // A string where a number is required.
    static immutable string S1 = `{"queues": "2"}`;
    assert(!parseJsonConfig(S1, cfg));
    // A number where a string is required.
    static immutable string S2 = `{"backend": 3}`;
    assert(!parseJsonConfig(S2, cfg));
    // A number where a bool is required.
    static immutable string S3 = `{"tx_csum": 1}`;
    assert(!parseJsonConfig(S3, cfg));
    // A bool where a number is required.
    static immutable string S4 = `{"mtu": true}`;
    assert(!parseJsonConfig(S4, cfg));
    // A string element where a number array is required.
    static immutable string S5 = `{"ports": ["3000"]}`;
    assert(!parseJsonConfig(S5, cfg));
    // A number element where a string array is required.
    static immutable string S6 = `{"connect_targets": [3000]}`;
    assert(!parseJsonConfig(S6, cfg));
    // Nesting is not part of the subset.
    static immutable string S7 = `{"backend": {"name": "tap"}}`;
    assert(!parseJsonConfig(S7, cfg));
    static immutable string S8 = `{"backend": ["tap"]}`;
    assert(!parseJsonConfig(S8, cfg));
    // Port elements must be 1..65535.
    static immutable string S9 = `{"ports": [0]}`;
    assert(!parseJsonConfig(S9, cfg));
    static immutable string S10 = `{"ports": [65536]}`;
    assert(!parseJsonConfig(S10, cfg));
}

@("config_file: malformed JSON is rejected")
unittest
{
    JsonConfig cfg;
    static immutable string[] BAD = [
        "", " ", "{", "}", "[]", "null", "42", "{\"backend\"}", "{:1}",
        "{\"backend\" \"tap\"}", "{\"backend\": \"tap\" \"queues\": 1}",
        "{\"backend\": \"tap\",}", "{\"backend\": \"tap\"",
        "{\"backend\": tap}", "{\"backend\": 'tap'}", "{\"queues\": -1}",
        "{\"queues\": 01}", "{\"queues\": 1.5}", "{\"queues\": 1e3}",
        "{\"queues\": 4294967296}", "{\"queues\": 99999999999999999999}",
        "{\"ports\": [1,]}", "{\"ports\": [1 2]}", "{\"ports\": [}",
        "{\"connect_targets\": []",
    ];
    foreach (s; BAD)
        assert(!parseJsonConfig(s, cfg));
}

@("config_file: oversized arrays are rejected, the 64-entry boundary is accepted")
unittest
{
    JsonConfig cfg;
    static immutable string KEY = `"ports": [`;
    // 65 ports is one more than NK_CFG_MAX_PORTS.
    char[1024] bigPorts;
    size_t n = 0;
    bigPorts[n++] = '{';
    foreach (j; 0 .. KEY.length)
        bigPorts[n + j] = KEY[j];
    n += KEY.length;
    for (uint k = 0; k < 65; k++)
    {
        if (k > 0)
            bigPorts[n++] = ',';
        bigPorts[n++] = '3';
        bigPorts[n++] = cast(char)('0' + (k % 10));
        bigPorts[n++] = '0';
    }
    bigPorts[n++] = ']';
    bigPorts[n++] = '}';
    assert(!parseJsonConfig(bigPorts[0 .. n], cfg));
    // 64 ports is the accepted maximum.
    char[1024] okPorts;
    size_t m = 0;
    okPorts[m++] = '{';
    foreach (j; 0 .. KEY.length)
        okPorts[m + j] = KEY[j];
    m += KEY.length;
    for (uint k = 0; k < 64; k++)
    {
        if (k > 0)
            okPorts[m++] = ',';
        okPorts[m++] = '3';
        okPorts[m++] = cast(char)('0' + (k % 10));
        okPorts[m++] = '0';
    }
    okPorts[m++] = ']';
    okPorts[m++] = '}';
    assert(parseJsonConfig(okPorts[0 .. m], cfg));
    assert(cfg.portCount == 64);
}

/// Scratch for the file-path tests. Module storage keeps the tests
/// @nogc.
private __gshared ubyte[NK_CFG_FILE_CAP + 8] s_capBuf;

private bool writeCfgFile(const(char)* path, const(char)[] data) @trusted
{
    immutable int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0x1B6); // 0666
    if (fd < 0)
        return false;
    size_t done = 0;
    while (done < data.length)
    {
        immutable long n = write(fd, data.ptr + done, data.length - done);
        if (n <= 0)
        {
            close(fd);
            return false;
        }
        done += cast(size_t) n;
    }
    return close(fd) == 0;
}

@("config_file: loadJsonConfigFile reads a file, rejects missing and oversized ones")
@trusted unittest
{
    static immutable string PATH = "/tmp/netkraft_cfg_test.json";
    static immutable string PATH_MISSING = "/tmp/netkraft_cfg_missing_9x7.json";
    scope (exit)
        unlink(PATH.ptr);

    JsonConfig cfg;
    assert(writeCfgFile(PATH.ptr, CFG_FULL));
    assert(loadJsonConfigFile(PATH, cfg));
    assert(cfg.hasBackend && cfg.backend[0 .. cfg.backendLen] == "tap");
    assert(cfg.hasQueues && cfg.queues == 3);

    assert(!loadJsonConfigFile(PATH_MISSING, cfg));

    // Exactly NK_CFG_FILE_CAP bytes must load: padding spaces plus {}.
    s_capBuf[0 .. NK_CFG_FILE_CAP] = ' ';
    s_capBuf[NK_CFG_FILE_CAP - 2] = '{';
    s_capBuf[NK_CFG_FILE_CAP - 1] = '}';
    assert(writeCfgFile(PATH.ptr, cast(const(char)[]) s_capBuf[0 .. NK_CFG_FILE_CAP]));
    assert(loadJsonConfigFile(PATH, cfg));
    assert(!cfg.hasBackend);

    // One byte over the cap must fail, even before the parse.
    s_capBuf[NK_CFG_FILE_CAP] = ' ';
    s_capBuf[NK_CFG_FILE_CAP + 1] = '{';
    s_capBuf[NK_CFG_FILE_CAP + 2] = '}';
    assert(writeCfgFile(PATH.ptr, cast(const(char)[]) s_capBuf[0 .. NK_CFG_FILE_CAP + 3]));
    assert(!loadJsonConfigFile(PATH, cfg));
}

@("config_file: envFileDefault resolves env over file over default")
unittest
{
    // env wins over file.
    assert(envFileDefault(true, "env", true, "file", "def") == "env");
    assert(envFileDefault(true, 7u, true, 9u, 0u) == 7u);
    assert(envFileDefault(true, true, false, false, false) == true);
    // file wins over the default when env is absent.
    assert(envFileDefault(false, "env", true, "file", "def") == "file");
    assert(envFileDefault(false, 7u, true, 9u, 0u) == 9u);
    // the default survives when neither source is set.
    assert(envFileDefault(false, "env", false, "file", "def") == "def");
    assert(envFileDefault(false, 7u, false, 9u, 64u) == 64u);

    // Round trip through the parser: the file value applies, then a
    // simulated env value overrides it per key.
    JsonConfig cfg;
    assert(parseJsonConfig(`{"backend": "tap", "spin_us": 42}`, cfg));
    const(char)[] envBackend = "raw";
    const(char)[] fileBackend = cfg.backend[0 .. cfg.backendLen];
    const(char)[] defBackend = "loopback";
    assert(envFileDefault(false, envBackend, cfg.hasBackend, fileBackend, defBackend) == "tap");
    assert(envFileDefault(true, 17u, cfg.hasSpinUs, cfg.spinUs, 50u) == 17u);
    assert(envFileDefault(false, 0u, cfg.hasRingKb, cfg.ringKb, 64u) == 64u);
}

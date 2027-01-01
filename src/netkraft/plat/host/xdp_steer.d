/// Hybrid XDP eBPF port-steering loader and host interface auto-discovery.
///
/// Loads build/xdp_port_steer.bpf.o at runtime via dlopen so libnetkraft.so
/// keeps zero link-time dependency on libbpf or libxdp:
///   1. Try libxdp.so.1 first for multi-program XDP dispatcher coexistence.
///   2. Fall back to libbpf.so.1 with BPF_LINK_CREATE so the kernel detaches
///      the XDP program on process exit or SIGKILL.
///   3. Fall back to bpf_xdp_attach if BPF_LINK_CREATE is unavailable.
module netkraft.plat.host.xdp_steer;

import core.stdc.config : c_ulong;
import core.stdc.stdio : fprintf, stderr;
import core.sys.posix.fcntl : O_RDONLY, open;
import core.sys.posix.unistd : close, read;
import netkraft.plat.host.tuntap : AF_INET, IFNAMSIZ_MAX, SOCK_DGRAM, hwAddress;

@safe @nogc nothrow:

/// Config flags shared with xdp_port_steer.bpf.c.
enum uint NK_XDP_CFG_ENABLED = 1u << 0;
enum uint NK_XDP_CFG_STEER_ARP = 1u << 1;
enum uint NK_XDP_CFG_HAS_VIP6 = 1u << 2;

/// Per-port protocol bitmask shared with xdp_port_steer.bpf.c.
enum ubyte NK_XDP_PORT_TCP = 1u << 0;
enum ubyte NK_XDP_PORT_UDP = 1u << 1;

/// Default path to the clang-compiled XDP eBPF object.
enum string DEFAULT_XDP_BPF_OBJ = "build/xdp_port_steer.bpf.o";

/// Config value stored at cfg_map[0].
extern (C) struct NkXdpSteerCfg
{
    uint vip4Be;
    uint flags;
    ubyte[16] vip6Be;
}

static assert(NkXdpSteerCfg.sizeof == 24);

/// Active XDP attach mechanism.
enum XdpAttachBackend : ubyte
{
    none = 0,
    libxdp = 1,
    libbpfLink = 2,
    libbpfNetlink = 3,
}

// libxdp attach modes (<xdp/libxdp.h>).
private enum int XDP_MODE_NATIVE = 1;
private enum int XDP_MODE_SKB = 2;

// Netlink XDP attach flags (<linux/if_link.h>).
private enum uint XDP_FLAGS_SKB_MODE = 1u << 1;
private enum uint XDP_FLAGS_DRV_MODE = 1u << 2;

// dlopen flags (<bits/dlfcn.h>).
private enum int RTLD_NOW = 0x0002;
private enum int RTLD_LOCAL = 0x0000;

// Interface ioctls (<linux/sockios.h>).
private enum c_ulong SIOCGIFADDR = 0x8915;
private enum c_ulong SIOCGIFNETMASK = 0x891B;
private enum c_ulong SIOCGIFMTU = 0x8921;

private enum uint RTF_GATEWAY = 0x0002;

private struct IfReq
{
    ubyte[16] ifr_name;
    ubyte[24] ifr_union;
}

private extern (C) @nogc nothrow
{
    void* dlopen(const(char)* filename, int flags);
    void* dlsym(void* handle, const(char)* symbol);
    int dlclose(void* handle);
    int socket(int domain, int type, int protocol);
    int ioctl(int fd, c_ulong request, void* arg);
    uint if_nametoindex(const(char)* ifname);
}

private bool isPtrErr(const(void)* p) pure
{
    return p is null || cast(size_t) p >= cast(size_t) -4095;
}

// ---------------------------------------------------------------------------
// Host interface auto-discovery
// ---------------------------------------------------------------------------

/// Network identity discovered from a Linux interface.
struct HostIfInfo
{
    ubyte[6] mac;
    ubyte[4] ip;
    ubyte[4] netmask;
    ubyte[4] gateway;
    ubyte[16] ip6;
    ubyte prefixLen6;
    ubyte[16] gateway6;
    ushort mtu;
    bool hasMac;
    bool hasIp;
    bool hasNetmask;
    bool hasGateway;
    bool hasIp6;
    bool hasGateway6;
    bool hasMtu;
}

private bool parseHexBytes(const(char)[] hex, ubyte[] dst) pure
{
    if (hex.length != dst.length * 2)
        return false;
    foreach (i; 0 .. dst.length)
    {
        int hi = hexNibble(hex[i * 2]);
        int lo = hexNibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return false;
        dst[i] = cast(ubyte)((hi << 4) | lo);
    }
    return true;
}

private int hexNibble(char c) pure
{
    if (c >= '0' && c <= '9')
        return cast(int)(c - '0');
    if (c >= 'a' && c <= 'f')
        return cast(int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F')
        return cast(int)(c - 'A' + 10);
    return -1;
}

/// Parses Linux /proc/net/if_inet6 for ifname, preferring global/ULA over link-local.
bool parseProcNetIfInet6(const(char)[] content, const(char)[] ifname,
        out ubyte[16] ip6, out ubyte prefixLen6) pure
{
    ip6 = (ubyte[16]).init;
    prefixLen6 = 0;
    if (ifname.length == 0)
        return false;

    bool haveFallback = false;
    ubyte[16] fbIp6;
    ubyte fbPrefix = 0;

    size_t pos = 0;
    while (pos < content.length)
    {
        size_t end = pos;
        while (end < content.length && content[end] != '\n')
            end += 1;
        const(char)[] line = content[pos .. end];
        pos = end < content.length ? end + 1 : content.length;

        size_t i = 0;
        const(char)[] fAddr, fIdx, fPlen, fScope, fFlags, fIface;
        if (!nextField(line, i, fAddr) || !nextField(line, i, fIdx)
                || !nextField(line, i, fPlen) || !nextField(line, i, fScope)
                || !nextField(line, i, fFlags) || !nextField(line, i, fIface))
            continue;
        if (fIface != ifname)
            continue;
        ubyte[16] cand;
        uint plen = 0;
        if (!parseHexBytes(fAddr, cand[]) || !parseHexU32(fPlen, plen) || plen > 128)
            continue;
        // Prefer global/ULA non-link-local unicast (not fe80::/10).
        immutable bool isLinkLocal = cand[0] == 0xFE && (cand[1] & 0xC0) == 0x80;
        if (!isLinkLocal)
        {
            ip6 = cand;
            prefixLen6 = cast(ubyte) plen;
            return true;
        }
        if (!haveFallback)
        {
            fbIp6 = cand;
            fbPrefix = cast(ubyte) plen;
            haveFallback = true;
        }
    }
    if (haveFallback)
    {
        ip6 = fbIp6;
        prefixLen6 = fbPrefix;
        return true;
    }
    return false;
}

/// Parses Linux /proc/net/ipv6_route for the default gateway on ifname.
bool parseProcNetIpv6Route(const(char)[] content, const(char)[] ifname,
        out ubyte[16] gw6) pure
{
    gw6 = (ubyte[16]).init;
    if (ifname.length == 0)
        return false;

    static immutable string ZERO_DST = "00000000000000000000000000000000";
    size_t pos = 0;
    while (pos < content.length)
    {
        size_t end = pos;
        while (end < content.length && content[end] != '\n')
            end += 1;
        const(char)[] line = content[pos .. end];
        pos = end < content.length ? end + 1 : content.length;

        size_t i = 0;
        const(char)[] fDst, fDstP, fSrc, fSrcP, fNextHop, fMetric, fRef, fUse, fFlags, fIface;
        if (!nextField(line, i, fDst) || !nextField(line, i, fDstP)
                || !nextField(line, i, fSrc) || !nextField(line, i, fSrcP)
                || !nextField(line, i, fNextHop) || !nextField(line, i, fMetric)
                || !nextField(line, i, fRef) || !nextField(line, i, fUse)
                || !nextField(line, i, fFlags) || !nextField(line, i, fIface))
            continue;
        if (fIface != ifname || fDst != ZERO_DST || fDstP != "00")
            continue;
        uint flags = 0;
        if (!parseHexU32(fFlags, flags) || (flags & RTF_GATEWAY) == 0)
            continue;
        if (parseHexBytes(fNextHop, gw6[]))
            return true;
    }
    return false;
}

/// Parses Linux /proc/net/route text to find the default IPv4 gateway for ifname.
bool parseProcNetRoute(const(char)[] content, const(char)[] ifname, out ubyte[4] gw) pure
{
    gw = [0, 0, 0, 0];
    if (ifname.length == 0)
        return false;

    size_t pos = 0;
    bool firstLine = true;
    while (pos < content.length)
    {
        size_t end = pos;
        while (end < content.length && content[end] != '\n')
            end += 1;
        const(char)[] line = content[pos .. end];
        pos = end < content.length ? end + 1 : content.length;

        if (firstLine)
        {
            firstLine = false;
            continue;
        }

        const(char)[] fIface, fDest, fGw, fFlags;
        if (!splitRouteFields(line, fIface, fDest, fGw, fFlags))
            continue;
        if (fIface != ifname)
            continue;
        if (fDest != "00000000")
            continue;
        uint flags = 0;
        if (!parseHexU32(fFlags, flags) || (flags & RTF_GATEWAY) == 0)
            continue;
        uint gwLe = 0;
        if (!parseHexU32(fGw, gwLe))
            continue;
        gw[0] = cast(ubyte)(gwLe & 0xFF);
        gw[1] = cast(ubyte)((gwLe >> 8) & 0xFF);
        gw[2] = cast(ubyte)((gwLe >> 16) & 0xFF);
        gw[3] = cast(ubyte)((gwLe >> 24) & 0xFF);
        return true;
    }
    return false;
}

private bool splitRouteFields(const(char)[] line, out const(char)[] iface,
        out const(char)[] dest, out const(char)[] gw, out const(char)[] flags) pure
{
    size_t i = 0;
    if (!nextField(line, i, iface))
        return false;
    if (!nextField(line, i, dest))
        return false;
    if (!nextField(line, i, gw))
        return false;
    if (!nextField(line, i, flags))
        return false;
    return true;
}

private bool nextField(const(char)[] line, ref size_t i, out const(char)[] field) pure
{
    while (i < line.length && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r'))
        i += 1;
    if (i >= line.length)
        return false;
    immutable size_t start = i;
    while (i < line.length && line[i] != ' ' && line[i] != '\t' && line[i] != '\r')
        i += 1;
    field = line[start .. i];
    return true;
}

private bool parseHexU32(const(char)[] s, out uint value) pure
{
    value = 0;
    if (s.length == 0 || s.length > 8)
        return false;
    foreach (c; s)
    {
        uint d = 0;
        if (c >= '0' && c <= '9')
            d = cast(uint)(c - '0');
        else if (c >= 'a' && c <= 'f')
            d = cast(uint)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            d = cast(uint)(c - 'A' + 10);
        else
            return false;
        value = (value << 4) | d;
    }
    return true;
}

/// Reads MAC, IPv4 address, netmask, and default gateway for ifname from Linux.
/// Returns true if the interface exists and at least one field was read.
bool discoverHostIf(const(char)[] ifname, out HostIfInfo info) @trusted
{
    info = HostIfInfo.init;
    if (ifname.length == 0 || ifname.length > IFNAMSIZ_MAX)
        return false;

    info.hasMac = hwAddress(ifname, info.mac);

    immutable int ctl = socket(AF_INET, SOCK_DGRAM, 0);
    if (ctl >= 0)
    {
        IfReq ifr = IfReq.init;
        foreach (k, c; ifname)
            ifr.ifr_name[k] = cast(ubyte) c;
        if (ioctl(ctl, SIOCGIFADDR, &ifr) == 0)
        {
            info.ip = ifr.ifr_union[4 .. 8];
            info.hasIp = true;
        }
        ifr = IfReq.init;
        foreach (k, c; ifname)
            ifr.ifr_name[k] = cast(ubyte) c;
        if (ioctl(ctl, SIOCGIFNETMASK, &ifr) == 0)
        {
            info.netmask = ifr.ifr_union[4 .. 8];
            info.hasNetmask = true;
        }
        ifr = IfReq.init;
        foreach (k, c; ifname)
            ifr.ifr_name[k] = cast(ubyte) c;
        if (ioctl(ctl, SIOCGIFMTU, &ifr) == 0)
        {
            immutable int mtuVal = cast(int)(
                cast(uint) ifr.ifr_union[0]
                | (cast(uint) ifr.ifr_union[1] << 8)
                | (cast(uint) ifr.ifr_union[2] << 16)
                | (cast(uint) ifr.ifr_union[3] << 24));
            if (mtuVal >= 576 && mtuVal <= 9000)
            {
                info.mtu = cast(ushort) mtuVal;
                info.hasMtu = true;
            }
        }
        close(ctl);
    }

    static immutable string ROUTE_PATH = "/proc/net/route";
    immutable int rfd = open(ROUTE_PATH.ptr, O_RDONLY);
    if (rfd >= 0)
    {
        char[8192] buf;
        size_t used = 0;
        while (used < buf.length)
        {
            immutable ptrdiff_t n = read(rfd, buf.ptr + used, buf.length - used);
            if (n <= 0)
                break;
            used += cast(size_t) n;
        }
        close(rfd);
        if (used > 0)
            info.hasGateway = parseProcNetRoute(buf[0 .. used], ifname, info.gateway);
    }

    static immutable string INET6_PATH = "/proc/net/if_inet6";
    immutable int fd6 = open(INET6_PATH.ptr, O_RDONLY);
    if (fd6 >= 0)
    {
        char[8192] buf;
        size_t used = 0;
        while (used < buf.length)
        {
            immutable ptrdiff_t n = read(fd6, buf.ptr + used, buf.length - used);
            if (n <= 0)
                break;
            used += cast(size_t) n;
        }
        close(fd6);
        if (used > 0)
            info.hasIp6 = parseProcNetIfInet6(buf[0 .. used], ifname, info.ip6, info.prefixLen6);
    }

    static immutable string ROUTE6_PATH = "/proc/net/ipv6_route";
    immutable int r6fd = open(ROUTE6_PATH.ptr, O_RDONLY);
    if (r6fd >= 0)
    {
        char[8192] buf;
        size_t used = 0;
        while (used < buf.length)
        {
            immutable ptrdiff_t n = read(r6fd, buf.ptr + used, buf.length - used);
            if (n <= 0)
                break;
            used += cast(size_t) n;
        }
        close(r6fd);
        if (used > 0)
            info.hasGateway6 = parseProcNetIpv6Route(buf[0 .. used], ifname, info.gateway6);
    }

    return info.hasMac || info.hasIp || info.hasNetmask || info.hasGateway || info.hasIp6 || info.hasMtu;
}

// ---------------------------------------------------------------------------
// Dynamically loaded libbpf / libxdp symbols
// ---------------------------------------------------------------------------

private extern (C) @nogc nothrow
{
    alias FnObjOpenFile = void* function(const(char)* path, const(void)* opts);
    alias FnObjLoad = int function(void* obj);
    alias FnObjClose = void function(void* obj);
    alias FnObjFindProg = void* function(const(void)* obj, const(char)* name);
    alias FnObjFindMap = void* function(const(void)* obj, const(char)* name);
    alias FnProgFd = int function(const(void)* prog);
    alias FnProgAttachXdp = void* function(const(void)* prog, int ifindex);
    alias FnMapFd = int function(const(void)* map);
    alias FnMapLookup = int function(int fd, const(void)* key, void* value);
    alias FnMapUpdate = int function(int fd, const(void)* key, const(void)* value, ulong flags);
    alias FnMapDelete = int function(int fd, const(void)* key);
    alias FnLinkDestroy = int function(void* link);
    alias FnXdpAttach = int function(int ifindex, int progFd, uint flags, const(void)* opts);
    alias FnXdpDetach = int function(int ifindex, uint flags, const(void)* opts);

    alias FnXdpProgFromObj = void* function(void* obj, const(char)* sectionName);
    alias FnXdpProgAttach = int function(void* prog, int ifindex, int mode, uint opts);
    alias FnXdpProgDetach = int function(void* prog, int ifindex, int mode, uint opts);
    alias FnXdpProgClose = void function(void* prog);
}

private struct LibBpfSyms
{
    void* handle;
    FnObjOpenFile openFile;
    FnObjLoad load;
    FnObjClose close;
    FnObjFindProg findProg;
    FnObjFindMap findMap;
    FnProgFd progFd;
    FnProgAttachXdp attachXdp;
    FnMapFd mapFd;
    FnMapLookup mapLookup;
    FnMapUpdate mapUpdate;
    FnMapDelete mapDelete;
    FnLinkDestroy linkDestroy;
    FnXdpAttach xdpAttach;
    FnXdpDetach xdpDetach;

    bool loadLib() @trusted @nogc nothrow
    {
        if (handle !is null)
            return true;
        static immutable string SONAME = "libbpf.so.1";
        handle = dlopen(SONAME.ptr, RTLD_NOW | RTLD_LOCAL);
        if (handle is null)
            return false;

        openFile = cast(FnObjOpenFile) dlsym(handle, "bpf_object__open_file");
        load = cast(FnObjLoad) dlsym(handle, "bpf_object__load");
        close = cast(FnObjClose) dlsym(handle, "bpf_object__close");
        findProg = cast(FnObjFindProg) dlsym(handle, "bpf_object__find_program_by_name");
        findMap = cast(FnObjFindMap) dlsym(handle, "bpf_object__find_map_by_name");
        progFd = cast(FnProgFd) dlsym(handle, "bpf_program__fd");
        attachXdp = cast(FnProgAttachXdp) dlsym(handle, "bpf_program__attach_xdp");
        mapFd = cast(FnMapFd) dlsym(handle, "bpf_map__fd");
        mapLookup = cast(FnMapLookup) dlsym(handle, "bpf_map_lookup_elem");
        mapUpdate = cast(FnMapUpdate) dlsym(handle, "bpf_map_update_elem");
        mapDelete = cast(FnMapDelete) dlsym(handle, "bpf_map_delete_elem");
        linkDestroy = cast(FnLinkDestroy) dlsym(handle, "bpf_link__destroy");
        xdpAttach = cast(FnXdpAttach) dlsym(handle, "bpf_xdp_attach");
        xdpDetach = cast(FnXdpDetach) dlsym(handle, "bpf_xdp_detach");

        if (openFile is null || load is null || close is null
                || findProg is null || findMap is null || mapFd is null
                || mapUpdate is null || mapDelete is null)
        {
            unload();
            return false;
        }
        return true;
    }

    void unload() @trusted @nogc nothrow
    {
        if (handle !is null)
            dlclose(handle);
        this = LibBpfSyms.init;
    }
}

private struct LibXdpSyms
{
    void* handle;
    FnXdpProgFromObj fromObj;
    FnXdpProgAttach attach;
    FnXdpProgDetach detach;
    FnXdpProgClose close;

    bool loadLib() @trusted @nogc nothrow
    {
        if (handle !is null)
            return true;
        static immutable string SONAME = "libxdp.so.1";
        handle = dlopen(SONAME.ptr, RTLD_NOW | RTLD_LOCAL);
        if (handle is null)
            return false;

        fromObj = cast(FnXdpProgFromObj) dlsym(handle, "xdp_program__from_bpf_obj");
        attach = cast(FnXdpProgAttach) dlsym(handle, "xdp_program__attach");
        detach = cast(FnXdpProgDetach) dlsym(handle, "xdp_program__detach");
        close = cast(FnXdpProgClose) dlsym(handle, "xdp_program__close");

        if (fromObj is null || attach is null || detach is null || close is null)
        {
            unload();
            return false;
        }
        return true;
    }

    void unload() @trusted @nogc nothrow
    {
        if (handle !is null)
            dlclose(handle);
        this = LibXdpSyms.init;
    }
}

// ---------------------------------------------------------------------------
// XdpSteer controller
// ---------------------------------------------------------------------------

/// Merges protocol bits into an existing XDP port-map mask.
ubyte mergePortMask(ubyte current, ubyte addBits) pure
{
    return cast(ubyte)(current | addBits);
}

/// Clears protocol bits from an existing XDP port-map mask.
ubyte clearPortMask(ubyte current, ubyte remBits) pure
{
    return cast(ubyte)(current & ~remBits);
}

/// Manages the lifecycle and maps of xdp_port_steer.bpf.o on one interface.
struct XdpSteer
{
@safe @nogc nothrow:
    private LibBpfSyms bpf_;
    private LibXdpSyms xdp_;
    private void* bpfObj_;
    private void* xdpProg_;
    private void* bpfLink_;
    private uint ifindex_;
    private int xsksMapFd_ = -1;
    private int portsMapFd_ = -1;
    private int cfgMapFd_ = -1;
    private int xdpMode_;
    private uint netlinkFlags_;
    private XdpAttachBackend backend_;
    private bool nativeMode_;
    private ulong portArmFailures_;
    private ushort[65536] udpPortRefs_; // UDP steer refcount per port [Ticket 8ed5a0d3cc]

    /// Returns true while the XDP steering program is attached.
    bool isAttached() const pure
    {
        return backend_ != XdpAttachBackend.none;
    }

    /// Returns the active attach backend.
    XdpAttachBackend backend() const pure
    {
        return backend_;
    }

    /// Returns a short name for the active attach backend.
    const(char)[] backendName() const pure
    {
        final switch (backend_)
        {
            case XdpAttachBackend.none:
                return "none";
            case XdpAttachBackend.libxdp:
                return "libxdp";
            case XdpAttachBackend.libbpfLink:
                return "libbpf-link";
            case XdpAttachBackend.libbpfNetlink:
                return "libbpf-netlink";
        }
    }

    /// Returns true when the active attach mode uses native driver XDP.
    bool isNativeMode() const pure
    {
        return backend_ != XdpAttachBackend.none && nativeMode_;
    }

    /// Returns true when the kernel detaches the program on process exit.
    bool autoDetachesOnExit() const pure
    {
        return backend_ == XdpAttachBackend.libxdp
            || backend_ == XdpAttachBackend.libbpfLink;
    }

    /// Returns the number of failed port-map steering updates.
    ulong portArmFailures() const pure
    {
        return portArmFailures_;
    }

    /// Returns the attached interface index, or 0 when detached.
    uint ifindex() const pure
    {
        return ifindex_;
    }

    /// Returns true when libbpf.so.1 resolved successfully.
    bool hasLibbpf() const pure
    {
        return bpf_.handle !is null;
    }

    /// Returns true when libxdp.so.1 resolved successfully.
    bool hasLibxdp() const pure
    {
        return xdp_.handle !is null;
    }

    /// Opens objPath via libbpf.so.1 and verifies expected program and maps
    /// exist. Works without CAP_BPF or root privileges.
    bool inspectObject(const(char)[] objPath = DEFAULT_XDP_BPF_OBJ) @trusted
    {
        if (objPath.length == 0 || objPath.length >= 256)
            return false;
        char[256] pathZ;
        pathZ[0 .. objPath.length] = objPath[];
        pathZ[objPath.length] = '\0';

        LibBpfSyms syms;
        if (!syms.loadLib())
            return false;
        scope (exit)
            syms.unload();

        void* obj = syms.openFile(pathZ.ptr, null);
        if (isPtrErr(obj))
            return false;
        scope (exit)
            syms.close(obj);

        return !isPtrErr(syms.findProg(obj, "netkraft_xdp_port_steer"))
            && !isPtrErr(syms.findMap(obj, "xsks_map"))
            && !isPtrErr(syms.findMap(obj, "ports_map"))
            && !isPtrErr(syms.findMap(obj, "cfg_map"));
    }

    /// Loads objPath and attaches the XDP steering program to ifname.
    /// Tries libxdp.so.1 first, then libbpf.so.1 BPF_LINK_CREATE, then
    /// libbpf.so.1 netlink attach.
    bool attach(const(char)[] ifname, const(char)[] objPath = DEFAULT_XDP_BPF_OBJ,
            uint vip4Be = 0, bool steerArp = false) @trusted
    {
        detach();
        if (ifname.length == 0 || ifname.length > IFNAMSIZ_MAX)
            return false;
        if (objPath.length == 0 || objPath.length >= 256)
            return false;

        char[IFNAMSIZ_MAX + 1] ifz;
        ifz[0 .. ifname.length] = ifname[];
        ifz[ifname.length] = '\0';
        immutable uint idx = if_nametoindex(ifz.ptr);
        if (idx == 0)
            return false;

        char[256] pathZ;
        pathZ[0 .. objPath.length] = objPath[];
        pathZ[objPath.length] = '\0';

        if (!bpf_.loadLib())
            return false;

        bpfObj_ = bpf_.openFile(pathZ.ptr, null);
        if (isPtrErr(bpfObj_))
        {
            bpfObj_ = null;
            detach();
            return false;
        }
        ifindex_ = idx;

        // Path 1: libxdp.so.1 for multi-program XDP dispatcher coexistence.
        if (xdp_.loadLib())
        {
            void* xp = xdp_.fromObj(bpfObj_, "xdp");
            if (!isPtrErr(xp))
            {
                if (xdp_.attach(xp, cast(int) idx, XDP_MODE_NATIVE, 0) == 0)
                {
                    xdpProg_ = xp;
                    xdpMode_ = XDP_MODE_NATIVE;
                    nativeMode_ = true;
                    backend_ = XdpAttachBackend.libxdp;
                }
                else if (xdp_.attach(xp, cast(int) idx, XDP_MODE_SKB, 0) == 0)
                {
                    xdpProg_ = xp;
                    xdpMode_ = XDP_MODE_SKB;
                    nativeMode_ = false;
                    backend_ = XdpAttachBackend.libxdp;
                }
                else
                {
                    xdp_.close(xp);
                }
            }
        }

        // Path 2/3: libbpf.so.1 BPF_LINK_CREATE, then netlink XDP attach.
        if (backend_ == XdpAttachBackend.none)
        {
            if (bpf_.load(bpfObj_) != 0)
            {
                detach();
                return false;
            }
            void* prog = bpf_.findProg(bpfObj_, "netkraft_xdp_port_steer");
            if (isPtrErr(prog))
            {
                detach();
                return false;
            }
            if (bpf_.attachXdp !is null && bpf_.linkDestroy !is null)
            {
                void* link = bpf_.attachXdp(prog, cast(int) idx);
                if (!isPtrErr(link))
                {
                    bpfLink_ = link;
                    nativeMode_ = true;
                    backend_ = XdpAttachBackend.libbpfLink;
                }
            }
            if (backend_ == XdpAttachBackend.none && bpf_.xdpAttach !is null
                    && bpf_.xdpDetach !is null && bpf_.progFd !is null)
            {
                immutable int pfd = bpf_.progFd(prog);
                if (pfd >= 0 && bpf_.xdpAttach(cast(int) idx, pfd, XDP_FLAGS_DRV_MODE, null) == 0)
                {
                    netlinkFlags_ = XDP_FLAGS_DRV_MODE;
                    nativeMode_ = true;
                    backend_ = XdpAttachBackend.libbpfNetlink;
                }
                else if (pfd >= 0 && bpf_.xdpAttach(cast(int) idx, pfd, XDP_FLAGS_SKB_MODE, null) == 0)
                {
                    netlinkFlags_ = XDP_FLAGS_SKB_MODE;
                    nativeMode_ = false;
                    backend_ = XdpAttachBackend.libbpfNetlink;
                }
            }
        }

        if (backend_ == XdpAttachBackend.none)
        {
            detach();
            return false;
        }
        if (backend_ == XdpAttachBackend.libbpfNetlink)
        {
            fprintf(stderr,
                    "netkraft: xdp_steer attached via netlink fallback (ifindex=%u). "
                    ~ "Program will not auto-detach on SIGKILL.\n",
                    idx);
        }

        void* xskMap = bpf_.findMap(bpfObj_, "xsks_map");
        void* portMap = bpf_.findMap(bpfObj_, "ports_map");
        void* cfgMap = bpf_.findMap(bpfObj_, "cfg_map");
        if (isPtrErr(xskMap) || isPtrErr(portMap) || isPtrErr(cfgMap))
        {
            detach();
            return false;
        }

        xsksMapFd_ = bpf_.mapFd(xskMap);
        portsMapFd_ = bpf_.mapFd(portMap);
        cfgMapFd_ = bpf_.mapFd(cfgMap);
        if (xsksMapFd_ < 0 || portsMapFd_ < 0 || cfgMapFd_ < 0)
        {
            detach();
            return false;
        }

        immutable uint cfgFlags = NK_XDP_CFG_ENABLED | (steerArp ? NK_XDP_CFG_STEER_ARP : 0);
        if (!setConfig(vip4Be, cfgFlags))
        {
            detach();
            return false;
        }
        return true;
    }

    /// Updates cfg_map[0] with VIP (from ipv4ToBe(), 0 = any), flags, and optional IPv6 VIP.
    bool setConfig(uint vip4Be, uint flags, const(ubyte[16])* vip6 = null) @trusted
    {
        if (cfgMapFd_ < 0 || bpf_.mapUpdate is null)
            return false;
        uint key = 0;
        version (LittleEndian)
        {
            immutable uint vip4Net = ((vip4Be & 0x0000_00FFu) << 24)
                | ((vip4Be & 0x0000_FF00u) << 8)
                | ((vip4Be & 0x00FF_0000u) >> 8)
                | ((vip4Be & 0xFF00_0000u) >> 24);
        }
        else
        {
            immutable uint vip4Net = vip4Be;
        }
        NkXdpSteerCfg val;
        val.vip4Be = vip4Net;
        val.flags = flags;
        if (vip6 !is null)
        {
            val.flags |= NK_XDP_CFG_HAS_VIP6;
            val.vip6Be = *vip6;
        }
        return bpf_.mapUpdate(cfgMapFd_, &key, &val, 0) == 0;
    }

    /// Sets the steered protocol bitmask (NK_XDP_PORT_TCP / NK_XDP_PORT_UDP) for port.
    bool setPort(ushort port, ubyte protoMask) @trusted
    {
        if (portsMapFd_ < 0 || bpf_.mapUpdate is null)
        {
            portArmFailures_ += 1;
            return false;
        }
        uint key = port;
        ubyte val = protoMask;
        if (bpf_.mapUpdate(portsMapFd_, &key, &val, 0) != 0)
        {
            portArmFailures_ += 1;
            return false;
        }
        return true;
    }

    /// ORs protoMask into the existing steering bitmask for port.
    bool addPortBits(ushort port, ubyte protoMask) @trusted
    {
        if (portsMapFd_ < 0 || bpf_.mapUpdate is null)
        {
            portArmFailures_ += 1;
            return false;
        }
        uint key = port;
        ubyte cur = 0;
        if (bpf_.mapLookup !is null)
            bpf_.mapLookup(portsMapFd_, &key, &cur);
        return setPort(port, mergePortMask(cur, protoMask));
    }

    /// Steers TCP traffic destined to port into XSKMAP without clearing UDP.
    bool addTcpPort(ushort port)
    {
        return addPortBits(port, NK_XDP_PORT_TCP);
    }

    /// Steers UDP traffic destined to port into XSKMAP without clearing TCP.
    /// Each call takes one reference. The UDP bit stays armed until the
    /// matching removeUdpPort calls drop every reference. [Ticket 8ed5a0d3cc]
    bool addUdpPort(ushort port)
    {
        if (udpPortRefs_[port] == ushort.max)
            return false;
        if (udpPortRefs_[port] == 0 && !addPortBits(port, NK_XDP_PORT_UDP))
            return false;
        udpPortRefs_[port] += 1;
        return true;
    }

    /// Drops one UDP reference on port. At zero references it clears only
    /// the UDP bit, so a TCP steer on the same port stays armed.
    bool removeUdpPort(ushort port) @trusted
    {
        if (udpPortRefs_[port] == 0)
            return false;
        udpPortRefs_[port] -= 1;
        if (udpPortRefs_[port] != 0)
            return true;
        if (portsMapFd_ < 0 || bpf_.mapUpdate is null)
            return false;
        uint key = port;
        ubyte cur = 0;
        if (bpf_.mapLookup !is null)
            bpf_.mapLookup(portsMapFd_, &key, &cur);
        return setPort(port, clearPortMask(cur, NK_XDP_PORT_UDP));
    }

    /// Live UDP reference count for port.
    ushort udpPortRefCount(ushort port) const
    {
        return udpPortRefs_[port];
    }

    /// Removes steering for port so traffic returns to the Linux kernel.
    bool clearPort(ushort port)
    {
        return setPort(port, 0);
    }

    /// Inserts an AF_XDP socket descriptor at xsks_map[queueId].
    bool registerXsk(uint queueId, int xskFd) @trusted
    {
        if (xsksMapFd_ < 0 || xskFd < 0 || bpf_.mapUpdate is null)
            return false;
        uint key = queueId;
        uint val = cast(uint) xskFd;
        return bpf_.mapUpdate(xsksMapFd_, &key, &val, 0) == 0;
    }

    /// Removes queueId from xsks_map.
    bool unregisterXsk(uint queueId) @trusted
    {
        if (xsksMapFd_ < 0 || bpf_.mapDelete is null)
            return false;
        uint key = queueId;
        return bpf_.mapDelete(xsksMapFd_, &key) == 0;
    }

    /// Detaches the XDP program and closes all BPF and dlopen handles.
    /// Safe to call more than once.
    void detach() @trusted
    {
        final switch (backend_)
        {
            case XdpAttachBackend.none:
                break;
            case XdpAttachBackend.libxdp:
                if (xdpProg_ !is null)
                {
                    if (xdp_.detach !is null)
                        xdp_.detach(xdpProg_, cast(int) ifindex_, xdpMode_, 0);
                    if (xdp_.close !is null)
                        xdp_.close(xdpProg_);
                }
                break;
            case XdpAttachBackend.libbpfLink:
                if (bpfLink_ !is null && bpf_.linkDestroy !is null)
                    bpf_.linkDestroy(bpfLink_);
                break;
            case XdpAttachBackend.libbpfNetlink:
                if (bpf_.xdpDetach !is null && ifindex_ != 0)
                    bpf_.xdpDetach(cast(int) ifindex_, netlinkFlags_, null);
                break;
        }
        if (bpfObj_ !is null && bpf_.close !is null)
            bpf_.close(bpfObj_);
        xdp_.unload();
        bpf_.unload();
        bpfObj_ = null;
        xdpProg_ = null;
        bpfLink_ = null;
        ifindex_ = 0;
        xsksMapFd_ = -1;
        portsMapFd_ = -1;
        cfgMapFd_ = -1;
        xdpMode_ = 0;
        netlinkFlags_ = 0;
        nativeMode_ = false;
        backend_ = XdpAttachBackend.none;
    }
}

version (unittest)
{
    @("xdp_steer: parseProcNetRoute parses default gateway and filters iface")
    unittest
    {
        static immutable string SAMPLE =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
            ~ "eth0\t00005B0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
            ~ "eth0\t00000000\t01005B0A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
            ~ "wlan0\t00000000\tFE01A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n";

        ubyte[4] gw;
        assert(parseProcNetRoute(SAMPLE, "eth0", gw));
        assert(gw == [10, 91, 0, 1]);
        assert(parseProcNetRoute(SAMPLE, "wlan0", gw));
        assert(gw == [192, 168, 1, 254]);
        assert(!parseProcNetRoute(SAMPLE, "lo", gw));
        assert(!parseProcNetRoute("", "eth0", gw));
        assert(!parseProcNetRoute(SAMPLE, "", gw));
    }

    @("xdp_steer: parseProcNetIfInet6 and parseProcNetIpv6Route")
    unittest
    {
        static immutable string INET6_SAMPLE =
            "fe800000000000000000000000000002 02 40 20 80 eth0\n"
            ~ "fd000093000000000000000000000002 02 40 00 80 eth0\n"
            ~ "fe800000000000000000000000000009 03 40 20 80 wlan0\n";
        ubyte[16] ip6;
        ubyte plen;
        assert(parseProcNetIfInet6(INET6_SAMPLE, "eth0", ip6, plen));
        assert(ip6[0] == 0xFD && ip6[1] == 0x00 && ip6[3] == 0x93 && ip6[15] == 0x02 && plen == 64);
        assert(parseProcNetIfInet6(INET6_SAMPLE, "wlan0", ip6, plen));
        assert(ip6[0] == 0xFE && ip6[1] == 0x80 && ip6[15] == 0x09 && plen == 64);
        assert(!parseProcNetIfInet6(INET6_SAMPLE, "lo", ip6, plen));

        static immutable string ROUTE6_SAMPLE =
            "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
            ~ "fd000093000000000000000000000001 00000064 00000001 00000000 00000003 eth0\n";
        ubyte[16] gw6;
        assert(parseProcNetIpv6Route(ROUTE6_SAMPLE, "eth0", gw6));
        assert(gw6[0] == 0xFD && gw6[3] == 0x93 && gw6[15] == 0x01);
        assert(!parseProcNetIpv6Route(ROUTE6_SAMPLE, "lo", gw6));
    }

    @("xdp_steer: discoverHostIf reads loopback IPv4 and netmask")
    @trusted unittest
    {
        HostIfInfo info;
        assert(discoverHostIf("lo", info));
        assert(info.hasIp && info.ip == [127, 0, 0, 1]);
        assert(info.hasNetmask && info.netmask == [255, 0, 0, 0]);
        assert(!discoverHostIf("this-if-name-is-way-too-long", info));
    }

    @("xdp_steer: libbpf.so.1 inspects compiled xdp_port_steer.bpf.o")
    @trusted unittest
    {
        import core.sys.posix.unistd : F_OK, access;

        if (access(DEFAULT_XDP_BPF_OBJ.ptr, F_OK) == 0)
        {
            XdpSteer steer;
            assert(!steer.isAttached());
            assert(steer.inspectObject(DEFAULT_XDP_BPF_OBJ));
            assert(!steer.inspectObject("/nonexistent/missing.bpf.o"));
            steer.detach(); // idempotent
        }
    }

    @("xdp_steer: port mask merge, backend visibility, and arm failure count")
    unittest
    {
        ubyte mask = 0;
        mask = mergePortMask(mask, NK_XDP_PORT_TCP);
        assert(mask == NK_XDP_PORT_TCP);
        mask = mergePortMask(mask, NK_XDP_PORT_UDP);
        assert(mask == (NK_XDP_PORT_TCP | NK_XDP_PORT_UDP));
        mask = clearPortMask(mask, NK_XDP_PORT_TCP);
        assert(mask == NK_XDP_PORT_UDP);

        XdpSteer steer;
        assert(steer.backendName() == "none");
        assert(!steer.isNativeMode());
        assert(!steer.autoDetachesOnExit());
        assert(steer.portArmFailures() == 0);
        assert(!steer.addTcpPort(8080));
        assert(steer.portArmFailures() == 1);
        assert(!steer.addUdpPort(8080));
        assert(steer.portArmFailures() == 2);
        assert(steer.udpPortRefCount(8080) == 0 && !steer.removeUdpPort(8080));
    }
}

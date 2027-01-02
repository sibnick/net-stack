package com.sibnick.netkraft.ffm;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

/**
 * Direct Java 25 Foreign Function &amp; Memory (FFM) binding for NetKraft.
 *
 * <p>Reads the {@code NETKRAFT_FFM_TABLE} environment variable published by
 * {@code netkraft_ffm_publish_env()} and binds critical downcall handles to
 * NetKraft socket operations without POSIX syscalls or epoll.
 *
 * <p>Supports ABI v1 (144 bytes, 16 function slots, single shard) through
 * ABI v8 (320 bytes, 38 function slots, adding {@code connect6} and
 * {@code localAddr6} beside the v7 UDP set: {@code connect},
 * {@code soError}, {@code localAddr}, {@code setReuse}, and
 * {@code pendingBytes}).
 */
public final class NetKraftFfm {
    public static final long MAGIC = 0x4E4B46464D303031L;
    public static final int VERSION_1 = 1;
    public static final int VERSION_2 = 2;
    public static final int VERSION_3 = 3;
    public static final int VERSION_4 = 4;
    public static final int VERSION_5 = 5;
    public static final int VERSION_6 = 6;
    public static final int VERSION_7 = 7;
    public static final int VERSION_8 = 8;
    public static final int VERSION_9 = 9;
    public static final int HEADER_BYTES = 16;
    public static final int V1_FN_COUNT = 16;
    public static final int V2_FN_COUNT = 20;
    public static final int V3_FN_COUNT = 22;
    public static final int V4_FN_COUNT = 24;
    public static final int V5_FN_COUNT = 28;
    public static final int V6_FN_COUNT = 29;
    /** v7 appends UDP slots 29..35. */
    public static final int V7_FN_COUNT = 36;
    /** v8 appends connect6 and localAddr6 in slots 36..37. */
    public static final int V8_FN_COUNT = 38;
    /** v9 appends connect_fastopen in slot 38. */
    public static final int V9_FN_COUNT = 39;
    public static final int V1_STRUCT_SIZE = HEADER_BYTES + V1_FN_COUNT * 8;
    public static final int V2_STRUCT_SIZE = HEADER_BYTES + V2_FN_COUNT * 8;
    public static final int V3_STRUCT_SIZE = HEADER_BYTES + V3_FN_COUNT * 8;
    public static final int V4_STRUCT_SIZE = HEADER_BYTES + V4_FN_COUNT * 8;
    public static final int V5_STRUCT_SIZE = HEADER_BYTES + V5_FN_COUNT * 8;
    public static final int V6_STRUCT_SIZE = HEADER_BYTES + V6_FN_COUNT * 8;
    public static final int V7_STRUCT_SIZE = HEADER_BYTES + V7_FN_COUNT * 8;
    public static final int V8_STRUCT_SIZE = HEADER_BYTES + V8_FN_COUNT * 8;
    public static final int V9_STRUCT_SIZE = HEADER_BYTES + V9_FN_COUNT * 8;

    /** struct nk_udp_meta size and field offsets (matching ffm_abi.h). */
    public static final int UDP_META_SIZE = 48;
    public static final long UDP_META_OFF_IS_IPV6 = 0L;
    public static final long UDP_META_OFF_TOS = 1L;
    public static final long UDP_META_OFF_TTL = 2L;
    public static final long UDP_META_OFF_FLAGS = 3L;
    public static final long UDP_META_OFF_PEER_PORT = 4L;
    public static final long UDP_META_OFF_LOCAL_PORT = 6L;
    public static final long UDP_META_OFF_PEER_IP = 8L;
    public static final long UDP_META_OFF_LOCAL_IP = 24L;
    public static final long UDP_META_OFF_ORIG_LEN = 40L;

    /** nk_udp_meta.flags bits (matching ffm_abi.h). */
    public static final int UDP_META_TRUNC = 1;
    public static final int UDP_META_PEEK = 2;
    public static final int UDP_META_BYPASS_PMTU = 4;
    public static final int UDP_META_NOFLUSH = 8;

    /** set_sockopt level and option identifiers (Linux values, matching ffm_abi.h). */
    public static final int SOL_SOCKET = 1;
    public static final int SO_REUSEADDR = 2;
    public static final int SO_REUSEPORT = 15;
    public static final int IPPROTO_IPV6 = 41;
    public static final int IPV6_V6ONLY = 26;

    public static final int EAGAIN = -11;
    public static final int READY_READABLE = 1;
    public static final int READY_WRITABLE = 2;
    public static final int READY_ERROR = 4;

    private static final Throwable UNAVAILABILITY_CAUSE;
    private static final int ABI_VERSION;
    private static final int CACHED_SHARD_COUNT;
    private static final int CACHED_FD_STRIDE;

    private static final MethodHandle PING;
    private static final MethodHandle CLOCK_MS;
    private static final MethodHandle ACTIVATE;
    private static final MethodHandle LOCAL_IP;
    private static final MethodHandle SOCKET_TCP;
    private static final MethodHandle BIND;
    private static final MethodHandle LISTEN;
    private static final MethodHandle ACCEPT;
    private static final MethodHandle RECV;
    private static final MethodHandle SEND;
    private static final MethodHandle CLOSE;
    private static final MethodHandle READY;
    private static final MethodHandle FLUSH_TX;
    private static final MethodHandle POLL_EVENTS;
    private static final MethodHandle IDLE_YIELD;
    private static final MethodHandle SHARD_LISTEN_FD;
    private static final MethodHandle POLL_EVENTS_SHARD;
    private static final MethodHandle WAIT_SHARD;
    private static final MethodHandle WAKEUP_SHARD;
    private static final MethodHandle FLUSH_TX_SHARD;
    private static final MethodHandle SHUTDOWN_WR;
    private static final MethodHandle CONNECT;
    private static final MethodHandle SO_ERROR;
    private static final MethodHandle LOCAL_ADDR;
    private static final MethodHandle SET_REUSE;
    private static final MethodHandle PENDING_BYTES;
    private static final MethodHandle SOCKET_UDP;
    private static final MethodHandle BIND_ADDR;
    private static final MethodHandle CONNECT_ADDR;
    private static final MethodHandle SENDTO_META;
    private static final MethodHandle RECVFROM_META;
    private static final MethodHandle SET_SOCKOPT;
    private static final MethodHandle GET_MTU;
    private static final MethodHandle CONNECT6;
    private static final MethodHandle LOCAL_ADDR6;

    private NetKraftFfm() {}

    private static MethodHandle bindCritical(Linker linker, long addr, FunctionDescriptor desc) {
        return linker.downcallHandle(
                MemorySegment.ofAddress(addr),
                desc,
                Linker.Option.critical(true));
    }

    private static MethodHandle bindNormal(Linker linker, long addr, FunctionDescriptor desc) {
        return linker.downcallHandle(
                MemorySegment.ofAddress(addr),
                desc);
    }

    private static MethodHandle require(MethodHandle handle) {
        if (handle == null) {
            ensureAvailable();
            throw new IllegalStateException("NetKraft FFM handle is unavailable");
        }
        return handle;
    }

    static {
        Throwable cause = null;
        int abiVer = 0;
        int sc = 1;
        int fs = 4096;

        MethodHandle ping = null, clockMs = null, activate = null, localIp = null;
        MethodHandle socketTcp = null, bind = null, listen = null, accept = null;
        MethodHandle recv = null, send = null, close = null, ready = null;
        MethodHandle flushTx = null, pollEvents = null, idleYield = null;
        MethodHandle shardListenFd = null, pollEventsShard = null;
        MethodHandle waitShard = null, wakeupShard = null;
        MethodHandle flushTxShard = null, shutdownWr = null;
        MethodHandle connect = null, soError = null, localAddr = null, setReuse = null;
        MethodHandle pendingBytes = null;
        MethodHandle socketUdp = null, bindAddr = null, connectAddr = null;
        MethodHandle sendtoMeta = null, recvfromMeta = null, setSockopt = null, getMtu = null;
        MethodHandle connect6 = null, localAddr6 = null;

        try {
            String env = System.getenv("NETKRAFT_FFM_TABLE");
            if (env == null || env.isBlank()) {
                env = System.getProperty("netkraft.ffm.table");
            }
            if (env == null || env.isBlank()) {
                throw new IllegalStateException("NETKRAFT_FFM_TABLE is not set");
            }
            String trimmed = env.trim();
            long addr = (trimmed.startsWith("0x") || trimmed.startsWith("0X"))
                    ? Long.parseUnsignedLong(trimmed.substring(2), 16)
                    : Long.parseUnsignedLong(trimmed, 16);
            if (addr == 0L) {
                throw new IllegalStateException("NETKRAFT_FFM_TABLE address is zero");
            }

            MemorySegment hdr = MemorySegment.ofAddress(addr).reinterpret(HEADER_BYTES);
            long magic = hdr.get(ValueLayout.JAVA_LONG_UNALIGNED, 0L);
            int version = hdr.get(ValueLayout.JAVA_INT_UNALIGNED, 8L);
            int size = hdr.get(ValueLayout.JAVA_INT_UNALIGNED, 12L);

            int fnCount;
            if (magic == MAGIC && version == VERSION_1 && size == V1_STRUCT_SIZE) {
                fnCount = V1_FN_COUNT;
            } else if (magic == MAGIC && version == VERSION_2 && size == V2_STRUCT_SIZE) {
                fnCount = V2_FN_COUNT;
            } else if (magic == MAGIC && version == VERSION_3 && size == V3_STRUCT_SIZE) {
                fnCount = V3_FN_COUNT;
            } else if (magic == MAGIC && version == VERSION_4 && size == V4_STRUCT_SIZE) {
                fnCount = V4_FN_COUNT;
            } else if (magic == MAGIC && version == VERSION_5 && size == V5_STRUCT_SIZE) {
                fnCount = V5_FN_COUNT;
            } else if (magic == MAGIC && version == VERSION_6 && size == V6_STRUCT_SIZE) {
                fnCount = V6_FN_COUNT;
            } else if (magic == MAGIC && version == VERSION_7 && size == V7_STRUCT_SIZE) {
                // Slots 0..28 stay compatible with v6. The UDP slots 29..35
                // may be null on platforms without UDP support, so only the
                // first V6_FN_COUNT slots are read and validated.
                fnCount = V6_FN_COUNT;
            } else if (magic == MAGIC && version == VERSION_8 && size == V8_STRUCT_SIZE) {
                // Slots 0..28 stay compatible with v6. The UDP slots
                // 29..35 and the v8 slots 36..37 may be null on
                // platforms without that support, so only the first
                // V6_FN_COUNT slots are read and validated here.
                fnCount = V6_FN_COUNT;
            } else if (magic == MAGIC && version == VERSION_9 && size == V9_STRUCT_SIZE) {
                // Slots 0..28 stay compatible with v6; v7..v9 slots are
                // optional per platform.
                fnCount = V6_FN_COUNT;
            } else {
                throw new IllegalStateException("Invalid NetKraft FFM table header: magic=0x"
                        + Long.toHexString(magic) + " version=" + version + " size=" + size);
            }

            MemorySegment seg = MemorySegment.ofAddress(addr).reinterpret(size);
            long[] fns = new long[fnCount];
            for (int i = 0; i < fnCount; i++) {
                long fn = seg.get(ValueLayout.JAVA_LONG_UNALIGNED, HEADER_BYTES + (long) i * 8L);
                if (fn == 0L) {
                    throw new IllegalStateException("NetKraft FFM table slot " + i + " is null");
                }
                fns[i] = fn;
            }

            Linker linker = Linker.nativeLinker();
            ping = bindCritical(linker, fns[0], FunctionDescriptor.of(ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG));
            clockMs = bindCritical(linker, fns[2], FunctionDescriptor.of(ValueLayout.JAVA_LONG));
            activate = bindNormal(linker, fns[3], FunctionDescriptor.of(ValueLayout.JAVA_INT));
            localIp = bindCritical(linker, fns[4], FunctionDescriptor.of(ValueLayout.JAVA_INT));
            socketTcp = bindCritical(linker, fns[5], FunctionDescriptor.of(ValueLayout.JAVA_INT));
            bind = bindCritical(linker, fns[6], FunctionDescriptor.of(ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
            listen = bindCritical(linker, fns[7], FunctionDescriptor.of(ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
            accept = bindCritical(linker, fns[8], FunctionDescriptor.of(ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG));
            recv = bindCritical(linker, fns[9], FunctionDescriptor.of(ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG));
            send = bindNormal(linker, fns[10], FunctionDescriptor.of(ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT));
            close = bindNormal(linker, fns[11], FunctionDescriptor.of(ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT));
            ready = bindCritical(linker, fns[12], FunctionDescriptor.of(ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT));
            flushTx = bindNormal(linker, fns[13], FunctionDescriptor.of(ValueLayout.JAVA_INT));
            pollEvents = bindNormal(linker, fns[14], FunctionDescriptor.of(ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT));
            idleYield = bindNormal(linker, fns[15], FunctionDescriptor.of(ValueLayout.JAVA_INT));

            if (version >= VERSION_2) {
                MethodHandle shardCount = bindCritical(linker, fns[16],
                        FunctionDescriptor.of(ValueLayout.JAVA_INT));
                MethodHandle fdStride = bindCritical(linker, fns[17],
                        FunctionDescriptor.of(ValueLayout.JAVA_INT));
                shardListenFd = bindCritical(linker, fns[18],
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                pollEventsShard = bindNormal(linker, fns[19],
                        FunctionDescriptor.of(ValueLayout.JAVA_INT,
                                ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT));
                sc = (int) shardCount.invokeExact();
                fs = (int) fdStride.invokeExact();
                if (sc < 1) sc = 1;
                if (fs < 1) fs = 4096;
            }
            if (version >= VERSION_3) {
                waitShard = bindNormal(linker, fns[20],
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
                wakeupShard = bindNormal(linker, fns[21],
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
            }
            if (version >= VERSION_4) {
                flushTxShard = bindNormal(linker, fns[22],
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                shutdownWr = bindNormal(linker, fns[23],
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
            }
            if (version >= VERSION_5) {
                connect = bindNormal(linker, fns[24],
                        FunctionDescriptor.of(ValueLayout.JAVA_INT,
                                ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                soError = bindCritical(linker, fns[25],
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                localAddr = bindNormal(linker, fns[26],
                        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                                ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG));
                setReuse = bindNormal(linker, fns[27],
                        FunctionDescriptor.of(ValueLayout.JAVA_INT,
                                ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
            }
            if (version >= VERSION_6) {
                pendingBytes = bindCritical(linker, fns[28],
                        FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT));
            }
            if (version >= VERSION_7) {
                long socketUdpAddr = seg.get(ValueLayout.JAVA_LONG_UNALIGNED, HEADER_BYTES + 29L * 8L);
                long bindAddrAddr = seg.get(ValueLayout.JAVA_LONG_UNALIGNED, HEADER_BYTES + 30L * 8L);
                long connectAddrAddr = seg.get(ValueLayout.JAVA_LONG_UNALIGNED, HEADER_BYTES + 31L * 8L);
                long sendtoMetaAddr = seg.get(ValueLayout.JAVA_LONG_UNALIGNED, HEADER_BYTES + 32L * 8L);
                long recvfromMetaAddr = seg.get(ValueLayout.JAVA_LONG_UNALIGNED, HEADER_BYTES + 33L * 8L);
                long setSockoptAddr = seg.get(ValueLayout.JAVA_LONG_UNALIGNED, HEADER_BYTES + 34L * 8L);
                long getMtuAddr = seg.get(ValueLayout.JAVA_LONG_UNALIGNED, HEADER_BYTES + 35L * 8L);
                if (socketUdpAddr != 0L) {
                    socketUdp = bindNormal(linker, socketUdpAddr,
                            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                }
                if (bindAddrAddr != 0L) {
                    bindAddr = bindNormal(linker, bindAddrAddr,
                            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                }
                if (connectAddrAddr != 0L) {
                    connectAddr = bindNormal(linker, connectAddrAddr,
                            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                }
                if (sendtoMetaAddr != 0L) {
                    sendtoMeta = bindNormal(linker, sendtoMetaAddr,
                            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
                                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG));
                }
                if (recvfromMetaAddr != 0L) {
                    recvfromMeta = bindCritical(linker, recvfromMetaAddr,
                            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
                                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG));
                }
                if (setSockoptAddr != 0L) {
                    setSockopt = bindNormal(linker, setSockoptAddr,
                            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                                    ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG));
                }
                if (getMtuAddr != 0L) {
                    getMtu = bindCritical(linker, getMtuAddr,
                            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                }
            }
            if (version >= VERSION_8) {
                // Slots 36..37 are outside the validated prefix: read
                // them by offset and bind only when present.
                long connect6Addr = seg.get(ValueLayout.JAVA_LONG_UNALIGNED,
                        HEADER_BYTES + 36L * 8L);
                long localAddr6Addr = seg.get(ValueLayout.JAVA_LONG_UNALIGNED,
                        HEADER_BYTES + 37L * 8L);
                if (connect6Addr != 0L) {
                    connect6 = bindNormal(linker, connect6Addr,
                            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT));
                }
                if (localAddr6Addr != 0L) {
                    localAddr6 = bindNormal(linker, localAddr6Addr,
                            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG));
                }
            }
            abiVer = version;
        } catch (Throwable t) {
            cause = t;
        }

        UNAVAILABILITY_CAUSE = cause;
        ABI_VERSION = abiVer;
        CACHED_SHARD_COUNT = sc;
        CACHED_FD_STRIDE = fs;
        PING = ping;
        CLOCK_MS = clockMs;
        ACTIVATE = activate;
        LOCAL_IP = localIp;
        SOCKET_TCP = socketTcp;
        BIND = bind;
        LISTEN = listen;
        ACCEPT = accept;
        RECV = recv;
        SEND = send;
        CLOSE = close;
        READY = ready;
        FLUSH_TX = flushTx;
        POLL_EVENTS = pollEvents;
        IDLE_YIELD = idleYield;
        SHARD_LISTEN_FD = shardListenFd;
        POLL_EVENTS_SHARD = pollEventsShard;
        WAIT_SHARD = waitShard;
        WAKEUP_SHARD = wakeupShard;
        FLUSH_TX_SHARD = flushTxShard;
        SHUTDOWN_WR = shutdownWr;
        CONNECT = connect;
        SO_ERROR = soError;
        LOCAL_ADDR = localAddr;
        SET_REUSE = setReuse;
        PENDING_BYTES = pendingBytes;
        SOCKET_UDP = socketUdp;
        BIND_ADDR = bindAddr;
        CONNECT_ADDR = connectAddr;
        SENDTO_META = sendtoMeta;
        RECVFROM_META = recvfromMeta;
        SET_SOCKOPT = setSockopt;
        GET_MTU = getMtu;
        CONNECT6 = connect6;
        LOCAL_ADDR6 = localAddr6;
    }

    public static boolean isAvailable() { return UNAVAILABILITY_CAUSE == null; }
    public static Throwable unavailabilityCause() { return UNAVAILABILITY_CAUSE; }
    public static int abiVersion() { return ABI_VERSION; }
    public static int shardCount() { return CACHED_SHARD_COUNT; }
    public static int fdStride() { return CACHED_FD_STRIDE; }

    public static int shardOfFd(int fd) {
        if (fd < 0 || CACHED_SHARD_COUNT <= 1) return 0;
        int s = fd / CACHED_FD_STRIDE;
        return (s >= 0 && s < CACHED_SHARD_COUNT) ? s : 0;
    }

    public static void ensureAvailable() {
        if (UNAVAILABILITY_CAUSE != null) {
            throw new IllegalStateException("NetKraft FFM transport unavailable", UNAVAILABILITY_CAUSE);
        }
    }

    public static long ping(long a, long b) {
        try { return (long) require(PING).invokeExact(a, b); } catch (Throwable t) { throw propagate(t); }
    }
    public static long clockMs() {
        try { return (long) require(CLOCK_MS).invokeExact(); } catch (Throwable t) { throw propagate(t); }
    }
    public static int activate() {
        try { return (int) require(ACTIVATE).invokeExact(); } catch (Throwable t) { throw propagate(t); }
    }
    public static int localIpBe() {
        try { return (int) require(LOCAL_IP).invokeExact(); } catch (Throwable t) { throw propagate(t); }
    }
    public static int socketTcp() {
        try { return (int) require(SOCKET_TCP).invokeExact(); } catch (Throwable t) { throw propagate(t); }
    }
    public static int bind(int fd, int ipBe, int port) {
        try { return (int) require(BIND).invokeExact(fd, ipBe, port); } catch (Throwable t) { throw propagate(t); }
    }
    public static int listen(int fd, int backlog) {
        try { return (int) require(LISTEN).invokeExact(fd, backlog); } catch (Throwable t) { throw propagate(t); }
    }
    public static int accept(int fd, long peerIpAddr, long peerPortAddr) {
        try { return (int) require(ACCEPT).invokeExact(fd, peerIpAddr, peerPortAddr); } catch (Throwable t) { throw propagate(t); }
    }
    public static long recv(int fd, long bufAddr, long len) {
        if (len < 0L) throw new IllegalArgumentException("Negative recv length: " + len);
        try { return (long) require(RECV).invokeExact(fd, bufAddr, len); } catch (Throwable t) { throw propagate(t); }
    }
    public static long send(int fd, long bufAddr, long len, int flushNow) {
        if (len < 0L) throw new IllegalArgumentException("Negative send length: " + len);
        try { return (long) require(SEND).invokeExact(fd, bufAddr, len, flushNow); } catch (Throwable t) { throw propagate(t); }
    }
    public static int close(int fd) {
        try { return (int) require(CLOSE).invokeExact(fd); } catch (Throwable t) { throw propagate(t); }
    }
    public static int ready(int fd) {
        try { return (int) require(READY).invokeExact(fd); } catch (Throwable t) { throw propagate(t); }
    }
    public static int flushTx() {
        try { return (int) require(FLUSH_TX).invokeExact(); } catch (Throwable t) { throw propagate(t); }
    }
    public static int pollEvents(long outPairsAddr, int maxEvents) {
        try { return (int) require(POLL_EVENTS).invokeExact(outPairsAddr, maxEvents); } catch (Throwable t) { throw propagate(t); }
    }
    public static int idleYield() {
        try { return (int) require(IDLE_YIELD).invokeExact(); } catch (Throwable t) { throw propagate(t); }
    }
    public static int shardListenFd(int shard) {
        if (SHARD_LISTEN_FD == null) return -1;
        try { return (int) SHARD_LISTEN_FD.invokeExact(shard); } catch (Throwable t) { throw propagate(t); }
    }
    public static boolean hasWaitShard() { return WAIT_SHARD != null; }

    public static int waitShard(int shard, long timeoutNs) {
        if (WAIT_SHARD == null) return -1;
        try { return (int) WAIT_SHARD.invokeExact(shard, timeoutNs); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static int wakeupShard(int shard) {
        if (WAKEUP_SHARD == null) return -1;
        try { return (int) WAKEUP_SHARD.invokeExact(shard); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static boolean hasFlushTxShard() { return FLUSH_TX_SHARD != null; }

    public static int flushTxShard(int shard) {
        if (FLUSH_TX_SHARD == null) return flushTx();
        try { return (int) FLUSH_TX_SHARD.invokeExact(shard); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static boolean hasShutdownWr() { return SHUTDOWN_WR != null; }

    public static boolean hasConnect() { return CONNECT != null; }
    public static boolean hasUdp() {
        return SOCKET_UDP != null && BIND_ADDR != null && CONNECT_ADDR != null
                && SENDTO_META != null && RECVFROM_META != null
                && SET_SOCKOPT != null && GET_MTU != null;
    }
    public static boolean hasConnect6() { return CONNECT6 != null; }
    public static boolean hasLocalAddr6() { return LOCAL_ADDR6 != null; }

    public static int socketUdp(int isIpv6) {
        if (SOCKET_UDP == null) return -38;
        try { return (int) SOCKET_UDP.invokeExact(isIpv6); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static int bindAddr(int fd, long ipAddr, int isIpv6, int port) {
        if (BIND_ADDR == null) return -38;
        try { return (int) BIND_ADDR.invokeExact(fd, ipAddr, isIpv6, port); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static int connectAddr(int fd, long ipAddr, int isIpv6, int port) {
        if (CONNECT_ADDR == null) return -38;
        try { return (int) CONNECT_ADDR.invokeExact(fd, ipAddr, isIpv6, port); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static long sendtoMeta(int fd, long bufAddr, long len, long metaAddr) {
        if (len < 0L) throw new IllegalArgumentException("Negative sendtoMeta length: " + len);
        if (SENDTO_META == null) return -38;
        try { return (long) SENDTO_META.invokeExact(fd, bufAddr, len, metaAddr); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static long recvfromMeta(int fd, long bufAddr, long len, long metaAddr) {
        if (len < 0L) throw new IllegalArgumentException("Negative recvfromMeta length: " + len);
        if (RECVFROM_META == null) return -38;
        try { return (long) RECVFROM_META.invokeExact(fd, bufAddr, len, metaAddr); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static int setSockopt(int fd, int level, int opt, long valAddr, long len) {
        if (SET_SOCKOPT == null) return -38;
        try { return (int) SET_SOCKOPT.invokeExact(fd, level, opt, valAddr, len); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static int getMtu(int fd) {
        if (GET_MTU == null) return -38;
        try { return (int) GET_MTU.invokeExact(fd); }
        catch (Throwable t) { throw propagate(t); }
    }

    /**
     * Dials a true IPv6 peer (v8). {@code ip6Addr} points at 16 bytes
     * in wire order. A handshake in progress reports -115
     * (-EINPROGRESS), like {@link #connect}. Returns -38 (-ENOSYS)
     * when the table predates v8.
     */
    public static int connect6(int fd, long ip6Addr, int port) {
        if (CONNECT6 == null) return -38; // -ENOSYS
        try { return (int) CONNECT6.invokeExact(fd, ip6Addr, port); }
        catch (Throwable t) { throw propagate(t); }
    }

    /**
     * Writes the socket's local endpoint in IPv6 form (v8):
     * {@code ip6OutAddr} points at a 16-byte buffer, {@code portAddr}
     * at an int. Returns 0 or a negative errno; -38 when the table
     * predates v8.
     */
    public static int localAddr6(int fd, long ip6OutAddr, long portAddr) {
        if (LOCAL_ADDR6 == null) return -38; // -ENOSYS
        try { return (int) LOCAL_ADDR6.invokeExact(fd, ip6OutAddr, portAddr); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static int connect(int fd, int ipBe, int port) {
        if (CONNECT == null) return -38; // -ENOSYS
        try { return (int) CONNECT.invokeExact(fd, ipBe, port); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static int soError(int fd) {
        if (SO_ERROR == null) return -38; // -ENOSYS
        try { return (int) SO_ERROR.invokeExact(fd); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static boolean hasLocalAddr() { return LOCAL_ADDR != null; }
    public static boolean hasSetReuse() { return SET_REUSE != null; }
    public static boolean hasPendingBytes() { return PENDING_BYTES != null; }

    /** Pending receive-queue byte count for fd (v6); -38 when the op is absent. */
    public static long pendingBytes(int fd) {
        if (PENDING_BYTES == null) return -38; // -ENOSYS
        try { return (long) PENDING_BYTES.invokeExact(fd); }
        catch (Throwable t) { throw propagate(t); }
    }

    /** Writes the local endpoint into the two int addresses; returns 0 or -22. */
    public static int localAddr(int fd, long ipBeAddr, long portAddr) {
        if (LOCAL_ADDR == null) return -38; // -ENOSYS
        try { return (int) LOCAL_ADDR.invokeExact(fd, ipBeAddr, portAddr); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static int setReuse(int fd, int on) {
        if (SET_REUSE == null) return -38; // -ENOSYS
        try { return (int) SET_REUSE.invokeExact(fd, on); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static int shutdownWr(int fd) {
        if (SHUTDOWN_WR == null) return -38; // -ENOSYS
        try { return (int) SHUTDOWN_WR.invokeExact(fd); }
        catch (Throwable t) { throw propagate(t); }
    }

    public static int pollEventsShard(int shard, long outPairsAddr, int maxEvents) {
        if (POLL_EVENTS_SHARD == null) {
            return shard == 0 ? pollEvents(outPairsAddr, maxEvents) : 0;
        }
        try { return (int) POLL_EVENTS_SHARD.invokeExact(shard, outPairsAddr, maxEvents); } catch (Throwable t) { throw propagate(t); }
    }

    private static RuntimeException propagate(Throwable t) {
        if (t instanceof RuntimeException re) return re;
        if (t instanceof Error e) throw e;
        return new RuntimeException(t);
    }
}

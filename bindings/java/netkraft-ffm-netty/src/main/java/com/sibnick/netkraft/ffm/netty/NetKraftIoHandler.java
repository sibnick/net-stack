package com.sibnick.netkraft.ffm.netty;

import com.sibnick.netkraft.ffm.NetKraftFfm;
import io.netty.channel.IoHandle;
import io.netty.channel.IoHandler;
import io.netty.channel.IoHandlerContext;
import io.netty.channel.IoOps;
import io.netty.channel.IoRegistration;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;

public final class NetKraftIoHandler implements IoHandler {
    private static final int MAX_EVENTS = 256;
    private static final int HEAP_SCRATCH_BYTES = 65536;
    private static final int IDLE_TIME_CHECK_STRIDE = 64;
    private static final int BUSY_YIELD_STRIDE = 64;
    private static final long BUSY_POLL_WINDOW_NS = 500_000L;
    private static final long MAX_PARK_NANOS = 200_000L;

    private static final AtomicBoolean ACTIVATED = new AtomicBoolean(false);

    private final int shardId;
    private final int fdStride;
    private final int fdBase;
    private final Arena arena;
    private final MemorySegment eventsSeg;
    private final MemorySegment peerIpSeg;
    private final MemorySegment peerPortSeg;
    private final MemorySegment udpMetaSeg;
    private final MemorySegment addrScratchSeg;
    private final MemorySegment optIntSeg;
    private final MemorySegment heapScratchSeg;

    private final NetKraftIoHandle[] byFd;
    private final int[] pendingReadFds;
    private final int[] pendingReadSwap;
    private final boolean[] pendingReadMark;
    private int pendingReadCount = 0;

    private volatile Thread ioThread;
    private boolean inPollBatch = false;
    private boolean txDirty = false;
    private int idleSpins = 0;
    private int busyLoops = 0;
    private long idleSinceNs = 0L;

    public NetKraftIoHandler(int shardId) {
        NetKraftFfm.ensureAvailable();
        this.shardId = shardId;
        this.fdStride = Math.max(1, NetKraftFfm.fdStride());
        this.fdBase = shardId * this.fdStride;
        this.byFd = new NetKraftIoHandle[this.fdStride];
        this.pendingReadFds = new int[this.fdStride];
        this.pendingReadSwap = new int[this.fdStride];
        this.pendingReadMark = new boolean[this.fdStride];
        this.arena = Arena.ofShared();
        this.eventsSeg = arena.allocate((long) MAX_EVENTS * 8L, 8L);
        this.peerIpSeg = arena.allocate(ValueLayout.JAVA_INT);
        this.peerPortSeg = arena.allocate(ValueLayout.JAVA_INT);
        this.udpMetaSeg = arena.allocate(NetKraftFfm.UDP_META_SIZE, 8L);
        this.addrScratchSeg = arena.allocate(16L, 8L);
        this.optIntSeg = arena.allocate(ValueLayout.JAVA_INT);
        this.heapScratchSeg = arena.allocate(HEAP_SCRATCH_BYTES, 8L);
    }

    private int localIdx(int fd) {
        int idx = fd - fdBase;
        return (idx >= 0 && idx < fdStride) ? idx : -1;
    }

    private long liveAddr(MemorySegment seg) {
        if (!arena.scope().isAlive()) {
            throw new IllegalStateException("NetKraftIoHandler destroyed");
        }
        return seg.address();
    }

    public int shardId() { return shardId; }

    @Override
    public void initialize() {
        ioThread = Thread.currentThread();
        if (ACTIVATED.compareAndSet(false, true)) {
            int rc = NetKraftFfm.activate();
            if (rc != 0) {
                throw new IllegalStateException("NetKraft FFM activate failed: " + rc);
            }
        }
    }

    long peerIpAddr() { return liveAddr(peerIpSeg); }
    long peerPortAddr() { return liveAddr(peerPortSeg); }
    MemorySegment peerIpSeg() { return peerIpSeg; }
    MemorySegment peerPortSeg() { return peerPortSeg; }
    MemorySegment udpMetaSeg() { return udpMetaSeg; }
    long udpMetaAddr() { return liveAddr(udpMetaSeg); }
    MemorySegment addrScratchSeg() { return addrScratchSeg; }
    long addrScratchAddr() { return liveAddr(addrScratchSeg); }
    MemorySegment optIntSeg() { return optIntSeg; }
    long optIntAddr() { return liveAddr(optIntSeg); }
    MemorySegment heapScratchSeg() { return heapScratchSeg; }
    long heapScratchAddr() { return liveAddr(heapScratchSeg); }
    int heapScratchSize() { return HEAP_SCRATCH_BYTES; }
    boolean inPollBatch() { return inPollBatch; }
    void markTxDirty() { txDirty = true; }

    void bindFd(int fd, NetKraftIoHandle handle) {
        int idx = localIdx(fd);
        if (idx >= 0) {
            byFd[idx] = handle;
        } else {
            throw new IllegalArgumentException("NetKraft fd out of range for shard " + shardId + ": " + fd);
        }
    }

    void unbindFd(int fd, NetKraftIoHandle handle) {
        int idx = localIdx(fd);
        if (idx >= 0) {
            if (byFd[idx] == handle) {
                byFd[idx] = null;
            }
            pendingReadMark[idx] = false;
        }
    }

    void markPendingRead(int fd) {
        int idx = localIdx(fd);
        if (idx < 0 || pendingReadMark[idx]) {
            return;
        }
        if (pendingReadCount < pendingReadFds.length) {
            pendingReadMark[idx] = true;
            pendingReadFds[pendingReadCount++] = idx;
        }
    }

    @Override
    public IoRegistration register(IoHandle handle) {
        if (!(handle instanceof NetKraftIoHandle nkHandle)) {
            throw new IllegalArgumentException("Unsupported IoHandle: " + handle);
        }
        nkHandle.onIoRegistered(this);
        int fd = nkHandle.fd();
        if (fd >= 0) {
            bindFd(fd, nkHandle);
        }
        return new NetKraftRegistration(this, nkHandle);
    }

    @Override
    public int run(IoHandlerContext context) {
        if (!arena.scope().isAlive()) {
            return 0;
        }
        ioThread = Thread.currentThread();
        int handled = 0;
        inPollBatch = true;
        try {
            if (pendingReadCount > 0) {
                int count = pendingReadCount;
                pendingReadCount = 0;
                System.arraycopy(pendingReadFds, 0, pendingReadSwap, 0, count);
                for (int i = 0; i < count; i++) {
                    int idx = pendingReadSwap[i];
                    pendingReadMark[idx] = false;
                    NetKraftIoHandle h = byFd[idx];
                    if (h != null) {
                        h.onReadable();
                        handled++;
                    }
                }
            }

            int n = NetKraftFfm.pollEventsShard(shardId, liveAddr(eventsSeg), MAX_EVENTS);
            if (n > 0) {
                for (int i = 0; i < n; i++) {
                    int fd = eventsSeg.get(ValueLayout.JAVA_INT_UNALIGNED, (long) i * 8L);
                    int mask = eventsSeg.get(ValueLayout.JAVA_INT_UNALIGNED, (long) i * 8L + 4L);
                    int idx = localIdx(fd);
                    if (idx < 0) continue;
                    NetKraftIoHandle h = byFd[idx];
                    if (h == null) continue;
                    if ((mask & NetKraftFfm.READY_READABLE) != 0) {
                        h.onReadable();
                        handled++;
                    }
                    if ((mask & NetKraftFfm.READY_ERROR) != 0) {
                        h.onError();
                        handled++;
                    }
                    if ((mask & NetKraftFfm.READY_WRITABLE) != 0 && h.wantsWrite()) {
                        h.onWritable();
                        handled++;
                    }
                }
            }

            if (txDirty) {
                txDirty = false;
                NetKraftFfm.flushTxShard(shardId);
            }
        } finally {
            inPollBatch = false;
        }

        if (handled == 0 && pendingReadCount == 0 && context.canBlock()) {
            idleSpins++;
            if (idleSpins <= IDLE_TIME_CHECK_STRIDE) {
                NetKraftFfm.idleYield();
            } else {
                if (idleSinceNs == 0L) {
                    idleSinceNs = System.nanoTime();
                }
                if ((idleSpins & (IDLE_TIME_CHECK_STRIDE - 1)) != 0) {
                    NetKraftFfm.idleYield();
                } else {
                    long now = System.nanoTime();
                    if (now - idleSinceNs < BUSY_POLL_WINDOW_NS) {
                        NetKraftFfm.idleYield();
                    } else {
                        long park = Math.min(context.delayNanos(now), MAX_PARK_NANOS);
                        if (park > 0L) {
                            if (NetKraftFfm.hasWaitShard()) {
                                int wr = NetKraftFfm.waitShard(shardId, park);
                                if (wr < 0) {
                                    LockSupport.parkNanos(park);
                                }
                            } else {
                                LockSupport.parkNanos(park);
                            }
                        }
                    }
                }
            }
        } else {
            idleSpins = 0;
            idleSinceNs = 0L;
            if (++busyLoops >= BUSY_YIELD_STRIDE) {
                busyLoops = 0;
                NetKraftFfm.idleYield();
            }
        }
        return handled;
    }

    @Override
    public void wakeup() {
        Thread t = ioThread;
        if (t != null && Thread.currentThread() != t) {
            if (NetKraftFfm.hasWaitShard()) {
                NetKraftFfm.wakeupShard(shardId);
            }
            LockSupport.unpark(t);
        }
    }

    @Override
    public boolean isCompatible(Class<? extends IoHandle> handleType) {
        return NetKraftIoHandle.class.isAssignableFrom(handleType);
    }

    @Override
    public void destroy() {
        if (arena.scope().isAlive()) {
            arena.close();
        }
    }

    private static final class NetKraftRegistration implements IoRegistration {
        private final NetKraftIoHandler handler;
        private final NetKraftIoHandle handle;
        private boolean valid = true;

        NetKraftRegistration(NetKraftIoHandler handler, NetKraftIoHandle handle) {
            this.handler = handler;
            this.handle = handle;
        }

        @Override
        @SuppressWarnings("unchecked")
        public <T> T attachment() { return (T) handler; }

        @Override
        public long submit(IoOps ops) { return 0L; }

        @Override
        public boolean isValid() { return valid; }

        @Override
        public boolean cancel() {
            if (!valid) return false;
            valid = false;
            int fd = handle.fd();
            if (fd >= 0) {
                handler.unbindFd(fd, handle);
            }
            return true;
        }
    }
}

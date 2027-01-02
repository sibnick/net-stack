package com.sibnick.netkraft.ffm.netty;

import com.sibnick.netkraft.ffm.NetKraftFfm;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.ByteBufAllocator;
import io.netty.channel.AbstractChannel;
import io.netty.channel.AddressedEnvelope;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelMetadata;
import io.netty.channel.ChannelOutboundBuffer;
import io.netty.channel.ChannelPromise;
import io.netty.channel.EventLoop;
import io.netty.channel.IoEventLoop;
import io.netty.channel.IoRegistration;
import io.netty.channel.RecvByteBufAllocator;
import io.netty.channel.socket.DatagramChannel;
import io.netty.channel.socket.DatagramChannelConfig;
import io.netty.channel.socket.DatagramPacket;
import io.netty.channel.socket.InternetProtocolFamily;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.SocketAddress;
import java.net.UnknownHostException;

/**
 * Netty 4.2 {@link DatagramChannel} backed directly by NetKraft FFM v7/v8 UDP slots.
 */
public final class NetKraftDatagramChannel extends AbstractChannel implements DatagramChannel {
    private static final ChannelMetadata METADATA = new ChannelMetadata(true, 16);

    private final boolean isIpv6;
    private final NetKraftDatagramChannelConfig config;
    private final NetKraftIoHandle ioHandle = new DatagramIoHandle();

    private volatile int fd;
    private volatile boolean bound;
    private volatile boolean connected;
    private volatile InetSocketAddress localAddr;
    private volatile InetSocketAddress remoteAddr;
    private NetKraftIoHandler handler;
    private IoRegistration registration;
    private boolean readPending;
    private boolean writePending;

    public NetKraftDatagramChannel() {
        this(InternetProtocolFamily.IPv4);
    }

    public NetKraftDatagramChannel(InternetProtocolFamily family) {
        super(null);
        NetKraftFfm.ensureAvailable();
        if (!NetKraftFfm.hasUdp()) {
            throw new UnsupportedOperationException("NetKraft FFM runtime does not export UDP slots");
        }
        this.isIpv6 = (family == InternetProtocolFamily.IPv6);
        int created = NetKraftFfm.socketUdp(this.isIpv6 ? 1 : 0);
        if (created < 0) {
            throw new IllegalStateException("NetKraftFfm.socketUdp failed: " + created);
        }
        this.fd = created;
        this.config = new NetKraftDatagramChannelConfig(this);
    }

    /**
     * Wraps an existing shard-pinned or replica NetKraft UDP descriptor.
     */
    public NetKraftDatagramChannel(int existingFd, InternetProtocolFamily family) {
        super(null);
        if (existingFd < 0) {
            throw new IllegalArgumentException("Invalid UDP descriptor: " + existingFd);
        }
        this.isIpv6 = (family == InternetProtocolFamily.IPv6);
        this.fd = existingFd;
        this.config = new NetKraftDatagramChannelConfig(this);
    }

    public int shardId() {
        int f = fd;
        return f >= 0 ? NetKraftFfm.shardOfFd(f) : 0;
    }

    public boolean isIpv6() {
        return isIpv6;
    }

    void applyReuseAddr(boolean on) {
        applyIntSockopt(NetKraftFfm.SOL_SOCKET, NetKraftFfm.SO_REUSEADDR, on ? 1 : 0);
    }

    void applyReusePort(boolean on) {
        applyIntSockopt(NetKraftFfm.SOL_SOCKET, NetKraftFfm.SO_REUSEPORT, on ? 1 : 0);
    }

    private void applyIntSockopt(int level, int opt, int val) {
        int f = fd;
        if (f < 0 || !NetKraftFfm.hasUdp()) {
            return;
        }
        if (handler != null) {
            handler.optIntSeg().set(ValueLayout.JAVA_INT_UNALIGNED, 0L, val);
            NetKraftFfm.setSockopt(f, level, opt, handler.optIntAddr(), 4L);
        } else {
            try (Arena tmp = Arena.ofConfined()) {
                MemorySegment seg = tmp.allocate(ValueLayout.JAVA_INT);
                seg.set(ValueLayout.JAVA_INT_UNALIGNED, 0L, val);
                NetKraftFfm.setSockopt(f, level, opt, seg.address(), 4L);
            }
        }
    }

    @Override public DatagramChannelConfig config() { return config; }
    @Override public ChannelMetadata metadata() { return METADATA; }
    @Override public boolean isOpen() { return fd >= 0; }
    @Override public boolean isActive() { return fd >= 0 && (bound || connected || config.isActiveOnOpen()); }
    @Override public boolean isConnected() { return fd >= 0 && connected; }
    @Override public InetSocketAddress localAddress() { return (InetSocketAddress) super.localAddress(); }
    @Override public InetSocketAddress remoteAddress() { return (InetSocketAddress) super.remoteAddress(); }
    @Override protected SocketAddress localAddress0() { return localAddr; }
    @Override protected SocketAddress remoteAddress0() { return remoteAddr; }
    @Override protected AbstractUnsafe newUnsafe() { return new DatagramUnsafe(); }

    @Override
    protected boolean isCompatible(EventLoop loop) {
        return loop instanceof IoEventLoop ioLoop && ioLoop.isCompatible(NetKraftIoHandle.class);
    }

    @Override
    protected void doRegister(ChannelPromise promise) {
        IoEventLoop loop = (IoEventLoop) eventLoop();
        loop.register(ioHandle).addListener(f -> {
            if (f.isSuccess()) {
                registration = (IoRegistration) f.getNow();
                promise.setSuccess();
            } else {
                promise.setFailure(f.cause());
            }
        });
    }

    @Override
    protected void doBind(SocketAddress localAddress) throws Exception {
        InetSocketAddress isa = (InetSocketAddress) localAddress;
        int f = fd;
        if (f < 0) {
            throw new IOException("Datagram channel is closed");
        }
        if (config.isReuseAddress()) {
            applyReuseAddr(true);
        }
        if (config.isReusePort()) {
            applyReusePort(true);
        }
        int port = isa.getPort();
        int rc;
        if (handler != null) {
            int v6 = writeAddr(handler.addrScratchSeg(), isa.getAddress(), isIpv6);
            rc = NetKraftFfm.bindAddr(f, handler.addrScratchAddr(), v6, port);
        } else {
            try (Arena tmp = Arena.ofConfined()) {
                MemorySegment seg = tmp.allocate(16L, 8L);
                int v6 = writeAddr(seg, isa.getAddress(), isIpv6);
                rc = NetKraftFfm.bindAddr(f, seg.address(), v6, port);
            }
        }
        if (rc != 0) {
            throw new IOException("NetKraftFfm.bindAddr failed: " + rc);
        }
        this.bound = true;
        refreshLocalAddress(isa);
        if (handler != null) {
            handler.bindFd(f, ioHandle);
        }
    }

    @Override
    protected void doDisconnect() throws Exception {
        int f = fd;
        if (f < 0) {
            return;
        }
        int rc;
        if (handler != null) {
            handler.addrScratchSeg().fill((byte) 0);
            rc = NetKraftFfm.connectAddr(f, handler.addrScratchAddr(), isIpv6 ? 1 : 0, 0);
        } else {
            try (Arena tmp = Arena.ofConfined()) {
                MemorySegment seg = tmp.allocate(16L, 8L);
                seg.fill((byte) 0);
                rc = NetKraftFfm.connectAddr(f, seg.address(), isIpv6 ? 1 : 0, 0);
            }
        }
        if (rc != 0) {
            throw new IOException("NetKraftFfm.connectAddr disconnect failed: " + rc);
        }
        this.connected = false;
        this.remoteAddr = null;
    }

    private void refreshLocalAddress(InetSocketAddress fallback) {
        int f = fd;
        if (f < 0) {
            this.localAddr = fallback;
            return;
        }
        if (isIpv6 && NetKraftFfm.hasLocalAddr6()) {
            try (Arena tmp = Arena.ofConfined()) {
                MemorySegment ipSeg = tmp.allocate(16L, 8L);
                MemorySegment portSeg = tmp.allocate(ValueLayout.JAVA_INT);
                if (NetKraftFfm.localAddr6(f, ipSeg.address(), portSeg.address()) == 0) {
                    int p = portSeg.get(ValueLayout.JAVA_INT_UNALIGNED, 0L);
                    byte[] bytes = ipSeg.toArray(ValueLayout.JAVA_BYTE);
                    this.localAddr = new InetSocketAddress(InetAddress.getByAddress(bytes), p);
                    return;
                }
            } catch (UnknownHostException ignored) {
            }
        }
        if (NetKraftFfm.hasLocalAddr()) {
            try (Arena tmp = Arena.ofConfined()) {
                MemorySegment ipSeg = tmp.allocate(ValueLayout.JAVA_INT);
                MemorySegment portSeg = tmp.allocate(ValueLayout.JAVA_INT);
                if (NetKraftFfm.localAddr(f, ipSeg.address(), portSeg.address()) == 0) {
                    int ipBe = ipSeg.get(ValueLayout.JAVA_INT_UNALIGNED, 0L);
                    int p = portSeg.get(ValueLayout.JAVA_INT_UNALIGNED, 0L);
                    this.localAddr = NetKraftServerChannel.toInetSocketAddress(ipBe, p);
                    return;
                }
            }
        }
        if (fallback != null) {
            this.localAddr = fallback;
        }
    }

    @Override
    protected void doBeginRead() {
        readPending = true;
        if (isOpen() && handler != null) {
            int r = NetKraftFfm.ready(fd);
            if ((r & (NetKraftFfm.READY_READABLE | NetKraftFfm.READY_ERROR)) != 0) {
                handler.markPendingRead(fd);
            }
        }
    }

    private void onReadable() {
        int f = fd;
        if (f < 0 || !readPending || handler == null) {
            return;
        }
        RecvByteBufAllocator.Handle allocHandle = unsafe().recvBufAllocHandle();
        allocHandle.reset(config);
        ByteBufAllocator allocator = config.getAllocator();
        MemorySegment metaSeg = handler.udpMetaSeg();
        long metaAddr = handler.udpMetaAddr();
        Throwable readErr = null;
        boolean readAny = false;
        boolean continueReading = false;
        try {
            do {
                ByteBuf buf = allocHandle.allocate(allocator);
                boolean fired = false;
                try {
                    int writable = buf.writableBytes();
                    long n;
                    metaSeg.set(ValueLayout.JAVA_BYTE, NetKraftFfm.UDP_META_OFF_FLAGS, (byte) 0);
                    if (buf.hasMemoryAddress()) {
                        n = NetKraftFfm.recvfromMeta(f, buf.memoryAddress() + buf.writerIndex(), writable, metaAddr);
                    } else {
                        int cap = Math.min(writable, handler.heapScratchSize());
                        n = NetKraftFfm.recvfromMeta(f, handler.heapScratchAddr(), cap, metaAddr);
                        if (n > 0L) {
                            byte[] tmp = handler.heapScratchSeg().asSlice(0L, n).toArray(ValueLayout.JAVA_BYTE);
                            buf.writeBytes(tmp);
                        }
                    }
                    if (n >= 0L) {
                        if (buf.hasMemoryAddress() && n > 0L) {
                            buf.writerIndex(buf.writerIndex() + (int) n);
                        }
                        InetSocketAddress sender = readMetaAddress(metaSeg,
                                NetKraftFfm.UDP_META_OFF_PEER_IP, NetKraftFfm.UDP_META_OFF_PEER_PORT);
                        InetSocketAddress recipient = readMetaAddress(metaSeg,
                                NetKraftFfm.UDP_META_OFF_LOCAL_IP, NetKraftFfm.UDP_META_OFF_LOCAL_PORT);
                        readAny = true;
                        allocHandle.incMessagesRead(1);
                        allocHandle.lastBytesRead((int) n);
                        fired = true;
                        pipeline().fireChannelRead(new DatagramPacket(buf, recipient, sender));
                    } else {
                        buf.release();
                        fired = true;
                        if (n != NetKraftFfm.EAGAIN) {
                            readErr = new IOException("NetKraftFfm.recvfromMeta failed: " + n);
                        }
                        break;
                    }
                } finally {
                    if (!fired) {
                        buf.release();
                    }
                }
                continueReading = allocHandle.continueReading();
            } while (continueReading && readPending && isOpen());
        } catch (Throwable t) {
            readErr = t;
        } finally {
            allocHandle.readComplete();
            if (!config.isAutoRead()) {
                readPending = false;
            }
            if (readAny) {
                pipeline().fireChannelReadComplete();
            }
        }
        if (readErr != null) {
            pipeline().fireExceptionCaught(readErr);
        } else if (continueReading && readPending && isOpen()) {
            int r = NetKraftFfm.ready(f);
            if ((r & NetKraftFfm.READY_READABLE) != 0) {
                handler.markPendingRead(f);
            }
        }
    }

    private void onWritable() {
        if (writePending && isOpen()) {
            writePending = false;
            ((DatagramUnsafe) unsafe()).forceFlush0();
        }
    }

    private void onError() {
        if (isOpen()) {
            pipeline().fireExceptionCaught(new IOException("NetKraft UDP socket error on fd " + fd));
        }
    }

    @Override
    protected void doWrite(ChannelOutboundBuffer in) throws Exception {
        int f = fd;
        if (f < 0) {
            throw new IOException("Datagram channel is closed");
        }
        if (handler == null) {
            throw new IOException("NetKraftDatagramChannel is not registered with an IoHandler");
        }
        writePending = false;
        MemorySegment metaSeg = handler.udpMetaSeg();
        long metaAddr = handler.udpMetaAddr();
        int flags = (handler.inPollBatch() && NetKraftFfm.hasFlushTxShard()) ? NetKraftFfm.UDP_META_NOFLUSH : 0;
        int tos = config.getTrafficClass() & 0xFF;
        int ttl = Math.max(0, Math.min(255, config.getTimeToLive()));

        int maxMessages = Math.max(1, config.getWriteSpinCount());
        for (int i = 0; i < maxMessages; i++) {
            Object msg = in.current();
            if (msg == null) {
                return;
            }
            ByteBuf data;
            InetSocketAddress recipient;
            if (msg instanceof AddressedEnvelope<?, ?> env && env.content() instanceof ByteBuf b) {
                data = b;
                recipient = (InetSocketAddress) env.recipient();
            } else if (msg instanceof ByteBuf b) {
                data = b;
                recipient = null;
            } else {
                throw new UnsupportedOperationException("Unsupported outbound UDP message: " + msg);
            }
            if (recipient == null) {
                recipient = this.remoteAddr;
            }
            if (recipient == null) {
                throw new IOException("No recipient specified for unconnected DatagramChannel");
            }

            metaSeg.fill((byte) 0);
            int dstV6 = writeAddr(metaSeg.asSlice(NetKraftFfm.UDP_META_OFF_PEER_IP, 16L),
                    recipient.getAddress(), isIpv6);
            metaSeg.set(ValueLayout.JAVA_BYTE, NetKraftFfm.UDP_META_OFF_IS_IPV6, (byte) dstV6);
            metaSeg.set(ValueLayout.JAVA_BYTE, NetKraftFfm.UDP_META_OFF_TOS, (byte) tos);
            metaSeg.set(ValueLayout.JAVA_BYTE, NetKraftFfm.UDP_META_OFF_TTL, (byte) ttl);
            metaSeg.set(ValueLayout.JAVA_BYTE, NetKraftFfm.UDP_META_OFF_FLAGS, (byte) flags);
            metaSeg.set(ValueLayout.JAVA_SHORT_UNALIGNED, NetKraftFfm.UDP_META_OFF_PEER_PORT,
                    (short) recipient.getPort());

            int readable = data.readableBytes();
            long written;
            if (readable == 0) {
                written = NetKraftFfm.sendtoMeta(f, 0L, 0L, metaAddr);
            } else if (data.hasMemoryAddress()) {
                written = NetKraftFfm.sendtoMeta(f, data.memoryAddress() + data.readerIndex(), readable, metaAddr);
            } else {
                if (readable > handler.heapScratchSize()) {
                    throw new IOException("Datagram exceeds scratch buffer size: " + readable);
                }
                MemorySegment scratch = handler.heapScratchSeg();
                data.getBytes(data.readerIndex(), scratch.asByteBuffer().limit(readable));
                written = NetKraftFfm.sendtoMeta(f, handler.heapScratchAddr(), readable, metaAddr);
            }
            if (written >= 0L) {
                handler.markTxDirty();
                if (!this.bound) {
                    this.bound = true;
                    refreshLocalAddress(null);
                }
                in.remove();
            } else if (written == NetKraftFfm.EAGAIN) {
                writePending = true;
                return;
            } else {
                throw new IOException("NetKraftFfm.sendtoMeta failed: " + written);
            }
        }
        if (in.current() != null) {
            writePending = true;
        }
    }

    @Override
    protected void doDeregister() {
        IoRegistration reg = registration;
        registration = null;
        if (reg != null) {
            reg.cancel();
        }
    }

    @Override
    protected void doClose() {
        int f = this.fd;
        this.fd = -1;
        this.bound = false;
        this.connected = false;
        this.readPending = false;
        this.writePending = false;
        this.remoteAddr = null;
        if (f >= 0) {
            if (handler != null) {
                handler.unbindFd(f, ioHandle);
            }
            NetKraftFfm.close(f);
        }
    }

    private static int writeAddr(MemorySegment dst16, InetAddress addr, boolean defaultV6) {
        dst16.fill((byte) 0);
        if (addr == null) {
            return defaultV6 ? 1 : 0;
        }
        byte[] raw = addr.getAddress();
        if (addr instanceof Inet6Address || raw.length == 16) {
            // Unwrap IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) to IPv4 bytes 0..3.
            boolean v4Mapped = true;
            for (int i = 0; i < 10; i++) {
                if (raw[i] != 0) {
                    v4Mapped = false;
                    break;
                }
            }
            if (v4Mapped && (raw[10] & 0xFF) == 0xFF && (raw[11] & 0xFF) == 0xFF) {
                MemorySegment.copy(raw, 12, dst16, ValueLayout.JAVA_BYTE, 0L, 4);
                return 0;
            }
            MemorySegment.copy(raw, 0, dst16, ValueLayout.JAVA_BYTE, 0L, 16);
            return 1;
        }
        if (addr instanceof Inet4Address || raw.length == 4) {
            MemorySegment.copy(raw, 0, dst16, ValueLayout.JAVA_BYTE, 0L, 4);
            return 0;
        }
        return defaultV6 ? 1 : 0;
    }

    private static InetSocketAddress readMetaAddress(MemorySegment metaSeg, long ipOff, long portOff) {
        boolean v6 = metaSeg.get(ValueLayout.JAVA_BYTE, NetKraftFfm.UDP_META_OFF_IS_IPV6) != 0;
        int port = metaSeg.get(ValueLayout.JAVA_SHORT_UNALIGNED, portOff) & 0xFFFF;
        byte[] ip = new byte[v6 ? 16 : 4];
        MemorySegment.copy(metaSeg, ValueLayout.JAVA_BYTE, ipOff, ip, 0, ip.length);
        try {
            return new InetSocketAddress(InetAddress.getByAddress(ip), port);
        } catch (UnknownHostException e) {
            return new InetSocketAddress(port);
        }
    }

    private ChannelFuture unsupportedMulticast(ChannelPromise promise) {
        promise.setFailure(new UnsupportedOperationException("Multicast is not supported by NetKraft FFM UDP"));
        return promise;
    }

    @Override public ChannelFuture joinGroup(InetAddress multicastAddress) { return joinGroup(multicastAddress, newPromise()); }
    @Override public ChannelFuture joinGroup(InetAddress multicastAddress, ChannelPromise promise) { return unsupportedMulticast(promise); }
    @Override public ChannelFuture joinGroup(InetSocketAddress multicastAddress, NetworkInterface networkInterface) { return joinGroup(multicastAddress, networkInterface, newPromise()); }
    @Override public ChannelFuture joinGroup(InetSocketAddress multicastAddress, NetworkInterface networkInterface, ChannelPromise promise) { return unsupportedMulticast(promise); }
    @Override public ChannelFuture joinGroup(InetAddress multicastAddress, NetworkInterface networkInterface, InetAddress source) { return joinGroup(multicastAddress, networkInterface, source, newPromise()); }
    @Override public ChannelFuture joinGroup(InetAddress multicastAddress, NetworkInterface networkInterface, InetAddress source, ChannelPromise promise) { return unsupportedMulticast(promise); }
    @Override public ChannelFuture leaveGroup(InetAddress multicastAddress) { return leaveGroup(multicastAddress, newPromise()); }
    @Override public ChannelFuture leaveGroup(InetAddress multicastAddress, ChannelPromise promise) { return unsupportedMulticast(promise); }
    @Override public ChannelFuture leaveGroup(InetSocketAddress multicastAddress, NetworkInterface networkInterface) { return leaveGroup(multicastAddress, networkInterface, newPromise()); }
    @Override public ChannelFuture leaveGroup(InetSocketAddress multicastAddress, NetworkInterface networkInterface, ChannelPromise promise) { return unsupportedMulticast(promise); }
    @Override public ChannelFuture leaveGroup(InetAddress multicastAddress, NetworkInterface networkInterface, InetAddress source) { return leaveGroup(multicastAddress, networkInterface, source, newPromise()); }
    @Override public ChannelFuture leaveGroup(InetAddress multicastAddress, NetworkInterface networkInterface, InetAddress source, ChannelPromise promise) { return unsupportedMulticast(promise); }
    @Override public ChannelFuture block(InetAddress multicastAddress, NetworkInterface networkInterface, InetAddress sourceToBlock) { return block(multicastAddress, networkInterface, sourceToBlock, newPromise()); }
    @Override public ChannelFuture block(InetAddress multicastAddress, NetworkInterface networkInterface, InetAddress sourceToBlock, ChannelPromise promise) { return unsupportedMulticast(promise); }
    @Override public ChannelFuture block(InetAddress multicastAddress, InetAddress sourceToBlock) { return block(multicastAddress, sourceToBlock, newPromise()); }
    @Override public ChannelFuture block(InetAddress multicastAddress, InetAddress sourceToBlock, ChannelPromise promise) { return unsupportedMulticast(promise); }

    private final class DatagramUnsafe extends AbstractUnsafe {
        @Override
        public void connect(SocketAddress remoteAddress, SocketAddress localAddress, ChannelPromise promise) {
            if (!promise.setUncancellable() || !ensureOpen(promise)) {
                return;
            }
            try {
                boolean wasActive = isActive();
                if (localAddress != null) {
                    doBind(localAddress);
                }
                InetSocketAddress rem = (InetSocketAddress) remoteAddress;
                int rc;
                if (handler != null) {
                    int v6 = writeAddr(handler.addrScratchSeg(), rem.getAddress(), isIpv6);
                    rc = NetKraftFfm.connectAddr(fd, handler.addrScratchAddr(), v6, rem.getPort());
                } else {
                    try (Arena tmp = Arena.ofConfined()) {
                        MemorySegment seg = tmp.allocate(16L, 8L);
                        int v6 = writeAddr(seg, rem.getAddress(), isIpv6);
                        rc = NetKraftFfm.connectAddr(fd, seg.address(), v6, rem.getPort());
                    }
                }
                if (rc != 0) {
                    throw new IOException("NetKraftFfm.connectAddr failed: " + rc);
                }
                remoteAddr = rem;
                connected = true;
                bound = true;
                refreshLocalAddress(null);
                if (handler != null) {
                    handler.bindFd(fd, ioHandle);
                }
                safeSetSuccess(promise);
                if (!wasActive && isActive()) {
                    pipeline().fireChannelActive();
                }
            } catch (Throwable t) {
                safeSetFailure(promise, t);
                closeIfClosed();
            }
        }

        void forceFlush0() {
            super.flush0();
        }
    }

    private final class DatagramIoHandle implements NetKraftIoHandle {
        @Override public int fd() { return fd; }
        @Override public void onReadable() { NetKraftDatagramChannel.this.onReadable(); }
        @Override public void onWritable() { NetKraftDatagramChannel.this.onWritable(); }
        @Override public void onError() { NetKraftDatagramChannel.this.onError(); }
        @Override public boolean wantsWrite() { return writePending; }
        @Override public void onIoRegistered(NetKraftIoHandler h) { handler = h; }
    }
}

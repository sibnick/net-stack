package com.sibnick.netkraft.ffm.netty;

import com.sibnick.netkraft.ffm.NetKraftFfm;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.ByteBufAllocator;
import io.netty.channel.AbstractChannel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelMetadata;
import io.netty.channel.ChannelOption;
import io.netty.channel.ChannelOutboundBuffer;
import io.netty.channel.ChannelPromise;
import io.netty.channel.DefaultChannelConfig;
import io.netty.channel.EventLoop;
import io.netty.channel.IoEventLoop;
import io.netty.channel.IoRegistration;
import io.netty.channel.MessageSizeEstimator;
import io.netty.channel.RecvByteBufAllocator;
import io.netty.channel.WriteBufferWaterMark;
import io.netty.channel.socket.ChannelInputShutdownEvent;
import io.netty.channel.socket.ChannelInputShutdownReadComplete;
import io.netty.channel.socket.ServerSocketChannel;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.SocketChannelConfig;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Map;

public final class NetKraftSocketChannel extends AbstractChannel implements SocketChannel {
    private static final ChannelMetadata METADATA = new ChannelMetadata(false, 16);

    private final SocketConfig config;
    private final InetSocketAddress localAddr;
    private final InetSocketAddress remoteAddr;
    private final NetKraftIoHandle ioHandle = new SocketIoHandle();
    private final int shardId;

    private int fd;
    private NetKraftIoHandler handler;
    private IoRegistration registration;
    private boolean readPending;
    private boolean writePending;
    private boolean inputShutdown;
    private boolean outputShutdown;

    NetKraftSocketChannel(NetKraftServerChannel parent, int fd, InetSocketAddress localAddr, InetSocketAddress remoteAddr) {
        super(parent);
        this.fd = fd;
        this.shardId = NetKraftFfm.shardOfFd(fd);
        this.localAddr = localAddr;
        this.remoteAddr = remoteAddr;
        this.config = new SocketConfig(this);
    }

    public int shardId() { return shardId; }

    @Override public ServerSocketChannel parent() { return (ServerSocketChannel) super.parent(); }
    @Override public SocketChannelConfig config() { return config; }
    @Override public ChannelMetadata metadata() { return METADATA; }
    @Override public boolean isOpen() { return fd >= 0; }
    @Override public boolean isActive() { return fd >= 0; }
    @Override public InetSocketAddress localAddress() { return (InetSocketAddress) super.localAddress(); }
    @Override public InetSocketAddress remoteAddress() { return (InetSocketAddress) super.remoteAddress(); }
    @Override protected SocketAddress localAddress0() { return localAddr; }
    @Override protected SocketAddress remoteAddress0() { return remoteAddr; }
    @Override protected AbstractUnsafe newUnsafe() { return new NetKraftUnsafe(); }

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
    protected void doBind(SocketAddress localAddress) {
        throw new UnsupportedOperationException("accepted socket is already bound");
    }

    @Override
    protected void doDisconnect() { doClose(); }

    @Override
    protected void doBeginRead() {
        readPending = true;
        if (isActive() && handler != null) {
            int r = NetKraftFfm.ready(fd);
            if ((r & (NetKraftFfm.READY_READABLE | NetKraftFfm.READY_ERROR)) != 0) {
                handler.markPendingRead(fd);
            }
        }
    }

    private void onReadable() {
        if (!isActive() || inputShutdown || !readPending) {
            return;
        }
        RecvByteBufAllocator.Handle allocHandle = unsafe().recvBufAllocHandle();
        allocHandle.reset(config);
        ByteBufAllocator allocator = config.getAllocator();
        boolean closedByPeer = false;
        Throwable readErr = null;
        long lastRead = 0L;
        boolean readAny = false;
        boolean continueReading = false;
        try {
            do {
                ByteBuf buf = allocHandle.allocate(allocator);
                boolean fired = false;
                try {
                    int writable = buf.writableBytes();
                    long n;
                    if (buf.hasMemoryAddress()) {
                        n = NetKraftFfm.recv(fd, buf.memoryAddress() + buf.writerIndex(), writable);
                    } else {
                        if (handler == null) {
                            throw new IOException("NetKraftSocketChannel is not registered with an IoHandler");
                        }
                        int cap = Math.min(writable, handler.heapScratchSize());
                        n = NetKraftFfm.recv(fd, handler.heapScratchAddr(), cap);
                        if (n > 0L) {
                            byte[] tmp = handler.heapScratchSeg().asSlice(0L, n).toArray(ValueLayout.JAVA_BYTE);
                            buf.writeBytes(tmp);
                        }
                    }
                    if (n > 0L) {
                        if (buf.hasMemoryAddress()) {
                            buf.writerIndex(buf.writerIndex() + (int) n);
                        }
                        lastRead = n;
                        readAny = true;
                        allocHandle.incMessagesRead(1);
                        allocHandle.lastBytesRead((int) n);
                        fired = true;
                        pipeline().fireChannelRead(buf);
                    } else {
                        buf.release();
                        fired = true;
                        lastRead = n;
                        if (n == 0L) {
                            closedByPeer = true;
                        } else if (n != NetKraftFfm.EAGAIN) {
                            readErr = new IOException("NetKraftFfm.recv failed: " + n);
                        }
                        break;
                    }
                } finally {
                    if (!fired) {
                        buf.release();
                    }
                }
                continueReading = allocHandle.continueReading();
            } while (continueReading && readPending && isActive() && !inputShutdown);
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
            unsafe().close(voidPromise());
        } else if (closedByPeer) {
            inputShutdown = true;
            if (config.isAllowHalfClosure()) {
                readPending = false;
                pipeline().fireUserEventTriggered(ChannelInputShutdownEvent.INSTANCE);
                pipeline().fireUserEventTriggered(ChannelInputShutdownReadComplete.INSTANCE);
            } else {
                unsafe().close(voidPromise());
            }
        } else if (continueReading && lastRead > 0L && readPending && isActive() && handler != null) {
            handler.markPendingRead(fd);
        }
    }

    private void onError() {
        if (!isActive()) {
            return;
        }
        if (readPending && !inputShutdown) {
            onReadable();
        }
        if (isActive()) {
            pipeline().fireExceptionCaught(new IOException("NetKraft socket error on fd " + fd));
            unsafe().close(voidPromise());
        }
    }

    @Override
    protected void doWrite(ChannelOutboundBuffer in) throws Exception {
        if (outputShutdown) {
            throw new IOException("Channel output is shut down");
        }
        writePending = false;
        int flushNow = (handler != null && handler.inPollBatch() && NetKraftFfm.hasFlushTxShard()) ? 0 : 1;
        int writeSpinCount = Math.max(1, config.getWriteSpinCount());
        for (int spin = 0; spin < writeSpinCount; spin++) {
            Object msg = in.current();
            if (msg == null) return;
            if (!(msg instanceof ByteBuf buf)) {
                throw new UnsupportedOperationException("Unsupported outbound message: " + msg);
            }
            int readable = buf.readableBytes();
            if (readable == 0) {
                in.remove();
                continue;
            }
            long written;
            if (buf.hasMemoryAddress()) {
                written = NetKraftFfm.send(fd, buf.memoryAddress() + buf.readerIndex(), readable, flushNow);
            } else {
                if (handler == null) {
                    throw new IOException("NetKraftSocketChannel is not registered with an IoHandler");
                }
                int cap = Math.min(readable, handler.heapScratchSize());
                MemorySegment seg = handler.heapScratchSeg();
                buf.getBytes(buf.readerIndex(), seg.asByteBuffer().limit(cap));
                written = NetKraftFfm.send(fd, handler.heapScratchAddr(), cap, flushNow);
            }
            if (written > 0L) {
                if (handler != null) {
                    handler.markTxDirty();
                }
                in.removeBytes(written);
            } else if (written == 0L || written == NetKraftFfm.EAGAIN) {
                writePending = true;
                return;
            } else {
                throw new IOException("NetKraftFfm.send failed: " + written);
            }
        }
        if (in.current() != null) {
            writePending = true;
        }
    }

    private void onWritable() {
        if (writePending && isActive()) {
            writePending = false;
            ((NetKraftUnsafe) unsafe()).forceFlush0();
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
        this.readPending = false;
        this.writePending = false;
        this.inputShutdown = true;
        this.outputShutdown = true;
        if (f >= 0) {
            if (handler != null) {
                handler.unbindFd(f, ioHandle);
            }
            NetKraftFfm.close(f);
        }
    }

    @Override public boolean isInputShutdown() { return inputShutdown || !isActive(); }
    @Override public ChannelFuture shutdownInput() { return shutdownInput(newPromise()); }
    @Override public ChannelFuture shutdownInput(ChannelPromise promise) {
        inputShutdown = true;
        readPending = false;
        promise.setSuccess();
        return promise;
    }

    @Override public boolean isOutputShutdown() { return outputShutdown || !isActive(); }
    @Override public ChannelFuture shutdownOutput() { return shutdownOutput(newPromise()); }
    @Override public ChannelFuture shutdownOutput(ChannelPromise promise) {
        outputShutdown = true;
        if (fd >= 0 && NetKraftFfm.hasShutdownWr()) {
            int rc = NetKraftFfm.shutdownWr(fd);
            if (rc < 0 && rc != -32) { // ignore -EPIPE if already closed
                promise.setFailure(new IOException("NetKraftFfm.shutdownWr failed: " + rc));
                return promise;
            }
        }
        if (inputShutdown) {
            return close(promise);
        }
        promise.setSuccess();
        return promise;
    }

    @Override public boolean isShutdown() { return isInputShutdown() && isOutputShutdown(); }
    @Override public ChannelFuture shutdown() { return shutdown(newPromise()); }
    @Override public ChannelFuture shutdown(ChannelPromise promise) {
        inputShutdown = true;
        outputShutdown = true;
        return close(promise);
    }

    private final class NetKraftUnsafe extends AbstractUnsafe {
        @Override
        public void connect(SocketAddress remoteAddress, SocketAddress localAddress, ChannelPromise promise) {
            promise.setFailure(new UnsupportedOperationException("NetKraft FFM outbound connect not supported"));
        }

        void forceFlush0() { super.flush0(); }
    }

    private final class SocketConfig extends DefaultChannelConfig implements SocketChannelConfig {
        private volatile boolean tcpNoDelay = true;
        private volatile boolean reuseAddress = true;
        private volatile boolean keepAlive = false;
        private volatile int soLinger = -1;
        private volatile int sendBufferSize = 65536;
        private volatile int receiveBufferSize = 65536;
        private volatile int trafficClass = 0;
        private volatile boolean allowHalfClosure = false;

        SocketConfig(NetKraftSocketChannel channel) { super(channel); }

        @Override public Map<ChannelOption<?>, Object> getOptions() {
            return getOptions(super.getOptions(), ChannelOption.SO_RCVBUF, ChannelOption.SO_SNDBUF,
                    ChannelOption.TCP_NODELAY, ChannelOption.SO_KEEPALIVE, ChannelOption.SO_REUSEADDR,
                    ChannelOption.SO_LINGER, ChannelOption.IP_TOS, ChannelOption.ALLOW_HALF_CLOSURE);
        }
        @Override @SuppressWarnings("unchecked")
        public <T> T getOption(ChannelOption<T> option) {
            if (option == ChannelOption.SO_RCVBUF) return (T) Integer.valueOf(getReceiveBufferSize());
            if (option == ChannelOption.SO_SNDBUF) return (T) Integer.valueOf(getSendBufferSize());
            if (option == ChannelOption.TCP_NODELAY) return (T) Boolean.valueOf(isTcpNoDelay());
            if (option == ChannelOption.SO_KEEPALIVE) return (T) Boolean.valueOf(isKeepAlive());
            if (option == ChannelOption.SO_REUSEADDR) return (T) Boolean.valueOf(isReuseAddress());
            if (option == ChannelOption.SO_LINGER) return (T) Integer.valueOf(getSoLinger());
            if (option == ChannelOption.IP_TOS) return (T) Integer.valueOf(getTrafficClass());
            if (option == ChannelOption.ALLOW_HALF_CLOSURE) return (T) Boolean.valueOf(isAllowHalfClosure());
            return super.getOption(option);
        }
        @Override
        public <T> boolean setOption(ChannelOption<T> option, T value) {
            validate(option, value);
            if (option == ChannelOption.SO_RCVBUF) setReceiveBufferSize((Integer) value);
            else if (option == ChannelOption.SO_SNDBUF) setSendBufferSize((Integer) value);
            else if (option == ChannelOption.TCP_NODELAY) setTcpNoDelay((Boolean) value);
            else if (option == ChannelOption.SO_KEEPALIVE) setKeepAlive((Boolean) value);
            else if (option == ChannelOption.SO_REUSEADDR) setReuseAddress((Boolean) value);
            else if (option == ChannelOption.SO_LINGER) setSoLinger((Integer) value);
            else if (option == ChannelOption.IP_TOS) setTrafficClass((Integer) value);
            else if (option == ChannelOption.ALLOW_HALF_CLOSURE) setAllowHalfClosure((Boolean) value);
            else return super.setOption(option, value);
            return true;
        }
        @Override public boolean isTcpNoDelay() { return tcpNoDelay; }
        @Override public SocketChannelConfig setTcpNoDelay(boolean b) { this.tcpNoDelay = b; return this; }
        @Override public int getSoLinger() { return soLinger; }
        @Override public SocketChannelConfig setSoLinger(int l) { this.soLinger = l; return this; }
        @Override public int getSendBufferSize() { return sendBufferSize; }
        @Override public SocketChannelConfig setSendBufferSize(int s) { this.sendBufferSize = s; return this; }
        @Override public int getReceiveBufferSize() { return receiveBufferSize; }
        @Override public SocketChannelConfig setReceiveBufferSize(int s) { this.receiveBufferSize = s; return this; }
        @Override public boolean isKeepAlive() { return keepAlive; }
        @Override public SocketChannelConfig setKeepAlive(boolean k) { this.keepAlive = k; return this; }
        @Override public int getTrafficClass() { return trafficClass; }
        @Override public SocketChannelConfig setTrafficClass(int t) { this.trafficClass = t; return this; }
        @Override public boolean isReuseAddress() { return reuseAddress; }
        @Override public SocketChannelConfig setReuseAddress(boolean r) { this.reuseAddress = r; return this; }
        @Override public SocketChannelConfig setPerformancePreferences(int a, int b, int c) { return this; }
        @Override public boolean isAllowHalfClosure() { return allowHalfClosure; }
        @Override public SocketChannelConfig setAllowHalfClosure(boolean a) { this.allowHalfClosure = a; return this; }
        @Override public SocketChannelConfig setConnectTimeoutMillis(int t) { super.setConnectTimeoutMillis(t); return this; }
        @Override @Deprecated public SocketChannelConfig setMaxMessagesPerRead(int m) { super.setMaxMessagesPerRead(m); return this; }
        @Override public SocketChannelConfig setWriteSpinCount(int c) { super.setWriteSpinCount(c); return this; }
        @Override public SocketChannelConfig setAllocator(ByteBufAllocator a) { super.setAllocator(a); return this; }
        @Override public SocketChannelConfig setRecvByteBufAllocator(RecvByteBufAllocator a) { super.setRecvByteBufAllocator(a); return this; }
        @Override public SocketChannelConfig setAutoRead(boolean a) { super.setAutoRead(a); return this; }
        @Override public SocketChannelConfig setAutoClose(boolean a) { super.setAutoClose(a); return this; }
        @Override @Deprecated public SocketChannelConfig setWriteBufferHighWaterMark(int w) { super.setWriteBufferHighWaterMark(w); return this; }
        @Override @Deprecated public SocketChannelConfig setWriteBufferLowWaterMark(int w) { super.setWriteBufferLowWaterMark(w); return this; }
        @Override public SocketChannelConfig setWriteBufferWaterMark(WriteBufferWaterMark w) { super.setWriteBufferWaterMark(w); return this; }
        @Override public SocketChannelConfig setMessageSizeEstimator(MessageSizeEstimator e) { super.setMessageSizeEstimator(e); return this; }
    }

    private final class SocketIoHandle implements NetKraftIoHandle {
        @Override public int fd() { return fd; }
        @Override public void onReadable() { NetKraftSocketChannel.this.onReadable(); }
        @Override public void onWritable() { NetKraftSocketChannel.this.onWritable(); }
        @Override public void onError() { NetKraftSocketChannel.this.onError(); }
        @Override public boolean wantsWrite() { return writePending; }
        @Override public void onIoRegistered(NetKraftIoHandler h) { handler = h; }
    }
}

package com.sibnick.netkraft.ffm.netty;

import com.sibnick.netkraft.ffm.NetKraftFfm;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBufAllocator;
import io.netty.channel.AbstractServerChannel;
import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelOption;
import io.netty.channel.ChannelPromise;
import io.netty.channel.DefaultChannelConfig;
import io.netty.channel.EventLoop;
import io.netty.channel.IoEventLoop;
import io.netty.channel.IoRegistration;
import io.netty.channel.MessageSizeEstimator;
import io.netty.channel.RecvByteBufAllocator;
import io.netty.channel.WriteBufferWaterMark;
import io.netty.channel.socket.ServerSocketChannel;
import io.netty.channel.socket.ServerSocketChannelConfig;
import io.netty.util.AttributeKey;

import java.io.IOException;
import java.lang.foreign.ValueLayout;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.RejectedExecutionException;

public final class NetKraftServerChannel extends AbstractServerChannel implements ServerSocketChannel {
    public static final AttributeKey<ServerBootstrap> BOOTSTRAP_ATTR =
            AttributeKey.valueOf("dev.netkraft.ffm.netty.ServerBootstrap");

    private final ServerConfig config = new ServerConfig(this);
    private final NetKraftIoHandle ioHandle = new ServerIoHandle();
    private int fd = -1;
    private volatile boolean closed = false;
    private InetSocketAddress localAddr;
    private NetKraftIoHandler handler;
    private IoRegistration registration;
    private volatile boolean readPending;
    private int[] shardListenFds;
    private ShardAcceptHandle[] shardAcceptHandles;
    private volatile ChannelHandler directChildHandler;
    private volatile Map<ChannelOption<?>, Object> directChildOptions;
    private volatile Map<AttributeKey<?>, Object> directChildAttrs;

    private NetKraftEventLoopGroup parentGroup() {
        EventLoop loop = eventLoop();
        if (loop != null && loop.parent() instanceof NetKraftEventLoopGroup g) {
            return g;
        }
        return null;
    }

    @Override public ServerSocketChannelConfig config() { return config; }
    @Override public boolean isOpen() { return !closed; }
    @Override public boolean isActive() { return fd >= 0; }
    @Override public InetSocketAddress localAddress() { return (InetSocketAddress) super.localAddress(); }
    @Override public InetSocketAddress remoteAddress() { return null; }
    @Override protected SocketAddress localAddress0() { return localAddr; }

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
        InetAddress addr = isa.getAddress();
        int ipBe = 0;
        if (addr instanceof Inet4Address v4 && !v4.isAnyLocalAddress()) {
            byte[] b = v4.getAddress();
            ipBe = ((b[0] & 0xFF) << 24) | ((b[1] & 0xFF) << 16)
                    | ((b[2] & 0xFF) << 8) | (b[3] & 0xFF);
        }
        int port = isa.getPort();
        int newFd = NetKraftFfm.socketTcp();
        if (newFd < 0) {
            throw new IOException("NetKraftFfm.socketTcp failed: " + newFd);
        }
        int rc = NetKraftFfm.bind(newFd, ipBe, port);
        if (rc != 0) {
            NetKraftFfm.close(newFd);
            throw new IOException("NetKraftFfm.bind failed: " + rc);
        }
        rc = NetKraftFfm.listen(newFd, config.getBacklog());
        if (rc != 0) {
            NetKraftFfm.close(newFd);
            throw new IOException("NetKraftFfm.listen failed: " + rc);
        }
        this.fd = newFd;
        int effIp = ipBe != 0 ? ipBe : NetKraftFfm.localIpBe();
        this.localAddr = toInetSocketAddress(effIp, port);

        int shards = NetKraftFfm.shardCount();
        NetKraftEventLoopGroup group = parentGroup();
        if (shards > 1 && group != null && group.shardCount() >= shards) {
            ServerBootstrap sb = attr(BOOTSTRAP_ATTR).get();
            if (sb != null && sb.config().childHandler() != null) {
                this.directChildHandler = sb.config().childHandler();
                this.directChildOptions = sb.config().childOptions();
                this.directChildAttrs = sb.config().childAttrs();
            }
            this.shardListenFds = new int[shards];
            this.shardAcceptHandles = new ShardAcceptHandle[shards];
            for (int s = 0; s < shards; s++) {
                int lfd = NetKraftFfm.shardListenFd(s);
                if (lfd < 0 && s == 0) lfd = newFd;
                this.shardListenFds[s] = lfd;
                if (lfd < 0) continue;
                NetKraftIoHandler sh = group.shardHandler(s);
                EventLoop loop = group.shardLoop(s);
                ShardAcceptHandle acceptHandle = new ShardAcceptHandle(lfd, sh);
                this.shardAcceptHandles[s] = acceptHandle;
                if (loop.inEventLoop()) {
                    sh.bindFd(lfd, acceptHandle);
                    if ((NetKraftFfm.ready(lfd) & NetKraftFfm.READY_READABLE) != 0) {
                        sh.markPendingRead(lfd);
                    }
                } else {
                    final int flfd = lfd;
                    loop.execute(() -> {
                        sh.bindFd(flfd, acceptHandle);
                        if ((NetKraftFfm.ready(flfd) & NetKraftFfm.READY_READABLE) != 0) {
                            sh.markPendingRead(flfd);
                        }
                    });
                }
            }
        } else if (handler != null) {
            handler.bindFd(newFd, ioHandle);
        }
    }

    @Override
    protected void doBeginRead() {
        readPending = true;
        if (!isActive()) return;
        if (shardAcceptHandles != null) {
            NetKraftEventLoopGroup group = parentGroup();
            for (int s = 0; s < shardAcceptHandles.length; s++) {
                ShardAcceptHandle h = shardAcceptHandles[s];
                if (h == null || group == null || s >= group.shardCount()) continue;
                EventLoop loop = group.shardLoop(s);
                if (loop.inEventLoop()) {
                    h.acceptLoop();
                } else {
                    loop.execute(h::acceptLoop);
                }
            }
        } else {
            acceptOnShard(fd, handler);
        }
    }

    @SuppressWarnings("unchecked")
    private void registerChildDirect(NetKraftSocketChannel child, EventLoop targetLoop) {
        Map<ChannelOption<?>, Object> opts = directChildOptions;
        if (opts != null) {
            for (Map.Entry<ChannelOption<?>, Object> e : opts.entrySet()) {
                try {
                    child.config().setOption((ChannelOption<Object>) e.getKey(), e.getValue());
                } catch (Throwable ignored) {
                }
            }
        }
        Map<AttributeKey<?>, Object> attrs = directChildAttrs;
        if (attrs != null) {
            for (Map.Entry<AttributeKey<?>, Object> e : attrs.entrySet()) {
                child.attr((AttributeKey<Object>) e.getKey()).set(e.getValue());
            }
        }
        try {
            child.pipeline().addLast(directChildHandler);
        } catch (Throwable t) {
            child.unsafe().closeForcibly();
            throw t;
        }
        targetLoop.register(child).addListener(f -> {
            if (!f.isSuccess()) {
                child.unsafe().closeForcibly();
            }
        });
    }

    private void acceptOnShard(int lfd, NetKraftIoHandler shardHandler) {
        if (!isActive() || !readPending || shardHandler == null || lfd < 0) {
            return;
        }
        ChannelHandler directHandler = directChildHandler;
        NetKraftEventLoopGroup group = parentGroup();
        int shard = shardHandler.shardId();
        boolean directShardRegister = directHandler != null && group != null
                && shard >= 0 && shard < group.shardCount();
        EventLoop shardLoop = directShardRegister ? group.shardLoop(shard) : null;

        boolean onServerLoop = eventLoop().inEventLoop();
        List<NetKraftSocketChannel> batch = (directShardRegister || onServerLoop) ? null : new ArrayList<>(8);
        boolean acceptedAny = false;
        int maxAccepts = Math.max(1, config.getMaxMessagesPerRead());
        int accepted = 0;
        while (accepted < maxAccepts && isActive() && readPending) {
            int childFd = NetKraftFfm.accept(lfd, shardHandler.peerIpAddr(), shardHandler.peerPortAddr());
            if (childFd == NetKraftFfm.EAGAIN || childFd < 0) {
                break;
            }
            int peerIp = shardHandler.peerIpSeg().get(ValueLayout.JAVA_INT_UNALIGNED, 0L);
            int peerPort = shardHandler.peerPortSeg().get(ValueLayout.JAVA_INT_UNALIGNED, 0L);
            InetSocketAddress remote = toInetSocketAddress(peerIp, peerPort);
            NetKraftSocketChannel child = new NetKraftSocketChannel(this, childFd, localAddr, remote);
            acceptedAny = true;
            accepted++;
            if (directShardRegister) {
                registerChildDirect(child, shardLoop);
            } else if (onServerLoop) {
                pipeline().fireChannelRead(child);
            } else {
                batch.add(child);
            }
        }
        if (!config.isAutoRead()) {
            readPending = false;
        }
        if (acceptedAny && !directShardRegister) {
            if (onServerLoop) {
                pipeline().fireChannelReadComplete();
            } else {
                eventLoop().execute(() -> {
                    for (int i = 0, n = batch.size(); i < n; i++) {
                        pipeline().fireChannelRead(batch.get(i));
                    }
                    pipeline().fireChannelReadComplete();
                });
            }
        }
        if (accepted >= maxAccepts && isActive() && readPending) {
            shardHandler.markPendingRead(lfd);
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
        closed = true;
        int f = this.fd;
        this.fd = -1;
        this.readPending = false;
        int[] lfds = this.shardListenFds;
        ShardAcceptHandle[] handles = this.shardAcceptHandles;
        this.shardListenFds = null;
        this.shardAcceptHandles = null;
        NetKraftEventLoopGroup group = parentGroup();
        if (lfds != null && handles != null) {
            for (int s = 0; s < lfds.length; s++) {
                int lfd = lfds[s];
                ShardAcceptHandle h = handles[s];
                if (lfd < 0) continue;
                if (group != null && s < group.shardCount() && h != null) {
                    NetKraftIoHandler sh = group.shardHandler(s);
                    EventLoop loop = group.shardLoop(s);
                    if (loop.inEventLoop()) {
                        sh.unbindFd(lfd, h);
                        NetKraftFfm.close(lfd);
                    } else {
                        try {
                            loop.execute(() -> {
                                sh.unbindFd(lfd, h);
                                NetKraftFfm.close(lfd);
                            });
                        } catch (RejectedExecutionException ignored) {
                            sh.unbindFd(lfd, h);
                            NetKraftFfm.close(lfd);
                        }
                    }
                } else {
                    NetKraftFfm.close(lfd);
                }
            }
        } else if (f >= 0) {
            if (handler != null) {
                handler.unbindFd(f, ioHandle);
            }
            NetKraftFfm.close(f);
        }
    }

    static InetSocketAddress toInetSocketAddress(int ipBe, int port) {
        byte[] b = new byte[] {
            (byte) ((ipBe >>> 24) & 0xFF),
            (byte) ((ipBe >>> 16) & 0xFF),
            (byte) ((ipBe >>> 8) & 0xFF),
            (byte) (ipBe & 0xFF)
        };
        try {
            return new InetSocketAddress(InetAddress.getByAddress(b), port);
        } catch (Exception e) {
            return new InetSocketAddress(port);
        }
    }

    private final class ServerConfig extends DefaultChannelConfig implements ServerSocketChannelConfig {
        private volatile int backlog = 1024;
        private volatile boolean reuseAddress = true;
        private volatile int receiveBufferSize = 65536;

        ServerConfig(NetKraftServerChannel channel) { super(channel); }

        @Override public Map<ChannelOption<?>, Object> getOptions() {
            return getOptions(super.getOptions(), ChannelOption.SO_RCVBUF,
                    ChannelOption.SO_REUSEADDR, ChannelOption.SO_BACKLOG);
        }
        @Override @SuppressWarnings("unchecked")
        public <T> T getOption(ChannelOption<T> option) {
            if (option == ChannelOption.SO_RCVBUF) return (T) Integer.valueOf(getReceiveBufferSize());
            if (option == ChannelOption.SO_REUSEADDR) return (T) Boolean.valueOf(isReuseAddress());
            if (option == ChannelOption.SO_BACKLOG) return (T) Integer.valueOf(getBacklog());
            return super.getOption(option);
        }
        @Override
        public <T> boolean setOption(ChannelOption<T> option, T value) {
            validate(option, value);
            if (option == ChannelOption.SO_RCVBUF) setReceiveBufferSize((Integer) value);
            else if (option == ChannelOption.SO_REUSEADDR) setReuseAddress((Boolean) value);
            else if (option == ChannelOption.SO_BACKLOG) setBacklog((Integer) value);
            else return super.setOption(option, value);
            return true;
        }
        @Override public int getBacklog() { return backlog; }
        @Override public ServerSocketChannelConfig setBacklog(int b) { this.backlog = b; return this; }
        @Override public boolean isReuseAddress() { return reuseAddress; }
        @Override public ServerSocketChannelConfig setReuseAddress(boolean r) { this.reuseAddress = r; return this; }
        @Override public int getReceiveBufferSize() { return receiveBufferSize; }
        @Override public ServerSocketChannelConfig setReceiveBufferSize(int s) { this.receiveBufferSize = s; return this; }
        @Override public ServerSocketChannelConfig setPerformancePreferences(int a, int b, int c) { return this; }
        @Override public ServerSocketChannelConfig setConnectTimeoutMillis(int t) { super.setConnectTimeoutMillis(t); return this; }
        @Override @Deprecated public ServerSocketChannelConfig setMaxMessagesPerRead(int m) { super.setMaxMessagesPerRead(m); return this; }
        @Override public ServerSocketChannelConfig setWriteSpinCount(int c) { super.setWriteSpinCount(c); return this; }
        @Override public ServerSocketChannelConfig setAllocator(ByteBufAllocator a) { super.setAllocator(a); return this; }
        @Override public ServerSocketChannelConfig setRecvByteBufAllocator(RecvByteBufAllocator a) { super.setRecvByteBufAllocator(a); return this; }
        @Override public ServerSocketChannelConfig setAutoRead(boolean a) { super.setAutoRead(a); return this; }
        @Override @Deprecated public ServerSocketChannelConfig setWriteBufferHighWaterMark(int w) { super.setWriteBufferHighWaterMark(w); return this; }
        @Override @Deprecated public ServerSocketChannelConfig setWriteBufferLowWaterMark(int w) { super.setWriteBufferLowWaterMark(w); return this; }
        @Override public ServerSocketChannelConfig setWriteBufferWaterMark(WriteBufferWaterMark w) { super.setWriteBufferWaterMark(w); return this; }
        @Override public ServerSocketChannelConfig setMessageSizeEstimator(MessageSizeEstimator e) { super.setMessageSizeEstimator(e); return this; }
    }

    private final class ServerIoHandle implements NetKraftIoHandle {
        @Override public int fd() { return fd; }
        @Override public void onReadable() { acceptOnShard(fd, handler); }
        @Override public void onWritable() {}
        @Override public void onError() {}
        @Override public boolean wantsWrite() { return false; }
        @Override public void onIoRegistered(NetKraftIoHandler h) { handler = h; }
    }

    private final class ShardAcceptHandle implements NetKraftIoHandle {
        private final int listenFd;
        private final NetKraftIoHandler shardHandler;

        ShardAcceptHandle(int listenFd, NetKraftIoHandler shardHandler) {
            this.listenFd = listenFd;
            this.shardHandler = shardHandler;
        }

        void acceptLoop() { acceptOnShard(listenFd, shardHandler); }

        @Override public int fd() { return listenFd; }
        @Override public void onReadable() { acceptOnShard(listenFd, shardHandler); }
        @Override public void onWritable() {}
        @Override public void onError() {}
        @Override public boolean wantsWrite() { return false; }
        @Override public void onIoRegistered(NetKraftIoHandler h) {}
    }
}

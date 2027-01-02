package com.sibnick.netkraft.ffm.vertx;

import com.sibnick.netkraft.ffm.NetKraftFfm;
import com.sibnick.netkraft.ffm.netty.NetKraftDatagramChannel;
import com.sibnick.netkraft.ffm.netty.NetKraftDatagramChannelConfig;
import com.sibnick.netkraft.ffm.netty.NetKraftEventLoopGroup;
import com.sibnick.netkraft.ffm.netty.NetKraftIoHandler;
import com.sibnick.netkraft.ffm.netty.NetKraftServerChannel;
import io.netty.bootstrap.Bootstrap;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFactory;
import io.netty.channel.ChannelOption;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.IoHandlerFactory;
import io.netty.channel.ServerChannel;
import io.netty.channel.socket.DatagramChannel;
import io.netty.channel.socket.DatagramChannelConfig;
import io.netty.channel.socket.InternetProtocolFamily;
import io.vertx.core.datagram.DatagramSocketOptions;
import io.vertx.core.impl.transports.NioTransport;
import io.vertx.core.net.TcpConfig;
import io.vertx.core.net.TcpOption;
import io.vertx.core.spi.transport.Transport;

import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

public final class NetKraftSpiTransport implements Transport {
    public static final NetKraftSpiTransport INSTANCE = new NetKraftSpiTransport();
    private volatile NetKraftEventLoopGroup sharedGroup;

    private NetKraftSpiTransport() {}

    @Override public boolean isAvailable() { return NetKraftFfm.isAvailable(); }
    @Override public Throwable unavailabilityCause() { return NetKraftFfm.unavailabilityCause(); }
    @Override public boolean supportFileRegion() { return false; }

    @Override
    public IoHandlerFactory ioHandlerFactory() {
        AtomicInteger nextShard = new AtomicInteger(0);
        return ioExecutor -> {
            int count = Math.max(1, NetKraftFfm.shardCount());
            int shard = Math.floorMod(nextShard.getAndIncrement(), count);
            return new NetKraftIoHandler(shard);
        };
    }

    @Override
    public EventLoopGroup eventLoopGroup(int type, int nThreads, ThreadFactory threadFactory, int ioRatio) {
        NetKraftEventLoopGroup g = sharedGroup;
        if (g != null && !g.isShuttingDown() && !g.isTerminated()) {
            return g;
        }
        synchronized (this) {
            g = sharedGroup;
            if (g == null || g.isShuttingDown() || g.isTerminated()) {
                g = NetKraftEventLoopGroup.create(NetKraftFfm.shardCount(), threadFactory);
                sharedGroup = g;
            }
            return g;
        }
    }

    @Override
    public DatagramChannel datagramChannel(InternetProtocolFamily family) {
        return new NetKraftDatagramChannel(family);
    }

    @Override
    public ChannelFactory<? extends DatagramChannel> datagramChannelFactory() {
        return NetKraftDatagramChannel::new;
    }

    @Override
    public void configure(DatagramChannel channel, DatagramSocketOptions options) {
        DatagramChannelConfig config = channel.config();
        config.setReuseAddress(options.isReuseAddress());
        if (config instanceof NetKraftDatagramChannelConfig nkConfig) {
            nkConfig.setReusePort(options.isReusePort());
        }
        if (options.getSendBufferSize() != -1) {
            config.setSendBufferSize(options.getSendBufferSize());
        }
        if (options.getReceiveBufferSize() != -1) {
            config.setReceiveBufferSize(options.getReceiveBufferSize());
        }
        if (options.getTrafficClass() != -1) {
            config.setTrafficClass(options.getTrafficClass());
        }
        config.setBroadcast(options.isBroadcast());
    }

    @Override
    public ChannelFactory<? extends Channel> channelFactory(boolean domainSocket) {
        return () -> { throw new UnsupportedOperationException("NetKraft FFM client channels are not implemented"); };
    }

    @Override
    public ChannelFactory<? extends ServerChannel> serverChannelFactory(boolean domainSocket) {
        if (domainSocket) {
            throw new UnsupportedOperationException("Domain sockets not supported by NetKraft FFM");
        }
        return NetKraftServerChannel::new;
    }

    @Override
    public void configure(TcpConfig options, boolean domainSocket, ServerBootstrap bootstrap) {
        bootstrap.attr(NetKraftServerChannel.BOOTSTRAP_ATTR, bootstrap);
        bootstrap.option(ChannelOption.SO_REUSEADDR, options.isReuseAddress());
        bootstrap.childOption(ChannelOption.SO_KEEPALIVE, options.isSoKeepAlive());
        NioTransport.configChildOption(bootstrap, options, TcpOption.NODELAY, ChannelOption.TCP_NODELAY);
    }

    @Override
    public void configure(TcpConfig options, boolean domainSocket, Bootstrap bootstrap) {
        NioTransport.configOption(bootstrap, options, TcpOption.NODELAY, ChannelOption.TCP_NODELAY);
        bootstrap.option(ChannelOption.SO_KEEPALIVE, options.isSoKeepAlive());
    }
}

package com.sibnick.netkraft.ffm.netty;

import io.netty.buffer.ByteBufAllocator;
import io.netty.channel.ChannelOption;
import io.netty.channel.DefaultChannelConfig;
import io.netty.channel.FixedRecvByteBufAllocator;
import io.netty.channel.MessageSizeEstimator;
import io.netty.channel.RecvByteBufAllocator;
import io.netty.channel.WriteBufferWaterMark;
import io.netty.channel.socket.DatagramChannelConfig;

import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Map;

/**
 * Channel configuration for {@link NetKraftDatagramChannel}.
 */
public final class NetKraftDatagramChannelConfig extends DefaultChannelConfig implements DatagramChannelConfig {
    private static final int DEFAULT_RCV_ALLOC_BYTES = 2048;

    private volatile int sendBufferSize = 65536;
    private volatile int receiveBufferSize = 65536;
    private volatile int trafficClass = 0;
    private volatile boolean reuseAddress = false;
    private volatile boolean reusePort = false;
    private volatile boolean broadcast = false;
    private volatile boolean loopbackModeDisabled = false;
    private volatile int timeToLive = 0;
    private volatile InetAddress iface;
    private volatile NetworkInterface networkInterface;
    private volatile boolean activeOnOpen = false;

    NetKraftDatagramChannelConfig(NetKraftDatagramChannel channel) {
        super(channel, new FixedRecvByteBufAllocator(DEFAULT_RCV_ALLOC_BYTES));
    }

    private NetKraftDatagramChannel datagramChannel() {
        return (NetKraftDatagramChannel) channel;
    }

    boolean isActiveOnOpen() {
        return activeOnOpen;
    }

    public boolean isReusePort() {
        return reusePort;
    }

    public NetKraftDatagramChannelConfig setReusePort(boolean reusePort) {
        this.reusePort = reusePort;
        datagramChannel().applyReusePort(reusePort);
        return this;
    }

    @Override
    public Map<ChannelOption<?>, Object> getOptions() {
        return getOptions(super.getOptions(),
                ChannelOption.SO_BROADCAST,
                ChannelOption.SO_RCVBUF,
                ChannelOption.SO_SNDBUF,
                ChannelOption.SO_REUSEADDR,
                ChannelOption.IP_MULTICAST_LOOP_DISABLED,
                ChannelOption.IP_MULTICAST_ADDR,
                ChannelOption.IP_MULTICAST_IF,
                ChannelOption.IP_MULTICAST_TTL,
                ChannelOption.IP_TOS,
                ChannelOption.DATAGRAM_CHANNEL_ACTIVE_ON_REGISTRATION);
    }

    @Override
    @SuppressWarnings("unchecked")
    public <T> T getOption(ChannelOption<T> option) {
        if (option == ChannelOption.SO_BROADCAST) return (T) Boolean.valueOf(isBroadcast());
        if (option == ChannelOption.SO_RCVBUF) return (T) Integer.valueOf(getReceiveBufferSize());
        if (option == ChannelOption.SO_SNDBUF) return (T) Integer.valueOf(getSendBufferSize());
        if (option == ChannelOption.SO_REUSEADDR) return (T) Boolean.valueOf(isReuseAddress());
        if (option == ChannelOption.IP_MULTICAST_LOOP_DISABLED) return (T) Boolean.valueOf(isLoopbackModeDisabled());
        if (option == ChannelOption.IP_MULTICAST_ADDR) return (T) getInterface();
        if (option == ChannelOption.IP_MULTICAST_IF) return (T) getNetworkInterface();
        if (option == ChannelOption.IP_MULTICAST_TTL) return (T) Integer.valueOf(getTimeToLive());
        if (option == ChannelOption.IP_TOS) return (T) Integer.valueOf(getTrafficClass());
        if (option == ChannelOption.DATAGRAM_CHANNEL_ACTIVE_ON_REGISTRATION) return (T) Boolean.valueOf(activeOnOpen);
        return super.getOption(option);
    }

    @Override
    public <T> boolean setOption(ChannelOption<T> option, T value) {
        validate(option, value);
        if (option == ChannelOption.SO_BROADCAST) setBroadcast((Boolean) value);
        else if (option == ChannelOption.SO_RCVBUF) setReceiveBufferSize((Integer) value);
        else if (option == ChannelOption.SO_SNDBUF) setSendBufferSize((Integer) value);
        else if (option == ChannelOption.SO_REUSEADDR) setReuseAddress((Boolean) value);
        else if (option == ChannelOption.IP_MULTICAST_LOOP_DISABLED) setLoopbackModeDisabled((Boolean) value);
        else if (option == ChannelOption.IP_MULTICAST_ADDR) setInterface((InetAddress) value);
        else if (option == ChannelOption.IP_MULTICAST_IF) setNetworkInterface((NetworkInterface) value);
        else if (option == ChannelOption.IP_MULTICAST_TTL) setTimeToLive((Integer) value);
        else if (option == ChannelOption.IP_TOS) setTrafficClass((Integer) value);
        else if (option == ChannelOption.DATAGRAM_CHANNEL_ACTIVE_ON_REGISTRATION) {
            this.activeOnOpen = (Boolean) value;
        } else {
            return super.setOption(option, value);
        }
        return true;
    }

    @Override public int getSendBufferSize() { return sendBufferSize; }
    @Override public DatagramChannelConfig setSendBufferSize(int sendBufferSize) { this.sendBufferSize = sendBufferSize; return this; }
    @Override public int getReceiveBufferSize() { return receiveBufferSize; }
    @Override public DatagramChannelConfig setReceiveBufferSize(int receiveBufferSize) { this.receiveBufferSize = receiveBufferSize; return this; }
    @Override public int getTrafficClass() { return trafficClass; }
    @Override public DatagramChannelConfig setTrafficClass(int trafficClass) { this.trafficClass = trafficClass; return this; }
    @Override public boolean isReuseAddress() { return reuseAddress; }
    @Override public DatagramChannelConfig setReuseAddress(boolean reuseAddress) {
        this.reuseAddress = reuseAddress;
        datagramChannel().applyReuseAddr(reuseAddress);
        return this;
    }
    @Override public boolean isBroadcast() { return broadcast; }
    @Override public DatagramChannelConfig setBroadcast(boolean broadcast) { this.broadcast = broadcast; return this; }
    @Override public boolean isLoopbackModeDisabled() { return loopbackModeDisabled; }
    @Override public DatagramChannelConfig setLoopbackModeDisabled(boolean loopbackModeDisabled) { this.loopbackModeDisabled = loopbackModeDisabled; return this; }
    @Override public int getTimeToLive() { return timeToLive; }
    @Override public DatagramChannelConfig setTimeToLive(int ttl) { this.timeToLive = ttl; return this; }
    @Override public InetAddress getInterface() { return iface; }
    @Override public DatagramChannelConfig setInterface(InetAddress interfaceAddress) { this.iface = interfaceAddress; return this; }
    @Override public NetworkInterface getNetworkInterface() { return networkInterface; }
    @Override public DatagramChannelConfig setNetworkInterface(NetworkInterface networkInterface) { this.networkInterface = networkInterface; return this; }
    @Override public DatagramChannelConfig setMaxMessagesPerRead(int maxMessagesPerRead) { super.setMaxMessagesPerRead(maxMessagesPerRead); return this; }
    @Override public DatagramChannelConfig setWriteSpinCount(int writeSpinCount) { super.setWriteSpinCount(writeSpinCount); return this; }
    @Override public DatagramChannelConfig setConnectTimeoutMillis(int connectTimeoutMillis) { super.setConnectTimeoutMillis(connectTimeoutMillis); return this; }
    @Override public DatagramChannelConfig setAllocator(ByteBufAllocator allocator) { super.setAllocator(allocator); return this; }
    @Override public DatagramChannelConfig setRecvByteBufAllocator(RecvByteBufAllocator allocator) { super.setRecvByteBufAllocator(allocator); return this; }
    @Override public DatagramChannelConfig setAutoRead(boolean autoRead) { super.setAutoRead(autoRead); return this; }
    @Override public DatagramChannelConfig setAutoClose(boolean autoClose) { super.setAutoClose(autoClose); return this; }
    @Override public DatagramChannelConfig setMessageSizeEstimator(MessageSizeEstimator estimator) { super.setMessageSizeEstimator(estimator); return this; }
    @Override public DatagramChannelConfig setWriteBufferWaterMark(WriteBufferWaterMark writeBufferWaterMark) { super.setWriteBufferWaterMark(writeBufferWaterMark); return this; }
}

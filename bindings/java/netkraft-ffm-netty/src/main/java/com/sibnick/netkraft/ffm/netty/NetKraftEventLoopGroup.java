package com.sibnick.netkraft.ffm.netty;

import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelPromise;
import io.netty.channel.EventLoop;
import io.netty.channel.IoHandler;
import io.netty.channel.IoHandlerFactory;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.util.concurrent.ThreadAwareExecutor;

import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Netty IoEventLoopGroup that pins each NetKraftSocketChannel to the EventLoop
 * owning its NetKraft shard.
 */
public final class NetKraftEventLoopGroup extends MultiThreadIoEventLoopGroup {
    private final EventLoop[] shardLoops;
    private final NetKraftIoHandler[] shardHandlers;

    private static final class ShardedFactory implements IoHandlerFactory {
        private final int shardCount;
        private final AtomicInteger nextShard = new AtomicInteger(0);
        final NetKraftIoHandler[] handlers;
        final EventLoop[] loops;

        ShardedFactory(int shardCount) {
            this.shardCount = shardCount;
            this.handlers = new NetKraftIoHandler[shardCount];
            this.loops = new EventLoop[shardCount];
        }

        @Override
        public IoHandler newHandler(ThreadAwareExecutor ioExecutor) {
            int s = nextShard.getAndIncrement() % shardCount;
            NetKraftIoHandler h = new NetKraftIoHandler(s);
            handlers[s] = h;
            loops[s] = (EventLoop) ioExecutor;
            return h;
        }
    }

    private NetKraftEventLoopGroup(int shardCount, ThreadFactory threadFactory, ShardedFactory factory) {
        super(shardCount, threadFactory, factory);
        this.shardLoops = factory.loops;
        this.shardHandlers = factory.handlers;
    }

    public static NetKraftEventLoopGroup create(int shardCount, ThreadFactory threadFactory) {
        int count = Math.max(1, shardCount);
        ShardedFactory factory = new ShardedFactory(count);
        return new NetKraftEventLoopGroup(count, threadFactory, factory);
    }

    public int shardCount() { return shardLoops.length; }
    public EventLoop shardLoop(int shard) { return shardLoops[shard]; }
    public NetKraftIoHandler shardHandler(int shard) { return shardHandlers[shard]; }

    @Override
    public ChannelFuture register(Channel channel) {
        if (channel instanceof NetKraftSocketChannel ch) {
            int s = ch.shardId();
            if (s >= 0 && s < shardLoops.length) {
                return shardLoops[s].register(channel);
            }
        } else if (channel instanceof NetKraftDatagramChannel dch) {
            int s = dch.shardId();
            if (s >= 0 && s < shardLoops.length) {
                return shardLoops[s].register(channel);
            }
        } else if (channel instanceof NetKraftServerChannel && shardLoops.length > 0) {
            return shardLoops[0].register(channel);
        }
        return super.register(channel);
    }

    @Override
    public ChannelFuture register(ChannelPromise promise) {
        Channel channel = promise.channel();
        if (channel instanceof NetKraftSocketChannel ch) {
            int s = ch.shardId();
            if (s >= 0 && s < shardLoops.length) {
                return shardLoops[s].register(promise);
            }
        } else if (channel instanceof NetKraftDatagramChannel dch) {
            int s = dch.shardId();
            if (s >= 0 && s < shardLoops.length) {
                return shardLoops[s].register(promise);
            }
        } else if (channel instanceof NetKraftServerChannel && shardLoops.length > 0) {
            return shardLoops[0].register(promise);
        }
        return super.register(promise);
    }
}

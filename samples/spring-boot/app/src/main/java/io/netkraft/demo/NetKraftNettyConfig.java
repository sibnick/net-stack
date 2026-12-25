package io.netkraft.demo;

import com.sibnick.netkraft.ffm.NetKraftFfm;
import com.sibnick.netkraft.ffm.netty.NetKraftEventLoopGroup;
import com.sibnick.netkraft.ffm.netty.NetKraftServerChannel;
import io.netty.channel.Channel;
import io.netty.channel.EventLoopGroup;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.reactor.netty.NettyReactiveWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.ReactorResourceFactory;
import reactor.core.publisher.Mono;
import reactor.netty.resources.LoopResources;

import java.time.Duration;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Wires Spring WebFlux / Reactor Netty directly onto NetKraft's Java 25 FFM
 * multi-shard transport when {@code NETKRAFT_FFM_TABLE} is published by the
 * Unikraft guest runtime. Falls back to standard Reactor Netty when run on
 * Linux outside Unikraft.
 */
@Configuration
public class NetKraftNettyConfig {
    private static final Logger log = LoggerFactory.getLogger(NetKraftNettyConfig.class);

    @Bean
    WebServerFactoryCustomizer<NettyReactiveWebServerFactory> netKraftWebServerCustomizer() {
        if (!NetKraftFfm.isAvailable()) {
            log.info("NetKraft FFM transport unavailable ({}); using default Reactor Netty transport",
                    NetKraftFfm.unavailabilityCause() != null
                            ? NetKraftFfm.unavailabilityCause().getMessage()
                            : "no table");
            return factory -> {};
        }

        int shards = NetKraftFfm.shardCount();
        log.info("Activating NetKraft FFM v{} transport: {} shard(s), fdStride={}, waitShard={}",
                NetKraftFfm.abiVersion(), shards, NetKraftFfm.fdStride(), NetKraftFfm.hasWaitShard());

        AtomicInteger threadId = new AtomicInteger(0);
        ThreadFactory tf = r -> {
            Thread t = new Thread(r, "netkraft-io-" + threadId.getAndIncrement());
            t.setDaemon(false);
            return t;
        };
        NetKraftEventLoopGroup group = NetKraftEventLoopGroup.create(shards, tf);
        LoopResources resources = new NetKraftLoopResources(group);
        ReactorResourceFactory rrf = new ReactorResourceFactory();
        rrf.setUseGlobalResources(false);
        rrf.setLoopResources(resources);
        return factory -> {
            factory.setResourceFactory(rrf);
            factory.addServerCustomizers(httpServer -> httpServer.runOn(resources));
        };
    }

    private static final class NetKraftLoopResources implements LoopResources {
        private final NetKraftEventLoopGroup group;

        NetKraftLoopResources(NetKraftEventLoopGroup group) {
            this.group = group;
        }

        @Override
        public EventLoopGroup onServer(boolean useNative) {
            return group;
        }

        @Override
        public EventLoopGroup onServerSelect(boolean useNative) {
            return group;
        }

        @Override
        @SuppressWarnings("unchecked")
        public <CHANNEL extends Channel> CHANNEL onChannel(Class<CHANNEL> channelType, EventLoopGroup group) {
            if (channelType.isAssignableFrom(NetKraftServerChannel.class)) {
                log.info("NetKraft FFM: binding NetKraftServerChannel ({} shard(s))", this.group.shardCount());
                return (CHANNEL) new NetKraftServerChannel();
            }
            return LoopResources.super.onChannel(channelType, group);
        }

        @Override
        @SuppressWarnings("unchecked")
        public <CHANNEL extends Channel> Class<? extends CHANNEL> onChannelClass(
                Class<CHANNEL> channelType, EventLoopGroup group) {
            if (channelType.isAssignableFrom(NetKraftServerChannel.class)) {
                return (Class<? extends CHANNEL>) NetKraftServerChannel.class;
            }
            return LoopResources.super.onChannelClass(channelType, group);
        }

        @Override
        public boolean daemon() {
            return false;
        }

        @Override
        public Mono<Void> disposeLater(Duration quietPeriod, Duration timeout) {
            return Mono.fromRunnable(group::shutdownGracefully);
        }

        @Override
        public boolean isDisposed() {
            return group.isShutdown();
        }
    }
}

package com.sibnick.netkraft.ffm.vertx;

import com.sibnick.netkraft.ffm.NetKraftFfm;
import io.vertx.core.Vertx;
import io.vertx.core.VertxBuilder;
import io.vertx.core.VertxOptions;
import io.vertx.launcher.application.VertxApplication;
import io.vertx.launcher.application.VertxApplicationHooks;

public final class NetKraftVertxLauncher extends VertxApplication implements VertxApplicationHooks {
    public NetKraftVertxLauncher(String[] args) {
        super(args);
    }

    @Override
    public VertxBuilder createVertxBuilder(VertxOptions options) {
        NetKraftFfm.ensureAvailable();
        int shards = NetKraftFfm.shardCount();
        options.setEventLoopPoolSize(shards);
        System.out.println("NETKRAFT_FFM_TRANSPORT active=true abi=v"
                + NetKraftFfm.abiVersion() + " shards=" + shards);
        System.out.flush();
        return Vertx.builder()
                .with(options)
                .withTransport(NetKraftVertxTransport.INSTANCE);
    }

    public static void main(String[] args) {
        new NetKraftVertxLauncher(args).launch();
    }
}

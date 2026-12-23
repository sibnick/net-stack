package com.sibnick.netkraft.ffm.vertx;

import com.sibnick.netkraft.ffm.NetKraftFfm;
import io.vertx.core.spi.transport.Transport;

public final class NetKraftVertxTransport implements io.vertx.core.transport.Transport {
    public static final NetKraftVertxTransport INSTANCE = new NetKraftVertxTransport();

    private NetKraftVertxTransport() {}

    @Override public String name() { return "netkraft-ffm"; }
    @Override public boolean available() { return NetKraftFfm.isAvailable(); }
    @Override public Throwable unavailabilityCause() { return NetKraftFfm.unavailabilityCause(); }
    @Override public Transport implementation() { return NetKraftSpiTransport.INSTANCE; }
}

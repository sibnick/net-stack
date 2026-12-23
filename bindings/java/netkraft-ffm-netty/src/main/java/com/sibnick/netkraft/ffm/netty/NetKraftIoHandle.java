package com.sibnick.netkraft.ffm.netty;

import io.netty.channel.IoEvent;
import io.netty.channel.IoHandle;
import io.netty.channel.IoRegistration;

public interface NetKraftIoHandle extends IoHandle {
    int fd();
    void onReadable();
    void onWritable();
    void onError();
    boolean wantsWrite();
    void onIoRegistered(NetKraftIoHandler handler);

    @Override
    default void handle(IoRegistration registration, IoEvent ioEvent) {}

    @Override
    default void close() throws Exception {}
}

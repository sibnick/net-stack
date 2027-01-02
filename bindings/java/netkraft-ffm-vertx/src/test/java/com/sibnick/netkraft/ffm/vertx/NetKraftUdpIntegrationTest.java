package com.sibnick.netkraft.ffm.vertx;

import com.sibnick.netkraft.ffm.NetKraftFfm;
import com.sibnick.netkraft.ffm.netty.NetKraftDatagramChannel;
import com.sibnick.netkraft.ffm.netty.NetKraftEventLoopGroup;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.socket.DatagramPacket;
import io.netty.channel.socket.InternetProtocolFamily;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.datagram.DatagramSocket;
import io.vertx.core.datagram.DatagramSocketOptions;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/**
 * In-process integration test for FFM v7/v8 UDP, Netty 4.2
 * {@link NetKraftDatagramChannel}, and Vert.x 5 {@code createDatagramSocket()}.
 */
public final class NetKraftUdpIntegrationTest {
    private static void require(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("FAIL: " + msg);
        }
    }

    private static InetAddress localIpv4() throws Exception {
        int ipBe = NetKraftFfm.localIpBe();
        return InetAddress.getByAddress(new byte[] {
            (byte) ((ipBe >>> 24) & 0xFF),
            (byte) ((ipBe >>> 16) & 0xFF),
            (byte) ((ipBe >>> 8) & 0xFF),
            (byte) (ipBe & 0xFF)
        });
    }

    private static void testDirectFfmUdp() throws Exception {
        require(NetKraftFfm.isAvailable(), "NetKraftFfm must be available");
        require(NetKraftFfm.abiVersion() == NetKraftFfm.VERSION_9,
                "Expected ABI v9, got v" + NetKraftFfm.abiVersion());
        require(NetKraftFfm.hasUdp(), "FFM UDP slots must be bound");

        InetAddress self4 = localIpv4();
        int srv = NetKraftFfm.socketUdp(0);
        int cli = NetKraftFfm.socketUdp(0);
        require(srv >= 0 && cli >= 0, "socketUdp failed");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment ipSeg = arena.allocate(16L, 8L);
            ipSeg.fill((byte) 0);
            MemorySegment.copy(self4.getAddress(), 0, ipSeg, ValueLayout.JAVA_BYTE, 0L, 4);
            require(NetKraftFfm.bindAddr(srv, ipSeg.address(), 0, 5600) == 0, "bindAddr srv");
            require(NetKraftFfm.getMtu(srv) == 1500, "getMtu == 1500");

            MemorySegment one = arena.allocate(ValueLayout.JAVA_INT);
            one.set(ValueLayout.JAVA_INT_UNALIGNED, 0L, 1);
            require(NetKraftFfm.setSockopt(srv, NetKraftFfm.SOL_SOCKET,
                    NetKraftFfm.SO_REUSEADDR, one.address(), 4L) == 0, "SO_REUSEADDR");
            require(NetKraftFfm.setSockopt(srv, NetKraftFfm.SOL_SOCKET,
                    NetKraftFfm.SO_REUSEPORT, one.address(), 4L) == 0, "SO_REUSEPORT");

            byte[] msg = "ffm-udp".getBytes(StandardCharsets.UTF_8);
            MemorySegment txBuf = arena.allocate(msg.length);
            MemorySegment.copy(msg, 0, txBuf, ValueLayout.JAVA_BYTE, 0L, msg.length);
            MemorySegment meta = arena.allocate(NetKraftFfm.UDP_META_SIZE, 8L);
            meta.fill((byte) 0);
            MemorySegment.copy(self4.getAddress(), 0, meta, ValueLayout.JAVA_BYTE,
                    NetKraftFfm.UDP_META_OFF_PEER_IP, 4);
            meta.set(ValueLayout.JAVA_SHORT_UNALIGNED, NetKraftFfm.UDP_META_OFF_PEER_PORT, (short) 5600);
            require(NetKraftFfm.sendtoMeta(cli, txBuf.address(), msg.length, meta.address()) == msg.length,
                    "sendtoMeta");

            MemorySegment rxBuf = arena.allocate(64);
            MemorySegment events = arena.allocate(128, 8L);
            long got = -1;
            for (int i = 0; i < 2000; i++) {
                NetKraftFfm.pollEventsShard(0, events.address(), 16);
                meta.set(ValueLayout.JAVA_BYTE, NetKraftFfm.UDP_META_OFF_FLAGS, (byte) 0);
                got = NetKraftFfm.recvfromMeta(srv, rxBuf.address(), 64L, meta.address());
                if (got != NetKraftFfm.EAGAIN) {
                    break;
                }
                Thread.sleep(1L);
            }
            require(got == msg.length, "recvfromMeta length=" + got);
            byte[] received = rxBuf.asSlice(0L, got).toArray(ValueLayout.JAVA_BYTE);
            require(new String(received, StandardCharsets.UTF_8).equals("ffm-udp"), "recvfromMeta payload");
        } finally {
            NetKraftFfm.close(cli);
            NetKraftFfm.close(srv);
        }
        System.out.println("NetKraftUdpIntegrationTest: PASS (direct-ffm-udp)");
    }

    private static void testNettyDatagramIpv4() throws Exception {
        InetAddress self4 = localIpv4();
        NetKraftEventLoopGroup group = NetKraftEventLoopGroup.create(1, Thread.ofPlatform().daemon(true).factory());
        NetKraftDatagramChannel srv = new NetKraftDatagramChannel(InternetProtocolFamily.IPv4);
        NetKraftDatagramChannel cli = new NetKraftDatagramChannel(InternetProtocolFamily.IPv4);
        try {
            CompletableFuture<String> srvGot = new CompletableFuture<>();
            CompletableFuture<Integer> srvZero = new CompletableFuture<>();
            CompletableFuture<String> cliGot = new CompletableFuture<>();

            srv.pipeline().addLast(new SimpleChannelInboundHandler<DatagramPacket>() {
                @Override
                protected void channelRead0(ChannelHandlerContext ctx, DatagramPacket pkt) {
                    int len = pkt.content().readableBytes();
                    if (len == 0) {
                        srvZero.complete(0);
                    } else {
                        String s = pkt.content().toString(StandardCharsets.UTF_8);
                        srvGot.complete(s);
                    }
                    ctx.writeAndFlush(new DatagramPacket(pkt.content().retainedDuplicate(), pkt.sender()));
                }
            });
            cli.pipeline().addLast(new SimpleChannelInboundHandler<DatagramPacket>() {
                @Override
                protected void channelRead0(ChannelHandlerContext ctx, DatagramPacket pkt) {
                    int len = pkt.content().readableBytes();
                    if (len > 0) {
                        cliGot.complete(pkt.content().toString(StandardCharsets.UTF_8));
                    }
                }
            });

            group.register(srv).sync();
            group.register(cli).sync();
            InetSocketAddress srvAddr = new InetSocketAddress(self4, 5601);
            srv.bind(srvAddr).sync();
            cli.bind(new InetSocketAddress(self4, 0)).sync();

            // Direct ByteBuf echo.
            ByteBuf direct = cli.alloc().directBuffer(16);
            direct.writeCharSequence("netty-direct", StandardCharsets.UTF_8);
            cli.writeAndFlush(new DatagramPacket(direct, srvAddr)).sync();
            require("netty-direct".equals(srvGot.get(3, TimeUnit.SECONDS)), "direct srv echo");
            require("netty-direct".equals(cliGot.get(3, TimeUnit.SECONDS)), "direct cli echo");

            // 0-byte datagram.
            cli.writeAndFlush(new DatagramPacket(Unpooled.EMPTY_BUFFER, srvAddr)).sync();
            require(srvZero.get(3, TimeUnit.SECONDS) == 0, "zero-byte datagram");

            // Heap ByteBuf via connected UDP, then disconnect.
            CompletableFuture<String> connGot = new CompletableFuture<>();
            srv.pipeline().addFirst(new SimpleChannelInboundHandler<DatagramPacket>() {
                @Override
                protected void channelRead0(ChannelHandlerContext ctx, DatagramPacket pkt) {
                    String s = pkt.content().toString(StandardCharsets.UTF_8);
                    if ("heap-conn".equals(s)) {
                        connGot.complete(s);
                        return;
                    }
                    ctx.fireChannelRead(pkt.retain());
                }
            });
            cli.connect(srvAddr).sync();
            require(cli.isConnected(), "cli.isConnected()");
            ByteBuf heap = Unpooled.wrappedBuffer("heap-conn".getBytes(StandardCharsets.UTF_8));
            cli.writeAndFlush(heap).sync();
            require("heap-conn".equals(connGot.get(3, TimeUnit.SECONDS)), "connected heap send");
            cli.disconnect().sync();
            require(!cli.isConnected(), "cli disconnected");
        } finally {
            srv.close().syncUninterruptibly();
            cli.close().syncUninterruptibly();
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
        }
        System.out.println("NetKraftUdpIntegrationTest: PASS (netty-udp-v4)");
    }

    private static void testNettyDatagramIpv6() throws Exception {
        InetAddress self6 = InetAddress.getByName("fd00::5");
        NetKraftEventLoopGroup group = NetKraftEventLoopGroup.create(1, Thread.ofPlatform().daemon(true).factory());
        NetKraftDatagramChannel srv = new NetKraftDatagramChannel(InternetProtocolFamily.IPv6);
        NetKraftDatagramChannel cli = new NetKraftDatagramChannel(InternetProtocolFamily.IPv6);
        try {
            CompletableFuture<String> cliGot = new CompletableFuture<>();
            srv.pipeline().addLast(new SimpleChannelInboundHandler<DatagramPacket>() {
                @Override
                protected void channelRead0(ChannelHandlerContext ctx, DatagramPacket pkt) {
                    ctx.writeAndFlush(new DatagramPacket(pkt.content().retainedDuplicate(), pkt.sender()));
                }
            });
            cli.pipeline().addLast(new SimpleChannelInboundHandler<DatagramPacket>() {
                @Override
                protected void channelRead0(ChannelHandlerContext ctx, DatagramPacket pkt) {
                    cliGot.complete(pkt.content().toString(StandardCharsets.UTF_8));
                }
            });

            group.register(srv).sync();
            group.register(cli).sync();
            InetSocketAddress srvAddr = new InetSocketAddress(self6, 5602);
            srv.bind(srvAddr).sync();
            cli.bind(new InetSocketAddress(self6, 0)).sync();

            ByteBuf direct = cli.alloc().directBuffer(16);
            direct.writeCharSequence("netty-v6", StandardCharsets.UTF_8);
            cli.writeAndFlush(new DatagramPacket(direct, srvAddr)).sync();
            require("netty-v6".equals(cliGot.get(3, TimeUnit.SECONDS)), "netty v6 echo");
        } finally {
            srv.close().syncUninterruptibly();
            cli.close().syncUninterruptibly();
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
        }
        System.out.println("NetKraftUdpIntegrationTest: PASS (netty-udp-v6)");
    }

    private static void testVertxDatagram() throws Exception {
        InetAddress self4 = localIpv4();
        Vertx vertx = Vertx.builder()
                .withTransport(NetKraftVertxTransport.INSTANCE)
                .build();
        try {
            // IPv4
            DatagramSocketOptions opts4 = new DatagramSocketOptions()
                    .setReuseAddress(true)
                    .setReusePort(true);
            DatagramSocket srv4 = vertx.createDatagramSocket(opts4);
            DatagramSocket cli4 = vertx.createDatagramSocket();
            CompletableFuture<String> echo4 = new CompletableFuture<>();
            srv4.handler(p -> srv4.send(p.data(), p.sender().port(), p.sender().host()));
            cli4.handler(p -> echo4.complete(p.data().toString(StandardCharsets.UTF_8)));
            srv4.listen(5603, self4.getHostAddress()).toCompletionStage().toCompletableFuture().get(3, TimeUnit.SECONDS);
            cli4.listen(0, self4.getHostAddress()).toCompletionStage().toCompletableFuture().get(3, TimeUnit.SECONDS);
            cli4.send(Buffer.buffer("vertx-v4"), 5603, self4.getHostAddress())
                    .toCompletionStage().toCompletableFuture().get(3, TimeUnit.SECONDS);
            require("vertx-v4".equals(echo4.get(3, TimeUnit.SECONDS)), "vertx v4 echo");

            // IPv6
            DatagramSocketOptions opts6 = new DatagramSocketOptions().setIpV6(true);
            DatagramSocket srv6 = vertx.createDatagramSocket(opts6);
            DatagramSocket cli6 = vertx.createDatagramSocket(opts6);
            CompletableFuture<String> echo6 = new CompletableFuture<>();
            srv6.handler(p -> srv6.send(p.data(), p.sender().port(), p.sender().host()));
            cli6.handler(p -> echo6.complete(p.data().toString(StandardCharsets.UTF_8)));
            srv6.listen(5604, "fd00::5").toCompletionStage().toCompletableFuture().get(3, TimeUnit.SECONDS);
            cli6.listen(0, "fd00::5").toCompletionStage().toCompletableFuture().get(3, TimeUnit.SECONDS);
            cli6.send(Buffer.buffer("vertx-v6"), 5604, "fd00::5")
                    .toCompletionStage().toCompletableFuture().get(3, TimeUnit.SECONDS);
            require("vertx-v6".equals(echo6.get(3, TimeUnit.SECONDS)), "vertx v6 echo");
        } finally {
            vertx.close().toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
        }
        System.out.println("NetKraftUdpIntegrationTest: PASS (vertx-udp-v4+v6)");
    }

    public static void main(String[] args) throws Throwable {
        String libPath = System.getProperty("netkraft.lib.path");
        require(libPath != null && !libPath.isBlank(), "netkraft.lib.path must be set");

        Linker linker = Linker.nativeLinker();
        try (Arena hostArena = Arena.ofShared()) {
            SymbolLookup lookup = SymbolLookup.libraryLookup(Path.of(libPath), hostArena);
            MethodHandle initFromEnv = linker.downcallHandle(
                    lookup.find("netkraft_host_init_from_env").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS));
            MethodHandle shutdown = linker.downcallHandle(
                    lookup.find("netkraft_host_shutdown").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT));

            MemorySegment abiPtr = (MemorySegment) initFromEnv.invokeExact();
            require(abiPtr.address() != 0L, "netkraft_host_init_from_env returned NULL");
            System.setProperty("netkraft.ffm.table", "0x" + Long.toHexString(abiPtr.address()));

            try {
                testDirectFfmUdp();
                testNettyDatagramIpv4();
                testNettyDatagramIpv6();
                testVertxDatagram();
            } finally {
                int rc = (int) shutdown.invokeExact();
                require(rc == 0, "netkraft_host_shutdown rc=" + rc);
            }
        }
        System.out.println("NetKraftUdpIntegrationTest: ALL PASS");
    }
}

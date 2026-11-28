module netkraft.guest;

version (Unikraft)  : import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4RxEvent, Ipv4Stack;
import netkraft.plat.unikraft.alloc : UkAllocator;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : bindUnikraftNetdev, NetdevShim, UkNetdevOps;

@safe @nogc nothrow:

private __gshared NetdevShim device;
private __gshared Ipv4Stack stack;
private __gshared ubyte[2048] rxBuffer;
private __gshared ubyte[2048] txBuffer;

extern (C) int netkraft_guest_init() @trusted
{
    UkNetdevOps ops;
    if (!bindUnikraftNetdev(0, ops))
        return -1;
    device.setDriver(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    if (!device.init() || !device.start())
        return -2;

    Ipv4Config cfg;
    cfg.localIp = [10, 0, 2, 15];
    cfg.netmask = [255, 255, 255, 0];
    cfg.localMac = device.macAddress();
    cfg.mtu = device.mtu();
    if (cfg.localMac != [0x52, 0x54, 0x00, 0x12, 0x34, 0x56] || !stack.init(cfg))
        return -3;
    return 0;
}

extern (C) int netkraft_guest_poll() @trusted
{
    device.pollRx();
    if (device.hasIoError())
        return -3;
    size_t len;
    ulong timestamp;
    while (device.recvPacket(rxBuffer[], len, timestamp))
    {
        auto result = stack.receiveFrame(rxBuffer[0 .. len], timestamp / 1_000_000, txBuffer[]);
        if (result.event != Ipv4RxEvent.arpReplyTx && result.event != Ipv4RxEvent.icmpReplyTx)
            return -1;
        if (!device.stageTx(txBuffer[0 .. result.txLen]) || device.flushTx() != 1)
            return -2;
    }
    return 0;
}

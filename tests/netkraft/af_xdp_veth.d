/// Hermetic Linux netns + veth integration test for AfXdpQueue.
///
/// Opens an AF_XDP socket on --tx-if (verifying XDP_ZEROCOPY -> XDP_COPY
/// fallback on veth), sends 128 distinct frames across a 64-slot TX ring
/// (2 full wraparounds), verifies byte-exact receipt on --rx-if via
/// AF_PACKET, drains the Completion ring, and asserts zero leaked frames.
module netkraft.af_xdp_veth;

import core.stdc.stdio : printf;
import core.stdc.stdlib : exit;
import core.sys.posix.poll : poll, pollfd, POLLIN;
import netkraft.plat.host.af_xdp : AfXdpConfig, AfXdpQueue;
import netkraft.plat.host.device : NetDevice, openRawDevice;
import netkraft.plat.host.time : monotonicNs;
import netkraft.plat.host.tuntap : readFrame;

private enum ushort TEST_ETHERTYPE = 0x88B5; // IEEE 802.1 local experimental
private enum size_t NUM_TEST_FRAMES = 128;
private enum size_t BATCH_SIZE = 16;
private enum size_t FRAME_LEN = 128;
private enum ulong DRAIN_TIMEOUT_MS = 1_000;

@trusted void main(string[] args)
{
    string txIf;
    string rxIf;
    for (size_t i = 1; i + 1 < args.length; i += 2)
    {
        if (args[i] == "--tx-if")
            txIf = args[i + 1];
        else if (args[i] == "--rx-if")
            rxIf = args[i + 1];
    }
    if (txIf.length == 0 || rxIf.length == 0)
    {
        printf("usage: netkraft_af_xdp_veth --tx-if <veth0> --rx-if <veth1>\n");
        exit(2);
    }

    NetDevice peer;
    if (!peer.openRawDevice(rxIf))
    {
        printf("af_xdp_veth: FAIL openRawDevice(%.*s)\n", cast(int) rxIf.length, rxIf.ptr);
        exit(1);
    }
    scope (exit)
        peer.close();

    AfXdpConfig cfg;
    cfg.frameSize = 4096;
    cfg.numFrames = 256;
    cfg.rxRingSize = 64;
    cfg.txRingSize = 64;
    cfg.fillRingSize = 128;
    cfg.compRingSize = 64;
    cfg.forceCopy = false; // exercise XDP_ZEROCOPY -> XDP_COPY fallback
    cfg.useNeedWakeup = true;

    AfXdpQueue q;
    if (!q.open(txIf, 0, cfg))
    {
        printf("af_xdp_veth: FAIL q.open(%.*s)\n", cast(int) txIf.length, txIf.ptr);
        exit(1);
    }
    if (q.xskFd() < 0 || q.hasIoError() || q.accountedFrameCount() != cfg.numFrames)
    {
        printf("af_xdp_veth: FAIL bad initial state (fd=%d err=%d acc=%u)\n",
                q.xskFd(), q.hasIoError() ? 1 : 0, q.accountedFrameCount());
        q.close();
        exit(1);
    }
    immutable bool isZc = q.isZeroCopy();

    // Send 128 distinct frames in batches of 16, draining peer RX after each batch.
    ubyte[FRAME_LEN] txFrame;
    ubyte[2048] rxBuf;
    size_t received = 0;
    immutable ulong startMs = monotonicNs() / 1_000_000UL;

    for (size_t batchStart = 0; batchStart < NUM_TEST_FRAMES; batchStart += BATCH_SIZE)
    {
        for (size_t j = 0; j < BATCH_SIZE; j++)
        {
            immutable size_t seq = batchStart + j;
            fillTestFrame(txFrame[], seq);
            while (!q.stageTxBatched(txFrame[]))
            {
                q.flushAllTx();
                q.reclaimCompletions();
                if ((monotonicNs() / 1_000_000UL) - startMs > DRAIN_TIMEOUT_MS)
                {
                    printf("af_xdp_veth: FAIL timeout staging frame %zu\n", seq);
                    q.close();
                    exit(1);
                }
            }
        }
        immutable size_t flushed = q.flushAllTx();
        if (flushed != BATCH_SIZE)
        {
            printf("af_xdp_veth: FAIL expected flush %zu, got %zu\n", BATCH_SIZE, flushed);
            q.close();
            exit(1);
        }

        // Wait for every frame in this batch on peer AF_PACKET socket.
        size_t batchGot = 0;
        while (batchGot < BATCH_SIZE)
        {
            pollfd pfd = {peer.rxFd, POLLIN, 0};
            immutable int pr = poll(&pfd, 1, 50);
            if (pr < 0)
            {
                printf("af_xdp_veth: FAIL poll() error\n");
                q.close();
                exit(1);
            }
            if (pr == 0)
            {
                q.flushAllTx();
                if ((monotonicNs() / 1_000_000UL) - startMs > DRAIN_TIMEOUT_MS)
                {
                    printf("af_xdp_veth: FAIL timeout waiting for RX (got=%zu/%zu)\n",
                            received, NUM_TEST_FRAMES);
                    q.close();
                    exit(1);
                }
                continue;
            }
            while (batchGot < BATCH_SIZE)
            {
                immutable ptrdiff_t n = readFrame(peer.rxFd, rxBuf[]);
                if (n <= 0)
                    break;
                if (n < cast(ptrdiff_t) FRAME_LEN)
                    continue;
                if (rxBuf[12] != (TEST_ETHERTYPE >> 8) || rxBuf[13] != (TEST_ETHERTYPE & 0xFF))
                    continue;
                immutable size_t expectSeq = batchStart + batchGot;
                ubyte[FRAME_LEN] expected;
                fillTestFrame(expected[], expectSeq);
                if (n != FRAME_LEN || rxBuf[0 .. FRAME_LEN] != expected[])
                {
                    printf("af_xdp_veth: FAIL byte mismatch on frame %zu (len=%td)\n",
                            expectSeq, n);
                    q.close();
                    exit(1);
                }
                batchGot += 1;
                received += 1;
            }
        }
    }

    // Drain Completion ring until every transmitted UMEM chunk is recycled.
    while (q.txInFlight() > 0)
    {
        q.flushAllTx();
        q.reclaimCompletions();
        if ((monotonicNs() / 1_000_000UL) - startMs > DRAIN_TIMEOUT_MS)
        {
            printf("af_xdp_veth: FAIL timeout draining completions (inflight=%u)\n",
                    q.txInFlight());
            q.close();
            exit(1);
        }
    }

    if (q.txPending() != 0 || q.accountedFrameCount() != cfg.numFrames || q.hasIoError())
    {
        printf("af_xdp_veth: FAIL leak or error (pend=%zu acc=%u/%u err=%d)\n",
                q.txPending(), q.accountedFrameCount(), cfg.numFrames,
                q.hasIoError() ? 1 : 0);
        q.close();
        exit(1);
    }

    q.close();
    q.close(); // idempotent
    printf("af_xdp_veth: PASS (%zu frames, zero-copy=%d, 0 leaked frames)\n",
            received, isZc ? 1 : 0);
}

private void fillTestFrame(ubyte[] frame, size_t seq) pure @nogc nothrow
{
    static immutable ubyte[6] DST = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    static immutable ubyte[6] SRC = [0x02, 0x00, 0x00, 0xAA, 0xBB, 0x01];
    // Broadcast destination, locally administered source, experimental ethertype.
    frame[0 .. 6] = DST[];
    frame[6 .. 12] = SRC[];
    frame[12] = cast(ubyte)(TEST_ETHERTYPE >> 8);
    frame[13] = cast(ubyte)(TEST_ETHERTYPE & 0xFF);
    frame[14] = cast(ubyte)((seq >> 8) & 0xFF);
    frame[15] = cast(ubyte)(seq & 0xFF);
    for (size_t i = 16; i < frame.length; i++)
        frame[i] = cast(ubyte)((seq * 31 + i * 7) & 0xFF);
}

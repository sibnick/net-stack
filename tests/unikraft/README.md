# Unikraft QEMU integration gate

This gate boots a Unikraft guest and checks ARP, ICMP Echo, UDP echo, and a
TCP handshake, data exchange, and orderly close from the NetKraft IPv4 stack.
The guest runs UDP and TCP echo listeners on port 7 and registers an AF_INET
driver with the posix-socket layer.

## Requirements

- Linux x86-64, Python 3, Git, GNU Make, LDC, and a C toolchain.
- `qemu-system-x86_64` with TCG and the `virtio-net-pci` device.
- A clean Unikraft Git checkout at commit
  `b89b6518ed996b9c0887911c9e5d90f8e6068a74` (fork
  `integration/smp-scalability` tip: paging fixes, sd-stats non-SMP
  guard, KVM expired-deadline block guard, CPU-affinity API, virtio-net
  multi-queue driver, inline epoll fix, and the 2 MiB `ukallocpool` arena API). Override
  `UK_REVISION` in `tests/unikraft/Makefile` to gate against another
  core revision. [Ticket 4ccaf9abc8]

The build checks the commit and rejects tracked changes. Untracked files do not
change the check. The test uses TCG. It does not need KVM, root, a TAP device,
or host network configuration.

## Run

```sh
make clean && make test
make test-qemu UK_ROOT=/path/to/unikraft
```

The second command builds the guest from `defconfig`. It starts QEMU and uses a
loopback TCP socket as a raw Ethernet link. The host sends an ARP request, an
ICMP Echo request, a UDP echo datagram, and a TCP handshake with data exchange
and orderly close. It checks Ethernet, IPv4, and transport fields, addresses,
echoed payloads, and IPv4, ICMP, UDP, and TCP checksums. A 30-second deadline
covers boot and all protocol checks. The test fails if the guest cannot bind the
device or if the guest exits early. It also fails on invalid packets, socket
errors, and timeouts.

By default, the guest binds one 2 MiB-backed `ukallocpool` per RX and TX queue
(`NETKRAFT_ALLOCPOOL=1` via `pool_glue.c` and `defconfig`). Pass
`NETKRAFT_ALLOCPOOL=0` to opt out on older Unikraft cores without the 2 MiB
arena API. `defconfig-ac1` enables `-smp 4` lockstat acceptance checks with
`load_echo.py` while keeping one pinned CPU-0 poller.

## SMP gate [Ticket 4ccaf9abc8]

`make test-qemu-smp` builds the guest from `defconfig-smp` (two vCPUs)
and runs `qemu_gate.py --smp 2`. The main pump pins to lcpu 0 and the
shard-1 pump (`nk_st_pump1_entry`) pins to lcpu 1 through
`uk_sched_thread_setaffinity`. After the TCP close, the runner also
waits for the guest's two-shard posix stress and requires
`NETKRAFT SMP STRESS PASS`: each shard's own pump must serve its bound
traffic across CPUs. Inspect `build/qemu-smp/guest.log` and
`build/qemu-smp/test.log` after a run. The default `defconfig` and
`make test-qemu` stay single-vCPU.

The guest uses `10.0.2.15` and MAC `52:54:00:12:34:56`. The host peer uses
`10.0.2.2` and MAC `52:55:00:00:02:02`. The link is isolated from other traffic.
The guest uses the header-backed netdev adapters and the NetKraft IPv4 stack.
It does not use a second network stack to produce replies.

Before the listeners open, the guest runs a driver self-test
(`posix_selftest.c`). It calls the real posix entry points, socket, bind,
getsockname, getsockopt, fcntl, read, poll, epoll, listen, and close, so
every gate run crosses the `posix_netsock_abi.c` glue into the D bridge.
A self-test failure stops the boot and the gate fails.

After a run, inspect `build/qemu/guest.log` and `build/qemu/test.log`. The test
log contains the QEMU command, frame bytes, and the result. `make clean` removes
these files. Copy them elsewhere before cleaning if they are needed as evidence.
The target returns a nonzero status on failure. `make test-qemu-host` checks the
host packet validators without QEMU. It is also part of `make test`.

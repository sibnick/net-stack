# Unikraft QEMU integration gate

Run this gate before Phase 4. It boots a Unikraft guest and checks ARP,
ICMP Echo, UDP echo, and a TCP handshake, data exchange, and orderly close
from the NetKraft IPv4 stack. The guest runs UDP and TCP echo listeners on
port 7 and registers an AF_INET driver with the posix-socket layer.

## Requirements

- Linux x86-64, Python 3, Git, GNU Make, LDC, and a C toolchain.
- `qemu-system-x86_64` with TCG and the `virtio-net-pci` device.
- A clean Unikraft Git checkout at commit
  `65fe431698a9a266ba00d801b73ad71f41d5d5c1` (Ijiraq 0.21.0, `fix/mca-network-stall` tip).

The build checks the commit and rejects tracked changes. Untracked files do not
change the check. The test uses TCG. It does not need KVM, root, a TAP device,
or host network configuration.

## Run

```sh
make clean && make test
make test-qemu UK_ROOT=/path/to/unikraft
```

The second command builds the guest from `defconfig`. It starts QEMU and uses a
loopback TCP socket as a raw Ethernet link. The host sends an ARP request and
an ICMP Echo request. It checks Ethernet and protocol fields, addresses, payload,
and IPv4 and ICMP checksums. A 30-second deadline covers boot and both replies.
The test fails if the guest cannot bind the device or if the guest exits early.
It also fails on invalid packets, socket errors, and timeouts.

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

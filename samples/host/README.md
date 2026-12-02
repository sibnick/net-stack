# NetKraft Host Sample

This sample runs the NetKraft TCP/IP stack on a Linux host. It needs
no Unikraft, no QEMU, and no container. Use it to exercise stack
changes in seconds instead of a guest build.

## Build

```bash
make host          # produces build/netkraft_host
```

## Run against real peers (TAP)

Creating a TAP interface needs `CAP_NET_ADMIN`. Run the `ip` commands
with sudo, or inside a user namespace.

```bash
sudo ip tuntap add dev nktap0 mode tap user $USER
sudo ip addr add 10.88.0.1/24 dev nktap0
sudo ip link set nktap0 up
./build/netkraft_host --tap nktap0 --ip 10.88.0.2
```

Then from the host:

```bash
nc 10.88.0.2 7             # TCP echo on port 7
curl http://10.88.0.2/     # fixed HTTP 200 response on port 80
```

## Run without privileges (loopback)

```bash
./build/netkraft_host
```

The server opens a private socketpair loopback. No external peer can
reach it. Use it as a liveness check of this binary.

## Options

| Option      | Default     | Meaning                     |
|-------------|-------------|-----------------------------|
| `--tap`     | loopback    | TAP interface name          |
| `--ip`      | 10.88.0.2   | interface IPv4 address      |
| `--netmask` | 255.255.255.0 | interface netmask         |
| `--gw`      | 0.0.0.0     | default gateway             |
| `--mac`     | 02:00:00:00:00:02 | interface MAC address |

## What it uses

* `netkraft.plat.host.runtime.HostRuntime`: the device pump
  (`poll → ingest → tickTimers`).
* `netkraft.plat.host.apps.Services`: TCP echo, UDP echo, HTTP, and
  the active-open control port.
* `netkraft.plat.host.device`: TAP and loopback backends.
* `netkraft.plat.host.time`: the real monotonic clock. Tests drive a
  virtual clock instead.

`tests/netkraft/host_smoke.d` shows the library pattern end to end on
a loopback device with a virtual clock.
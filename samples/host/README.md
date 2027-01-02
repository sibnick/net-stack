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
| `--config`  | unset       | flat JSON config file       |
| `--ip`      | 10.88.0.2   | interface IPv4 address      |
| `--netmask` | 255.255.255.0 | interface netmask         |
| `--gw`      | 0.0.0.0     | default gateway             |
| `--mac`     | 02:00:00:00:00:02 | interface MAC address |

## JSON config file

`--config` names one flat JSON file. It carries the same knobs as the
flags: `backend`, `dev`, `ip`, `mask`, `gw`, `mac`, `queues`,
`spin_us`, `ring_kb`, `mtu`, `cc`, `ports`, `bpf_obj`, `stats_path`,
and `pcap`. A flag wins over the file for each key. Example:

```json
{
  "backend": "tap",
  "dev": "nktap0",
  "ip": "10.88.0.2",
  "mask": "255.255.255.0",
  "ports": [3000, 3001]
}
```

The reader is strict. An unknown key, a duplicate key, a wrong type,
or malformed JSON stops the sample with one error line. The same file
also works without any flag or variable: export
`NETKRAFT_CONFIG=<path>` and the preload shim plus the runtime read
it in place of the `NETKRAFT_*` variables. On that path the file
carries the full key set. It adds `connect_targets`, `ip6`,
`tx_csum`, `connect_timeout_ms`, `pcap_snaplen`, and `pcap_max_mb`.
There the environment wins per key over the file, and the file wins
over the built-in default. See `docs/config-file.md` for the full
reference with types, ranges, defaults, and samples.

## IPv6 connect targets

The preload shim dials IPv6 destinations too. Set `ip6` (or
`NETKRAFT_IP6`) and list IPv6 CIDRs in `connect_targets`, for
example `fd00::/64`. An `AF_INET6` connect inside one of those
prefixes runs inside NetKraft, with the same non-blocking contract
as an IPv4 dial: `EINPROGRESS`, writable on completion, and the
final outcome through `SO_ERROR`. The stack answers the socket
names in family: `getpeername` and `getsockname` report `AF_INET6`.
A destination outside the policy goes to the kernel. Without an
`ip6` address the runtime has no IPv6 stack, and IPv6 dials stay on
the kernel path.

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
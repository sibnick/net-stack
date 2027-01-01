# NetKraft JSON config file reference

One flat JSON object configures the host platform. Point at the file with
the environment variable `NETKRAFT_CONFIG` or with the sample flag
`--config <path>`. The variable path serves every process, including a
process started through `LD_PRELOAD=libnetkraft_preload.so`. The flag
path serves `samples/host` only.

The parser is strict. It accepts one flat object. It rejects an unknown
key, a duplicate key, a wrong type, trailing garbage, and a file larger
than 64 KiB. On any reject: the runtime init fails, the preload shim
falls back to full kernel pass-through, and the sample exits with one
error line. A valid file with an unset or empty `backend` also keeps
every call in the kernel.

## Precedence

- Runtime and preload shim: built-in default, then file, then
  `NETKRAFT_*` environment variable. The environment wins per key.
- `samples/host`: built-in default, then file, then command-line flag.
  The flag wins per key.

Environment values are lenient: a bad value falls back to the built-in
default. File values are strict: a bad value stops init. Two keys are
lenient in the file too, `pcap_snaplen` and `pcap_max_mb`. The PCAP tap
opens after init, so a bad value falls back to the default instead of
failing startup.

## Keys

| Key | Type | Valid values | Default | Env twin | Meaning |
|---|---|---|---|---|---|
| `backend` | string | `loopback`, `tap`, `raw`, `xdp` (alias `af_xdp`) | `loopback` | `NETKRAFT_BACKEND` | Datapath backend. `tap` needs `/dev/net/tun`. `raw` needs `CAP_NET_RAW`. `xdp` needs root or `CAP_BPF` plus `CAP_NET_ADMIN`. |
| `dev` | string | interface name | unset | `NETKRAFT_DEV` | TAP device, NIC, or AF_PACKET interface name. |
| `ip` | string | dotted IPv4 | `0.0.0.0` | `NETKRAFT_IP` | Stack IPv4 address. `samples/host` passes `10.88.0.2` when unset. |
| `mask` | string | dotted IPv4 | `0.0.0.0` | `NETKRAFT_MASK` | Stack netmask. |
| `gw` | string | dotted IPv4 | `0.0.0.0` | `NETKRAFT_GW` | Default gateway. |
| `mac` | string | six colon-separated hex groups | device MAC | `NETKRAFT_MAC` | Override for the interface MAC address. |
| `ip6` | string | IPv6 address | unset | `NETKRAFT_IP6` | Stack IPv6 address. Setting it enables the dual-stack path. |
| `queues` | int | 1 to 16 | 1 | `NETKRAFT_QUEUES` | Socket shards. AF_XDP maps one NIC queue to each shard. |
| `spin_us` | int | microseconds | 0 | `NETKRAFT_SPIN_US` | Busy-spin hint for the adaptive shard wait. `0` selects the built-in adaptive pacing. |
| `ring_kb` | int | 4 to 4096, power of two | 64 | `NETKRAFT_RING_KB` | AF_XDP UMEM frame arena, in KiB, per shard. |
| `mtu` | int | 576 to 9000 | 1500 | `NETKRAFT_MTU` | Stack MTU. Jumbo values need `xdp`. |
| `tx_csum` | bool | `true`, `false` | `false` | `NETKRAFT_TX_CSUM` | Ask for the AF_XDP TX checksum offload hint. The default uses the SIMD software checksums. |
| `cc` | string | `cubic`, `bbr`, `reno`, `newreno` | `newReno` | `NETKRAFT_CC` | TCP congestion control algorithm. |
| `connect_timeout_ms` | int | 1 to 86400000 | 75000 | `NETKRAFT_CONNECT_TIMEOUT_MS` | Handshake budget. The default is the spec-pinned 75 s timer. A value above the cap is treated as a typo and keeps 75 s. |
| `ports` | int array | 1 to 65535, at most 64 entries | none | `NETKRAFT_PORTS` | TCP server ports that NetKraft accelerates. Under the preload shim these ports anchor listener promotion. |
| `connect_targets` | string array | IPv4 and IPv6 CIDR, at most 64 entries | none | `NETKRAFT_CONNECT_TARGETS` | Destinations that `connect()` may dial through NetKraft. Unset or empty means every active open stays in the kernel. Today the shim dials IPv4 and IPv4-mapped IPv6; a true IPv6 dial is tracked by ticket `ee381e295a`. |
| `bpf_obj` | string | file path | built-in object | `NETKRAFT_BPF_OBJ` | XDP steering program for the `xdp` backend. |
| `stats_path` | string | file path | unset | `NETKRAFT_STATS_PATH` | Path for the mmap'd telemetry snapshot. A clean shutdown unlinks it. Read it with `tools/nkstat.py`. |
| `pcap` | string | file path | unset | `NETKRAFT_PCAP` | Path for a buffered libpcap capture of frames the stack sends. |
| `pcap_snaplen` | int | 64 or larger | 2048 | `NETKRAFT_PCAP_SNAPLEN` | Per-frame capture cap. |
| `pcap_max_mb` | int | 1 or larger | 64 | `NETKRAFT_PCAP_MAX_MB` | Capture file size cap. |

Known parser limit: an IPv6 parser rejects embedded-IPv4 text such as
`::ffff:1.2.3.4`, while the C side of the shim accepts it. Use plain
IPv6 or plain IPv4 CIDR text.

## Example: lab TAP file for a browser test

`/etc/netkraft/lab.json`, used with the preload shim on a bridge leg:

```json
{
  "backend": "tap",
  "dev": "nktap1",
  "ip": "10.0.0.3",
  "mask": "255.255.255.0",
  "gw": "10.0.0.2",
  "connect_targets": ["10.0.0.1/32"],
  "connect_timeout_ms": 30000,
  "stats_path": "/tmp/browser-stats.bin"
}
```

Launch the app with the shim and the pointer only:

```bash
LD_PRELOAD=/path/build/libnetkraft_preload.so \
NETKRAFT_CONFIG=/etc/netkraft/lab.json firefox http://10.0.0.1/
```

## Example: production AF_XDP file

`/etc/netkraft/prod.json` for a four-queue NIC:

```json
{
  "backend": "xdp",
  "dev": "eth0",
  "ip": "198.51.100.10",
  "mask": "255.255.255.0",
  "gw": "198.51.100.1",
  "queues": 4,
  "ring_kb": 1024,
  "mtu": 9000,
  "tx_csum": true,
  "cc": "bbr",
  "ports": [80, 443],
  "stats_path": "/var/run/netkraft.stats"
}
```

## Related

- `samples/host/README.md`: sample flags and the short key list.
- `tools/nkstat.py`: decodes `stats_path`.
- Ticket `014f621ccc`: landed this config path.

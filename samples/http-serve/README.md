# HTTP Serve Sample (Ticket a7cd39829e)

This sample serves the byte-identical 327 B harness document over
HTTP/1.1 keep-alive connections. It is the parity app of the
throughput campaign `[initiative-netkraft-throughput-20261206]`, now
on the serve profile.

## Capacity

The app instantiates the `ServeLimits` profile from
`src/netkraft/meta/config.d`:

| Field | TestLimits | RuntimeLimits | ServeLimits |
| --- | --- | --- | --- |
| TCP descriptors | 8 | 64 | 2048 |
| Listen backlog | 4 | 32 | 2048 |
| RX/TX rings per socket | 2 KiB | 16 KiB | 4 KiB |
| TIME_WAIT slots | 16 | 256 | 2048 |

TIME_WAIT is modeled: a closing connection releases its descriptor
slot right away and moves to a 2MSL record. The record recycles the
quad for a new connection after 2MSL, or on reuse when
`allowTimeWaitReuse` matches the quad.

Build without the profile flag to shrink: `make NETKRAFT_SERVE=0`.
The ring slabs take 16 MB of static data with this profile (2048
descriptors x 2 rings x 4 KiB).

## Build

```bash
make -C samples/http-serve all UK_ROOT=/path/to/unikraft
```

The kernel is at `samples/http-serve/workdir/build/*_qemu-x86_64`.
The guest takes the slirp address 10.0.2.15 and serves port 80.

## Validate on local QEMU

Run the guest with user-net and a hostfwd for port 80, then walk the
concurrency ladder with wrk or an equivalent client. The acceptance
shape from the ticket: c16..c1024 with 0 non-2xx and 0 socket errors,
plus clean teardown and reuse. The campaign harness under
`~/projects/task/initiative-netkraft-throughput-20261206/scripts/`
reuses unchanged; only the kernel image name differs.
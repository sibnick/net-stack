# Multi-Queue ENA Validation Sample

This sample runs NetKraft across two ENA hardware queues on two vCPUs.
Each CPU polls one ENA queue pair and owns one `SocketShardT` instance.

## Architecture

- CPU 0 runs `SocketShardT` 0 and polls ENA queue 0.
- CPU 1 runs `SocketShardT` 1 and polls ENA queue 1.
- Hardware Toeplitz RSS steers inbound TCP flows across queue 0 and queue 1.
- `ArpPropagationBus` copies resolved ARP entries from shard 0 to shard 1 without locks.
- Each shard binds a TCP listener on port `8080` and replies with `shard`, `cpu`, and `qid`.

## Build

This sample needs a Unikraft checkout that carries both API families it
uses. `main.c` includes `uk/cpumask.h` (the smp lineage) and calls
`uk_allocpool_alloc_aligned`, `UK_ALLOCPOOL_ARENA_ALIGN_2MB`, and
`uk_allocpool_set_owner` (the per-queue pool lineage). One tree has
both: the `integration/smp-scalability` branch, proven at tip
`300539d0`. The repo-wide `UK_ROOT` default (the pinned tree under
`.unikraft/unikraft`, revision `65fe4316`) lacks the pool API. Fork
main tip `1ab7cac8` lacks `uk/cpumask.h`. Neither default builds this
sample (ticket 7db8e4a5a6).

Build against the smp-scalability tree with a `UK_ROOT` override. The
`ENA_ROOT` sibling tree stays as before:

```bash
git -C path/to/unikraft-fetch worktree add /tmp/uk-smp-scalability 300539d0
make -C samples/ena-sharded all UK_ROOT=/tmp/uk-smp-scalability
```

Proven 2026-12-14: the kernel builds clean at exit 0 against a
detached worktree at `300539d0` and passed the full EC2 gate below.
`UK_ROOT` is the dedicated variable for this; CI jobs for this sample
must set it to the smp-scalability tree.

## Validate on AWS EC2

Make sure `aws-cli` is authenticated and run:

```bash
python3 samples/ena-sharded/verify_ec2.py
```

The script builds a 64 MiB GRUB raw disk image, uploads it via EBS Direct,
boots a `c6a.large` target and a `t3.micro` client, runs 360 HTTP requests
across 144 connections, saves logs in `build/ena-sharded/`, and deletes all AWS
resources in a `finally` block.

`c6a.large` avoids an AVX-512F early-boot bug in `unikraft/plat/kvm/x86/lcpu_start.S`
(commit `073160e71c` overwrites `%ecx` before `LCPU_ENABLE_XSAVE`, which causes `#UD`
in `LCPU_ENABLE_AVX512` on `c6i.large`).

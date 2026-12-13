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

Build the Unikraft image against the pinned Unikraft tree under
`.unikraft/unikraft` (the repo-wide `UK_ROOT` default) and the sibling
`Unikraft-ENA` tree (`ENA_ROOT`):

```bash
make -C samples/ena-sharded all
```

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

# TFB ENA sample

This sample runs the Tech Fighters Benchmark routes on NetKraft. It serves
`/plaintext`, `/json`, `/`, and an exact 404 response. It supports HTTP/1.1
keep-alive and pipelined requests.

Each worker owns one socket shard, one ENA queue, and one CPU. The sample uses
one allocator per CPU and one owner-pinned packet pool per queue. The worker
retries queued responses when epoll reports `EPOLLOUT`.

## Host checks

Run the byte-exact route, parser, queue, and backpressure tests with:

```sh
make test-tfb-ena
```

The top-level `make test` target runs this host gate.

## QEMU check

Build the one-CPU virtio variant, then run its validator:

```sh
make -C samples/tfb-ena all UK_ROOT=/path/to/unikraft
samples/tfb-ena/scripts/run_qemu.sh
```

The QEMU guest uses user networking and forwards host port 8080 to guest port
8080. QEMU validates the HTTP routes, keep-alive, request splitting, and a
100-request pipeline. It disables virtio checksum and segmentation offloads.
The QEMU build does not use ENA. The ENA build tests device offloads.

## ENA build and check

Build the four-CPU ENA variant with the Unikraft SMP branch and the ENA source
checkout:

```sh
make -C samples/tfb-ena all UK_ROOT=/path/to/unikraft \
  ENA_ROOT=/path/to/Unikraft-ENA UK_DEFCONFIG=defconfig-smp4 \
  TFB_SHARDS=4 TFB_EC2=1
```

The EC2 validator checks the route responses and runs three `wrk` samples at
concurrency 16, 64, 128, 256, and 512. Pass an EC2 address and port:

```sh
python3 samples/tfb-ena/verify_ec2.py HOST --port 8080
```

The validator does not create or stop EC2 instances. It reports the median
requests per second for each concurrency level.

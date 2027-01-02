# NetKraft: Formally Grounded TCP/IP Stack for Unikraft

NetKraft is a deterministic, dual-stack TCP/IP network stack built for the [Unikraft](https://unikraft.org/) unikernel ecosystem. It uses **D (`-betterC`)** and compile-time metaprogramming to project formal models from the **Cambridge Netsem HOL4/Lem specification** and normative **IPv6/NDP Lem specifications** into zero-allocation, POSIX-compatible systems code.

The project targets simple architecture, verifiable protocol correctness, and **feature and performance parity with BSD-derived user-space network stacks (such as F-Stack)**.

---

## 1. Architectural Highlights

* **Platforms:** Unikraft OS (`posix-socket`, `posix-poll`, `uknetdev`, `ukalloc`) and a Linux userspace platform (`netkraft.plat.host`) over `AF_XDP`, `AF_PACKET`, TAP, or loopback.
* **Implementation Language:** D compiled with `-betterC`. Protocol modules enforce `@nogc`, `nothrow`, and `@safe`. Overflow-checked integer arithmetic (`netkraft.util.checked`) is active by default.
* **Formal Core:** Compile-time function evaluation (CTFE) synthesizes TCP transition rules from the Cambridge Netsem HOL4/Lem specification and IPv6/NDP/extension-header tables from `spec/ipv6/`. Symbolic DDoS security proofs live in `spec/security/`.
* **Memory and Concurrency:** Run-to-completion execution, zero-copy packet slicing, tiered RX rings, and lock-free per-queue `SocketShardT` SMP sharding with no garbage collector or Druntime.
* **Integration Paths:** Built-in auto-starting runtime (`CONFIG_LIBNETKRAFT_AUTO_RUNTIME`) for POSIX and ELF-loader guests, a versioned direct FFM v4 C ABI (`netkraft.ffm`) with Java 25 bindings, a Linux shared library (`libnetkraft.so`), `LD_PRELOAD` interposition (`libnetkraft_preload.so`), and bare-metal D/C poll loops.

---

## 2. Project Architecture

The repository separates compile-time synthesis, protocol engines, and platform shims:

```
├── spec/                 # Formal model artifacts, specs, and security proofs
│   ├── ast/              # Generated TCP and IPv6 IR JSON and CTFE synth tables
│   ├── ipv6/             # Normative Lem specs for NDP, DAD, and IPv6 extension headers
│   ├── parser/           # Native D Lem lexer, parser, typechecker, and synthesizer
│   ├── security/         # ProVerif and Tamarin symbolic DDoS security proofs
│   ├── scripts/          # Legacy diagnostic extraction scripts
│   └── upstream/         # Pinned Netsem Lem sources and support modules
├── src/
│   └── netkraft/         # All D modules under one netkraft.* root
│       ├── ffm/          # Direct Foreign Function & Memory (FFM v4) C ABI and registry
│       ├── meta/         # CTFE synthesis engine, flat lowering, and static config
│       ├── proto/        # Shared protocol types, defined once
│       ├── net/
│       │   ├── classify.d   # Zero-copy early packet classifier and PolicyState
│       │   ├── dual_stack.d # Dual-stack IPv4/IPv6 dispatch and address helpers
│       │   ├── flow_steer.d # Multi-queue 4-tuple flow steering
│       │   ├── flow_table.d # Fixed-size 4-tuple open-addressed flow table
│       │   ├── wire/     # Ethernet/IPv4/IPv6/TCP/UDP headers, checksums, zero-copy slices
│       │   ├── ipv4/     # IPv4, ICMP, ARP, routing, and PMTU engines
│       │   ├── ipv6/     # IPv6, ICMPv6, NDP, routing, and PMTU engines
│       │   ├── tcp/      # Flat CTFE TCP state machine, timers, reassembly, SACK, CC
│       │   └── udp/      # UDP endpoint handling
│       ├── posix/        # POSIX socket shims, epoll, SocketShardT, 2MSL TIME_WAIT
│       ├── plat/
│       │   ├── host/     # Linux AF_XDP/TAP/AF_PACKET/loopback, HostShardRuntime, XDP eBPF, LD_PRELOAD, PCAP
│       │   └── unikraft/ # uknetdev shims, ukalloc, clock, posix_netsock, auto-runtime, FFM glue
│       └── util/         # Overflow-checked integer arithmetic (checked.d)
├── bindings/
│   └── java/             # Java 25 FFM bindings (core, Netty 4.2, Vert.x 5)
├── samples/              # Shared kit (common/), host server, ELF-loader, nginx, and ENA apps
├── tests/                # 21 Netsem traces, 7 RFC packet traces, unit/SMP/QEMU/wire suites
├── docs/                 # Output, send, timer, time-passage, and shared-state design notes
├── Makefile              # Host build, test, sanitizer, and conformance system
├── Makefile.uk           # Unikraft external library build rules
├── Config.uk             # Unikraft Kconfig option definitions
└── README.md
```

---

## 3. Technology Stack and Key Concepts

### D (`-betterC`) and `@safe` Systems Discipline
NetKraft links directly against Unikraft `nolibc` or `musl` without the D runtime library (`Druntime`):
* **Compile-Time Work vs. Zero-Allocation Runtime:** CTFE handles AST parsing and table generation at compile time. The compiled binary contains flat branch cascades, static tables, and linear struct updates.
* **Memory and Arithmetic Safety:** Protocol modules use `@safe` code and `ubyte[]` packet slices. Raw pointer access stays inside `plat/unikraft` and `plat/host` shims. `netkraft.util.checked` halts on integer overflow by default.

### Formal HOL4/Lem Metaprogramming Pipeline
NetKraft generates core state machines from formal Lem specifications instead of hand-written transitions:
1. The native D Lem parser (`spec/parser/`) parses and typechecks the pinned Netsem TCP modules (`spec/upstream/`) and the IPv6 modules (`spec/ipv6/`).
2. Make regenerates `spec/ast/` artifacts automatically when any Lem source or parser file changes. `make test-lem` verifies byte-identity with `--verify`.
3. CTFE resolves protocol non-determinism through explicit configuration parameters such as ISN hooks and ACK policies.
4. Flat lowering (`netkraft.meta.flat`) projects HOL4 `deliver_in`, output, and timer rules onto caller-owned socket structs with zero `__gshared` state and bounded stack frames.

### Dual-Stack IPv4 and IPv6
NetKraft supports both IPv4 and IPv6 through `netkraft.net.dual_stack`:
* **IPv4:** ARP cache and proactive requests, ICMP echo and errors, routing, and PMTU discovery.
* **IPv6:** ICMPv6, RFC 4861 Neighbor Discovery (NDP), RFC 4862 Duplicate Address Detection (DAD), RFC 8200 extension-header walks, RFC 5095 RH0 drops, routing, and PMTU discovery.
* Enable dual-stack support in Unikraft guests with `CONFIG_LIBNETKRAFT_IPV6=y`.

### DDoS Defense and Traffic Prioritization
NetKraft connects the NIC driver shim to the stack through a fixed-capacity `PolicyState`:
* **Zero-copy early drop:** `netkraft.net.classify` inspects the first 64 to 128 bytes in `NetdevShim.pollRx` and drops invalid frames before ring copies.
* **Tiered RX rings and `txImmediate`:** `NetdevShim` sorts frames into `control`, `high`, `normal`, and `low` rings and transmits small replies without TX staging.
* **Stateless authentication:** Three SipHash-2-4 gates verify UDP fast-path tokens, TCP SYN cookies with flow promotion or bans, and IP-invariant QUIC DCID tier tags and Retry tokens.
* **Symbolic security proofs:** ProVerif and Tamarin models in `spec/security/` verify unforgeability, key-rotation isolation, replay windows, and QUIC roaming unlinkability (`make test-security-spec`).

### NIC Checksum and Segment Offload
NetKraft negotiates offloads with the NIC driver once at bring-up and falls back to software paths when a feature is absent:
* **Checksum offload:** The stack marks TX frames partial only when the device advertises `UK_NETDEV_F_PARTIAL_CSUM`. The TX seed covers the pseudo-header and transport length per emitted segment. On RX, the stack skips software verification only for frames flagged `DATA_VALID`.
* **TSO4/GSO emission:** When the device advertises `UK_NETDEV_F_TSO4`, the POSIX send path emits one GSO netbuf with `gso_size` and `header_len` set instead of per-MSS software segments. A GSO frame never carries `FIN`. With the feature off, software segmentation stays byte-identical, which `make test-flat-equiv` checks.

### Built-In Auto-Runtime and Direct FFM ABI
Applications on Unikraft can use `CONFIG_LIBNETKRAFT_AUTO_RUNTIME=y` (`src/netkraft/plat/unikraft/runtime.d`). A C constructor starts the stack before `main()`, so guest applications need no custom `runtime.d`:
* **`CONFIG_LIBNETKRAFT_MODE_INLINE_EPOLL`:** Single-shard inline epoll drain with zero pump thread. This gives the lowest latency for single-worker event loops such as nginx, Go, Node.js, and Python.
* **`CONFIG_LIBNETKRAFT_MODE_FFM_MQ`:** Auto-negotiates 1 to 4 hardware queues into lock-free `SocketShardT` instances, publishes the versioned FFM v4 ABI table via `NETKRAFT_FFM_TABLE`, and runs a POSIX fallback pump thread that parks once FFM activates.
* **Java 25 FFM Bindings (`bindings/java/`, `v0.1.0`):** Calls `struct netkraft_ffm_abi` directly via `Linker.Option.critical(true)` and bypasses POSIX sockets and epoll. Maven coordinates use `com.sibnick.netkraft:netkraft-ffm-*` for `core`, `netty` (Netty 4.2), and `vertx` (Vert.x 5).

### Protocol and F-Stack Parity Scope
NetKraft targets FreeBSD/F-Stack feature completeness and execution speed inside a micro-unikernel envelope:
* **Layer 2/3:** ARP, NDP, DAD, ICMP, ICMPv6, IPv4 and IPv6 routing, and PMTU discovery.
* **Layer 4:** RFC 9293 / 793 / 1323 / 2018 TCP semantics (Window Scaling, SACK, Fast Retransmit, RTO, Keepalive, Persist, 2MSL `TIME_WAIT`) and UDP.
* **Congestion Control:** Pluggable NewReno, CUBIC, and BBR algorithms.
* **Sockets and Scaling:** Non-blocking and epoll-ready POSIX sockets, per-queue SMP sharding, and direct FFM transport bindings.

---

## 4. Repository and Collaboration (Fossil SCM)

This project uses **Fossil SCM** for version control, issue tracking, design documentation, and wikis.

### Cloning and Opening the Repository

```bash
# Clone the repository
fossil clone https://<your-fossil-server>/netkraft netkraft.fossil

# Open the working directory
mkdir netkraft && cd netkraft
fossil open ../netkraft.fossil
```

### Essential Fossil Commands
* Check repository status: `fossil status`
* Synchronize changes: `fossil sync`
* Commit changes: `fossil commit -m "feat(tcp): synthesize deliver_in_1 ingress rule"`
* Launch embedded web interface (tickets, timeline, wiki): `fossil ui`

### Optional: Publish a Git Mirror to GitHub
Fossil is the source of truth. The Git mirror is a one-way export for GitHub publishing. Never commit into the mirror.

Run the helper script from the repository root:

```bash
# Sync Fossil, export new check-ins and tags, push, and repair mirror state
scripts/git_export.sh
```

The script runs `fossil sync`, exports new check-ins with `fossil git export ../git-mirror --mainbranch main --autopush git@github.com:sibnick/net-stack.git`, verifies that all Fossil tags reached the mirror, repairs mirror refs with `git fetch` and `git reset`, and prints `fossil git status`.

---

## 5. Development and Toolchain Prerequisites

* **D Compiler:** LDC (`ldc2`) >= 1.35.0. Verified with 1.36.0 and 1.43.0. Activate the compiler before building when using the dlang.org installer, for example `source ~/dlang/ldc-1.43.0/activate`.
* **Unikraft Toolchain:** GNU Make and the pinned Unikraft tree (`.unikraft/unikraft`), or `kraft` CLI.
* **Version Control:** Fossil SCM (`fossil` >= 2.20).
* **Host Tooling:** QEMU/KVM for guest execution, Podman for Phase 7 wire suites, and standard POSIX build utilities.

### Building and Testing Targets

```bash
# Build the -betterC static library (build/libnetkraft.a)
make

# Build with plain wrapping arithmetic for performance A/B runs only
make CHECKED_INT=off

# Run the full host build and unittest gate
make test

# Run the 12-group hermetic conformance suite
make conformance

# Run the flat CTFE equivalence gate
make test-flat-equiv

# Run ProVerif and Tamarin symbolic DDoS security proofs
make test-security-spec

# Run host sanitizers (TSan on multi-threaded sharding, ASan on full unittests)
make test-tsan
make test-asan

# Run Phase 7 external wire conformance suites (tapnet, packetdrill, tcpreq, scapy, scapy-v6, packetdrill-v6, nginx-testnginx, curl-sw)
make conformance-external

# Run the frame mutation fuzzer (plain or ASan-instrumented)
make test-fuzz
make test-fuzz-asan

# Build and test Linux userspace libraries and XDP steering
make shared
make preload
make xdp-bpf
make host-xdp
make test-shared
make test-host-ffm
make test-preload

# Build and boot Unikraft guest gates in QEMU (single-vCPU, 2-vCPU SMP, DDoS priority, and IPv6)
make test-unikraft
make test-qemu
make test-qemu-smp
make test-qemu-ddos
make test-qemu-ipv6

# Run the fast unified E2E runner
make e2e-fast
```

Every Makefile in the repository defaults `UK_ROOT` to `.unikraft/unikraft`. Pass `UK_ROOT=/path/to/unikraft` to build against another Unikraft checkout.

### Running Without Unikraft (Linux Userspace Platform)
The `netkraft.plat.host` modules run the stack on Linux without a Unikraft build or QEMU boot.

* **Shared library (`make shared`):** Builds `build/libnetkraft.so` with the FFM v4 C ABI and multi-shard `HostShardRuntime` (`ScaleLimits` dynamic `mmap` arenas, RFC 7323 window scaling, IPv6 with `NdpPropagationBus`, Linux `rtnetlink` route and neighbor sync, and microsecond BBR pacing).
* **Hybrid `AF_XDP` steering (`make xdp-bpf && make host-xdp`):** Compiles `xdp_port_steer.bpf.c` and builds `build/netkraft_host_xdp`. The loader attaches via `libxdp.so.1` or `libbpf.so.1` (`dlopen`), redirects configured ports to `XSKMAP`, and leaves other host traffic on the Linux kernel stack. It supports checksum metadata hints and jumbo MTU frames with software fallback.
* **`LD_PRELOAD` interposition (`make preload`):** Builds `build/libnetkraft_preload.so` for unmodified POSIX binaries. It promotes matching ports onto NetKraft and dispatches mixed-FD `epoll_wait` from the shard dirty-FD queue. The interposition accelerates TCP only. UDP sockets of an accelerated process stay on the kernel path, and the shim states this boundary once on stderr at init. Multi-process contract: a fork that finds no shim call in flight keeps the child live, so an inherited promoted listener keeps accepting. A fork that races an in-flight call demotes the inherited fds to the kernel path and re-arms init. The child then starts its own fresh runtime on its next socket call and re-reads the resolved policy, so new sockets in the child promote like the parent's. The fork handlers stay malloc-free. An established inherited connection is not resumed in the child; it stays on the kernel path for its whole life.
* **Telemetry and packet capture:** Set `NETKRAFT_STATS_PATH` to expose a seqlock-guarded shared-memory snapshot for `tools/nkstat.py` (`show`, `watch`, `prom`, `serve`). Set `NETKRAFT_PCAP` to write a buffered libpcap capture that drops packets after the size limit. Configure the capture with `NETKRAFT_PCAP_SNAPLEN` (default 2048 bytes, clamped to 64..9216) and `NETKRAFT_PCAP_MAX_MB` (default 64 MiB).

```bash
# Build the Linux sample server (TAP, AF_PACKET, or loopback)
make host

# Talk to real peers through a TAP interface (requires CAP_NET_ADMIN)
sudo ip tuntap add dev nktap0 mode tap user $USER
sudo ip addr add 10.88.0.1/24 dev nktap0
sudo ip link set nktap0 up
./build/netkraft_host --tap nktap0 --ip 10.88.0.2
nc 10.88.0.2 7            # TCP echo
curl http://10.88.0.2/    # HTTP responder

# Or run without privileges on a private loopback pair
./build/netkraft_host

# Inspect live shared-memory stats as Prometheus metrics
python3 tools/nkstat.py prom /tmp/netkraft-stats.bin
```

Library users drive `HostRuntime` or `HostShardRuntime` directly. See `tests/netkraft/host_smoke.d` for a single-device loopback example and `tests/netkraft/host_ffm_linux.d` for multi-shard FFM v4 usage.

### Unikraft Samples and Java FFM Bindings
The `samples/` directory provides three integration patterns:
* **ELF-loader guests** (`samples/go-gin`, `samples/go-httpbin`, `samples/nodejs`, `samples/python-tornado`, `samples/spring-boot`): Use `samples/common/elfloader.mk` and `CONFIG_LIBNETKRAFT_AUTO_RUNTIME=y` to run unmodified Linux PIE binaries and runtimes with IPv4 and IPv6.
* **Native Unikraft apps** (`samples/nginx`, plus cloud configs for EC2 and GCP): Link C libraries directly into Unikraft through `samples/common/unikraft.mk` and `CONFIG_LIBNETKRAFT_AUTO_RUNTIME=y`.
* **Custom bare-metal D/C apps** (`samples/ena-sharded`, `samples/http-serve`, `samples/tfb-ena`): Drive `SocketTableT` or `SocketShardT` directly with `CONFIG_LIBNETKRAFT_AUTO_RUNTIME=n`. ENA samples read `ENA_ROOT`, which defaults to a sibling `Unikraft-ENA` checkout.

Build and run examples:

```bash
# ELF-loader sample workflow (example: go-gin)
make -C samples/go-gin deps
samples/go-gin/build_rootfs.sh
make -C samples/go-gin initrd
make -C samples/go-gin -j$(nproc)
samples/go-gin/run_qemu.sh

# Bare-metal HTTP and ENA-sharded samples
make -C samples/http-serve
make -C samples/ena-sharded

# Java 25 FFM bindings (core, Netty 4.2, Vert.x 5)
cd bindings/java && ./gradlew build bundleJar
```

See `skills/netkraft-app-porting/SKILL.md` for a full porting and benchmarking guide.

### Unikraft Queue, Sharding, and SMP Ownership
By default, `NetdevShim.init()` requests one RX queue and one TX queue. Pass queue counts after the descriptor sizes to request more queues. Bind per-queue `ukallocpool` instances with `bindRxQueuePool()` and `bindTxQueuePool()` before `init()` so each poller core allocates without shared allocator locks. Unbound queues fall back to the shim allocator.

For multi-core SMP workloads, NetKraft pairs each hardware queue (`NetdevQueueT`) with a private `SocketShardT` (`src/netkraft/posix/shard.d`):
* Each shard owns a disjoint descriptor range, a private IPv4 stack, TCP and UDP endpoints, and a `SocketTableT`.
* One pinned pump thread or FFM shard worker drives each shard without locks.
* `netkraft.net.flow_steer` steers 4-tuple flows across shards. `ArpPropagationBus` propagates learned ARP entries between shards through lock-free `ArpSpscRing` queues.
* Verify SMP sharding locally with `make test-sharding`, `make test-tsan`, and `make test-qemu-smp` (2 vCPUs). Multi-queue hardware validation uses `samples/ena-sharded` or `samples/tfb-ena` on an ENA device.

---

## 6. License

This project is licensed under the BSD 3-Clause License.

# NetKraft: Formally Grounded, High-Performance TCP/IP Stack for Unikraft

NetKraft is a clean-slate, deterministic TCP/IP network stack engineered for the [Unikraft](https://unikraft.org/) unikernel ecosystem. It is implemented in **D (`-betterC`)**, utilizing compile-time metaprogramming to project formal relational models from the **Cambridge Netsem HOL4/Lem specification** directly into zero-allocation, POSIX-compatible systems code.

The project aims for architectural simplicity, provable operational correctness, and eventual **feature and performance parity with BSD-derived user-space network engines (such as F-Stack)**.

---

## 1. Architectural Highlights

* **Host Platform:** Unikraft OS (POSIX-compliant interface layers: `posix-socket`, `posix-time`, `uknetdev`).
* **Implementation Language:** D language compiled strictly with `-betterC`, enforcing `@nogc`, `nothrow`, and targeting `@safe` modules across protocol logic.
* **Formal Core:** Formal protocol transition rules, sequence-space invariants, and socket semantics are modeled after the Cambridge Netsem HOL4/Lem specification and synthesized via compile-time function evaluation (CTFE).
* **Memory & Concurrency Model:** Run-to-completion, zero-copy packet slicing, ring-buffer packet staging, and compile-time determinized jump tables with zero reliance on garbage collection or Druntime.
* **Target Objective:** Full BSD Sockets compatibility with throughput and feature parity comparable to FreeBSD/F-Stack architectures.

---

## 2. Project Architecture

The repository is structured to isolate compile-time meta-synthesis from low-level Unikraft hardware and driver shims:

```
├── spec/                 # Formal model artifacts & intermediate ASTs (HOL4/Lem)
│   ├── ast/              # Typed protocol IR, synthesis slice, and generated tables
│   ├── parser/           # Native D Lem lexer, parser, typechecker, and synthesizer
│   ├── scripts/          # Legacy diagnostic extraction scripts
│   └── upstream/         # Pinned Netsem Lem sources and support modules
├── src/
│   └── netkraft/         # All D modules: one netkraft.* module root
│       ├── meta/         # CTFE synthesis engine, flat codegen, rule verifiers
│       ├── proto/        # Shared protocol types, defined once (ticket 07e47731ca)
│       ├── net/
│       │   ├── classify.d   # Zero-copy early packet classifier and PolicyState
│       │   ├── flow_table.d # Fixed-size 4-tuple open-addressed flow table
│       │   ├── wire/     # Low-level headers, bitfields, endianness, zero-copy slices
│       │   ├── ipv4/     # IPv4, ICMP, and ARP engines
│       │   ├── tcp/      # Flat CTFE TCP state machine, timers, reassembly, congestion control
│       │   └── udp/      # UDP endpoint handling
│       ├── posix/        # POSIX socket shims, SocketLimits, O(1) index, 2MSL TIME_WAIT
│       └── plat/
│           ├── host/     # Linux TAP/loopback device layer, HostRuntime, sample apps
│           └── unikraft/ # uknetdev shims, ukalloc wrappers, platform clock
├── samples/              # Host server, ENA-sharded HTTP, HTTP-parity, nginx, Spring Boot
├── tests/                # 14 Netsem traces, 7 RFC packet traces, DDoS/flat tests, wire suites
├── Makefile              # Host build, test, and conformance system
├── Makefile.uk           # Unikraft external library build rules
├── Config.uk             # Unikraft Kconfig option definitions
└── README.md
```

---

## 3. Technology Stack & Key Concepts

### D (`-betterC`) & `@safe` Systems Discipline
NetKraft links directly against Unikraft's `nolibc` / Musl layers without bundling the D runtime library (`Druntime`):
* **CTFE Allocation vs. Runtime Zero-Allocation:** Dynamic memory allocation, string generation, and associative arrays are utilized strictly at *compile time* to process protocol ASTs. The generated binary contains only flat branch cascades, static lookup structures, and linear struct transformations.
* **Memory Safety:** Modules prioritize `@safe` constructs by bounding raw pointer usage to the `plat/unikraft` driver edge. Packet bodies are passed through memory-safe `ubyte[]` slices.

### Formal HOL4 Metaprogramming Pipeline
Rather than hand-writing intricate and error-prone RFC state machines:
1. Behavioral transition rules ($h \xrightarrow{\ell} h'$) and TCP Control Block fields are mapped from the Netsem HOL4/Lem formalization into an intermediate declarative DSL.
2. CTFE engine parses these definitions at compile time, resolving non-determinism via explicit configuration parameters (e.g., target architecture heuristics, deterministic Initial Sequence Number hooks, and explicit ACK scheduling policies).
3. Metaprogramming generates exhaustive, jump-table-optimized state transitions, verifying that state-event combinations are fully resolved at build time.
4. Flat lowering (`netkraft.meta.flat`) projects HOL4 `deliver_in`, output, and timer rules onto caller-owned socket structs with zero `__gshared` state and small stack frames.

### DDoS Defense and Traffic Prioritization
NetKraft links the NIC driver shim to the application layer through a fixed-capacity `PolicyState`:
* **Zero-copy early drop:** `netkraft.net.classify` inspects the first 64 to 128 bytes in `NetdevShim.pollRx` and drops bad frames before ring copies.
* **Tiered RX rings and `txImmediate`:** `NetdevShim` drains packets into `control`, `high`, `normal`, and `low` rings and sends small responses without TX staging.
* **Stateless authentication:** Three SipHash-2-4 gates verify UDP fast-path tokens, TCP SYN cookies with flow promotion or bans, and IP-invariant QUIC DCID tier tags.

### Roadmap to F-Stack Parity
F-Stack achieves high throughput by pairing DPDK with the FreeBSD network subsystem. NetKraft targets equivalent feature completeness and execution speed directly within a micro-unikernel envelope:
* Layer 2/3: ARP resolution, ICMP diagnostics, IPv4 routing tables, MTU path discovery.
* Layer 4: Full RFC 793 / 1323 / 2018 TCP semantics (Window Scaling, SACK, Fast Retransmit, Retransmission Timeouts).
* Congestion Control: Pluggable NewReno, CUBIC, and BBR algorithms.
* Sockets API: Fully compliant non-blocking and epoll-ready POSIX interfaces for Unikraft web servers, databases, and microservices.

### NIC Checksum and Segment Offload
NetKraft negotiates offloads with the driver once at bring-up and falls
back to software paths when a feature is absent.
* **Checksum offload:** the stack marks TX frames partial only when the
  device advertises `UK_NETDEV_F_PARTIAL_CSUM`. The TX seed covers the
  pseudo-header and the transport length, per emitted segment. On RX the
  stack skips the software verify only for frames flagged `DATA_VALID`
  by the netdev shim.
* **TSO4/GSO emission:** when the device advertises `UK_NETDEV_F_TSO4`,
  the POSIX send path emits one GSO netbuf with `gso_size` and
  `header_len` set instead of per-MSS software segments. A GSO frame
  never carries FIN; the last bytes ride a non-GSO frame. With the
  feature off, software segmentation stays byte-identical, which
  `make test-flat-equiv` enforces.

---

## 4. Repository & Collaboration (Fossil SCM)

This project uses **Fossil SCM** for unified version control, bug ticketing, design documentation, and internal wikis.

### Cloning & Opening the Repository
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
Fossil is the source of truth. The Git mirror is a one-way export for
GitHub publishing. Never commit into the mirror.

Run the helper script from the repository root:
```bash
# Sync Fossil, export new check-ins, push, and repair mirror state
scripts/git_export.sh
```
The script runs `fossil sync`, then `fossil git export ../git-mirror
--mainbranch main --autopush git@github.com:sibnick/net-stack.git`.
Fossil trunk becomes the Git `main` branch. The export does not update
the mirror index or `refs/remotes/origin/*`, so the script repairs them
with `git reset` and `git fetch` after the push. It ends with
`fossil git status`.

For a later incremental export, plain `fossil git export` is enough. The
script remembers the mirror path and the push URL.

---

## 5. Development & Toolchain Prerequisites

* **D Compiler:** LDC (`ldc2`) >= 1.35.0 (recommended for optimized LLVM code generation and complete BetterC support). Verified with 1.36.0 and 1.43.0. When installed with the dlang.org installer, activate the compiler before building, for example `source ~/dlang/ldc-1.43.0/activate`.
* **Unikraft Toolchain:** `kraft` CLI or manual Unikraft build architecture with GNU Make.
* **Version Control:** Fossil SCM (`fossil` >= 2.20).
* **Host Tooling:** QEMU/KVM for local guest execution; standard POSIX build utilities.

### Building Initial Targets
```bash
# Build the -betterC static library (build/libnetkraft.a)
make

# Build with plain wrapping arithmetic instead of the default checked
# arithmetic (netkraft.util.checked; for performance A/B runs only)
make CHECKED_INT=off

# Verify CTFE state generation and run meta compiler unit tests
make test-meta

# Run the 11-group hermetic conformance suite
make conformance

# Run the flat CTFE equivalence gate
make test-flat-equiv

# Run Phase 7 external wire conformance suites
make conformance-external

# Build and boot the Unikraft guest image in QEMU
make test-unikraft UK_ROOT=/path/to/unikraft
make test-qemu UK_ROOT=/path/to/unikraft
make test-qemu-ddos UK_ROOT=/path/to/unikraft
```

### Running without Unikraft (host platform)
The `netkraft.plat.host` modules run the stack on a Linux host. This
shortens the development cycle: no Unikraft build, no QEMU boot. The
sample server serves TCP echo, UDP echo (port 7), and a fixed HTTP
responder (port 80).

```bash
# Build the sample server
make host

# Talk to real peers through a TAP interface (needs CAP_NET_ADMIN)
sudo ip tuntap add dev nktap0 mode tap user $USER
sudo ip addr add 10.88.0.1/24 dev nktap0
sudo ip link set nktap0 up
./build/netkraft_host --tap nktap0 --ip 10.88.0.2
nc 10.88.0.2 7            # TCP echo
curl http://10.88.0.2/    # HTTP responder

# Or run without privileges on a private loopback pair
./build/netkraft_host
```

Library users drive `HostRuntime` directly: it owns `Ipv4Stack` and
`SocketTable`, pumps one device per poll round, and sinks every
produced frame to a caller callback. `tests/netkraft/host_smoke.d`
shows the pattern with a loopback device and a virtual clock. The
tapnet conformance harness builds on the same modules.

### Unikraft samples (samples/ena-sharded, samples/http-serve)
`samples/ena-sharded` is the multi-queue ENA HTTP server used for EC2
gate runs. It steers flows to per-queue `SocketTable` shards and pumps
each shard in run-to-completion order. `samples/http-serve` is the
single-queue HTTP-parity server, with a QEMU shape and an ENA shape
(`UK_DEFCONFIG=defconfig-ena`).

Build them inside the repo checkout:

```bash
make -C samples/ena-sharded   # needs the ENA driver tree
make -C samples/http-serve
```

Every Makefile in the repo defaults `UK_ROOT` to the pinned Unikraft
tree under `.unikraft/unikraft` (ticket 41f6a196e6). Set
`UK_ROOT=/path/to/unikraft` to build against another checkout. The ENA
samples also read `ENA_ROOT`, which defaults to a sibling
`Unikraft-ENA` checkout.

### Unikraft queue and core ownership

By default, `NetdevShim.init()` requests one RX queue and one TX queue.
Pass queue counts after the descriptor sizes to request more queues.
The shim checks the advertised limits and configures every queue ID.
`pollRx()` polls queues in round-robin order from one caller.
For each RX packet, the shim copies bytes into its packet ring.
It then frees the received `uk_netbuf` on that caller's core.
TX packets use the shim allocator, or the pool bound to the leading TX queue.
If `tx_one` accepts a packet, the driver owns it and frees it after completion.
If all selected queues reject it, NetKraft frees the packet.

Bind a per-queue pool with `bindRxQueuePool()` and `bindTxQueuePool()` before
`init()`. Each bound RX queue refills from its own pool and each bound TX
queue stages frames in its own pool, so a poller core allocates without
touching shared allocator locks (unikraft `ukallocpool` ownership rules).
Unbound queues fall back to the shim allocator.

All queues share one packet ring and one socket table.
Poll them from one pump thread until per-queue stack state and ownership controls exist.
Do not run multiple pollers against this shared state.
Track A plans one I/O core per NIC queue pair.
Pin application workers to separate cores.
Use cooperative pinned threads without preemption.
This is the target layout, not the current NetKraft SMP implementation.

Unikraft's virtio-net driver reports one queue pair and rejects configurations
other than 1/1. Local virtio tests can therefore check only one pair.
Multi-queue ENA validation needs an ENA device and the external ENA driver.

---

## 6. License

This project is licensed under the terms of the BSD 3-Clause License. See `LICENSE` for details.

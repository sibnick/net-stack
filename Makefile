# NetKraft Build System
# Compiles D (-betterC) runtime modules and runs host CTFE and unit tests.

LDC2        ?= ldc2
LDC_MIN_MAJOR := 1
LDC_MIN_MINOR := 43
ifneq ($(filter-out clean test-hygiene test-reference test-packetref test-security-spec test-qemu-host tapnet-setup xdp-bpf,$(or $(MAKECMDGOALS),all)),)
LDC_VER_RAW := $(shell $(LDC2) --version 2>/dev/null | head -n 1)
LDC_VER_OK  := $(shell $(LDC2) --version 2>/dev/null | head -n 1 | tr -c '0-9.' ' ' | awk -v maj=$(LDC_MIN_MAJOR) -v min=$(LDC_MIN_MINOR) '{ split($$1, a, "."); if (a[1]+0 > maj || (a[1]+0 == maj && a[2]+0 >= min)) print "ok"; else print "bad" }')
ifneq ($(LDC_VER_OK),ok)
$(error NetKraft requires LDC >= $(LDC_MIN_MAJOR).$(LDC_MIN_MINOR) (found: $(or $(LDC_VER_RAW),missing) via LDC2=$(LDC2)). Pass LDC2=/path/to/ldc2 or put LDC >= 1.43 on PATH)
endif
endif
AR          ?= ar
BUILD_DIR   ?= build
UK_ROOT     ?= $(CURDIR)/.unikraft/unikraft
UK_BUILD    ?= $(abspath $(BUILD_DIR)/unikraft)

# Overflow-checked arithmetic switch (ticket 5fce520246). on selects the
# source default: core.checkedint operations halt on overflow. off adds
# -d-version=CheckedIntOff, the plain wrapping path for performance A/B
# runs (ticket f1a77ce5fa). See src/netkraft/util/checked.d.
CHECKED_INT ?= on
ifeq ($(CHECKED_INT),off)
CHECKED_DFLAGS := -d-version=CheckedIntOff
else
CHECKED_DFLAGS :=
endif

DFLAGS      ?= -betterC -O2 -w -Isrc -Jspec/ast $(CHECKED_DFLAGS)
# Runtime unit tests need druntime's runner: LDC's -betterC -main emits an
# empty main, so -betterC would silently skip every unittest block. The
# library build stays -betterC; the CTFE static asserts still gate it at
# compile time either way.
# Test binaries also resolve the Phase 7 harness modules under tests/
# by their netkraft.conformance.* names (ticket 729b145583).
TEST_DFLAGS ?= -g -unittest -w -Isrc -Itests -Jspec/ast -J. $(CHECKED_DFLAGS)

SRCS := $(shell find src -name '*.d' | sort)
OBJS := $(patsubst src/%.d,$(BUILD_DIR)/obj/%.o,$(SRCS))
# runner.d carries the real main() of the tapnet runner; make test
# builds it through its own target instead (ticket 729b145583).
TESTS := $(filter-out tests/netkraft/conformance/tapnet/runner.d tests/netkraft/checkedint_bench.d tests/netkraft/af_xdp_veth.d tests/netkraft/xdp_steer_veth.d tests/netkraft/netlink_sync_netns.d tests/netkraft/raw_dev_veth.d,$(shell find tests -path '*/.unikraft' -prune -o -name '*.d' -print | sort))

LIB_TARGET  := $(BUILD_DIR)/libnetkraft.a
SHARED_SRCS := $(filter-out src/netkraft/plat/unikraft/%,$(SRCS)) src/netkraft/plat/unikraft/clock.d
SHARED_OBJS := $(patsubst src/%.d,$(BUILD_DIR)/pic/%.o,$(SHARED_SRCS)) $(BUILD_DIR)/pic/ldc_runtime.o
SHARED_TARGET := $(BUILD_DIR)/libnetkraft.so
SHARED_TEST_BIN := $(BUILD_DIR)/netkraft_shared_test
PRELOAD_SRC := src/netkraft/plat/host/preload.c
PRELOAD_TARGET := $(BUILD_DIR)/libnetkraft_preload.so
SUD_LIB_TARGET := $(BUILD_DIR)/libnetkraft_sud.so
NETKRAFT_RUN_BIN := $(BUILD_DIR)/netkraft-run
SUD_STATIC_EXEC := $(BUILD_DIR)/netkraft_sud_static_exec
SUD_STATIC_PIE := $(BUILD_DIR)/netkraft_sud_static_pie
PRELOAD_TEST_BIN := $(BUILD_DIR)/netkraft_preload_test
PRELOAD_MQ_ECHO_BIN := $(BUILD_DIR)/netkraft_preload_mq_echo
AF_XDP_VETH_BIN := $(BUILD_DIR)/netkraft_af_xdp_veth
XDP_BPF_SRC := src/netkraft/plat/host/xdp_port_steer.bpf.c
XDP_BPF_OBJ := $(BUILD_DIR)/xdp_port_steer.bpf.o
NETLINK_NETNS_BIN := $(BUILD_DIR)/netkraft_netlink_sync_netns
XDP_STEER_VETH_BIN := $(BUILD_DIR)/netkraft_xdp_steer_veth
RAW_DEV_VETH_BIN := $(BUILD_DIR)/netkraft_raw_dev_veth
CLANG ?= clang
TEST_BIN    := $(BUILD_DIR)/netkraft_tests
NETSEM_BIN  := $(BUILD_DIR)/netkraft_trace_replay
PKT_BIN     := $(BUILD_DIR)/netkraft_packet_replay
RFC_BIN     := $(BUILD_DIR)/netkraft_rfc_vectors

# Phase 7 external wire harness (ticket 729b145583). The runner is a
# host build, fully static so the pinned container runs it without
# any host libraries; the container bind-mounts it from build/.
TAPNET_BIN   := $(BUILD_DIR)/conformance/bin/netkraft_tapnet
TAPNET_SRCS  := $(filter tests/netkraft/conformance/%,$(TESTS)) tests/netkraft/conformance/tapnet/runner.d
TAPNET_DFLAGS ?= -O2 -w -Isrc -Itests -Jspec/ast $(CHECKED_DFLAGS)
# Host platform sample server (ticket 890759119f). The stack running
# on Linux without Unikraft, through the plat/host device layer.
HOST_BIN     := $(BUILD_DIR)/netkraft_host
HOST_XDP_BIN := $(BUILD_DIR)/netkraft_host_xdp
HOST_SRCS    := samples/host/main.d samples/host/micro_httpd.d
TFB_HOST_BIN := $(BUILD_DIR)/tfb_ena_host_test
# Frame mutation fuzz session budget in seconds (ticket f399c309c6).
FUZZ_SECS   ?= 600
# Checked-arithmetic A/B benchmark binary (ticket f1a77ce5fa). The bench
# module owns a main() and stays out of the test binary, like the tapnet
# runner. Build both modes and compare: make bench-checkedint, then
# make clean && make CHECKED_INT=off bench-checkedint.
BENCH_BIN      := $(BUILD_DIR)/netkraft_checkedint_bench
# QEMU tap variant (ticket 89e1009af9). The container mounts the
# checkout read-only at /netkraft and QEMU reads the guest kernel from
# there, so the guest image has to live inside the checkout. When
# UK_BUILD points elsewhere, the tap gate reports the missing image.
# The gate app builds via kraft (tests/unikraft/Kraftfile), landing in
# the app's .unikraft/build workspace.
UK_KERNEL   ?= $(CURDIR)/tests/unikraft/.unikraft/build/unikraft_qemu-x86_64
NK_KERNEL   ?= $(if $(filter $(CURDIR)/%,$(UK_KERNEL)),/netkraft/$(patsubst $(CURDIR)/%,%,$(UK_KERNEL)),$(UK_KERNEL))

PARSER_SRCS := $(shell find spec/parser -name '*.d' | sort)
LEM_PARSER_BIN := $(BUILD_DIR)/lem_parser
LEM_TEST_BIN   := $(BUILD_DIR)/lem_parser_test
# Pinned Lem specification inputs and the committed spec/ast artifacts.
# A build regenerates the artifacts in place when a Lem source or the
# parser is newer than them (the parser run costs about 0.3 s). The
# artifacts stay committed; commit regenerated artifacts together with
# the source change. The test-spec gate still checks byte-identity with
# `lem_parser --verify`.
LEM_SRCS    := $(wildcard spec/upstream/*.lem)
IPV6_LEM_SRCS := $(wildcard spec/ipv6/*.lem)
AST_SPECS   := spec/ast/protocol_ir.json spec/ast/synthesis_ir.json spec/ast/synth_data.d
IPV6_AST_SPECS := spec/ast/ipv6_ir.json spec/ast/ipv6_synth_data.d

.PHONY: all shared preload netkraft-run test-sud test-preload test-preload-tsan test-shared test-host-ffm host-xdp test-xdp-veth xdp-bpf test-xdp-steer test-netlink-netns test-raw-veth test test-hygiene test-meta test-spec test-reference test-packetref test-netsem-replay test-packet-replay test-rfc-vectors test-ipv6 test-sharding test-sharding-tsan test-tsan test-asan test-flat-equiv test-offload test-ddos-flood test-security-spec conformance conformance-external test-lem test-qemu-host lem-parser spec-ast unikraft test-unikraft test-qemu test-qemu-smp test-qemu-ddos test-qemu-ipv6 test-tapnet tapnet-bin test-packetdrill test-tcpreq test-scapy test-scapy-v6 test-packetdrill-v6 test-fuzz test-fuzz-asan test-qemu-tap test-nginx-suite test-curl-suite test-http3-e2e host test-host test-tfb-ena bench-checkedint e2e-fast e2e-full e2e-release pgo-train pgo-build pgo-store clean

all: $(LIB_TARGET)

bench-checkedint: $(BENCH_BIN)

$(BENCH_BIN): tests/netkraft/checkedint_bench.d $(SRCS)
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TAPNET_DFLAGS) -link-defaultlib-shared=false -L-static $(SRCS) $< -of=$@

# Modules string-import the generated spec/ast tables through -Jspec/ast,
# so every object depends on the regenerated artifacts (ticket 0aa4518f9f).
$(BUILD_DIR)/obj/%.o: src/%.d $(AST_SPECS) $(IPV6_AST_SPECS)
	@mkdir -p $(dir $@)
	$(LDC2) $(DFLAGS) -c $< -of=$@

# Archive the objects only. The spec/ast artifacts are build inputs, not
# library members, so they never join libnetkraft.a (ticket 0aa4518f9f).
$(LIB_TARGET): $(OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

# Timestamp-driven regeneration: Make reruns the parser only when a Lem
# source or parser file is newer than the artifacts. A no-op run costs
# one parser invocation. One parser run writes all three files, so the
# & groups them as one rule. Make -j runs it once and sees all three
# outputs from the single invocation (ticket 0aa4518f9f).
.PHONY: spec-ast
spec-ast: $(AST_SPECS) $(IPV6_AST_SPECS)

$(AST_SPECS) &: $(LEM_PARSER_BIN) $(LEM_SRCS) $(PARSER_SRCS)
	@mkdir -p $(BUILD_DIR)
	$(LEM_PARSER_BIN) --out spec/ast/protocol_ir.json

$(IPV6_AST_SPECS) &: $(LEM_PARSER_BIN) $(IPV6_LEM_SRCS) $(PARSER_SRCS)
	@mkdir -p $(BUILD_DIR)
	$(LEM_PARSER_BIN) --ipv6 --out spec/ast/ipv6_ir.json

$(LEM_PARSER_BIN): $(PARSER_SRCS)
	@mkdir -p $(BUILD_DIR)
	$(LDC2) -O2 -w -I. $(PARSER_SRCS) -of=$@

lem-parser: $(LEM_PARSER_BIN)

test-lem: $(LEM_PARSER_BIN) $(IPV6_AST_SPECS)
	@mkdir -p $(BUILD_DIR)
	$(LDC2) -g -unittest -main -w -I. $(PARSER_SRCS) -of=$(LEM_TEST_BIN)
	$(LEM_TEST_BIN)
	$(LEM_PARSER_BIN) --verify
	$(LEM_PARSER_BIN) --ipv6 --verify

test-hygiene:
	python3 -B tools/check_module_hygiene.py

test-meta:
	$(LDC2) $(TEST_DFLAGS) -main -run src/netkraft/meta/compiler.d

test-spec: test-lem
	$(LDC2) $(TEST_DFLAGS) -main -run src/netkraft/proto/types.d

test-reference:
	python3 tools/reference/lemref.py --check

# Symbolic Dolev-Yao security proofs for DDoS schemes (ticket b3ea1b68e9).
# Reports SKIP when proverif or tamarin-prover is missing so
# make conformance stays hermetic.
test-security-spec:
	@bash spec/security/run.sh

# Packet-replay reference gate: every expected byte in tests/packets is
# re-derived from the RFC route in tools/reference/pktref.py. A trace
# edited to past captured D output fails here (ticket 5ecd91629c).
test-packetref:
	python3 tools/reference/pktref.py --check

# Netsem transition corpus: the pinned Netsem traces only.
test-netsem-replay:
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TEST_DFLAGS) -main $(SRCS) tests/netkraft/trace_replay.d -of=$(NETSEM_BIN)
	$(NETSEM_BIN)

# Deterministic packet-level replay: wire frames through the posix
# SocketTable with a scripted peer; emitted frames compare byte-exact.
test-packet-replay: test-packetref
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TEST_DFLAGS) -main $(SRCS) tests/netkraft/packet_replay.d -of=$(PKT_BIN)
	$(PKT_BIN)

# RFC vector unittests: all in-source protocol vectors plus the posix
# shim loopback suite (the replay harnesses run in their own groups).
test-rfc-vectors:
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TEST_DFLAGS) -main $(SRCS) tests/netkraft/posix_shims.d tests/netkraft/smoke.d -of=$(RFC_BIN)
	$(RFC_BIN)

# Deterministic IPv6 and dual-stack conformance suite (ticket 3813e00733).
test-ipv6:
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TEST_DFLAGS) -main $(SRCS) tests/netkraft/ipv6_conformance.d -of=$(BUILD_DIR)/netkraft_ipv6
	$(BUILD_DIR)/netkraft_ipv6

# Multi-queue flow steering and per-queue socket shard suite (ticket 14d9afcff4).
test-sharding:
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TEST_DFLAGS) -main $(SRCS) tests/netkraft/flow_sharding.d -of=$(BUILD_DIR)/netkraft_sharding
	$(BUILD_DIR)/netkraft_sharding

# ThreadSanitizer gate for the threaded host suite (ticket 3089b8760a).
# Builds the multi-threaded sharding suite under -fsanitize=thread and runs
# it with halt_on_error=0, so every race is reported and the run exits 66
# when any warning was printed. Host-only: this needs the glibc host build
# plus the sanitizer runtime shipped with LDC. The unikraft target cannot
# be sanitized: the guest has no sanitizer runtime.
test-tsan:
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TEST_DFLAGS) -fsanitize=thread -main $(SRCS) tests/netkraft/flow_sharding.d tests/netkraft/host_ffm_linux.d -of=$(BUILD_DIR)/netkraft_tsan
	TSAN_OPTIONS=halt_on_error=0 $(BUILD_DIR)/netkraft_tsan

# Legacy name for the same gate (ticket 14d9afcff4).
test-sharding-tsan: test-tsan
	@:

# AddressSanitizer gate for the full unittest binary (ticket d2f94caea6).
# Builds the same binary make test runs, with -fsanitize=address, so
# overruns through pointer arithmetic in @trusted blocks are caught
# where D slice bounds checks stay silent. Host-only: the guest has no
# sanitizer runtime. LDC has no UBSan: -fsanitize=undefined is rejected
# by the driver. Leak detection is off: the druntime GC heap trips
# LeakSanitizer false positives, and leak tracking is not in scope.
test-asan:
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TEST_DFLAGS) -fsanitize=address -main $(SRCS) $(TESTS) -of=$(BUILD_DIR)/netkraft_tests_asan
	ASAN_OPTIONS=detect_leaks=0 $(BUILD_DIR)/netkraft_tests_asan

# Frame mutation fuzz against an AddressSanitizer-built runner (ticket
# d2f94caea6). Same session budget as test-fuzz (FUZZ_SECS), but the
# runner carries ASan, so the wire path is sanitizer-checked end to
# end. The runner is a PIE with the static ASan runtime: fully static
# ASan linking fails on _DYNAMIC, and the pinned Debian container runs
# the PIE against the image glibc. The ASan runner is removed on exit
# so the next plain target rebuilds the static runner (ticket
# 729b145583 harness contract).
test-fuzz-asan:
	@mkdir -p $(dir $(TAPNET_BIN)) $(BUILD_DIR)/conformance/artifacts/fuzz
	$(LDC2) $(TAPNET_DFLAGS) -g -fsanitize=address -link-defaultlib-shared=false $(SRCS) $(TAPNET_SRCS) -of=$(TAPNET_BIN)
	@touch $(BUILD_DIR)/conformance/artifacts/fuzz/.run-start
	@FUZZ_SECS=$(FUZZ_SECS) bash tests/conformance/suite.sh fuzz; rc=$$?; rm -f $(TAPNET_BIN); exit $$rc

# Single conformance-suite entry point: one PASS/FAIL line per group.
conformance:
	@fail=0; \
	echo "NetKraft conformance suite:"; \
	if $(MAKE) test-hygiene; then echo "PASS hygiene"; else echo "FAIL hygiene"; fail=1; fi; \
	if $(MAKE) test-meta && $(MAKE) test-spec; then echo "PASS spec-checks"; \
	else echo "FAIL spec-checks"; fail=1; fi; \
	if $(MAKE) test-reference; then echo "PASS lemref"; \
	else echo "FAIL lemref"; fail=1; fi; \
	if $(MAKE) test-netsem-replay; then echo "PASS netsem-replay"; \
	else echo "FAIL netsem-replay"; fail=1; fi; \
	if $(MAKE) test-packet-replay; then echo "PASS packet-replay"; \
	else echo "FAIL packet-replay"; fail=1; fi; \
	if $(MAKE) test-rfc-vectors; then echo "PASS rfc-vectors"; \
	else echo "FAIL rfc-vectors"; fail=1; fi; \
	if $(MAKE) test-qemu-host; then echo "PASS qemu-host"; \
	else echo "FAIL qemu-host"; fail=1; fi; \
	if $(MAKE) test-sharding; then echo "PASS sharding"; \
	else echo "FAIL sharding"; fail=1; fi; \
	if $(MAKE) test-offload; then echo "PASS offload"; \
	else echo "FAIL offload"; fail=1; fi; \
	if $(MAKE) test-ddos-flood; then echo "PASS ddos-flood"; \
	else echo "FAIL ddos-flood"; fail=1; fi; \
	if $(MAKE) test-flat-equiv; then echo "PASS flat-equiv"; \
	else echo "FAIL flat-equiv"; fail=1; fi; \
	if $(MAKE) test-ipv6; then echo "PASS ipv6"; \
	else echo "FAIL ipv6"; fail=1; fi; \
	if [ $$fail -eq 0 ]; then echo "CONFORMANCE PASS (12 groups)"; \
	else echo "CONFORMANCE FAIL"; fi; \
	exit $$fail

# Offload and DDoS unit suites as standalone gate binaries
# (ticket 41f6a196e6). Same per-suite idiom as test-sharding.
test-offload:
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TEST_DFLAGS) -main $(SRCS) tests/netkraft/csum_offload.d -of=$(BUILD_DIR)/netkraft_offload
	$(BUILD_DIR)/netkraft_offload

test-ddos-flood:
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TEST_DFLAGS) -main $(SRCS) tests/netkraft/ddos_flood.d -of=$(BUILD_DIR)/netkraft_ddos_flood
	$(BUILD_DIR)/netkraft_ddos_flood


# Flat CTFE equivalence gate (ticket dcbb49d00f): replays all 14 Netsem
# traces with flat-vs-arena cross-checks, all 7 RFC packet traces, unit
# equivalence vectors, and Phase 7 external suites.
test-flat-equiv: test-reference test-netsem-replay test-packet-replay conformance-external
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TEST_DFLAGS) -main $(SRCS) tests/netkraft/flat_synth.d -of=$(BUILD_DIR)/netkraft_flat_synth
	$(BUILD_DIR)/netkraft_flat_synth
	@echo "FLAT-EQUIV PASS"

test-qemu-host:
	python3 -B tests/unikraft/test_qemu_gate.py

# ---------------------------------------------------------------------------
# Phase 7 external wire harness (ticket 729b145583)
# ---------------------------------------------------------------------------

tapnet-bin: $(TAPNET_BIN)

$(TAPNET_BIN): $(SRCS) $(TAPNET_SRCS)
	@mkdir -p $(dir $@)
	$(LDC2) $(TAPNET_DFLAGS) -link-defaultlib-shared=false -L-static $(SRCS) $(TAPNET_SRCS) -of=$@

tapnet-setup:
	bash tests/conformance/setup.sh

# Smoke gate: rootless container, one TAP, ARP plus TCP echo. The
# probe prints SKIP with the reason and exits 0 when the machine has
# no podman or no TUN access, keeping make usable without permission.
test-tapnet: $(TAPNET_BIN)
	@if bash tests/conformance/probe.sh test-tapnet; then \
		bash tests/conformance/run.sh bash /netkraft/tests/conformance/smoke.sh; \
	else exit 0; fi

# Suite gates for tickets 2..5. suite.sh SKIPs until the suite
# directory lands, then runs it in the harness container. The runner
# binary is a prerequisite: the container bind-mounts it from build/,
# so a clean tree must build it before the gate runs.
test-packetdrill test-tcpreq test-scapy test-scapy-v6 test-packetdrill-v6: $(TAPNET_BIN)
	@bash tests/conformance/suite.sh $(patsubst test-%,%,$@)

# Frame mutation fuzz (ticket f399c309c6). FUZZ_SECS sizes the
# session budget. The fuzzer never joins a conformance gate: run it
# explicitly or through the nightly soak script. Reports and crash
# artifacts store under fossil uv reports/phase7-fuzz/.
test-fuzz: $(TAPNET_BIN)
	@mkdir -p $(BUILD_DIR)/conformance/artifacts/fuzz
	@touch $(BUILD_DIR)/conformance/artifacts/fuzz/.run-start
	@FUZZ_SECS=$(FUZZ_SECS) bash tests/conformance/suite.sh fuzz
	@FUZZ_LABEL=gate bash tests/conformance/suites/fuzz/store.sh

# Umbrella gate for the external groups (tickets 89e1009af9 and
# b22102463f): tapnet, packetdrill, tcpreq, scapy, scapy-v6,
# packetdrill-v6, nginx-testnginx, and curl-sw. external.sh prints
# PASS, FAIL, or SKIP per group and fails only on FAIL, so a machine
# without rootless podman still exits 0 with a reason. The nginx and
# curl groups run a preload arm, so libnetkraft.so joins the runner
# binary as a prerequisite. The hermetic `make conformance` gate is
# unchanged.
conformance-external: $(TAPNET_BIN) $(SHARED_TARGET)
	@bash tests/conformance/external.sh

# QEMU tap variant (ticket 89e1009af9): the pinned Phase 6 unikernel
# boots inside the QEMU harness image on a tap behind a bridge, and the
# Scapy suite runs against the guest. Run it once per release. Needs the
# pinned Unikraft checkout (UK_ROOT) and the images that
# tests/conformance/setup.sh builds.
test-qemu-tap: test-unikraft $(TAPNET_BIN)
	@if IMAGE_KEY=qemu_image_name bash tests/conformance/probe.sh test-qemu-tap; then \
		IMAGE_KEY=qemu_image_name bash tests/conformance/run.sh \
			env NK_KERNEL=$(NK_KERNEL) \
			bash /netkraft/tests/conformance/qemu/run-tap.sh; \
	else exit 0; fi

# nginx Test::Nginx suite (ticket 6bca1e55cab0): the curated upstream
# nginx test list runs twice in the derived image, native and with
# nginx under LD_PRELOAD on a TAP device. The gate fails only on delta
# failures. libnetkraft.so is the host-built prerequisite; the preload
# shim compiles inside the image so it matches the image glibc. gate.sh
# reports SKIP without podman, the TUN node, or the image.
test-nginx-suite: $(PRELOAD_TARGET)
	@bash tests/conformance/suites/nginx-testnginx/gate.sh

# curl sw-suite (ticket 82729597d789): the curated upstream curl HTTP
# test list runs twice in the derived image, native and with the sws
# HTTP server under LD_PRELOAD on a TAP device. The curl client stays
# on kernel TCP and dials NetKraft through --connect-to. The gate
# fails only on delta failures. libnetkraft.so is the host-built
# prerequisite; the preload shim compiles inside the image so it
# matches the image glibc. gate.sh reports SKIP without podman, the
# TUN node, or the image.
test-curl-suite: $(PRELOAD_TARGET)
	@bash tests/conformance/suites/curl-sw/gate.sh

# Live QUIC/HTTP/3 E2E gate (ticket fac72b85f7): unmodified nginx HTTP/3
# and curl --http3-only over raw (and AF_XDP when root/CAP_BPF is set).
test-http3-e2e: $(PRELOAD_TARGET) $(XDP_BPF_OBJ)
	@bash tests/conformance/suites/http3-e2e/gate.sh

# ---------------------------------------------------------------------------
# Host platform (ticket 890759119f)
# ---------------------------------------------------------------------------

# Run the stack on Linux without Unikraft. The sample server serves
# TCP/UDP echo (7) and HTTP (80): --tap <name> reaches real peers, no
# flag opens a private loopback pair. Static like the tapnet runner so
# any container can run it.
host: $(HOST_BIN)

$(HOST_BIN): $(SRCS) $(HOST_SRCS)
	@mkdir -p $(dir $@)
	$(LDC2) $(TAPNET_DFLAGS) -d-version=NETKRAFT_SERVE_LIMITS -link-defaultlib-shared=false -L-static $(SRCS) $(HOST_SRCS) -of=$@

# Compile-and-link gate for the host binaries. The loopback smoke
# unittests (tests/netkraft/host_smoke.d) run inside make test.
host-xdp: $(HOST_XDP_BIN)

$(HOST_XDP_BIN): $(SRCS) $(HOST_SRCS) $(XDP_BPF_OBJ)
	@mkdir -p $(dir $@)
	$(LDC2) $(TAPNET_DFLAGS) -d-version=NETKRAFT_SERVE_LIMITS $(SRCS) $(HOST_SRCS) -of=$@

test-host: $(HOST_BIN) $(HOST_XDP_BIN)

# Standalone multi-shard HostShardRuntime FFM v5 test (ticket 55a19fe866).
test-host-ffm:
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TEST_DFLAGS) -main $(SRCS) tests/netkraft/host_ffm_linux.d -of=$(BUILD_DIR)/netkraft_host_ffm
	$(BUILD_DIR)/netkraft_host_ffm

# Linux shared library build (-betterC PIC, zero Druntime dependency).
$(BUILD_DIR)/pic/%.o: src/%.d $(AST_SPECS) $(IPV6_AST_SPECS)
	@mkdir -p $(dir $@)
	$(LDC2) $(DFLAGS) -relocation-model=pic -c $< -of=$@

# shard_runtime.d instantiates SocketShardT and FfmShardOpsT templates across modules.
$(BUILD_DIR)/pic/netkraft/plat/host/shard_runtime.o $(BUILD_DIR)/obj/netkraft/plat/host/shard_runtime.o: $(SHARED_SRCS)

$(BUILD_DIR)/pic/ldc_runtime.o: src/netkraft/plat/unikraft/ldc_runtime.c
	@mkdir -p $(dir $@)
	$(CC) -O2 -fPIC -c $< -o $@

shared: $(SHARED_TARGET) $(XDP_BPF_OBJ)

$(SHARED_TARGET): $(SHARED_OBJS)
	@mkdir -p $(dir $@)
	$(CC) -shared -Wl,--no-undefined -Wl,-soname,libnetkraft.so.0 $^ -o $@
	ln -sf libnetkraft.so $(BUILD_DIR)/libnetkraft.so.0

test-shared: $(SHARED_TARGET) $(XDP_BPF_OBJ) tests/netkraft/shared_abi_test.c
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c17 -O2 -Wall -Wextra -Werror -Isrc tests/netkraft/shared_abi_test.c -L$(BUILD_DIR) -lnetkraft -Wl,-rpath,$(abspath $(BUILD_DIR)) -o $(SHARED_TEST_BIN)
	$(SHARED_TEST_BIN)

# LD_PRELOAD POSIX interposition library and mixed-FD epoll test (P2.3).
preload: $(PRELOAD_TARGET)

$(PRELOAD_TARGET): $(SHARED_TARGET) $(PRELOAD_SRC) src/netkraft/plat/host/host_abi.h src/netkraft/ffm/ffm_abi.h
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c17 -O2 -fPIC -shared -Wall -Wextra -Werror -Isrc $(PRELOAD_SRC) -L$(BUILD_DIR) -lnetkraft -Wl,-rpath,'$$ORIGIN' -ldl -lpthread -o $@

test-preload: $(PRELOAD_TARGET) tests/netkraft/preload_test.c
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c17 -O2 -Wall -Wextra -Werror -pthread tests/netkraft/preload_test.c -o $(PRELOAD_TEST_BIN)
	$(PRELOAD_TEST_BIN)
	LD_PRELOAD=$(abspath $(PRELOAD_TARGET)) NETKRAFT_BACKEND=loopback NETKRAFT_PORTS=3000,3001,3005,3008 \
		NETKRAFT_CONNECT_TARGETS=10.88.0.0/24 $(PRELOAD_TEST_BIN)
	# Connect budget regression (ticket d54f7295cf). A 1500 ms
	# NETKRAFT_CONNECT_TIMEOUT_MS must end a blackholed dial with
	# ETIMEDOUT at connect() and at getsockopt(SO_ERROR), and must
	# still let a live handshake finish. The budget sits above the
	# 1 s SYN retransmit floor: a dial whose first ARP is pending
	# holds its SYN to the first retransmit, so a shorter budget
	# would time out handshakes that a live peer would answer.
	LD_PRELOAD=$(abspath $(PRELOAD_TARGET)) NETKRAFT_BACKEND=loopback NETKRAFT_PORTS=3000,3001,3005,3008 \
		NETKRAFT_CONNECT_TARGETS=10.88.0.0/24 NETKRAFT_CONNECT_TIMEOUT_MS=1500 \
		$(PRELOAD_TEST_BIN)
	# True IPv6 dial (ticket ee381e295a). NETKRAFT_IP6 gives the
	# loopback runtime a unique-local address, and the policy
	# carries fd00::/64 beside the IPv4 one. Only the shim can
	# reach fd00::5: the kernel has no route there. The stage
	# child pins the promoted v6 dial, the v6 socket names, the
	# echo, and the pass-through of a destination outside the
	# prefix.
	LD_PRELOAD=$(abspath $(PRELOAD_TARGET)) NETKRAFT_BACKEND=loopback \
		NETKRAFT_IP6=fd00::5 NETKRAFT_PORTS=3000,3001,3005 \
		NETKRAFT_CONNECT_TARGETS=10.88.0.0/24,fd00::/64 \
		NETKRAFT_TEST_V6_DIAL=1 $(PRELOAD_TEST_BIN)
	# Multi-queue pin (ticket 81b723273a). A four-shard loopback runtime
	# exercises the shim's shard-aware paths: the pump loops all shards,
	# and listen() registers every listener replica. The multishard
	# stage asserts registration through diagnostic exports; the suite
	# around it re-verifies all shim flows on a multi-shard runtime.
	LD_PRELOAD=$(abspath $(PRELOAD_TARGET)) NETKRAFT_BACKEND=loopback NETKRAFT_QUEUES=4 \
		NETKRAFT_PORTS=3000,3001,3005,3006,3008 NETKRAFT_CONNECT_TARGETS=10.88.0.0/24 \
		NETKRAFT_TEST_MQ=1 $(PRELOAD_TEST_BIN)
	# Exact-bind regression (ticket ae330a9019). The preload binds the
	# exact address 10.88.0.2 on the NetKraft side of a veth pair. The
	# kernel peer 10.88.0.1 dials it over ARP and TCP. A byte-reversed
	# bind answer makes the stack RST the SYN. Requires unshare -Urn.
	@if unshare -Urn true 2>/dev/null; then \
		unshare -Urn bash -c 'ip link add nkr0 type veth peer name nkr1 \
			&& ip addr add 10.88.0.1/24 dev nkr1 \
			&& ip link set nkr1 up && ip link set nkr0 up \
			&& LD_PRELOAD=$(abspath $(PRELOAD_TARGET)) NETKRAFT_BACKEND=raw \
				NETKRAFT_DEV=nkr0 NETKRAFT_IP=10.88.0.2 \
				NETKRAFT_MASK=255.255.255.0 NETKRAFT_GW=10.88.0.1 \
				NETKRAFT_MAC=02:00:00:00:00:02 NETKRAFT_PORTS=3000,3001,3002 \
				NETKRAFT_TEST_LOCAL_IP=10.88.0.2 NETKRAFT_TEST_PEER_IP=10.88.0.1 \
				$(CURDIR)/$(PRELOAD_TEST_BIN)'; \
	else \
		echo "SKIP test-preload exact-bind stage (unshare -Urn unavailable)"; \
	fi
	# TCP Fast Open server stage (ticket 2fea09befc). The promoted
	# listener arms TCP_FASTOPEN through the preload wrappers and
	# reads the backlog back; a kernel peer then handshakes normally
	# with the armed listener and echoes a byte. Requires unshare -Urn.
	@if unshare -Urn true 2>/dev/null; then \
		unshare -Urn bash -c 'ip link add nkr0 type veth peer name nkr1 \
			&& ip addr add 10.88.0.1/24 dev nkr1 \
			&& ip link set nkr1 up && ip link set nkr0 up \
			&& LD_PRELOAD=$(abspath $(PRELOAD_TARGET)) NETKRAFT_BACKEND=raw \
				NETKRAFT_DEV=nkr0 NETKRAFT_IP=10.88.0.2 \
				NETKRAFT_MASK=255.255.255.0 NETKRAFT_GW=10.88.0.1 \
				NETKRAFT_MAC=02:00:00:00:00:02 NETKRAFT_PORTS=3007 \
				NETKRAFT_TEST_LOCAL_IP=10.88.0.2 NETKRAFT_TEST_PEER_IP=10.88.0.1 \
				NETKRAFT_TEST_TFO=1 $(CURDIR)/$(PRELOAD_TEST_BIN)'; \
	else \
		echo "SKIP test-preload TCP-Fast-Open stage (unshare -Urn unavailable)"; \
	fi
	# JSON config file (ticket 014f621ccc). NETKRAFT_CONFIG selects a
	# flat file. The shim activates on it alone, without
	# NETKRAFT_BACKEND. NETKRAFT_PORTS and NETKRAFT_SPIN_US override
	# the file per key: the file lists port 3999, the env override
	# drops it, so a bind on 3999 must stay on the glibc path.
	@printf '%s' '{"backend": "loopback", "ports": [3000, 3001, 3005, 3006, 3999], "connect_targets": ["10.88.0.0/24"], "spin_us": 42}' > $(BUILD_DIR)/nk_json_cfg.json
	LD_PRELOAD=$(abspath $(PRELOAD_TARGET)) \
		NETKRAFT_CONFIG=$(abspath $(BUILD_DIR)/nk_json_cfg.json) \
		NETKRAFT_PORTS=3000,3001,3005 NETKRAFT_SPIN_US=17 \
		NETKRAFT_TEST_JSON=1 $(PRELOAD_TEST_BIN)
	@rm -f $(BUILD_DIR)/nk_json_cfg.json
	# A missing config file fails init, so the shim stays fully
	# passthrough. The stage asserts the active flag and a plain
	# loopback echo.
	LD_PRELOAD=$(abspath $(PRELOAD_TARGET)) \
		NETKRAFT_CONFIG=/nonexistent-netkraft-config.json \
		NETKRAFT_TEST_JSON_BAD=1 $(PRELOAD_TEST_BIN)
	LD_PRELOAD=$(abspath $(PRELOAD_TARGET)) NETKRAFT_BACKEND=loopback \
		NETKRAFT_PORTS=3200 NETKRAFT_CONNECT_TARGETS=10.88.0.0/24 \
		NETKRAFT_UDP_TARGETS=10.88.0.0/24 \
		NETKRAFT_TEST_TFO_CLIENT=1 $(PRELOAD_TEST_BIN)
	# UDP and QUIC preload stages (ticket b8ae182400).
	LD_PRELOAD=$(abspath $(PRELOAD_TARGET)) NETKRAFT_BACKEND=loopback \
		NETKRAFT_UDP_PORTS=5300 NETKRAFT_UDP_TARGETS=10.88.0.0/24 \
		NETKRAFT_TEST_UDP=1 $(PRELOAD_TEST_BIN)
	LD_PRELOAD=$(abspath $(PRELOAD_TARGET)) NETKRAFT_BACKEND=loopback \
		NETKRAFT_IP6=fd00::5 NETKRAFT_UDP_PORTS=5300 \
		NETKRAFT_UDP_TARGETS=fd00::/64 \
		NETKRAFT_TEST_UDP_V6=1 $(PRELOAD_TEST_BIN)
	LD_PRELOAD=$(abspath $(PRELOAD_TARGET)) NETKRAFT_BACKEND=loopback \
		NETKRAFT_QUEUES=4 NETKRAFT_UDP_PORTS=5300 \
		NETKRAFT_UDP_TARGETS=10.88.0.0/24 \
		NETKRAFT_TEST_UDP_MQ=1 $(PRELOAD_TEST_BIN)
	@if unshare -Urn true 2>/dev/null; then \
		unshare -Urn bash -c 'ip link add nku0 type veth peer name nku1 \
			&& ip addr add 10.88.0.1/24 dev nku1 \
			&& ip -6 addr add fd00:88::1/64 dev nku1 nodad \
			&& ip link set nku1 up && ip link set nku0 up \
			&& LD_PRELOAD=$(abspath $(PRELOAD_TARGET)) NETKRAFT_BACKEND=raw \
				NETKRAFT_DEV=nku0 NETKRAFT_IP=10.88.0.2 \
				NETKRAFT_MASK=255.255.255.0 NETKRAFT_GW=10.88.0.1 \
				NETKRAFT_IP6=fd00:88::2 \
				NETKRAFT_MAC=02:00:00:00:00:02 \
				NETKRAFT_UDP_PORTS=5300 \
				NETKRAFT_TEST_UDP_RAW=1 \
				$(CURDIR)/$(PRELOAD_TEST_BIN)'; \
	else \
		echo "SKIP test-preload UDP raw veth stage (unshare -Urn unavailable)"; \
	fi
	# AF_UNIX inert pins (ticket 4e8e811a13). A child that only
	# does AF_UNIX traffic with NETKRAFT_CONFIG active must not
	# read the config, open a backend, create the stats file, or
	# print the banner. A later INET socket in the same flow must
	# still activate the runtime and promote: connect plus echo.
	# The stats file may appear only on that INET phase. The
	# loopback backend keeps the stage hermetic.
	@printf '%s' '{"backend": "loopback", "ports": [3012], "connect_targets": ["10.88.0.0/24"], "spin_us": 42}' > $(BUILD_DIR)/nk_afunix_cfg.json
	LD_PRELOAD=$(abspath $(PRELOAD_TARGET)) \
		NETKRAFT_CONFIG=$(abspath $(BUILD_DIR)/nk_afunix_cfg.json) \
		NETKRAFT_TEST_AFUNIX=1 $(PRELOAD_TEST_BIN)
	@rm -f $(BUILD_DIR)/nk_afunix_cfg.json

test-preload-tsan: $(SHARED_TARGET) $(PRELOAD_SRC) tests/netkraft/preload_test.c tests/netkraft/preload_tsan.supp src/netkraft/plat/host/host_abi.h src/netkraft/ffm/ffm_abi.h src/netkraft/plat/host/preload_sud.h
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c17 -O1 -g -fPIC -shared -fsanitize=thread -Wall -Wextra -Werror -Isrc $(PRELOAD_SRC) -L$(BUILD_DIR) -lnetkraft -Wl,-rpath,'$$ORIGIN' -ldl -lpthread -o $(BUILD_DIR)/libnetkraft_preload_tsan.so
	$(CC) -std=c17 -O1 -g -fsanitize=thread -Wall -Wextra -Werror -pthread tests/netkraft/preload_test.c -o $(BUILD_DIR)/netkraft_preload_test_tsan
	TSAN_OPTIONS="halt_on_error=1 suppressions=tests/netkraft/preload_tsan.supp" setarch $$(uname -m) -R env LD_PRELOAD=$(abspath $(BUILD_DIR)/libnetkraft_preload_tsan.so) NETKRAFT_BACKEND=loopback NETKRAFT_PORTS=3000,3001 $(BUILD_DIR)/netkraft_preload_test_tsan
	TSAN_OPTIONS="halt_on_error=1 suppressions=tests/netkraft/preload_tsan.supp" setarch $$(uname -m) -R env LD_PRELOAD=$(abspath $(BUILD_DIR)/libnetkraft_preload_tsan.so) NETKRAFT_BACKEND=loopback NETKRAFT_UDP_PORTS=5300 NETKRAFT_UDP_TARGETS=10.88.0.0/24 NETKRAFT_TEST_UDP=1 $(BUILD_DIR)/netkraft_preload_test_tsan

# Bare Linux SYSCALL_USER_DISPATCH launcher for Go ELFs [Ticket ed3f9b85f5].
$(BUILD_DIR)/sud_asm.o: src/netkraft/plat/host/sud_asm.S
	@mkdir -p $(BUILD_DIR)
	$(CC) -c $< -o $@

$(BUILD_DIR)/sud_trap.o: src/netkraft/plat/host/sud_trap.c src/netkraft/plat/host/sud_internal.h src/netkraft/plat/host/preload_sud.h
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c17 -O2 -fPIC -fno-stack-protector -Wall -Wextra -Werror -Isrc -c $< -o $@

$(BUILD_DIR)/sud_worker.o: src/netkraft/plat/host/sud_worker.c src/netkraft/plat/host/sud_internal.h src/netkraft/plat/host/preload_sud.h
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c17 -O2 -fPIC -Wall -Wextra -Werror -Isrc -c $< -o $@

$(SUD_LIB_TARGET): $(PRELOAD_TARGET) $(BUILD_DIR)/sud_asm.o $(BUILD_DIR)/sud_trap.o $(BUILD_DIR)/sud_worker.o
	@mkdir -p $(BUILD_DIR)
	$(CC) -shared -Wl,-z,now -Wl,-soname,libnetkraft_sud.so $(BUILD_DIR)/sud_asm.o $(BUILD_DIR)/sud_trap.o $(BUILD_DIR)/sud_worker.o -L$(BUILD_DIR) -lnetkraft_preload -lnetkraft -Wl,-rpath,'$$ORIGIN' -ldl -lpthread -o $@

$(NETKRAFT_RUN_BIN): $(SUD_LIB_TARGET) src/netkraft/plat/host/netkraft_run.c src/netkraft/plat/host/sud_internal.h
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c17 -O2 -fPIE -pie -Wall -Wextra -Werror -Isrc src/netkraft/plat/host/netkraft_run.c -L$(BUILD_DIR) -lnetkraft_sud -lnetkraft_preload -lnetkraft -Wl,-rpath,'$$ORIGIN' -ldl -lpthread -o $@

netkraft-run: $(NETKRAFT_RUN_BIN)

$(SUD_STATIC_EXEC): tests/netkraft/sud_static_test.c
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c17 -O2 -static -no-pie -Wall -Wextra -Werror $< -o $@

$(SUD_STATIC_PIE): tests/netkraft/sud_static_test.c
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c17 -O2 -static-pie -Wall -Wextra -Werror $< -o $@

test-sud: $(NETKRAFT_RUN_BIN) $(SUD_STATIC_EXEC) $(SUD_STATIC_PIE) tests/netkraft/sud_e2e.sh
	bash tests/netkraft/sud_e2e.sh

# Hermetic Linux netns + veth AF_XDP integration test (ticket a4707b49e4).
$(AF_XDP_VETH_BIN): $(SRCS) tests/netkraft/af_xdp_veth.d
	@mkdir -p $(dir $@)
	$(LDC2) $(TAPNET_DFLAGS) -link-defaultlib-shared=false -L-static $(SRCS) tests/netkraft/af_xdp_veth.d -of=$@

test-xdp-veth: $(AF_XDP_VETH_BIN)
	@if unshare -Urn true 2>/dev/null; then \
		unshare -Urn bash -c 'ip link add nkx0 type veth peer name nkx1 && ip link set nkx0 up && ip link set nkx1 up && $(CURDIR)/$(AF_XDP_VETH_BIN) --tx-if nkx0 --rx-if nkx1'; \
	else \
		echo "SKIP test-xdp-veth (unshare -Urn unavailable)"; \
	fi

# XDP eBPF port-steering program compiled with kernel UAPI headers only (ticket 583f9a28aa).
xdp-bpf: $(XDP_BPF_OBJ)

$(XDP_BPF_OBJ): $(XDP_BPF_SRC) src/netkraft/plat/host/bpf_helpers_min.h
	@mkdir -p $(dir $@)
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c $(XDP_BPF_SRC) -o $@

$(XDP_STEER_VETH_BIN): $(SRCS) tests/netkraft/xdp_steer_veth.d
	@mkdir -p $(dir $@)
	$(LDC2) $(TAPNET_DFLAGS) $(SRCS) tests/netkraft/xdp_steer_veth.d -of=$@

# Multi-queue echo server for the shim live pin (ticket 81b723273a).
$(PRELOAD_MQ_ECHO_BIN): tests/netkraft/preload_mq_echo.c src/netkraft/plat/host/host_abi.h
	@mkdir -p $(dir $@)
	$(CC) -std=c17 -O2 -Wall -Wextra -Werror -Isrc tests/netkraft/preload_mq_echo.c -o $@ -ldl

# Unprivileged runs verify discoverHostIf and libbpf.so.1 ELF/BTF/map inspection.
# Root/CAP_BPF runs also verify simultaneous port 2222 + 3000 traffic and SIGKILL detach.
test-xdp-steer: $(XDP_BPF_OBJ) $(XDP_STEER_VETH_BIN) $(PRELOAD_TARGET) $(PRELOAD_MQ_ECHO_BIN) tests/netkraft/preload_mq_live.sh
	@if unshare -Urn true 2>/dev/null; then \
		unshare -Urn bash -c 'ip link add nkxs0 type veth peer name nkxs1 && ip addr add 10.91.0.2/24 dev nkxs0 && ip addr add 10.91.0.1/24 dev nkxs1 && ip link set nkxs0 up && ip link set nkxs1 up && ip route add default via 10.91.0.1 dev nkxs0 && $(CURDIR)/$(XDP_STEER_VETH_BIN) --if nkxs0 --bpf $(CURDIR)/$(XDP_BPF_OBJ)'; \
	else \
		echo "SKIP test-xdp-steer netns (unshare -Urn unavailable)"; \
	fi
	@if [ "$$(id -u)" -eq 0 ]; then \
		unshare -n bash -c 'set -euo pipefail; ip link add nkxs0 type veth peer name nkxs1; ip addr add 10.91.0.2/24 dev nkxs0; ip addr add 10.91.0.1/24 dev nkxs1; ip link set nkxs0 up; ip link set nkxs1 up; ip route add default via 10.91.0.1 dev nkxs0; python3 -c "import socket,threading; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((\"10.91.0.2\",2222)); s.listen(4); c,_=s.accept(); d=c.recv(64); c.sendall(d); c.close(); s.close()" & PY_PID=$$!; $(CURDIR)/$(XDP_STEER_VETH_BIN) --if nkxs0 --bpf $(CURDIR)/$(XDP_BPF_OBJ) --live-port 3000 > /tmp/nk_xdp_ready.log & NK_PID=$$!; for i in $$(seq 1 50); do grep -q READY /tmp/nk_xdp_ready.log && break; sleep 0.1; done; grep -q READY /tmp/nk_xdp_ready.log; python3 -c "import socket; s1=socket.create_connection((\"10.91.0.2\",2222),2); s1.sendall(b\"K\"); assert s1.recv(1)==b\"K\"; s1.close(); s2=socket.create_connection((\"10.91.0.2\",3000),2); s2.sendall(b\"X\"); assert s2.recv(1)==b\"X\"; s2.close()"; kill -9 $$NK_PID; wait $$NK_PID 2>/dev/null || true; wait $$PY_PID 2>/dev/null || true; ! ip link show nkxs0 | grep -q xdp; rm -f /tmp/nk_xdp_ready.log; echo "xdp_steer_live: PASS"'; \
	else \
		echo "SKIP test-xdp-steer live attach (requires root/CAP_BPF)"; \
	fi
	# Multi-queue preload shim pin (ticket 81b723273a). Two veth queues,
	# a two-shard AF_XDP runtime under LD_PRELOAD, and kernel clients on
	# fixed source ports. The steer BPF lands flows on both queues, so
	# shard-1 handshakes must reach the app. Root only; the script
	# self-skips when the environment cannot host the runtime.
	@if [ "$$(id -u)" -eq 0 ]; then \
		unshare -n bash tests/netkraft/preload_mq_live.sh \
			'$(abspath $(PRELOAD_TARGET))' '$(abspath $(PRELOAD_MQ_ECHO_BIN))' \
			'$(abspath $(XDP_BPF_OBJ))'; \
	else \
		echo "SKIP test-xdp-steer preload multi-queue live stage (requires root)"; \
	fi

# Raw (--dev) datapath regression [Ticket 5e6d6ed0e7]: the stack faces
# a kernel peer on a default-feature veth, so inbound TCP and UDP carry
# deferred transport checksums until the raw_rx repair completes them.
$(RAW_DEV_VETH_BIN): $(SRCS) tests/netkraft/raw_dev_veth.d
	@mkdir -p $(dir $@)
	$(LDC2) $(TAPNET_DFLAGS) -link-defaultlib-shared=false -L-static $(SRCS) tests/netkraft/raw_dev_veth.d -of=$@

test-raw-veth: $(RAW_DEV_VETH_BIN)
	@if unshare -Urn true 2>/dev/null; then \
		unshare -Urn bash -c 'ip link add nkr0 type veth peer name nkr1 && ip addr add 10.91.0.1/24 dev nkr1 && ip link set nkr0 up && ip link set nkr1 up && $(CURDIR)/$(RAW_DEV_VETH_BIN) --if nkr0'; \
	else \
		echo "SKIP test-raw-veth (unshare -Urn unavailable)"; \
	fi

$(NETLINK_NETNS_BIN): tests/netkraft/netlink_sync_netns.d $(SRCS)
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TAPNET_DFLAGS) $(SRCS) $< -of=$@

test-netlink-netns: $(NETLINK_NETNS_BIN)
	@if unshare -Urn true 2>/dev/null; then \
		unshare -Urn bash -c 'set -euo pipefail; ip link add nknl0 type veth peer name nknl1; ip addr add 10.94.0.2/24 dev nknl0; ip addr add fd00:94::2/64 dev nknl0 nodad; ip link set nknl0 up; ip link set nknl1 up; ip route add 10.211.0.0/24 via 10.94.0.1 dev nknl0; ip -6 neigh replace fd00:94::88 lladdr 02:88:77:66:55:44 dev nknl0 nud permanent; $(CURDIR)/$(NETLINK_NETNS_BIN) --if nknl0 > /tmp/nk_nl_test.log & PID=$$!; for i in $$(seq 1 50); do grep -q READY /tmp/nk_nl_test.log 2>/dev/null && break; sleep 0.05; done; grep -q READY /tmp/nk_nl_test.log; ip route add 10.210.0.0/24 via 10.94.0.1 dev nknl0 mtu 1420; ip neigh replace 10.94.0.99 lladdr 02:99:88:77:66:55 dev nknl0 nud permanent; ip -6 route add 2001:db8:94::/64 via fd00:94::1 dev nknl0; ip -6 neigh replace fd00:94::99 lladdr 02:66:55:44:33:22 dev nknl0 nud permanent; for i in $$(seq 1 50); do grep -q PHASE1_OK /tmp/nk_nl_test.log 2>/dev/null && break; sleep 0.05; done; grep -q PHASE1_OK /tmp/nk_nl_test.log; ip route del 10.210.0.0/24 via 10.94.0.1 dev nknl0; ip neigh del 10.94.0.99 dev nknl0; ip -6 route del 2001:db8:94::/64 via fd00:94::1 dev nknl0; ip -6 neigh del fd00:94::99 dev nknl0; wait $$PID; cat /tmp/nk_nl_test.log; rm -f /tmp/nk_nl_test.log'; \
	else \
		echo "SKIP test-netlink-netns (unshare -Urn unavailable)"; \
	fi

# TFB sample host checks use the same HTTP and response-queue headers as
# the Unikraft app. The queue test forces a non-blocking send retry.
test-tfb-ena: $(TFB_HOST_BIN)
	$(TFB_HOST_BIN)

$(TFB_HOST_BIN): samples/tfb-ena/tests/host_test.c samples/tfb-ena/tfb_http.h samples/tfb-ena/tfb_respq.h
	@mkdir -p $(dir $@)
	$(CC) -std=c17 -O2 -Wall -Wextra -Werror $< -o $@

# Ticket 41f6a196e6: the -betterC library build is a hard prerequisite of
# make test, so a -betterC break can never pass the test gate silently.
test: $(LIB_TARGET) $(XDP_BPF_OBJ) test-shared test-hygiene test-meta test-spec test-reference test-packetref test-qemu-host test-host test-tfb-ena $(SRCS) $(TESTS) samples/host/micro_httpd.d
	@mkdir -p $(BUILD_DIR)
	# samples/host/micro_httpd.d joins the unit-test link for its unittests;
	# main.d cannot (it owns the sample's own main()).
	$(LDC2) $(TEST_DFLAGS) -main $(SRCS) samples/host/micro_httpd.d $(TESTS) -of=$(TEST_BIN)
	$(TEST_BIN)

unikraft: test-unikraft

test-unikraft:
	$(MAKE) -C tests/unikraft UK_ROOT=$(UK_ROOT) all
	python3 -B tests/unikraft/check_frames.py $(UK_KERNEL).dbg

test-qemu: test-unikraft
	python3 tests/unikraft/qemu_gate.py --kernel $(UK_KERNEL) --log-dir $(BUILD_DIR)/qemu

# SMP gate [Ticket 4ccaf9abc8]: build the defconfig-smp variant and
# run the QEMU gate with -smp 2; the runner also requires the guest
# per-shard SMP stress to pass.
test-qemu-smp:
	$(MAKE) -C tests/unikraft UK_ROOT=$(UK_ROOT) VARIANT=smp all
	python3 -B tests/unikraft/check_frames.py $(UK_KERNEL).dbg
	python3 tests/unikraft/qemu_gate.py --kernel $(UK_KERNEL) --smp 2 --log-dir $(BUILD_DIR)/qemu-smp

test-qemu-ddos: test-unikraft
	python3 tests/unikraft/ddos_priority_gate.py --kernel $(UK_KERNEL) --log-dir $(BUILD_DIR)/qemu-ddos

# Dual-stack IPv6 auto-runtime QEMU gate [Ticket fc2ddde967].
test-qemu-ipv6:
	$(MAKE) -C tests/unikraft UK_ROOT=$(UK_ROOT) VARIANT=ipv6 all
	python3 -B tests/unikraft/check_frames.py $(UK_KERNEL).dbg
	python3 tests/unikraft/qemu_ipv6_gate.py --kernel $(UK_KERNEL) --log-dir $(BUILD_DIR)/qemu-ipv6

# Unified E2E orchestrator tiers (ticket 276a884731).
# Defaults stay local; pass E2E_NKTEST_ENV=qemu:msi to target msi.
E2E_OUT_DIR    ?= $(BUILD_DIR)/e2e
E2E_NKTEST_ENV ?= qemu
E2E_EXTRA_ARGS ?=

e2e-fast:
	python3 tools/e2e_run.py --tier fast --out-dir $(E2E_OUT_DIR) --nktest-env $(E2E_NKTEST_ENV) $(E2E_EXTRA_ARGS)

e2e-full:
	python3 tools/e2e_run.py --tier full --out-dir $(E2E_OUT_DIR) --nktest-env $(E2E_NKTEST_ENV) $(E2E_EXTRA_ARGS)

e2e-release:
	python3 tools/e2e_run.py --tier release --out-dir $(E2E_OUT_DIR) --nktest-env $(E2E_NKTEST_ENV) $(E2E_EXTRA_ARGS)

clean:
	rm -rf $(BUILD_DIR)

# ---------------------------------------------------------------------------
# PGO host profile (ticket 2ae9d02089)
#
# Instrumentation-based PGO for the Linux host build, as an opt-in
# release profile. The default make paths stay unchanged and produce
# no profile artifacts. Wiki: PGO-Build-Plan.
#
# Usage:
#   make pgo-train    Build the deterministic gate harnesses with
#                     -fprofile-instr-generate, run them, and merge the
#                     .profraw files into build/netkraft.profdata.
#   make pgo-build    Rebuild the host targets with -O3
#                     -fprofile-instr-use=build/netkraft.profdata.
#   make PGO=1 all    Apply the profile directly to any target
#   make PGO=1 test   (shared, preload, host, host-xdp, test, ...).
#
# The profile is LLVM-version specific. Rerun make pgo-train after every
# LDC version bump and after hot-path changes. CHECKED_INT stays on for
# training runs, which is the source default.
#
# make does not track compiler flag changes. Switching between a default
# build and a PGO=1 build in the same build dir requires deleting the
# stale artifacts first, for example make clean. The pgo-build target
# removes the library and host artifacts itself.
# ---------------------------------------------------------------------------
PGO_DIR        := $(BUILD_DIR)/pgo
PGO_RAW_DIR    := $(PGO_DIR)/raw
PGO_TRAIN_DIR  := $(PGO_DIR)/train
PGO_PROFDATA   := $(BUILD_DIR)/netkraft.profdata
# ldc-profdata ships next to ldc2 in the pinned LDC bundle. Fall back to PATH.
LDC_PROFDATA   ?= $(if $(wildcard $(dir $(LDC2))ldc-profdata),$(dir $(LDC2))ldc-profdata,ldc-profdata)
# Instrumentation build for the training corpus. -O2 matches the shipped
# optimization level, so measured branch counts describe the real hot paths.
PGO_INSTR_DFLAGS := -O2 -fprofile-instr-generate

ifeq ($(PGO),1)
PGO_USE_DFLAGS := -O3 -fprofile-instr-use=$(PGO_PROFDATA)
DFLAGS         += $(PGO_USE_DFLAGS)
TEST_DFLAGS    += $(PGO_USE_DFLAGS)
TAPNET_DFLAGS  += $(PGO_USE_DFLAGS)
# A use build needs the merged profile before any object compiles. The
# parse-time guard stops make with the pgo-train guidance instead of a
# raw compiler error after make clean. GNU make 4.3 cannot attach extra
# prerequisites to pattern rules, so no rule-level dependency is used.
ifeq ($(filter pgo-train pgo-store clean,$(MAKECMDGOALS)),)
$(if $(wildcard $(PGO_PROFDATA)),,$(error PGO=1 needs $(PGO_PROFDATA). Run make pgo-train first))
endif
# The training harnesses run through -main, so the merged profile
# carries the generated unittest runner entry for _Dmain. The sample
# server owns a real main whose control-flow hash cannot match that
# runner entry. LDC ignores the stale record and can print a warning
# when the sample main compiles. Ticket 2ae9d02089 allows profile-use
# warnings, so these two targets compile without -w under PGO=1. The
# warning stays visible. Every other target keeps -w.
$(HOST_BIN) $(HOST_XDP_BIN): TAPNET_DFLAGS := $(filter-out -w,$(TAPNET_DFLAGS))
endif

# Profile file guard: no rule regenerates the profile implicitly. A
# missing profile stops the use build with guidance instead of a raw
# compiler error.
$(PGO_PROFDATA):
	@echo "Missing $(PGO_PROFDATA). Run make pgo-train first."; exit 1

# Train: build the hermetic deterministic gate harnesses with
# instrumentation and run them as the training corpus. Every harness
# links the complete src tree, so the profile covers the -betterC
# library code paths that ship in the host artifacts. The sample http
# responder functions join the corpus through the unit-test binary,
# which links samples/host/micro_httpd.d. The tapnet runner and the
# host server binary stay out: the runner needs the harness container,
# and only the AF_XDP mode of the server handles SIGTERM, so a rootless
# training run cannot flush its profile on exit. The unit-test binary
# adds the posix loopback TCP path and the host smoke loop.
pgo-train:
	@rm -rf $(PGO_RAW_DIR)
	@mkdir -p $(PGO_RAW_DIR) $(PGO_TRAIN_DIR)
	$(LDC2) $(TEST_DFLAGS) $(PGO_INSTR_DFLAGS) -main $(SRCS) tests/netkraft/trace_replay.d -of=$(PGO_TRAIN_DIR)/netsem_replay
	$(LDC2) $(TEST_DFLAGS) $(PGO_INSTR_DFLAGS) -main $(SRCS) tests/netkraft/packet_replay.d -of=$(PGO_TRAIN_DIR)/packet_replay
	$(LDC2) $(TEST_DFLAGS) $(PGO_INSTR_DFLAGS) -main $(SRCS) tests/netkraft/posix_shims.d tests/netkraft/smoke.d -of=$(PGO_TRAIN_DIR)/rfc_vectors
	$(LDC2) $(TEST_DFLAGS) $(PGO_INSTR_DFLAGS) -main $(SRCS) tests/netkraft/ipv6_conformance.d -of=$(PGO_TRAIN_DIR)/ipv6
	$(LDC2) $(TEST_DFLAGS) $(PGO_INSTR_DFLAGS) -main $(SRCS) tests/netkraft/flow_sharding.d -of=$(PGO_TRAIN_DIR)/sharding
	$(LDC2) $(TEST_DFLAGS) $(PGO_INSTR_DFLAGS) -main $(SRCS) tests/netkraft/host_ffm_linux.d -of=$(PGO_TRAIN_DIR)/host_ffm
	$(LDC2) $(TEST_DFLAGS) $(PGO_INSTR_DFLAGS) -main $(SRCS) tests/netkraft/csum_offload.d -of=$(PGO_TRAIN_DIR)/offload
	$(LDC2) $(TEST_DFLAGS) $(PGO_INSTR_DFLAGS) -main $(SRCS) tests/netkraft/ddos_flood.d -of=$(PGO_TRAIN_DIR)/ddos_flood
	$(LDC2) $(TEST_DFLAGS) $(PGO_INSTR_DFLAGS) -main $(SRCS) tests/netkraft/flat_synth.d -of=$(PGO_TRAIN_DIR)/flat_synth
	$(LDC2) $(TEST_DFLAGS) $(PGO_INSTR_DFLAGS) -main $(SRCS) samples/host/micro_httpd.d $(TESTS) -of=$(PGO_TRAIN_DIR)/unittests
	LLVM_PROFILE_FILE=$(PGO_RAW_DIR)/netsem_replay.%p.%m.profraw $(PGO_TRAIN_DIR)/netsem_replay
	LLVM_PROFILE_FILE=$(PGO_RAW_DIR)/packet_replay.%p.%m.profraw $(PGO_TRAIN_DIR)/packet_replay
	LLVM_PROFILE_FILE=$(PGO_RAW_DIR)/rfc_vectors.%p.%m.profraw $(PGO_TRAIN_DIR)/rfc_vectors
	LLVM_PROFILE_FILE=$(PGO_RAW_DIR)/ipv6.%p.%m.profraw $(PGO_TRAIN_DIR)/ipv6
	LLVM_PROFILE_FILE=$(PGO_RAW_DIR)/sharding.%p.%m.profraw $(PGO_TRAIN_DIR)/sharding
	LLVM_PROFILE_FILE=$(PGO_RAW_DIR)/host_ffm.%p.%m.profraw $(PGO_TRAIN_DIR)/host_ffm
	LLVM_PROFILE_FILE=$(PGO_RAW_DIR)/offload.%p.%m.profraw $(PGO_TRAIN_DIR)/offload
	LLVM_PROFILE_FILE=$(PGO_RAW_DIR)/ddos_flood.%p.%m.profraw $(PGO_TRAIN_DIR)/ddos_flood
	LLVM_PROFILE_FILE=$(PGO_RAW_DIR)/flat_synth.%p.%m.profraw $(PGO_TRAIN_DIR)/flat_synth
	LLVM_PROFILE_FILE=$(PGO_RAW_DIR)/unittests.%p.%m.profraw $(PGO_TRAIN_DIR)/unittests
	$(LDC_PROFDATA) merge -output=$(PGO_PROFDATA) $(PGO_RAW_DIR)/*.profraw
	@ls -l $(PGO_PROFDATA)
	@$(MAKE) --no-print-directory pgo-store

# Store the durable profile copy in the unversioned store. Best effort:
# an offline machine keeps the profile in build/ and loses the gate.
pgo-store: $(PGO_PROFDATA)
	@fossil uv add $(PGO_PROFDATA) --as reports/pgo/netkraft.profdata \
		|| echo "pgo-store: fossil uv add failed. Keep $(PGO_PROFDATA) on disk."

# Use: rebuild the host targets against the merged profile. The stale
# object purge makes the profile-use codegen real, not a no-op relink.
# Recursive make carries the PGO=1 switch into every flag set.
pgo-build:
	@test -f $(PGO_PROFDATA) || { echo "pgo-build: missing $(PGO_PROFDATA). Run make pgo-train first."; exit 1; }
	@rm -rf $(BUILD_DIR)/obj $(BUILD_DIR)/pic
	@rm -f $(LIB_TARGET) $(SHARED_TARGET) $(PRELOAD_TARGET) $(HOST_BIN) $(HOST_XDP_BIN)
	$(MAKE) --no-print-directory PGO=1 all shared preload host host-xdp

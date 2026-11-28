# NetKraft Build System
# Compiles D (-betterC) runtime modules and runs host CTFE and unit tests.

LDC2        ?= ldc2
AR          ?= ar
BUILD_DIR   ?= build
UK_ROOT     ?= $(CURDIR)/.unikraft/unikraft
UK_BUILD    ?= $(abspath $(BUILD_DIR)/unikraft)

DFLAGS      ?= -betterC -O2 -w -Isrc -Jspec/ast
# Runtime unit tests need druntime's runner: LDC's -betterC -main emits an
# empty main, so -betterC would silently skip every unittest block. The
# library build stays -betterC; the CTFE static asserts still gate it at
# compile time either way.
TEST_DFLAGS ?= -g -unittest -w -Isrc -Jspec/ast -J.

SRCS := $(shell find src -name '*.d' | sort)
OBJS := $(patsubst src/%.d,$(BUILD_DIR)/obj/%.o,$(SRCS))
TESTS := $(shell find tests -name '*.d' | sort)

LIB_TARGET  := $(BUILD_DIR)/libnetkraft.a
TEST_BIN    := $(BUILD_DIR)/netkraft_tests

PARSER_SRCS := $(shell find spec/parser -name '*.d' | sort)
LEM_PARSER_BIN := $(BUILD_DIR)/lem_parser
LEM_TEST_BIN   := $(BUILD_DIR)/lem_parser_test

.PHONY: all test test-hygiene test-meta test-spec test-reference test-lem test-qemu-host lem-parser unikraft test-unikraft test-qemu clean

all: $(LIB_TARGET)

$(BUILD_DIR)/obj/%.o: src/%.d
	@mkdir -p $(dir $@)
	$(LDC2) $(DFLAGS) -c $< -of=$@

$(LIB_TARGET): $(OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(LEM_PARSER_BIN): $(PARSER_SRCS)
	@mkdir -p $(BUILD_DIR)
	$(LDC2) -O2 -w -I. $(PARSER_SRCS) -of=$@

lem-parser: $(LEM_PARSER_BIN)

test-lem: $(LEM_PARSER_BIN)
	@mkdir -p $(BUILD_DIR)
	$(LDC2) -g -unittest -main -w -I. $(PARSER_SRCS) -of=$(LEM_TEST_BIN)
	$(LEM_TEST_BIN)
	$(LEM_PARSER_BIN) --verify

test-hygiene:
	python3 -B tools/check_module_hygiene.py

test-meta:
	$(LDC2) $(TEST_DFLAGS) -main -run src/netkraft/meta/compiler.d

test-spec: test-lem
	$(LDC2) $(TEST_DFLAGS) -main -run src/netkraft/proto/types.d

test-reference:
	python3 tools/reference/lemref.py --check

test-qemu-host:
	python3 -B tests/unikraft/test_qemu_gate.py

test: test-hygiene test-meta test-spec test-reference test-qemu-host $(SRCS) $(TESTS)
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TEST_DFLAGS) -main $(SRCS) $(TESTS) -of=$(TEST_BIN)
	$(TEST_BIN)

unikraft: test-unikraft

test-unikraft:
	$(MAKE) -C tests/unikraft UK_ROOT=$(UK_ROOT) UK_BUILD=$(UK_BUILD) all

test-qemu: test-unikraft
	python3 tests/unikraft/qemu_gate.py --kernel $(UK_BUILD)/unikraft_qemu-x86_64 --log-dir $(BUILD_DIR)/qemu

clean:
	rm -rf $(BUILD_DIR)

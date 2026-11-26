# NetKraft Build System
# Compiles D (-betterC) runtime modules and runs host CTFE and unit tests.

LDC2        ?= ldc2
AR          ?= ar
BUILD_DIR   ?= build

DFLAGS      ?= -betterC -O2 -w -Isrc -Jspec/ast
TEST_DFLAGS ?= -betterC -g -unittest -w -Isrc -Jspec/ast

SRCS := $(shell find src -name '*.d' | sort)
OBJS := $(patsubst src/%.d,$(BUILD_DIR)/obj/%.o,$(SRCS))
TESTS := $(shell find tests -name '*.d' | sort)

LIB_TARGET  := $(BUILD_DIR)/libnetkraft.a
TEST_BIN    := $(BUILD_DIR)/netkraft_tests

.PHONY: all test test-meta test-spec unikraft clean

all: $(LIB_TARGET)

$(BUILD_DIR)/obj/%.o: src/%.d
	@mkdir -p $(dir $@)
	$(LDC2) $(DFLAGS) -c $< -of=$@

$(LIB_TARGET): $(OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

test-meta:
	$(LDC2) $(TEST_DFLAGS) -main -run src/meta/compiler.d

test-spec:
	$(LDC2) $(TEST_DFLAGS) -main -run spec/ast/types.d

test: test-meta test-spec $(SRCS) $(TESTS)
	@mkdir -p $(BUILD_DIR)
	$(LDC2) $(TEST_DFLAGS) -main $(SRCS) $(TESTS) -of=$(TEST_BIN)
	./$(TEST_BIN)

unikraft: $(LIB_TARGET)
	@echo "Built $(LIB_TARGET) for Unikraft integration (see Makefile.uk)."

clean:
	rm -rf $(BUILD_DIR)

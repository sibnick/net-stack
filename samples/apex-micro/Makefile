# apex-micro unified stack sample [Ticket b726e4f015].
#
# Targets:
#   make                (default: STACK=netkraft on the pinned fork)
#   make STACK=lwip     (lib-lwip from samples/.deps, run make deps first)
#   UK_ROOT=/path       (e.g. upstream staging e5997419a for staging runs)

STACK ?= netkraft

DEPS_DIR ?= $(abspath $(CURDIR)/../.deps)
UK_ROOT  ?= $(abspath $(CURDIR)/../../.unikraft/unikraft)

ifeq ($(STACK),lwip)
SAMPLE_DEPS  := lwip
UK_LIBS      := $(DEPS_DIR)/lwip
UK_DEFCONFIG ?= $(CURDIR)/defconfig-lwip
UK_BUILD     ?= $(CURDIR)/workdir/build-lwip
else
UK_DEFCONFIG ?= $(CURDIR)/defconfig-netkraft
UK_BUILD     ?= $(CURDIR)/workdir/build-netkraft
endif

include ../common/unikraft.mk

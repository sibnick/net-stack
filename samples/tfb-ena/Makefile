# TFB harness app on NetKraft: build the unikernel image.
#
# The NetKraft library is the repo root and the app is this directory.
# UK_ROOT points at a Unikraft checkout. The netdev driver comes from
# the lens defconfig, so ENA_ROOT only has to resolve when the lens
# selects lib-ena.

# One UK_ROOT default repo-wide (ticket 41f6a196e6): the pinned tree
# under .unikraft/unikraft. Override with UK_ROOT=/path/to/unikraft to
# build against another checkout, for example the
# integration/smp-scalability branch.
UK_ROOT ?= $(abspath $(CURDIR)/../../.unikraft/unikraft)
LIBNETKRAFT_ROOT ?= $(abspath $(CURDIR)/../..)
ENA_ROOT ?= $(abspath $(CURDIR)/../../../Unikraft-ENA)
UK_BUILD ?= $(abspath $(CURDIR)/../../build/tfb-ena)
UK_CONFIG ?= $(UK_BUILD)/.config
UK_CFLAGS ?= -std=gnu17
# QEMU lens by default. Pass UK_DEFCONFIG=defconfig-smp4 for the AWS
# ENA shape. [Ticket a7d9814650]
UK_DEFCONFIG ?= defconfig
UK_DEFCONFIG_PATH := $(if $(filter /%,$(UK_DEFCONFIG)),$(UK_DEFCONFIG),$(CURDIR)/$(UK_DEFCONFIG))
LIBS := $(LIBNETKRAFT_ROOT):$(ENA_ROOT)

.PHONY: all clean

all:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	@test -f "$(UK_DEFCONFIG_PATH)" || { echo "Set UK_DEFCONFIG to a sample defconfig" >&2; exit 1; }
	@test -d "$(UK_BUILD)" || mkdir -p "$(UK_BUILD)"
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) UK_DEFCONFIG=$(UK_DEFCONFIG_PATH) defconfig
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) UK_CFLAGS="$(UK_CFLAGS)"

clean:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) clean
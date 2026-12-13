# HTTP-parity serve sample: build the unikernel image.
#
# The NetKraft library is the repo root; UK_ROOT points at a Unikraft
# checkout (default: sibling ../unikraft). Set NETKRAFT_SERVE=0 to
# shrink the socket-table profile to RuntimeLimits.

# One UK_ROOT default repo-wide (ticket 41f6a196e6): the pinned tree under
# .unikraft/unikraft. Override with UK_ROOT=/path/to/unikraft.
UK_ROOT    ?= $(abspath $(CURDIR)/../../.unikraft/unikraft)
UK_BUILD   ?= $(CURDIR)/../../build/http-serve
UK_CONFIG  ?= $(UK_BUILD)/.config
LIBNETKRAFT_ROOT ?= $(realpath $(CURDIR)/../..)
ENA_ROOT   ?= $(abspath $(CURDIR)/../../../Unikraft-ENA)
UK_CFLAGS  ?= -std=gnu17
# Override UK_DEFCONFIG=defconfig-ena for the EC2 ENA shape.
UK_DEFCONFIG ?= $(CURDIR)/defconfig
LIBS := $(LIBNETKRAFT_ROOT):$(ENA_ROOT)

.PHONY: all clean

all:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) UK_DEFCONFIG=$(UK_DEFCONFIG) defconfig
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) UK_CFLAGS="$(UK_CFLAGS)"

clean:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) clean
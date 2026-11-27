UK_ROOT ?= $(CURDIR)/../../.unikraft/unikraft
UK_BUILD ?= $(CURDIR)/../../build/unikraft
UK_CONFIG ?= $(UK_BUILD)/.config
LIBNETKRAFT_ROOT ?= $(realpath $(CURDIR)/../..)

.PHONY: all clean

all:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBNETKRAFT_ROOT) UK_DEFCONFIG=$(CURDIR)/defconfig defconfig
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBNETKRAFT_ROOT)

clean:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBNETKRAFT_ROOT) clean

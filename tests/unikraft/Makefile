UK_ROOT ?= $(CURDIR)/../../.unikraft/unikraft
UK_BUILD ?= $(CURDIR)/../../build/unikraft
UK_CONFIG ?= $(UK_BUILD)/.config
LIBNETKRAFT_ROOT ?= $(realpath $(CURDIR)/../..)
# Override UK_REVISION=... to gate against another core build [Ticket 30f5e4b2de].
UK_REVISION ?= 65fe431698a9a266ba00d801b73ad71f41d5d5c1

.PHONY: all clean

all:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to the pinned Unikraft checkout" >&2; exit 1; }
	@test "$$(git -C "$(UK_ROOT)" rev-parse HEAD 2>/dev/null)" = "$(UK_REVISION)" || { echo "Unikraft must be at $(UK_REVISION)" >&2; exit 1; }
	@git -C "$(UK_ROOT)" diff-index --quiet HEAD -- || { echo "Unikraft has tracked changes" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBNETKRAFT_ROOT) UK_DEFCONFIG=$(CURDIR)/defconfig defconfig
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBNETKRAFT_ROOT)

clean:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBNETKRAFT_ROOT) clean

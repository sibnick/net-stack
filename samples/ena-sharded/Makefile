# One UK_ROOT default repo-wide (ticket 41f6a196e6): the pinned tree under
# .unikraft/unikraft, matching the root Makefile and tests/unikraft/Makefile.
# Override with UK_ROOT=/path/to/unikraft to build against another checkout.
UK_ROOT ?= $(abspath $(CURDIR)/../../.unikraft/unikraft)
ENA_ROOT ?= $(abspath $(CURDIR)/../../../Unikraft-ENA)
LIBNETKRAFT_ROOT ?= $(abspath $(CURDIR)/../..)
UK_BUILD ?= $(abspath $(CURDIR)/../../build/ena-sharded)
UK_CONFIG ?= $(UK_BUILD)/.config
UK_CFLAGS ?= -std=gnu17
# Override UK_DEFCONFIG=... to build a variant defconfig
# (defconfig-smp1/defconfig-smp4). [Ticket a7cd39829e]
UK_DEFCONFIG ?= $(CURDIR)/defconfig
LIBS := $(LIBNETKRAFT_ROOT):$(ENA_ROOT)

.PHONY: all clean

all:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to the unikraft checkout" >&2; exit 1; }
	@test -f "$(ENA_ROOT)/Config.uk" || { echo "Set ENA_ROOT to the Unikraft-ENA checkout" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) UK_DEFCONFIG=$(UK_DEFCONFIG) defconfig
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) UK_CFLAGS="$(UK_CFLAGS)"

clean:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to the unikraft checkout" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CURDIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) clean

# kraft build flow (kraft migration): the same engine the root gate
# uses, variants included.  scripts/kraft-build.sh rewrites the
# Kraftfile defaults into a generated .Kraftfile.local because the
# spec v0.7 loader does no env interpolation and kraft's -c flag is
# lower precedence than the Kraftfile kconfig map [kraft 0.13.1].
# The .config.ena-sharded_qemu-x86_64 cache holds whichever config
# built last: these targets delete it first so every kraft run here
# reconfigures from the requested variant.
.PHONY: kraft kraft-smp1 kraft-smp4

kraft:
	@rm -f $(CURDIR)/.config.ena-sharded_qemu-x86_64
	bash $(LIBNETKRAFT_ROOT)/scripts/kraft-build.sh --app $(CURDIR) \
		--core $(UK_ROOT) --ena $(ENA_ROOT) -t qemu/x86_64

kraft-smp1:
	@rm -f $(CURDIR)/.config.ena-sharded_qemu-x86_64
	bash $(LIBNETKRAFT_ROOT)/scripts/kraft-build.sh --app $(CURDIR) \
		--core $(UK_ROOT) --ena $(ENA_ROOT) --variant smp1 -t qemu/x86_64

kraft-smp4:
	@rm -f $(CURDIR)/.config.ena-sharded_qemu-x86_64
	bash $(LIBNETKRAFT_ROOT)/scripts/kraft-build.sh --app $(CURDIR) \
		--core $(UK_ROOT) --ena $(ENA_ROOT) --variant smp4 -t qemu/x86_64

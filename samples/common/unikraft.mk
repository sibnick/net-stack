# Shared Makefile rules for native Unikraft samples using NetKraft [Ticket fdba34e4df].
#
# Optional overrides before `include ../common/unikraft.mk`:
#   SAMPLE_DEPS   - space-separated deps for fetch_deps.sh (e.g. nginx musl)
#   UK_LIBS       - colon-separated Unikraft libs from DEPS_DIR
#   EXTRA_LIBS    - colon-separated extra libs (e.g. ENA_ROOT, GVE_ROOT)
#   ROOTFS_DIR    - optional rootfs dir for EINITRD (default: $(CURDIR)/rootfs)
#   INITRD        - optional output cpio path (default: $(CURDIR)/initrd.cpio)
#   UK_DEFCONFIG  - defconfig path (default: $(CURDIR)/defconfig)

CUR_DIR          := $(CURDIR)
LIBNETKRAFT_ROOT ?= $(abspath $(CUR_DIR)/../..)
COMMON_DIR       := $(LIBNETKRAFT_ROOT)/samples/common
DEPS_DIR         ?= $(LIBNETKRAFT_ROOT)/samples/.deps
UK_ROOT          ?= $(LIBNETKRAFT_ROOT)/.unikraft/unikraft

UK_BUILD         ?= $(CUR_DIR)/workdir/build
UK_CONFIG        ?= $(UK_BUILD)/.config
UK_DEFCONFIG     ?= $(CUR_DIR)/defconfig
ROOTFS_DIR       ?= $(CUR_DIR)/rootfs
INITRD           ?= $(CUR_DIR)/initrd.cpio
UK_CFLAGS        ?= -std=gnu17

LIBS             := $(if $(UK_LIBS),$(UK_LIBS):,)$(if $(EXTRA_LIBS),$(EXTRA_LIBS):,)$(LIBNETKRAFT_ROOT)
UK_MAKE           = $(MAKE) -C $(UK_ROOT) A=$(CUR_DIR) O=$(UK_BUILD) \
                    C=$(UK_CONFIG) L=$(LIBS)

.PHONY: all deps initrd config clean distclean

all: initrd
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	@mkdir -p "$(UK_BUILD)"
	+$(UK_MAKE) UK_DEFCONFIG=$(UK_DEFCONFIG) defconfig
	+$(UK_MAKE) CHECKED_INT=$${CHECKED_INT:-off} UK_CFLAGS="$(UK_CFLAGS)"

deps:
	@if [ -n "$(SAMPLE_DEPS)" ]; then \
		$(COMMON_DIR)/fetch_deps.sh $(SAMPLE_DEPS); \
	fi

initrd:
	@if [ -d "$(ROOTFS_DIR)" ]; then \
		$(COMMON_DIR)/build_initrd.sh "$(ROOTFS_DIR)" "$(INITRD)"; \
	fi

config:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	$(UK_MAKE) UK_DEFCONFIG=$(UK_DEFCONFIG) defconfig
	$(UK_MAKE) menuconfig

clean:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	$(UK_MAKE) clean

distclean:
	rm -rf "$(UK_BUILD)" "$(INITRD)"

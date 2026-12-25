# Shared Makefile rules for native Unikraft samples using NetKraft
# [Tickets fdba34e4df, d80f2a9b70].

CUR_DIR          := $(CURDIR)
LIBNETKRAFT_ROOT ?= $(abspath $(CUR_DIR)/../..)
COMMON_DIR       := $(LIBNETKRAFT_ROOT)/samples/common
DEPS_DIR         ?= $(LIBNETKRAFT_ROOT)/samples/.deps
CACHE_DIR        ?= $(DEPS_DIR)/cache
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
	@$(COMMON_DIR)/cache_tarballs.sh seed "$(CACHE_DIR)" "$(UK_BUILD)"
	+$(UK_MAKE) UK_DEFCONFIG=$(UK_DEFCONFIG) defconfig
	+$(UK_MAKE) CHECKED_INT=$${CHECKED_INT:-off} UK_CFLAGS="$(UK_CFLAGS)"
	@$(COMMON_DIR)/cache_tarballs.sh save "$(CACHE_DIR)" "$(UK_BUILD)"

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
	@mkdir -p "$(UK_BUILD)"
	+$(UK_MAKE) UK_DEFCONFIG=$(UK_DEFCONFIG) defconfig
	+$(UK_MAKE) menuconfig

clean:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	+$(UK_MAKE) clean

distclean:
	rm -rf "$(UK_BUILD)" "$(INITRD)"

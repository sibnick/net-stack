# Shared Makefile rules for NetKraft app-elfloader samples
# [Tickets fdba34e4df, 218822cd13, d80f2a9b70].
#
# A sample Makefile sets optional overrides and includes this file:
#   include ../common/elfloader.mk
#
# If defconfig.app exists in the sample directory, it is merged with
# samples/common/defconfig.elfloader automatically. Otherwise defconfig is used.

CUR_DIR          := $(CURDIR)
LIBNETKRAFT_ROOT ?= $(abspath $(CUR_DIR)/../..)
COMMON_DIR       := $(LIBNETKRAFT_ROOT)/samples/common
DEPS_DIR         ?= $(LIBNETKRAFT_ROOT)/samples/.deps
CACHE_DIR        ?= $(DEPS_DIR)/cache
UK_ROOT          ?= $(LIBNETKRAFT_ROOT)/.unikraft/unikraft

SAMPLE_DEPS      ?= elfloader libelf musl
ELFLOADER        ?= $(DEPS_DIR)/elfloader
UK_LIBS          ?= $(DEPS_DIR)/libelf:$(DEPS_DIR)/musl
UK_BUILD         ?= $(CUR_DIR)/workdir/build
UK_CONFIG        ?= $(UK_BUILD)/.config
DEFCONFIG_BASE   ?= $(COMMON_DIR)/defconfig.elfloader
DEFCONFIG_APP    ?= $(CUR_DIR)/defconfig.app
ifneq ($(wildcard $(DEFCONFIG_APP)),)
UK_DEFCONFIG     := $(UK_BUILD)/defconfig.merged
else
UK_DEFCONFIG     ?= $(CUR_DIR)/defconfig
endif
EMBED_INITRD     ?= 1
ROOTFS_DIR       ?= $(CUR_DIR)/workdir/rootfs
INITRD           ?= $(CUR_DIR)/workdir/initrd.cpio
UK_CFLAGS        ?= -std=gnu17
UK_ASFLAGS       ?= -Wa,--noexecstack

LIBS             := $(UK_LIBS):$(LIBNETKRAFT_ROOT)$(if $(EXTRA_LIBS),:$(EXTRA_LIBS),)
UK_MAKE           = $(MAKE) -C $(UK_ROOT) A=$(ELFLOADER) O=$(UK_BUILD) \
                    C=$(UK_CONFIG) L=$(LIBS)

.PHONY: all deps initrd appfiles merge-defconfig config clean distclean

ifeq ($(EMBED_INITRD),1)
ALL_PREQ := initrd appfiles
else
ALL_PREQ :=
endif

merge-defconfig:
	@mkdir -p "$(UK_BUILD)"
	@if [ -f "$(DEFCONFIG_APP)" ]; then \
		cat "$(DEFCONFIG_BASE)" "$(DEFCONFIG_APP)" > "$(UK_BUILD)/defconfig.merged"; \
	fi

all: $(ALL_PREQ) merge-defconfig
	@test -f "$(UK_ROOT)/Makefile" || { echo "Run 'make deps' or set UK_ROOT" >&2; exit 1; }
	@test -d "$(ELFLOADER)" || { echo "Run 'make deps' first" >&2; exit 1; }
	@$(COMMON_DIR)/cache_tarballs.sh seed "$(CACHE_DIR)" "$(UK_BUILD)"
	+$(UK_MAKE) UK_DEFCONFIG=$(UK_DEFCONFIG) defconfig
	+$(UK_MAKE) CHECKED_INT=$${CHECKED_INT:-off} UK_CFLAGS="$(UK_CFLAGS)" UK_ASFLAGS="$(UK_ASFLAGS)"
	@$(COMMON_DIR)/cache_tarballs.sh save "$(CACHE_DIR)" "$(UK_BUILD)"

deps:
	$(COMMON_DIR)/fetch_deps.sh $(SAMPLE_DEPS)

initrd:
	@if [ ! -f "$(INITRD)" ]; then \
		if [ -d "$(ROOTFS_DIR)" ]; then \
			$(COMMON_DIR)/build_initrd.sh "$(ROOTFS_DIR)" "$(INITRD)"; \
		else \
			echo "Missing $(INITRD) and $(ROOTFS_DIR); run ./build_rootfs.sh first" >&2; \
			exit 1; \
		fi; \
	fi

appfiles:
	@test -d "$(ELFLOADER)" || { echo "Run 'make deps' first" >&2; exit 1; }
	cp "$(INITRD)" "$(ELFLOADER)/initrd.cpio"

config: merge-defconfig
	@test -d "$(ELFLOADER)" || { echo "Run 'make deps' first" >&2; exit 1; }
	+$(UK_MAKE) UK_DEFCONFIG=$(UK_DEFCONFIG) defconfig
	+$(UK_MAKE) menuconfig

clean:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	+$(UK_MAKE) clean

distclean:
	rm -rf "$(UK_BUILD)" "$(ROOTFS_DIR)" "$(INITRD)"

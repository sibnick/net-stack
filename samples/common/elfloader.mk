# Shared Makefile rules for NetKraft app-elfloader samples [Ticket fdba34e4df].
#
# A sample Makefile only sets sample-specific variables (optional) and includes
# this file:
#   include ../common/elfloader.mk
#
# Optional overrides:
#   SAMPLE_DEPS   - space-separated deps for fetch_deps.sh (default: elfloader libelf musl)
#   ROOTFS_DIR    - directory to pack into initrd (default: $(CURDIR)/workdir/rootfs)
#   INITRD        - output cpio path (default: $(CURDIR)/workdir/initrd.cpio)
#   UK_DEFCONFIG  - defconfig path (default: $(CURDIR)/defconfig)
#   EXTRA_LIBS    - colon-separated extra Unikraft libs (e.g. ENA_ROOT, GVE_ROOT)

CUR_DIR          := $(CURDIR)
LIBNETKRAFT_ROOT ?= $(abspath $(CUR_DIR)/../..)
COMMON_DIR       := $(LIBNETKRAFT_ROOT)/samples/common
DEPS_DIR         ?= $(LIBNETKRAFT_ROOT)/samples/.deps
UK_ROOT          ?= $(LIBNETKRAFT_ROOT)/.unikraft/unikraft

SAMPLE_DEPS      ?= elfloader libelf musl
ELFLOADER        ?= $(DEPS_DIR)/elfloader
UK_LIBS          ?= $(DEPS_DIR)/libelf:$(DEPS_DIR)/musl
UK_BUILD         ?= $(CUR_DIR)/workdir/build
UK_CONFIG        ?= $(UK_BUILD)/.config
UK_DEFCONFIG     ?= $(CUR_DIR)/defconfig
EMBED_INITRD     ?= 1
ROOTFS_DIR       ?= $(CUR_DIR)/workdir/rootfs
INITRD           ?= $(CUR_DIR)/workdir/initrd.cpio
UK_CFLAGS        ?= -std=gnu17
UK_ASFLAGS       ?= -Wa,--noexecstack

LIBS             := $(UK_LIBS):$(LIBNETKRAFT_ROOT)$(if $(EXTRA_LIBS),:$(EXTRA_LIBS),)
UK_MAKE           = $(MAKE) -C $(UK_ROOT) A=$(ELFLOADER) O=$(UK_BUILD) \
                    C=$(UK_CONFIG) L=$(LIBS)

.PHONY: all deps initrd appfiles config clean distclean

ifeq ($(EMBED_INITRD),1)
ALL_PREQ := initrd appfiles
else
ALL_PREQ :=
endif

all: $(ALL_PREQ)
	@test -f "$(UK_ROOT)/Makefile" || { echo "Run 'make deps' or set UK_ROOT" >&2; exit 1; }
	@test -d "$(ELFLOADER)" || { echo "Run 'make deps' first" >&2; exit 1; }
	@mkdir -p "$(UK_BUILD)"
	+$(UK_MAKE) UK_DEFCONFIG=$(UK_DEFCONFIG) defconfig
	+$(UK_MAKE) CHECKED_INT=$${CHECKED_INT:-off} UK_CFLAGS="$(UK_CFLAGS)" UK_ASFLAGS="$(UK_ASFLAGS)"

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

config:
	@test -d "$(ELFLOADER)" || { echo "Run 'make deps' first" >&2; exit 1; }
	@if [ ! -f "$(UK_CONFIG)" ]; then \
		$(UK_MAKE) UK_DEFCONFIG=$(UK_DEFCONFIG) defconfig; \
	fi
	$(UK_MAKE) olddefconfig
	$(UK_MAKE) menuconfig

clean:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	$(UK_MAKE) clean

distclean:
	rm -rf "$(UK_BUILD)" "$(ROOTFS_DIR)" "$(INITRD)"

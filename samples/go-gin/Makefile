# Go Gin on NetKraft sample: build the unikernel image.

CUR_DIR      := $(CURDIR)
UK_ROOT      ?= $(abspath $(CUR_DIR)/../../.unikraft/unikraft)
ELFLOADER    ?= $(CUR_DIR)/workdir/libs/elfloader
UK_LIBS      ?= $(CUR_DIR)/workdir/libs/libelf:$(CUR_DIR)/workdir/libs/musl
UK_BUILD     ?= $(CUR_DIR)/workdir/build
UK_CONFIG    ?= $(UK_BUILD)/.config
UK_CFLAGS    ?= -std=gnu17
UK_ASFLAGS   ?= -Wa,--noexecstack
LIBNETKRAFT_ROOT ?= $(realpath $(CUR_DIR)/../..)
LIBS         := $(UK_LIBS):$(LIBNETKRAFT_ROOT)
UK_MAKE      = $(MAKE) -C $(UK_ROOT) A=$(ELFLOADER) O=$(UK_BUILD) \
               C=$(UK_CONFIG) L=$(LIBS)

.PHONY: all config clean distclean initrd appfiles

all: initrd appfiles
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	@test -d "$(ELFLOADER)" || { echo "Run ./fetch_deps.sh first" >&2; exit 1; }
	@if [ ! -f "$(UK_CONFIG)" ]; then \
		$(UK_MAKE) UK_DEFCONFIG=$(CUR_DIR)/defconfig defconfig; \
	fi
	$(UK_MAKE) olddefconfig
	$(UK_MAKE) CHECKED_INT=$${CHECKED_INT:-off} UK_CFLAGS="$(UK_CFLAGS)" UK_ASFLAGS="$(UK_ASFLAGS)"

initrd:
	@test -f "$(CUR_DIR)/workdir/initrd.cpio" || { echo "Run ./build_rootfs.sh && ./build_initrd.sh first" >&2; exit 1; }

appfiles:
	@test -d "$(ELFLOADER)" || { echo "Run ./fetch_deps.sh first" >&2; exit 1; }
	cp $(CUR_DIR)/runtime.d $(ELFLOADER)/runtime.d
	cp $(CUR_DIR)/workdir/initrd.cpio $(ELFLOADER)/initrd.cpio

config:
	@test -d "$(ELFLOADER)" || { echo "Run ./fetch_deps.sh first" >&2; exit 1; }
	@if [ ! -f "$(UK_CONFIG)" ]; then \
		$(UK_MAKE) UK_DEFCONFIG=$(CUR_DIR)/defconfig defconfig; \
	fi
	$(UK_MAKE) olddefconfig
	$(UK_MAKE) menuconfig

clean:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	$(UK_MAKE) clean

distclean:
	rm -rf $(UK_BUILD) $(CUR_DIR)/workdir/rootfs $(CUR_DIR)/workdir/initrd.cpio

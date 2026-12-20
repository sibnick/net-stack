# Go httpbin on NetKraft sample: build the unikernel image.
#
# The app is the patched app-elfloader clone under workdir/libs (see
# fetch_deps.sh). The NetKraft library is the repository root. The
# Unikraft core is the pinned checkout fetch_deps.sh clones under
# .unikraft/unikraft, shared with the QEMU integration gate.

CUR_DIR      := $(CURDIR)
# Pinned Unikraft core, shared with the QEMU integration gate
# (tests/unikraft uses the same .unikraft/unikraft store).
UK_ROOT      ?= $(abspath $(CUR_DIR)/../../.unikraft/unikraft)
ELFLOADER    ?= $(CUR_DIR)/workdir/libs/elfloader
# The app itself is passed with A= only: listing it in L= as well
# registers its objects twice and the final link fails.
UK_LIBS      ?= $(CUR_DIR)/workdir/libs/libelf:$(CUR_DIR)/workdir/libs/musl
UK_BUILD     ?= $(CUR_DIR)/workdir/build
UK_CONFIG    ?= $(UK_BUILD)/.config
# Zero-warning build profile (ticket 89842c4acf acceptance): C17 GNU
# dialect plus non-executable stacks for the assembled objects.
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
# olddefconfig, never a bare defconfig rebuild: defconfig re-queries
# every symbol, so a hand-set value that the defconfig file does not
# carry silently reverts. Seed once on a clean build tree, then only
# update defaults. [Ticket 89842c4acf]
	@if [ ! -f "$(UK_CONFIG)" ]; then \
		$(UK_MAKE) UK_DEFCONFIG=$(CUR_DIR)/defconfig defconfig; \
	fi
	$(UK_MAKE) olddefconfig
	$(UK_MAKE) UK_CFLAGS="$(UK_CFLAGS)" UK_ASFLAGS="$(UK_ASFLAGS)"

# The kernel embeds this archive as its root filesystem (vfscore
# EINITRD reads $(A)/initrd.cpio). Run ./build_rootfs.sh and
# ./build_initrd.sh first.
initrd:
	@test -f "$(CUR_DIR)/workdir/initrd.cpio" || { echo "Run ./build_rootfs.sh && ./build_initrd.sh first" >&2; exit 1; }

# The D stack module and the embedded initrd live with the sample but
# build inside the app. Copy them in so the patched app Makefile.uk and
# the vfscore EINITRD rule find them.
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
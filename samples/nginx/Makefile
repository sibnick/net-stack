# Nginx-on-NetKraft sample: build the unikernel image.
#
# Defaults match this repository layout: the NetKraft library is the
# repo root, the patched nginx and musl ports live under workdir/libs
# (see fetch_deps.sh), and UK_ROOT points at the sibling unikraft
# checkout. Override any of them on the make command line.

CUR_DIR      := $(CURDIR)
# Pinned tree: one UK_ROOT default repo-wide [Ticket 41f6a196e6].
UK_ROOT      ?= $(abspath $(CUR_DIR)/../../.unikraft/unikraft)
UK_LIBS      ?= $(CUR_DIR)/workdir/libs/nginx:$(CUR_DIR)/workdir/libs/musl
UK_BUILD     ?= $(CUR_DIR)/workdir/build
UK_CONFIG    ?= $(UK_BUILD)/.config
# Defconfig override: pass UK_DEFCONFIG=.../defconfig-smp (and a separate
# UK_BUILD/UK_CONFIG) to build the SMP variant [Ticket 4ccaf9abc8].
UK_DEFCONFIG ?= $(CUR_DIR)/defconfig
LIBNETKRAFT_ROOT ?= $(realpath $(CUR_DIR)/../..)
LIBS         := $(UK_LIBS):$(LIBNETKRAFT_ROOT)

.PHONY: all initrd config clean distclean

all: initrd
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	@test -d "$(CUR_DIR)/workdir/libs/nginx" || { echo "Run ./fetch_deps.sh first" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CUR_DIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) UK_DEFCONFIG=$(UK_DEFCONFIG) defconfig
	$(MAKE) -C $(UK_ROOT) A=$(CUR_DIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS)

# The kernel embeds this archive as its root filesystem (vfscore
# EINITRD automount reads $(A)/initrd.cpio).
initrd: $(shell find $(CUR_DIR)/rootfs -type f)
	$(CUR_DIR)/build_initrd.sh

config:
	@test -d "$(CUR_DIR)/workdir/libs/nginx" || { echo "Run ./fetch_deps.sh first" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CUR_DIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) UK_DEFCONFIG=$(UK_DEFCONFIG) defconfig
	$(MAKE) -C $(UK_ROOT) A=$(CUR_DIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) menuconfig

clean:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CUR_DIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) clean

distclean:
	rm -rf $(UK_BUILD) $(CUR_DIR)/initrd.cpio
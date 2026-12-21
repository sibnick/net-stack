# NetKraft nginx on Google Cloud gVNIC.
#
# UK_ROOT and GVE_ROOT default to the sibling unikraft-gcp checkout.
# Override them for an isolated core or a different checkout layout.

CUR_DIR      := $(CURDIR)
GCP_ROOT     ?= $(realpath $(firstword $(wildcard $(CURDIR)/../../../unikraft-gcp $(CURDIR)/../../../../unikraft-gcp)))
GVE_ROOT     ?= $(GCP_ROOT)/drivers/gve
UK_ROOT      ?= $(GCP_ROOT)/.unikraft/unikraft
UK_LIBS      ?= $(CUR_DIR)/workdir/libs/nginx:$(CUR_DIR)/workdir/libs/musl
UK_BUILD     ?= $(CUR_DIR)/build
UK_CONFIG    ?= $(UK_BUILD)/.config
UK_DEFCONFIG ?= $(CUR_DIR)/defconfig
LIBNETKRAFT_ROOT ?= $(realpath $(CUR_DIR)/../..)
LIBS         := $(UK_LIBS):$(GVE_ROOT):$(LIBNETKRAFT_ROOT)

.PHONY: all initrd config clean distclean

all: initrd
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	@test -f "$(GVE_ROOT)/Config.uk" || { echo "Set GVE_ROOT to unikraft-gcp/drivers/gve" >&2; exit 1; }
	@test -d "$(CUR_DIR)/workdir/libs/nginx" || { echo "Run ./fetch_deps.sh first" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CUR_DIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) UK_DEFCONFIG=$(UK_DEFCONFIG) defconfig
	$(MAKE) -C $(UK_ROOT) A=$(CUR_DIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS)

# The kernel embeds this archive as its root filesystem (vfscore
# EINITRD automount reads $(A)/initrd.cpio).
initrd: $(shell find $(CUR_DIR)/rootfs -type f)
	$(CUR_DIR)/build_initrd.sh

config:
	@test -f "$(GVE_ROOT)/Config.uk" || { echo "Set GVE_ROOT to unikraft-gcp/drivers/gve" >&2; exit 1; }
	@test -d "$(CUR_DIR)/workdir/libs/nginx" || { echo "Run ./fetch_deps.sh first" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CUR_DIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) UK_DEFCONFIG=$(UK_DEFCONFIG) defconfig
	$(MAKE) -C $(UK_ROOT) A=$(CUR_DIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) menuconfig

clean:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(CUR_DIR) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) clean

distclean:
	rm -rf $(UK_BUILD) $(CUR_DIR)/initrd.cpio

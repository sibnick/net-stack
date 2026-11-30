# Spring Boot on NetKraft sample: build the unikernel image.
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
LIBNETKRAFT_ROOT ?= $(realpath $(CUR_DIR)/../..)
LIBS         := $(UK_LIBS):$(LIBNETKRAFT_ROOT)

.PHONY: all config clean distclean initrd appfiles

all: initrd appfiles
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	@test -d "$(ELFLOADER)" || { echo "Run ./fetch_deps.sh first" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(ELFLOADER) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) UK_DEFCONFIG=$(CUR_DIR)/defconfig defconfig
	$(MAKE) -C $(UK_ROOT) A=$(ELFLOADER) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS)

# The QEMU rootfs; run ./build_rootfs.sh (and ./build_app.sh) first.
initrd:
	@test -f "$(CUR_DIR)/workdir/initrd.cpio" || { echo "Run ./build_rootfs.sh && ./build_initrd.sh first" >&2; exit 1; }

# The D pump module lives with the sample but compiles inside the app.
# Copy it in so the patched app Makefile.uk finds it.
appfiles:
	@test -d "$(ELFLOADER)" || { echo "Run ./fetch_deps.sh first" >&2; exit 1; }
	cp $(CUR_DIR)/runtime.d $(ELFLOADER)/runtime.d

config:
	@test -d "$(ELFLOADER)" || { echo "Run ./fetch_deps.sh first" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(ELFLOADER) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) UK_DEFCONFIG=$(CUR_DIR)/defconfig defconfig
	$(MAKE) -C $(UK_ROOT) A=$(ELFLOADER) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) menuconfig

clean:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to a Unikraft checkout" >&2; exit 1; }
	$(MAKE) -C $(UK_ROOT) A=$(ELFLOADER) O=$(UK_BUILD) C=$(UK_CONFIG) L=$(LIBS) clean

distclean:
	rm -rf $(UK_BUILD) $(CUR_DIR)/workdir/rootfs $(CUR_DIR)/workdir/initrd.cpio
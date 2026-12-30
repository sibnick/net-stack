# micro-httpd unified stack sample [Ticket b726e4f015].
#
# Targets:
#   make                (default: STACK=netkraft on the pinned fork)
#   make STACK=lwip     (lib-lwip from samples/.deps, run make deps first)
#   UK_ROOT=/path       (e.g. upstream staging e5997419a for staging runs)

STACK ?= netkraft

DEPS_DIR ?= $(abspath $(CURDIR)/../.deps)
UK_ROOT  ?= $(abspath $(CURDIR)/../../.unikraft/unikraft)

ifeq ($(STACK),lwip)
SAMPLE_DEPS  := lwip
UK_LIBS      := $(DEPS_DIR)/lwip
UK_DEFCONFIG ?= $(CURDIR)/defconfig-lwip
UK_BUILD     ?= $(CURDIR)/workdir/build-lwip
else
UK_DEFCONFIG ?= $(CURDIR)/defconfig-netkraft
UK_BUILD     ?= $(CURDIR)/workdir/build-netkraft
endif

include ../common/unikraft.mk

# Native Linux baseline build for the stack matrix [Ticket b726e4f015].
# Same source, kernel TCP stack, no unikraft.
HOST_BUILD ?= $(CURDIR)/workdir/host
HOST_CC    ?= gcc

.PHONY: host
host:
	@mkdir -p "$(HOST_BUILD)/initramfs/proc" "$(HOST_BUILD)/initramfs/sys" "$(HOST_BUILD)/initramfs/dev"
	$(HOST_CC) -O2 -std=gnu17 -Wall -o "$(HOST_BUILD)/micro_httpd" "$(CURDIR)/micro_httpd.c"
	# Linux-in-QEMU arm: static init (PID 1) + static app, packed as an
	# uncompressed newc initramfs. The guest kernel has virtio built in.
	# proc, sys, and dev are mountpoints for init.
	$(HOST_CC) -O2 -std=gnu17 -Wall -static -o "$(HOST_BUILD)/initramfs/init" "$(CURDIR)/linuxqemu/init.c"
	$(HOST_CC) -O2 -std=gnu17 -Wall -static -o "$(HOST_BUILD)/initramfs/app" "$(CURDIR)/micro_httpd.c"
	cd "$(HOST_BUILD)/initramfs" && printf 'init\napp\nproc\nsys\ndev\n' | cpio -o -H newc > ../initramfs-linux.cpio

# In-guest NetKraft arm [Ticket 940513cdd2]: the same guest kernel, but
# init execs netkraft_host, which claims eth0 with an AF_PACKET socket
# and serves the benchmark routes on its own stack. The app binary is
# the repo's host build (make host in the repo root builds it).
NK_BUILD      ?= $(CURDIR)/workdir/nk-guest
NETKRAFT_HOST ?= $(abspath $(CURDIR)/../../build/netkraft_host)

.PHONY: nk-guest
nk-guest:
	@mkdir -p "$(NK_BUILD)/initramfs/proc" "$(NK_BUILD)/initramfs/sys" "$(NK_BUILD)/initramfs/dev"
	$(HOST_CC) -O2 -std=gnu17 -Wall -static -o "$(NK_BUILD)/initramfs/init" "$(CURDIR)/linuxqemu/init-nk.c"
	cp "$(NETKRAFT_HOST)" "$(NK_BUILD)/initramfs/app"
	cd "$(NK_BUILD)/initramfs" && printf 'init\napp\nproc\nsys\ndev\n' | cpio -o -H newc > ../initramfs-nk.cpio

# Nginx-on-NetKraft unified sample [Ticket b5073feecb].
#
# Targets:
#   make              (default: TARGET=qemu, VirtIO single-vCPU)
#   make TARGET=smp   (VirtIO 2-vCPU SMP)
#   make TARGET=ec2   (AWS EC2 ENA, requires ENA_ROOT)
#   make TARGET=gcp   (GCP gVNIC, requires GCP_ROOT/GVE_ROOT)

TARGET ?= qemu

SAMPLE_DEPS := nginx musl
DEPS_DIR    ?= $(abspath $(CURDIR)/../.deps)
UK_LIBS     := $(DEPS_DIR)/nginx:$(DEPS_DIR)/musl

ifeq ($(TARGET),smp)
UK_DEFCONFIG ?= $(CURDIR)/defconfig-smp
UK_BUILD     ?= $(CURDIR)/workdir/build-smp
else ifeq ($(TARGET),ec2)
ENA_ROOT     ?= $(abspath $(CURDIR)/../../../Unikraft-ENA)
EXTRA_LIBS   := $(ENA_ROOT)
UK_DEFCONFIG ?= $(CURDIR)/defconfig-ec2
UK_BUILD     ?= $(CURDIR)/workdir/build-ec2
else ifeq ($(TARGET),gcp)
GCP_ROOT     ?= $(realpath $(firstword $(wildcard $(CURDIR)/../../../unikraft-gcp $(CURDIR)/../../../../unikraft-gcp)))
GVE_ROOT     ?= $(GCP_ROOT)/drivers/gve
UK_ROOT      ?= $(GCP_ROOT)/.unikraft/unikraft
EXTRA_LIBS   := $(GVE_ROOT)
UK_DEFCONFIG ?= $(CURDIR)/defconfig-gcp
UK_BUILD     ?= $(CURDIR)/workdir/build-gcp
endif

include ../common/unikraft.mk

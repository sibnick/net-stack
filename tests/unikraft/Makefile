# NetKraft integration gate: kraftbuild driver.
#
# Builds the gate app through the Kraftfile in this directory while
# preserving this file's historical contract: the pinned core revision
# and clean-tree checks, and the `make all/clean` interface used by
# the repository-root Makefile (UK_BUILD is accepted but unused: the
# kernel now lands in .unikraft/build/unikraft_qemu-x86_64 here).

UK_ROOT ?= $(CURDIR)/../../.unikraft/unikraft
# Re-pinned to the upstream integration revision with the inline epoll
# fix [Ticket 83a062dd409f]. The lineage also carries the paging fixes,
# sd-stats non-SMP guard, KVM expired-deadline guard, CPU-affinity API,
# and virtio-net multi-queue driver.
# Override UK_REVISION=... to gate against another core build
# [Ticket 30f5e4b2de].
UK_REVISION ?= 942b05f4ef2d739cb7f01feff5212de48aa82818

# Variant defconfig, merged through scripts/kraft-build.sh --variant
# (defconfig-NAME in this directory). Empty means the default
# defconfig: one vCPU.
VARIANT ?=

KRAFT ?= kraft

.PHONY: all clean

all:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to the pinned Unikraft checkout" >&2; exit 1; }
	@case "$$(git -C "$(UK_ROOT)" rev-parse HEAD 2>/dev/null)" in $(UK_REVISION)*) : ;; *) echo "Unikraft must be at $(UK_REVISION)" >&2; exit 1 ;; esac
	@git -C "$(UK_ROOT)" diff-index --quiet HEAD -- || { echo "Unikraft has tracked changes" >&2; exit 1; }
	# kraft reuses .config.<target> and stale objects across builds and
	# does not apply variant changes reliably; drop both so the
	# requested defconfig (default or VARIANT) is what actually gets
	# built. A dirty build dir also links stale objects from other
	# configs and core pins [Ticket 4ccaf9abc8].
	@rm -rf $(CURDIR)/.unikraft/build $(CURDIR)/.config.unikraft_qemu-x86_64*
	bash $(CURDIR)/../../scripts/kraft-build.sh --app $(CURDIR) --core "$(UK_ROOT)" -t qemu/x86_64 $(if $(VARIANT),--variant $(VARIANT))
	@echo "kernel: $(CURDIR)/.unikraft/build/unikraft_qemu-x86_64"

clean:
	KRAFTKIT_NO_PROMPT=true $(KRAFT) clean
	@rm -f $(CURDIR)/.Kraftfile.local
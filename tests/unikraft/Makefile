# NetKraft integration gate: kraftbuild driver.
#
# Builds the gate app through the Kraftfile in this directory while
# preserving this file's historical contract: the pinned core revision
# and clean-tree checks, and the `make all/clean` interface used by
# the repository-root Makefile (UK_BUILD is accepted but unused: the
# kernel now lands in .unikraft/build/unikraft_qemu-x86_64 here).

UK_ROOT ?= $(CURDIR)/../../.unikraft/unikraft
# Cutover revision [Ticket ab883d028a]: integration/smp-scalability tip
# carrying the 2 MiB pool arena API (uk_allocpool_alloc_aligned),
# uk_alloc_unregister, uklockstat and uk_xcpu. Override UK_REVISION=...
# to gate against another core build [Ticket 30f5e4b2de].
UK_REVISION ?= dd99f7491214edadffb9c5018ec102e1294abf44

KRAFT ?= kraft

.PHONY: all clean

all:
	@test -f "$(UK_ROOT)/Makefile" || { echo "Set UK_ROOT to the pinned Unikraft checkout" >&2; exit 1; }
	@case "$$(git -C "$(UK_ROOT)" rev-parse HEAD 2>/dev/null)" in $(UK_REVISION)*) : ;; *) echo "Unikraft must be at $(UK_REVISION)" >&2; exit 1 ;; esac
	@git -C "$(UK_ROOT)" diff-index --quiet HEAD -- || { echo "Unikraft has tracked changes" >&2; exit 1; }
	bash $(CURDIR)/../../scripts/kraft-build.sh --app $(CURDIR) --core "$(UK_ROOT)" -t qemu/x86_64
	@echo "kernel: $(CURDIR)/.unikraft/build/unikraft_qemu-x86_64"

clean:
	KRAFTKIT_NO_PROMPT=true $(KRAFT) clean
	@rm -f $(CURDIR)/.Kraftfile.local
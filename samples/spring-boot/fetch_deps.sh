#!/bin/sh
# Fetch the external port libraries for the Spring Boot sample and
# apply the NetKraft patch to app-elfloader. Idempotent: existing
# clones are refreshed to the pinned revision instead of re-cloned.
#
# Pinned to the staging tips on 2026-11-29 so the patch below applies
# byte-exactly. Bump the revisions and refresh the patch together.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LIBS_DIR="$SAMPLE_DIR/workdir/libs"
NK_PATCH="$SAMPLE_DIR/patches/app-elfloader-netkraft.patch"
MUSL_PATCH="$SAMPLE_DIR/patches/musl-uktsd-guard.patch"

ELFLOADER_REV=0cd7a2b2c4d5ece85647c0c9903b50426e849420  # unikraft/app-elfloader staging
LIBELF_REV=c03d4ceb22a2b9e9799238f9c277a14284d313ad     # unikraft/lib-libelf staging
MUSL_REV=5fed64ecd7f8abb29df444c73df6d797d4efa18f       # unikraft/lib-musl staging
# Unikraft core: the fork integration/smp-scalability tip, the same
# revision the QEMU integration gate pins [Ticket 4ccaf9abc8]. That
# lineage carries the paging fixes (fork mirror issues 1 and 2), the
# sd-stats non-SMP guard, the posix worker API the pump needs across
# execve (uk_posix_pthread_set_worker, now upstream), the KVM
# expired-deadline block guard, the CPU-affinity API, and the
# virtio-net multi-queue driver. The sample builds against this
# checkout under the repository's .unikraft/ store, not against a
# working fork tree that may carry debug instrumentation.
UK_REV=b89b6518ed996b9c0887911c9e5d90f8e6068a74   # upstream integration tip with inline epoll fix [Ticket 83a062dd409f]
UK_DIR=$(CDPATH= cd -- "$SAMPLE_DIR/../.." && pwd)/.unikraft/unikraft

mkdir -p "$LIBS_DIR"

# Unikraft core checkout at the exact pinned commit, shared with
# tests/unikraft. The pin is a fork commit; branches around it move, so
# clone the full fork history (small) and check the SHA out detached.
if [ ! -d "$UK_DIR/.git" ] || [ "$(git -C "$UK_DIR" rev-parse HEAD 2>/dev/null)" != "$UK_REV" ]; then
	if [ ! -d "$UK_DIR/.git" ]; then
		mkdir -p "$(dirname "$UK_DIR")"
		# The pin is a fork commit. The fork's source of truth is
		# its Fossil repository; the sibling unikraft checkout is
		# Fossil-only (no git), so clone the GitHub mirror, which
		# the fork's git export keeps in sync, over HTTPS.
		git clone -q https://github.com/sibnick/unikraft.git "$UK_DIR"
	else
		# The clone may predate the Fossil cutover and carry a
		# dead local origin; point it at the mirror before
		# refreshing [Ticket 4ccaf9abc8].
		case "$(git -C "$UK_DIR" remote get-url origin 2>/dev/null)" in
		/*|file:*)
			git -C "$UK_DIR" remote set-url origin https://github.com/sibnick/unikraft.git ;;
		esac
		git -C "$UK_DIR" fetch --all --tags -q || true
		# A pin bump must not inherit stale patch hunks from the
		# previous pin; sample fetch steps re-apply what they need.
		if ! git -C "$UK_DIR" diff-index --quiet HEAD --; then
			echo "netkraft-spring: discarding stale core edits before re-pin"
			git -C "$UK_DIR" checkout -q -- .
		fi
	fi
	git -C "$UK_DIR" checkout -q "$UK_REV" || {
		echo "netkraft-spring: pinned core $UK_REV not reachable from $UK_DIR origin" >&2
		exit 1; }
fi
echo "netkraft-spring: unikraft core at $UK_DIR ($(git -C "$UK_DIR" rev-parse --short HEAD))"

# The core worker patch is upstream in the pinned core: execve()
# spares posix threads marked with uk_posix_pthread_set_worker(), so
# the NetKraft pump survives the guest image swap. The former
# core-netkraft-worker.patch is gone [Ticket 4ccaf9abc8].

clone_or_update() {
	name=$1 url=$2 rev=$3
	if [ -d "$LIBS_DIR/$name/.git" ]; then
		git -C "$LIBS_DIR/$name" fetch --depth 1 origin "$rev" 2>/dev/null || \
			git -C "$LIBS_DIR/$name" fetch origin "$rev"
		git -C "$LIBS_DIR/$name" checkout -q FETCH_HEAD
	else
		git clone "$url" "$LIBS_DIR/$name" && \
		git -C "$LIBS_DIR/$name" checkout -q "$rev"
	fi
}

clone_or_update elfloader https://github.com/unikraft/app-elfloader.git "$ELFLOADER_REV"
clone_or_update libelf   https://github.com/unikraft/lib-libelf.git    "$LIBELF_REV"
clone_or_update musl     https://github.com/unikraft/lib-musl.git      "$MUSL_REV"

# musl tsd ownership [ticket c767807b0a, supersedes e7c1f0fea0]: a
# thread's tsd is normally musl-owned (the static main tsd array the
# main thread adopts on its first pthread_create(), and a child's tsd
# inside its own pthread block). uktsd fini must free only the page
# uk_thread_uktcb_init() allocated, which the patch tags in reserved
# uKTLS slots. Idempotent: skip when already applied.
if git -C "$LIBS_DIR/musl" apply -R --check "$MUSL_PATCH" 2>/dev/null; then
	echo "netkraft-spring: musl uktsd guard already applied"
else
	git -C "$LIBS_DIR/musl" checkout -q -- .
	git -C "$LIBS_DIR/musl" apply "$MUSL_PATCH"
	echo "netkraft-spring: applied musl uktsd guard"
fi

# Apply the NetKraft wiring: stack pump in main(), the D runtime module
# rule, and the LIBNETKRAFT / LIBPOSIX_SOCKET_POLLED selects.
git -C "$LIBS_DIR/elfloader" checkout -q -- .
git -C "$LIBS_DIR/elfloader" clean -qfd
git -C "$LIBS_DIR/elfloader" apply "$NK_PATCH"
cp "$SAMPLE_DIR/runtime.d" "$LIBS_DIR/elfloader/runtime.d"
echo "netkraft-spring: deps ready under $LIBS_DIR (app-elfloader patched for NetKraft)"
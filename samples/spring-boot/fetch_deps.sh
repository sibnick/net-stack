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
# Unikraft core: the same revision the QEMU integration gate pins
# (Ijiraq 0.21.0, fix/mca-network-stall tip). The sample builds against
# this checkout under the repository's .unikraft/ store, not against a
# working fork tree that may carry debug instrumentation.
UK_REV=65fe431698a9a266ba00d801b73ad71f41d5d5c1   # QEMU gate pin (Ijiraq 0.21.0)
UK_DIR=$(CDPATH= cd -- "$SAMPLE_DIR/../.." && pwd)/.unikraft/unikraft
CORE_PATCH="$SAMPLE_DIR/patches/core-netkraft-worker.patch"

mkdir -p "$LIBS_DIR"

# Unikraft core checkout at the exact pinned commit, shared with
# tests/unikraft. The pin is a fork commit; branches around it move, so
# clone the full fork history (small) and check the SHA out detached.
if [ ! -d "$UK_DIR/.git" ] || [ "$(git -C "$UK_DIR" rev-parse HEAD 2>/dev/null)" != "$UK_REV" ]; then
	if [ ! -d "$UK_DIR/.git" ]; then
		mkdir -p "$(dirname "$UK_DIR")"
		# The pin is a fork commit (sibnick/unikraft). Clone from the
		# local sibling checkout when present (fast, offline); fall
		# back to the fork on GitHub.
		local_src=""
		[ -d "$SAMPLE_DIR/../../../unikraft/.git" ] && \
			local_src=$(CDPATH= cd -- "$SAMPLE_DIR/../../.." && pwd)/unikraft
		if [ -n "$local_src" ]; then
			git clone -q "$local_src" "$UK_DIR"
		else
			git clone -q git@github.com:sibnick/unikraft.git "$UK_DIR"
		fi
	else
		git -C "$UK_DIR" fetch --all --tags -q || true
	fi
	git -C "$UK_DIR" checkout -q "$UK_REV" || {
		echo "netkraft-spring: pinned core $UK_REV not reachable from $UK_DIR origin" >&2
		exit 1; }
fi
echo "netkraft-spring: unikraft core at $UK_DIR ($(git -C "$UK_DIR" rev-parse --short HEAD))"

# Core worker patch: execve() spares posix threads marked with
# uk_posix_pthread_set_worker(), so the NetKraft pump survives the
# guest image swap. Idempotent: skip when already applied.
if git -C "$UK_DIR" apply -R --check "$CORE_PATCH" 2>/dev/null; then
	echo "netkraft-spring: core worker patch already applied"
else
	git -C "$UK_DIR" checkout -q -- lib/posix-process
	git -C "$UK_DIR" apply "$CORE_PATCH"
	echo "netkraft-spring: applied core worker patch"
fi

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
echo "netkraft-spring: deps ready under $LIBS_DIR (app-elfloader patched for NetKraft)"
#!/bin/sh
# Fetch the external port libraries and the Go app for the httpbin
# sample, and apply the NetKraft patches. Idempotent: existing clones
# are refreshed to the pinned revision instead of re-cloned, and
# untracked patch artifacts are cleaned before a patch re-applies.
#
# Pinned to the same staging tips as samples/spring-boot, so the
# app-elfloader patch applies byte-exactly. Bump the revisions and
# refresh the patches together.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LIBS_DIR="$SAMPLE_DIR/workdir/libs"
NK_PATCH="$SAMPLE_DIR/patches/app-elfloader-netkraft.patch"
MUSL_PATCH="$SAMPLE_DIR/patches/musl-uktsd-guard.patch"

ELFLOADER_REV=0cd7a2b2c4d5ece85647c0c9903b50426e849420  # unikraft/app-elfloader staging
LIBELF_REV=c03d4ceb22a2b9e9799238f9c277a14284d313ad     # unikraft/lib-libelf staging
MUSL_REV=5fed64ecd7f8abb29df444c73df6d797d4efa18f       # unikraft/lib-musl staging
# mccutchen/go-httpbin tag v2.9.2.
HTTPBIN_REV=499044e10c54d01bda9918c7fe004a96c7d077d0
# Unikraft core: the revision the app-elfloader patches are proven on
# (samples/spring-boot pin, Ijiraq 0.21.0). The sample builds against
# this checkout under the repository's .unikraft/ store, not against a
# working fork tree that may carry debug instrumentation.
UK_REV=65fe431698a9a266ba00d801b73ad71f41d5d5c1   # Ijiraq 0.21.0 (spring-boot sample pin)
UK_DIR=$(CDPATH= cd -- "$SAMPLE_DIR/../.." && pwd)/.unikraft/unikraft
CORE_EPOLL_PATCH="$SAMPLE_DIR/patches/core-epoll-inline-poll.patch"

mkdir -p "$LIBS_DIR"

# Unikraft core checkout at the exact pinned commit, shared with
# tests/unikraft. The pin is a fork commit; branches around it move, so
# clone the full fork history (small) and check the SHA out detached.
if [ ! -d "$UK_DIR/.git" ] || [ "$(git -C "$UK_DIR" rev-parse HEAD 2>/dev/null)" != "$UK_REV" ]; then
	if [ ! -d "$UK_DIR/.git" ]; then
		mkdir -p "$(dirname "$UK_DIR")"
		# The pin is a fork commit (sibnick/unikraft). Clone from the
		# local sibling checkout when present (fast, offline); fall
		# back to the fork on GitHub over HTTPS, which needs no
		# ssh key on build rigs.
		local_src=""
		[ -d "$SAMPLE_DIR/../../../unikraft/.git" ] && \
			local_src=$(CDPATH= cd -- "$SAMPLE_DIR/../../.." && pwd)/unikraft
		if [ -n "$local_src" ]; then
			git clone -q "$local_src" "$UK_DIR"
		else
			git clone -q https://github.com/sibnick/unikraft.git "$UK_DIR"
		fi
	else
		git -C "$UK_DIR" fetch --all --tags -q || true
	fi
	git -C "$UK_DIR" checkout -q "$UK_REV" || {
		echo "netkraft-go: pinned core $UK_REV not reachable from $UK_DIR origin" >&2
		exit 1; }
fi
echo "netkraft-go: unikraft core at $UK_DIR ($(git -C "$UK_DIR" rev-parse --short HEAD))"

# Core inline-poll patch [Ticket aee47b1377, sample switch dc1f97d471]:
# the pinned core's posix-poll epoll gains a weak call site for the
# NetKraft inline drain, so the guest's epoll_wait downcalls move the
# stack themselves and the sample needs no pump thread. The sample
# once drove the round from a pump pthread and applied the core worker
# patch for that thread's execve survival; the pump is gone, so that
# patch is no longer applied here. Idempotent: skip when applied.
if git -C "$UK_DIR" apply -R --check "$CORE_EPOLL_PATCH" 2>/dev/null; then
	echo "netkraft-go: core inline-poll patch already applied"
else
	git -C "$UK_DIR" apply "$CORE_EPOLL_PATCH"
	echo "netkraft-go: applied core inline-poll patch"
fi

# Core deferred TX kick patch [Ticket 9708d7c1cd]: the pinned virtio
# driver notifies the host per submitted frame. The patch defers the
# doorbell to virtio_netdev_tx_flush, which the NetKraft shim rings
# once per submitted batch. The shim detects the symbol through a weak
# extern, so a build from an unpatched core stays correct with
# per-frame notifies. Idempotent: skip when applied.
CORE_KICK_PATCH="$SAMPLE_DIR/patches/core-virtio-deferred-kick.patch"
if git -C "$UK_DIR" apply -R --check "$CORE_KICK_PATCH" 2>/dev/null; then
	echo "netkraft-go: core deferred-kick patch already applied"
else
	git -C "$UK_DIR" apply "$CORE_KICK_PATCH"
	echo "netkraft-go: applied core deferred-kick patch"
fi

# Core PIT block-underflow patch [Ticket fdbcf2a4d4]: the pinned KVM
# clock block path subtracts an expired deadline unsigned. The wrap
# arms the PIT for its full 65535-tick range, so a short epoll park
# slice sleeps 54.9 ms and stalls every burst request behind it. The
# patch returns on an expired deadline. TCG hides the race; KVM hits
# it under request load. Idempotent: skip when applied.
CORE_PIT_PATCH="$SAMPLE_DIR/patches/core-pit-block-underflow.patch"
if git -C "$UK_DIR" apply -R --check "$CORE_PIT_PATCH" 2>/dev/null; then
	echo "netkraft-go: core pit-block-underflow patch already applied"
else
	git -C "$UK_DIR" apply "$CORE_PIT_PATCH"
	echo "netkraft-go: applied core pit-block-underflow patch"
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

# The Go app source, pinned to the release tag build_app.sh compiles.
clone_or_update go-httpbin https://github.com/mccutchen/go-httpbin.git "$HTTPBIN_REV"

# musl tsd ownership [ticket c767807b0a, supersedes e7c1f0fea0]: a
# thread's tsd is normally musl-owned (the static main tsd array the
# main thread adopts on its first pthread_create(), and a child's tsd
# inside its own pthread block). uktsd fini must free only the page
# uk_thread_uktcb_init() allocated, which the patch tags in reserved
# uKTLS slots. Idempotent: skip when already applied.
if git -C "$LIBS_DIR/musl" apply -R --check "$MUSL_PATCH" 2>/dev/null; then
	echo "netkraft-go: musl uktsd guard already applied"
else
	git -C "$LIBS_DIR/musl" checkout -q -- .
	git -C "$LIBS_DIR/musl" apply "$MUSL_PATCH"
	echo "netkraft-go: applied musl uktsd guard"
fi

# Apply the NetKraft wiring: stack bring-up in main(), the D runtime module
# rule, and the LIBNETKRAFT / LIBPOSIX_SOCKET_POLLED selects.
git -C "$LIBS_DIR/elfloader" checkout -q -- .
git -C "$LIBS_DIR/elfloader" clean -qfd
git -C "$LIBS_DIR/elfloader" apply "$NK_PATCH"
echo "netkraft-go: deps ready under $LIBS_DIR (app-elfloader patched for NetKraft)"
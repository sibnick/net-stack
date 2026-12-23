#!/bin/sh
# Fetch the external port libraries for the Go Gin sample and apply the
# NetKraft patches. Idempotent: existing clones are refreshed to the
# pinned revisions instead of re-cloned.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LIBS_DIR="$SAMPLE_DIR/workdir/libs"
NK_PATCH="$SAMPLE_DIR/patches/app-elfloader-netkraft.patch"
MUSL_PATCH="$SAMPLE_DIR/patches/musl-uktsd-guard.patch"

ELFLOADER_REV=0cd7a2b2c4d5ece85647c0c9903b50426e849420  # unikraft/app-elfloader staging
LIBELF_REV=c03d4ceb22a2b9e9799238f9c277a14284d313ad     # unikraft/lib-libelf staging
MUSL_REV=5fed64ecd7f8abb29df444c73df6d797d4efa18f       # unikraft/lib-musl staging
UK_REV=b89b6518ed996b9c0887911c9e5d90f8e6068a74         # upstream integration tip with inline epoll fix
UK_DIR=$(CDPATH= cd -- "$SAMPLE_DIR/../.." && pwd)/.unikraft/unikraft

mkdir -p "$LIBS_DIR"

if [ ! -d "$UK_DIR/.git" ] || [ "$(git -C "$UK_DIR" rev-parse HEAD 2>/dev/null)" != "$UK_REV" ]; then
	if [ ! -d "$UK_DIR/.git" ]; then
		mkdir -p "$(dirname "$UK_DIR")"
		git clone -q https://github.com/sibnick/unikraft.git "$UK_DIR"
	else
		case "$(git -C "$UK_DIR" remote get-url origin 2>/dev/null)" in
		/*|file:*)
			git -C "$UK_DIR" remote set-url origin https://github.com/sibnick/unikraft.git ;;
		esac
		git -C "$UK_DIR" fetch --all --tags -q || true
		if ! git -C "$UK_DIR" diff-index --quiet HEAD --; then
			git -C "$UK_DIR" checkout -q -- .
		fi
	fi
	git -C "$UK_DIR" checkout -q "$UK_REV" || {
		echo "netkraft-go-gin: pinned core $UK_REV not reachable from $UK_DIR origin" >&2
		exit 1; }
fi
echo "netkraft-go-gin: unikraft core at $UK_DIR ($(git -C "$UK_DIR" rev-parse --short HEAD))"

CORE_KICK_PATCH="$SAMPLE_DIR/patches/core-virtio-deferred-kick.patch"
if git -C "$UK_DIR" apply -R --check "$CORE_KICK_PATCH" 2>/dev/null; then
	echo "netkraft-go-gin: core deferred-kick patch already applied"
else
	git -C "$UK_DIR" apply "$CORE_KICK_PATCH"
	echo "netkraft-go-gin: applied core deferred-kick patch"
fi

for p in core-syscall-fast-ectx.patch core-virtio-pci-modern.patch core-signal-fast-empty.patch core-epoll-busy-poll.patch; do
	pf="$SAMPLE_DIR/patches/$p"
	if git -C "$UK_DIR" apply -R --check "$pf" 2>/dev/null; then
		echo "netkraft-go-gin: $p already applied"
	else
		git -C "$UK_DIR" apply "$pf"
		echo "netkraft-go-gin: applied $p"
	fi
done

clone_or_update() {
	name=$1 url=$2 rev=$3
	if [ -d "$LIBS_DIR/$name/.git" ]; then
		if [ "$(git -C "$LIBS_DIR/$name" rev-parse HEAD 2>/dev/null)" != "$rev" ]; then
			git -C "$LIBS_DIR/$name" fetch --depth 1 origin "$rev" 2>/dev/null || \
				git -C "$LIBS_DIR/$name" fetch origin "$rev"
			git -C "$LIBS_DIR/$name" checkout -q FETCH_HEAD
		fi
	else
		# Reuse sibling go-httpbin clone as reference if present to avoid network churn.
		sibling="$SAMPLE_DIR/../go-httpbin/workdir/libs/$name"
		if [ -d "$sibling/.git" ]; then
			git clone -q "$sibling" "$LIBS_DIR/$name"
			git -C "$LIBS_DIR/$name" checkout -q "$rev"
		else
			git clone "$url" "$LIBS_DIR/$name"
			git -C "$LIBS_DIR/$name" checkout -q "$rev"
		fi
	fi
}

clone_or_update elfloader https://github.com/unikraft/app-elfloader.git "$ELFLOADER_REV"
clone_or_update libelf   https://github.com/unikraft/lib-libelf.git    "$LIBELF_REV"
clone_or_update musl     https://github.com/unikraft/lib-musl.git      "$MUSL_REV"

if git -C "$LIBS_DIR/musl" apply -R --check "$MUSL_PATCH" 2>/dev/null; then
	echo "netkraft-go-gin: musl uktsd guard already applied"
else
	git -C "$LIBS_DIR/musl" checkout -q -- .
	git -C "$LIBS_DIR/musl" apply "$MUSL_PATCH"
	echo "netkraft-go-gin: applied musl uktsd guard"
fi

git -C "$LIBS_DIR/elfloader" checkout -q -- .
git -C "$LIBS_DIR/elfloader" clean -qfd
git -C "$LIBS_DIR/elfloader" apply "$NK_PATCH"
echo "netkraft-go-gin: deps ready under $LIBS_DIR (app-elfloader patched for NetKraft ServeLimits)"

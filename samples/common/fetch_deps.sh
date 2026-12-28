#!/bin/sh
# Shared dependency fetcher and patcher for NetKraft samples [Ticket fdba34e4df].
#
# Clones third-party Unikraft libraries once into samples/.deps/ and applies
# the centralized patches under samples/common/patches/. Does not fork
# upstream libraries.
#
# Usage:
#   ../common/fetch_deps.sh elfloader libelf musl
#   ../common/fetch_deps.sh nginx musl
set -eu

COMMON_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SAMPLES_DIR=$(CDPATH= cd -- "$COMMON_DIR/.." && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SAMPLES_DIR/.." && pwd)
DEPS_DIR=${NETKRAFT_DEPS_DIR:-"$SAMPLES_DIR/.deps"}
PATCHES_DIR="$COMMON_DIR/patches"
UK_DIR=${UK_ROOT:-"$REPO_ROOT/.unikraft/unikraft"}

# Pinned commits for Unikraft core and upstream libraries.
UK_REV=c9c2343244ef10e5cc59d574388cf98f45af3969       # sibnick/unikraft trunk
ELFLOADER_REV=0cd7a2b2c4d5ece85647c0c9903b50426e849420  # unikraft/app-elfloader staging
LIBELF_REV=c03d4ceb22a2b9e9799238f9c277a14284d313ad     # unikraft/lib-libelf staging
MUSL_REV=5fed64ecd7f8abb29df444c73df6d797d4efa18f       # unikraft/lib-musl staging
LWIP_REV=b63f1f76fdf5c8c68838a560dbd75c8286c1b25c       # unikraft/lib-lwip staging
NGINX_REV=stable
HTTPBIN_REV=main

mkdir -p "$DEPS_DIR"

apply_patch() {
	repo=$1
	patch=$2
	if git -C "$repo" apply --reverse --check "$patch" 2>/dev/null; then
		return 0
	fi
	git -C "$repo" apply "$patch"
}

apply_patch_dir() {
	repo=$1
	dir=$2
	[ -d "$dir" ] || return 0
	for p in "$dir"/*.patch; do
		[ -f "$p" ] || continue
		apply_patch "$repo" "$p"
	done
}

# Ensure Unikraft core exists at the pinned sibnick/unikraft commit.
ensure_unikraft() {
	if [ ! -d "$UK_DIR/.git" ]; then
		mkdir -p "$(dirname -- "$UK_DIR")"
		git clone -q https://github.com/sibnick/unikraft.git "$UK_DIR"
	fi
	if ! git -C "$UK_DIR" rev-parse --verify -q "$UK_REV^{commit}" >/dev/null 2>&1; then
		git -C "$UK_DIR" fetch origin trunk
	fi
	if [ "$(git -C "$UK_DIR" rev-parse HEAD)" != "$UK_REV" ]; then
		git -C "$UK_DIR" checkout -q "$UK_REV"
	fi
	echo "netkraft-common: unikraft core at $UK_DIR ($(git -C "$UK_DIR" rev-parse --short HEAD))"
}

clone_or_update() {
	name=$1
	url=$2
	rev=$3
	dest="$DEPS_DIR/$name"

	if [ ! -d "$dest/.git" ]; then
		# Reuse any existing local sample checkout as a fast/offline seed.
		seed=""
		for cand in "$SAMPLES_DIR"/*/workdir/libs/"$name"; do
			if [ -d "$cand/.git" ]; then
				seed=$cand
				break
			fi
		done
		if [ -n "$seed" ]; then
			git clone -q "$seed" "$dest"
			git -C "$dest" remote set-url origin "$url"
		else
			git clone "$url" "$dest"
		fi
	fi

	# Reset dirty files before checking out the pinned revision.
	git -C "$dest" checkout -- . 2>/dev/null || true
	git -C "$dest" clean -fdq 2>/dev/null || true
	if git -C "$dest" rev-parse --verify -q "$rev^{commit}" >/dev/null 2>&1; then
		git -C "$dest" checkout -q "$rev"
	elif git -C "$dest" rev-parse --verify -q "origin/$rev^{commit}" >/dev/null 2>&1; then
		git -C "$dest" checkout -q "origin/$rev"
	else
		git -C "$dest" fetch origin "$rev"
		git -C "$dest" checkout -q FETCH_HEAD
	fi
}

ensure_unikraft

if [ $# -eq 0 ]; then
	set -- elfloader libelf musl nginx
fi

for dep in "$@"; do
	case "$dep" in
	elfloader)
		clone_or_update elfloader https://github.com/unikraft/app-elfloader.git "$ELFLOADER_REV"
		apply_patch_dir "$DEPS_DIR/elfloader" "$PATCHES_DIR/app-elfloader"
		;;
	libelf)
		clone_or_update libelf https://github.com/unikraft/lib-libelf.git "$LIBELF_REV"
		;;
	musl)
		clone_or_update musl https://github.com/unikraft/lib-musl.git "$MUSL_REV"
		apply_patch_dir "$DEPS_DIR/musl" "$PATCHES_DIR/musl"
		;;
	lwip)
		clone_or_update lwip https://github.com/unikraft/lib-lwip.git "$LWIP_REV"
		apply_patch_dir "$DEPS_DIR/lwip" "$PATCHES_DIR/lib-lwip"
		;;
	nginx)
		clone_or_update nginx https://github.com/unikraft/lib-nginx.git "$NGINX_REV"
		apply_patch_dir "$DEPS_DIR/nginx" "$PATCHES_DIR/lib-nginx"
		;;
	go-httpbin)
		clone_or_update go-httpbin https://github.com/mccutchen/go-httpbin.git "$HTTPBIN_REV"
		;;
	*)
		echo "netkraft-common: unknown dependency '$dep'" >&2
		exit 1
		;;
	esac
done

echo "netkraft-common: dependencies ready in $DEPS_DIR"

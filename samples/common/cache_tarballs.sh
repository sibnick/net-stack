#!/bin/sh
# Shared tarball cache helper for Unikraft external libraries [Ticket d80f2a9b70].
#
# Usage:
#   cache_tarballs.sh seed <cache_dir> <uk_build_dir>
#   cache_tarballs.sh save <cache_dir> <uk_build_dir>
set -eu

MODE=$1
CACHE_DIR=$2
UK_BUILD=$3
SAMPLES_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

mkdir -p "$CACHE_DIR"

seed_one() {
	lib=$1
	pattern=$2
	for f in "$CACHE_DIR"/$pattern; do
		if [ -f "$f" ]; then
			mkdir -p "$UK_BUILD/$lib"
			base=$(basename -- "$f")
			[ -f "$UK_BUILD/$lib/$base" ] || cp "$f" "$UK_BUILD/$lib/$base"
			return 0
		fi
	done
	# Harvest from any existing sample build into the shared cache.
	for cand in "$SAMPLES_DIR"/*/workdir/build/"$lib"/$pattern; do
		if [ -f "$cand" ]; then
			base=$(basename -- "$cand")
			cp "$cand" "$CACHE_DIR/$base"
			mkdir -p "$UK_BUILD/$lib"
			[ -f "$UK_BUILD/$lib/$base" ] || cp "$CACHE_DIR/$base" "$UK_BUILD/$lib/$base"
			return 0
		fi
	done
}

save_one() {
	lib=$1
	pattern=$2
	for f in "$UK_BUILD/$lib"/$pattern; do
		if [ -f "$f" ]; then
			base=$(basename -- "$f")
			[ -f "$CACHE_DIR/$base" ] || cp "$f" "$CACHE_DIR/$base"
		fi
	done
}

case "$MODE" in
seed)
	seed_one libmusl 'musl-*.tar.gz'
	seed_one libnginx 'nginx-*.tar.gz'
	;;
save)
	save_one libmusl 'musl-*.tar.gz'
	save_one libnginx 'nginx-*.tar.gz'
	;;
*)
	echo "Usage: $0 {seed|save} <cache_dir> <uk_build_dir>" >&2
	exit 1
	;;
esac

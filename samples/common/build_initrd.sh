#!/bin/sh
# Pack a rootfs directory into an SVR4 cpio archive (newc) for Unikraft EINITRD.
#
# Usage: ../common/build_initrd.sh <rootfs_dir> <output_cpio>
set -eu

if [ $# -ne 2 ]; then
	echo "Usage: $0 <rootfs_dir> <output_cpio>" >&2
	exit 1
fi

ROOTFS_DIR=$1
OUT_CPIO=$2

if [ ! -d "$ROOTFS_DIR" ]; then
	echo "Missing rootfs directory: $ROOTFS_DIR" >&2
	exit 1
fi

mkdir -p "$(dirname -- "$OUT_CPIO")"
OUT_ABS=$(CDPATH= cd -- "$(dirname -- "$OUT_CPIO")" && pwd)/$(basename -- "$OUT_CPIO")
(cd "$ROOTFS_DIR" && find . -mindepth 1 | sort | cpio -o -H newc --quiet > "$OUT_ABS")
echo "initrd: wrote $OUT_ABS ($(wc -c < "$OUT_ABS") bytes)"

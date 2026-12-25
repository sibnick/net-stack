#!/bin/sh
# Pack workdir/rootfs into a newc cpio archive for -initrd.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS="$SAMPLE_DIR/workdir/rootfs"
OUT="$SAMPLE_DIR/workdir/initrd.cpio"

[ -d "$ROOTFS" ] || { echo "Run ./build_rootfs.sh first" >&2; exit 1; }
( cd "$ROOTFS" && find . -mindepth 1 | sort | cpio -o -H newc --quiet ) > "$OUT"
ls -lh "$OUT"

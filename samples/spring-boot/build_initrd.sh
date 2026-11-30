#!/bin/sh
# Pack the assembled root filesystem into a newc cpio archive. QEMU
# passes it to the guest with -initrd; vfscore's CI_INITRD automount
# unpacks it into a ramfs root at boot.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS="$SAMPLE_DIR/workdir/rootfs"
OUT="$SAMPLE_DIR/workdir/initrd.cpio"

[ -d "$ROOTFS" ] || { echo "Run ./build_rootfs.sh first" >&2; exit 1; }

rm -f "$OUT"
( cd "$ROOTFS" && find . | cpio -o -H newc -R 0:0 --quiet ) > "$OUT"
ls -lh "$OUT"
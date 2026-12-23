#!/bin/sh
# Pack the assembled root filesystem into a newc cpio archive. The
# kernel build embeds it (vfscore EINITRD), so QEMU boots the guest
# with -kernel alone.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS="$SAMPLE_DIR/workdir/rootfs"
OUT="$SAMPLE_DIR/workdir/initrd.cpio"

[ -d "$ROOTFS" ] || { echo "Run ./build_rootfs.sh first" >&2; exit 1; }

rm -f "$OUT"
( cd "$ROOTFS" && find . | cpio -o -H newc -R 0:0 --quiet ) > "$OUT"
ls -lh "$OUT"
#!/bin/sh
# Pack the nginx root filesystem into a newc cpio initrd. The guest
# mounts it as a ramfs root (vfscore automount).
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS=${ROOTFS_DIR:-$SAMPLE_DIR/rootfs}
# The vfscore embedded-initrd automount reads $(UK_APP)/initrd.cpio,
# so the archive lives at the sample root, not under workdir.
OUT="$SAMPLE_DIR/initrd.cpio"

mkdir -p "$ROOTFS/nginx/logs"
rm -f "$OUT"
( cd "$ROOTFS" && find . | cpio -o -H newc -R 0:0 --quiet ) > "$OUT"
ls -l "$OUT"
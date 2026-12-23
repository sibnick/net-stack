#!/bin/sh
# Assemble the guest root filesystem for Go Gin on NetKraft.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN="$SAMPLE_DIR/workdir/bin/go-gin"
ROOTFS="$SAMPLE_DIR/workdir/rootfs"
GLD="${GLD:-/lib64/ld-linux-x86-64.so.2}"

[ -f "$BIN" ] || { echo "Run ./build_app.sh first" >&2; exit 1; }
[ -f "$GLD" ] || { echo "Loader $GLD not found. Set GLD=/path/to/ld-linux-x86-64.so.2" >&2; exit 1; }

rm -rf "$ROOTFS"
mkdir -p "$ROOTFS/usr/bin" "$ROOTFS/lib64" "$ROOTFS/tmp" "$ROOTFS/etc" "$ROOTFS/root"
install -m 0755 "$BIN" "$ROOTFS/usr/bin/go-gin"
install -m 0755 "$GLD" "$ROOTFS/lib64/$(basename "$GLD")"
du -sh "$ROOTFS"

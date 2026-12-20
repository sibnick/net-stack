#!/bin/sh
# Assemble the guest root filesystem. The static go-httpbin binary is
# the whole userland: no libc, no loader, no shell. The extra paths are
# the mount points and files the Go runtime touches at startup.
#
# go-httpbin answers only from its compiled-in endpoints, so the
# 10.0.2.15 test set needs no name resolution: /etc/resolv.conf is
# deliberately absent. Add it back if a future endpoint resolves hosts.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN="$SAMPLE_DIR/workdir/bin/go-httpbin"
ROOTFS="$SAMPLE_DIR/workdir/rootfs"

[ -f "$BIN" ] || { echo "Run ./build_app.sh first" >&2; exit 1; }

rm -rf "$ROOTFS"
mkdir -p "$ROOTFS/usr/bin" "$ROOTFS/tmp" "$ROOTFS/etc" "$ROOTFS/root"
install -m 0755 "$BIN" "$ROOTFS/usr/bin/go-httpbin"
du -sh "$ROOTFS"
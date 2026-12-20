#!/bin/sh
# Assemble the guest root filesystem. The static go-httpbin binary is
# the whole userland plus one file the exec path needs: glibc's ld.so.
# A Go PIE carries the standard PT_INTERP hint, ukbinfmt execs the
# interpreter with it, and ld.so relocates the self-contained image
# (zero DT_NEEDED) and jumps: no libc, no other library is ever
# loaded. The extra paths are the mount points and files the Go
# runtime touches at startup.
#
# go-httpbin answers only from its compiled-in endpoints, so the
# 10.0.2.15 test set needs no name resolution: /etc/resolv.conf is
# deliberately absent. Add it back if a future endpoint resolves hosts.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN="$SAMPLE_DIR/workdir/bin/go-httpbin"
ROOTFS="$SAMPLE_DIR/workdir/rootfs"
GLD="${GLD:-/lib64/ld-linux-x86-64.so.2}"

[ -f "$BIN" ] || { echo "Run ./build_app.sh first" >&2; exit 1; }
[ -f "$GLD" ] || { echo "Loader $GLD not found. Set GLD=/path/to/ld-linux-x86-64.so.2" >&2; exit 1; }

rm -rf "$ROOTFS"
mkdir -p "$ROOTFS/usr/bin" "$ROOTFS/lib64" "$ROOTFS/tmp" "$ROOTFS/etc" "$ROOTFS/root"
install -m 0755 "$BIN" "$ROOTFS/usr/bin/go-httpbin"
install -m 0755 "$GLD" "$ROOTFS/lib64/$(basename "$GLD")"
du -sh "$ROOTFS"
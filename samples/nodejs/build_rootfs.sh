#!/bin/sh
# Assemble the guest root filesystem for Node.js on NetKraft.
#
# Uses a PIE (ET_DYN) Node.js 24 binary + musl runtime extracted from the
# official node:24-alpine image (app-elfloader requires ET_DYN; NodeSource
# Debian/Ubuntu packages ship ET_EXEC).
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS="$SAMPLE_DIR/workdir/rootfs"
APP_JS="$SAMPLE_DIR/app/server.js"
NODE_IMAGE="${NODE_IMAGE:-docker.io/library/node:24-alpine}"
CTR_CLI="${CTR_CLI:-$(command -v podman || command -v docker)}"

[ -n "$CTR_CLI" ] || { echo "Need podman or docker to extract PIE node binary from $NODE_IMAGE" >&2; exit 1; }
[ -f "$APP_JS" ] || { echo "Missing $APP_JS" >&2; exit 1; }

rm -rf "$ROOTFS"
mkdir -p "$ROOTFS/usr/bin" "$ROOTFS/usr/lib" "$ROOTFS/lib" \
	"$ROOTFS/app" "$ROOTFS/proc/self"

"$CTR_CLI" run --rm "$NODE_IMAGE" \
	tar -chf - -C / \
		usr/local/bin/node \
		lib/ld-musl-x86_64.so.1 \
		usr/lib/libstdc++.so.6 \
		usr/lib/libgcc_s.so.1 \
	| tar -xf - -C "$ROOTFS"
mv "$ROOTFS/usr/local/bin/node" "$ROOTFS/usr/bin/node"
rmdir "$ROOTFS/usr/local/bin" "$ROOTFS/usr/local" 2>/dev/null || true
ln -s /lib/ld-musl-x86_64.so.1 "$ROOTFS/lib/libc.musl-x86_64.so.1"
chmod 0755 "$ROOTFS/usr/bin/node" "$ROOTFS/lib/ld-musl-x86_64.so.1"

install -m 0644 "$APP_JS" "$ROOTFS/app/server.js"
ln -s /usr/bin/node "$ROOTFS/proc/self/exe"

"$SAMPLE_DIR/../common/rootfs_etc.sh" "$ROOTFS"

du -sh "$ROOTFS"

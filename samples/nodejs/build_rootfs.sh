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
	"$ROOTFS/app" "$ROOTFS/tmp" "$ROOTFS/etc" "$ROOTFS/root" \
	"$ROOTFS/proc/self"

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

cat > "$ROOTFS/etc/hostname" <<-'EOF'
	netkraft
	EOF
cat > "$ROOTFS/etc/hosts" <<-'EOF'
	127.0.0.1	localhost
	::1		localhost
	10.0.2.15	netkraft
	fec0::15	netkraft
	10.0.2.2	host.guest
	fec0::2		host.guest
	EOF
cat > "$ROOTFS/etc/resolv.conf" <<-'EOF'
	nameserver 10.0.2.3
	EOF
cat > "$ROOTFS/etc/nsswitch.conf" <<-'EOF'
	passwd:		files
	group:		files
	hosts:		files dns
	EOF
cat > "$ROOTFS/etc/passwd" <<-'EOF'
	root:x:0:0:root:/root:/bin/sh
	EOF
cat > "$ROOTFS/etc/group" <<-'EOF'
	root:x:0:0:
	EOF

du -sh "$ROOTFS"

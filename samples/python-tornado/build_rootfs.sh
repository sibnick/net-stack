#!/bin/sh
# Assemble the guest root filesystem for Python Tornado on NetKraft.
#
# Extracts a PIE (ET_DYN) CPython 3.12 binary, musl runtime, trimmed stdlib,
# and Tornado from python:3.12-alpine via podman or docker.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS="$SAMPLE_DIR/workdir/rootfs"
APP_PY="$SAMPLE_DIR/app/server.py"
PYTHON_IMAGE="${PYTHON_IMAGE:-docker.io/library/python:3.12-alpine}"
CTR_CLI="${CTR_CLI:-$(command -v podman || command -v docker)}"

[ -n "$CTR_CLI" ] || { echo "Need podman or docker to extract PIE python3 from $PYTHON_IMAGE" >&2; exit 1; }
[ -f "$APP_PY" ] || { echo "Missing $APP_PY" >&2; exit 1; }

rm -rf "$ROOTFS"
mkdir -p "$ROOTFS/usr/bin" "$ROOTFS/usr/lib" "$ROOTFS/lib" \
	"$ROOTFS/app" "$ROOTFS/tmp" "$ROOTFS/etc" "$ROOTFS/root" \
	"$ROOTFS/proc/self"

"$CTR_CLI" run --rm "$PYTHON_IMAGE" sh -eu -c '
	unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
	pip install --no-cache-dir --quiet tornado >/dev/null 2>&1
	rm -rf /usr/local/lib/python3.12/test \
	       /usr/local/lib/python3.12/idlelib \
	       /usr/local/lib/python3.12/tkinter \
	       /usr/local/lib/python3.12/ensurepip \
	       /usr/local/lib/python3.12/lib2to3 \
	       /usr/local/lib/python3.12/pydoc_data \
	       /usr/local/lib/python3.12/site-packages/pip* \
	       /usr/local/lib/python3.12/site-packages/wheel* \
	       /usr/local/lib/python3.12/site-packages/tornado/test
	find /usr/local/lib/python3.12 -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
	tar -chf - -C / \
		usr/local/bin/python3.12 \
		usr/local/lib/libpython3.12.so.1.0 \
		usr/local/lib/python3.12 \
		lib/ld-musl-x86_64.so.1 \
		usr/lib/libz.so.1 \
		usr/lib/libffi.so.8 \
		usr/lib/libssl.so.3 \
		usr/lib/libcrypto.so.3
' | tar -xf - -C "$ROOTFS"

mv "$ROOTFS/usr/local/bin/python3.12" "$ROOTFS/usr/bin/python3"
ln -sf /usr/local/lib/libpython3.12.so.1.0 "$ROOTFS/usr/lib/libpython3.12.so.1.0"
ln -sf /usr/local/lib/libpython3.12.so.1.0 "$ROOTFS/usr/lib/libpython3.12.so"
ln -sf /lib/ld-musl-x86_64.so.1 "$ROOTFS/lib/libc.musl-x86_64.so.1"
chmod 0755 "$ROOTFS/usr/bin/python3" "$ROOTFS/lib/ld-musl-x86_64.so.1"

install -m 0644 "$APP_PY" "$ROOTFS/app/server.py"
ln -sf /usr/bin/python3 "$ROOTFS/proc/self/exe"

cat > "$ROOTFS/etc/hostname" <<-'EOF'
	netkraft
	EOF
cat > "$ROOTFS/etc/hosts" <<-'EOF'
	127.0.0.1	localhost
	::1		localhost
	10.0.2.15	netkraft
	fd00::15	netkraft
	10.0.2.2	host.guest
	fd00::2		host.guest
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
	root:x:0:
	EOF

du -sh "$ROOTFS"

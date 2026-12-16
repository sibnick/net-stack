#!/bin/sh
# Boot the nginx-on-NetKraft unikernel in QEMU and serve TCP port 80
# on host port 8080 through user-mode networking.
#
# The guest takes 10.0.2.15, the QEMU user-netting default that the
# runtime configures statically. Test with:
#   curl -sS http://127.0.0.1:8080/
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# kraft build lands the kernel in <sample>/.unikraft/build; the
# legacy make flow used workdir/build. Search both unless overridden.
BUILD_DIR="${UK_BUILD_DIR:-$(ls -d "$SAMPLE_DIR/.unikraft/build" 2>/dev/null || echo "$SAMPLE_DIR/workdir/build")}"
HOST_PORT="${HOST_PORT:-8080}"

KERNEL=$(find "$BUILD_DIR" -maxdepth 1 -name '*x86_64' \
	-not -name '*.*' -type f | head -n 1)
[ -n "$KERNEL" ] || { echo "No kernel image in $BUILD_DIR. Run make first." >&2; exit 1; }

echo "netkraft-nginx: booting $KERNEL (rootfs is embedded in the kernel)"
set -- \
	-kernel "$KERNEL" \
	-m 512M \
	-netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${HOST_PORT}-:80" \
	-device "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56,disable-modern=on,disable-legacy=off"
if [ -n "${DUMP:-}" ]; then
	set -- "$@" -object "filter-dump,id=dump0,netdev=net0,file=$SAMPLE_DIR/workdir/dump.pcap"
fi
exec qemu-system-x86_64 "$@" -nographic -no-reboot
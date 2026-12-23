#!/bin/sh
# Boot the Go Gin on NetKraft unikernel with host port 3000 -> guest port 3000.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD_DIR="${UK_BUILD_DIR:-$SAMPLE_DIR/workdir/build}"
HOST_PORT="${HOST_PORT:-3000}"
GUEST_PORT="${GUEST_PORT:-3000}"
MEM="${MEM:-1024}"
ACCEL="${ACCEL:-kvm}"

APP_ARGS="${APP_ARGS:-go-gin}"

KERNEL=$(find "$BUILD_DIR" -maxdepth 1 -name '*qemu-x86_64' \
	-not -name '*.*' -type f | head -n 1)
[ -n "$KERNEL" ] || { echo "No kernel image in $BUILD_DIR. Run make first." >&2; exit 1; }

echo "netkraft-go-gin: booting $KERNEL (accel=$ACCEL)"
echo "netkraft-go-gin: guest args: $APP_ARGS"

if [ "$ACCEL" = "kvm" ] && [ -w /dev/kvm ]; then
	MACHINE_FLAGS="-machine pc,accel=kvm -cpu host"
else
	MACHINE_FLAGS="-cpu qemu64,+pdpe1gb,+rdrand,+rdseed"
fi

# shellcheck disable=SC2086
exec qemu-system-x86_64 \
	$MACHINE_FLAGS \
	-smp 1 \
	-kernel "$KERNEL" \
	-append "$APP_ARGS" \
	-m "$MEM" \
	-netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${HOST_PORT}-:${GUEST_PORT}" \
	-device "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56" \
	${DUMP:+-object filter-dump,id=dump0,netdev=net0,file=$SAMPLE_DIR/workdir/dump.pcap} \
	-nographic -no-reboot

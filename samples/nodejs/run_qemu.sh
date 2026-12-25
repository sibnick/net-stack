#!/bin/sh
# Boot the Node.js on NetKraft dual-stack unikernel via passt (default,
# real L2/L3 IPv4 + IPv6) or QEMU user-net (NET=user, IPv4 only):
#   IPv4: 127.0.0.1:${HOST_PORT}  -> guest 10.0.2.15:${GUEST_PORT}
#   IPv6: [::1]:${HOST_PORT6}     -> guest [fec0::15]:${GUEST_PORT}
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD_DIR="${UK_BUILD_DIR:-$SAMPLE_DIR/workdir/build}"
INITRD="${INITRD:-$SAMPLE_DIR/workdir/initrd.cpio}"
HOST_PORT="${HOST_PORT:-3000}"
HOST_PORT6="${HOST_PORT6:-3000}"
GUEST_PORT="${GUEST_PORT:-3000}"
MEM="${MEM:-2048}"
ACCEL="${ACCEL:-kvm}"
NET="${NET:-passt}"

APP_ARGS="${APP_ARGS:-node /app/server.js}"

KERNEL=$(find "$BUILD_DIR" -maxdepth 1 -name '*qemu-x86_64' \
	-not -name '*.*' -type f | head -n 1)
[ -n "$KERNEL" ] || { echo "No kernel image in $BUILD_DIR. Run make first." >&2; exit 1; }
[ -f "$INITRD" ] || { echo "No initrd at $INITRD. Run ./build_initrd.sh first." >&2; exit 1; }

echo "netkraft-nodejs: booting $KERNEL (accel=$ACCEL net=$NET)"
echo "netkraft-nodejs: IPv4=127.0.0.1:$HOST_PORT  IPv6=[::1]:$HOST_PORT6 -> guest :$GUEST_PORT"
echo "netkraft-nodejs: guest args: $APP_ARGS"

if [ "$ACCEL" = "kvm" ] && [ -w /dev/kvm ]; then
	MACHINE_FLAGS="-machine pc,accel=kvm -cpu host"
else
	MACHINE_FLAGS="-cpu qemu64,+pdpe1gb,+rdrand,+rdseed"
fi

PASST_PID=""
PASST_SOCK=""
cleanup() {
	if [ -n "$PASST_PID" ]; then
		kill "$PASST_PID" 2>/dev/null || true
	fi
	if [ -n "$PASST_SOCK" ]; then
		rm -f "$PASST_SOCK"
	fi
}
trap cleanup EXIT INT TERM

if [ "$NET" = "passt" ]; then
	PASST_SOCK="/tmp/nk-nodejs-passt-$$.sock"
	rm -f "$PASST_SOCK"
	passt -1 -f -q \
		-s "$PASST_SOCK" \
		-m 1500 \
		-a 10.0.2.15 -n 24 -g 10.0.2.2 \
		-a fd00::15 -g fd00::2 \
		-t "127.0.0.1/${HOST_PORT}:${GUEST_PORT}" \
		-t "::1/${HOST_PORT6}:${GUEST_PORT}" &
	PASST_PID=$!
	i=0
	while [ ! -S "$PASST_SOCK" ] && [ $i -lt 50 ]; do
		sleep 0.05
		i=$((i + 1))
	done
	[ -S "$PASST_SOCK" ] || { echo "passt failed to create $PASST_SOCK" >&2; exit 1; }
	NETDEV_ARG="stream,id=net0,server=off,addr.type=unix,addr.path=${PASST_SOCK}"
else
	NETDEV_ARG="user,id=net0,hostfwd=tcp:127.0.0.1:${HOST_PORT}-:${GUEST_PORT}"
fi

# shellcheck disable=SC2086
qemu-system-x86_64 \
	$MACHINE_FLAGS \
	-smp 1 \
	-kernel "$KERNEL" \
	-initrd "$INITRD" \
	-append "$APP_ARGS" \
	-m "$MEM" \
	-netdev "$NETDEV_ARG" \
	-device "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56" \
	${DUMP:+-object filter-dump,id=dump0,netdev=net0,file=$SAMPLE_DIR/workdir/dump.pcap} \
	-nographic -no-reboot

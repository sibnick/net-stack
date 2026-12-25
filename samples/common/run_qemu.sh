#!/bin/sh
# Shared QEMU/KVM launcher for NetKraft ELF-loader samples [Ticket 479290801a].
#
# Usage: ../common/run_qemu.sh <sample_dir>
# Reads optional defaults from <sample_dir>/sample.env.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "${1:-$PWD}" && pwd)

# Defaults (may be overridden by sample.env or caller environment).
_CALLER_HOST_PORT="${HOST_PORT:-}"
_CALLER_HOST_PORT6="${HOST_PORT6:-}"
_CALLER_GUEST_PORT="${GUEST_PORT:-}"
_CALLER_MEM="${MEM:-}"
_CALLER_SMP="${SMP:-}"
_CALLER_ACCEL="${ACCEL:-}"
_CALLER_NET="${NET:-}"
_CALLER_APP_ARGS="${APP_ARGS:-}"

if [ -f "$SAMPLE_DIR/sample.env" ]; then
	# shellcheck disable=SC1091
	. "$SAMPLE_DIR/sample.env"
fi

SAMPLE_NAME="${SAMPLE_NAME:-$(basename "$SAMPLE_DIR")}"
BUILD_DIR="${UK_BUILD_DIR:-$SAMPLE_DIR/workdir/build}"
EMBED_INITRD="${EMBED_INITRD:-0}"
INITRD="${INITRD:-$SAMPLE_DIR/workdir/initrd.cpio}"
HOST_PORT="${_CALLER_HOST_PORT:-${HOST_PORT:-3000}}"
HOST_PORT6="${_CALLER_HOST_PORT6:-${HOST_PORT6:-$HOST_PORT}}"
GUEST_PORT="${_CALLER_GUEST_PORT:-${GUEST_PORT:-3000}}"
MEM="${_CALLER_MEM:-${MEM:-2048}}"
SMP="${_CALLER_SMP:-${SMP:-1}}"
ACCEL="${_CALLER_ACCEL:-${ACCEL:-kvm}}"
NET="${_CALLER_NET:-${NET:-passt}}"
APP_ARGS="${_CALLER_APP_ARGS:-${APP_ARGS:-}}"

KERNEL=$(find "$BUILD_DIR" -maxdepth 1 -name '*qemu-x86_64' \
	-not -name '*.*' -type f | head -n 1)
[ -n "$KERNEL" ] || { echo "No kernel image in $BUILD_DIR. Run make first." >&2; exit 1; }

INITRD_ARGS=""
if [ "$EMBED_INITRD" = "0" ]; then
	[ -f "$INITRD" ] || { echo "No initrd at $INITRD. Run make initrd first." >&2; exit 1; }
	INITRD_ARGS="-initrd $INITRD"
fi

echo "netkraft-${SAMPLE_NAME}: booting $KERNEL (accel=$ACCEL net=$NET smp=$SMP)"
if [ "$NET" = "passt" ]; then
	echo "netkraft-${SAMPLE_NAME}: IPv4=127.0.0.1:$HOST_PORT  IPv6=[::1]:$HOST_PORT6 -> guest :$GUEST_PORT"
else
	echo "netkraft-${SAMPLE_NAME}: IPv4=127.0.0.1:$HOST_PORT -> guest :$GUEST_PORT"
fi
[ -n "$APP_ARGS" ] && echo "netkraft-${SAMPLE_NAME}: guest args: $APP_ARGS"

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
	PASST_SOCK="/tmp/nk-${SAMPLE_NAME}-passt-$$.sock"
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
	-smp "$SMP" \
	-kernel "$KERNEL" \
	$INITRD_ARGS \
	${APP_ARGS:+-append "$APP_ARGS"} \
	-m "$MEM" \
	-netdev "$NETDEV_ARG" \
	-device "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56" \
	${DUMP:+-object filter-dump,id=dump0,netdev=net0,file=$SAMPLE_DIR/workdir/dump.pcap} \
	-nographic -no-reboot

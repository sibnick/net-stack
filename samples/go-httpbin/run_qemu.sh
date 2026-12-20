#!/bin/sh
# Boot the Go httpbin on NetKraft unikernel: a static Go ELF guest on
# the Unikraft Linux compatibility layer, served by the NetKraft D
# stack, with httpbin on host port 9101 (guest port 8080, the v2.9.2
# default listen port).
#
# Test with:
#   curl -sS 'http://127.0.0.1:9101/get?foo=bar'
#   curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9101/status/418
#
# Kernel cmdline: the first token is the kernel name (ukboot cuts it
# off), the rest become the go-httpbin argv; app-elfloader's compiled-in
# VFSEXEC_PATH names the program. With the default empty argv the Go
# server listens on :9101. The rootfs is compiled into the kernel, so
# there is no -initrd.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD_DIR="${UK_BUILD_DIR:-$SAMPLE_DIR/workdir/build}"
HOST_PORT="${HOST_PORT:-9101}"
# Pin the ports: the v2.9.2 go-httpbin default -listen flag is :8080,
# confirmed on the guest console ("go-httpbin listening on
# http://0.0.0.0:8080"). The host side keeps the httpbingo-idiomatic
# 9101 as the local default.
GUEST_PORT="${GUEST_PORT:-8080}"
MEM="${MEM:-1024}"

APP_ARGS="${APP_ARGS:-go-httpbin}"

KERNEL=$(find "$BUILD_DIR" -maxdepth 1 -name '*qemu-x86_64' \
	-not -name '*.*' -type f | head -n 1)
[ -n "$KERNEL" ] || { echo "No kernel image in $BUILD_DIR. Run make first." >&2; exit 1; }

echo "netkraft-go: booting $KERNEL"
echo "netkraft-go: guest args: $APP_ARGS"
# +pdpe1gb: libukpaging on this core requires 1GiB page support, which
# the default qemu64 CPU model does not advertise. +rdrand/+rdseed:
# ukrandom needs an entropy source to seed its ChaCha20 generator;
# without them uk_random_fill_buffer fails with -ENODEV. Both flags
# work under TCG and KVM. -smp 1 is the supported shape for this
# sample; SMP work lives on the Unikraft-SMP tracker.
exec qemu-system-x86_64 \
	-cpu qemu64,+pdpe1gb,+rdrand,+rdseed \
	-smp 1 \
	-kernel "$KERNEL" \
	-append "$APP_ARGS" \
	-m "$MEM" \
	-netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${HOST_PORT}-:${GUEST_PORT}" \
	-device "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56,disable-modern=on,disable-legacy=off" \
	${DUMP:+-object filter-dump,id=dump0,netdev=net0,file=$SAMPLE_DIR/workdir/dump.pcap} \
	-nographic -no-reboot
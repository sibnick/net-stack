#!/bin/sh
# Boot the Spring Boot on NetKraft unikernel: a HotSpot JVM guest ELF
# on the Unikraft Linux compatibility layer, served by the NetKraft
# D stack, with Spring Boot HTTP on host port 8080 (guest port 80).
#
# Test with:
#   curl -sS http://127.0.0.1:8080/
#   curl -sS http://127.0.0.1:8080/api/status
#
# Kernel cmdline: the first token is the kernel name (ukboot cuts it
# off), the rest become the java argv; app-elfloader's compiled-in
# VFSEXEC_PATH names the program. JVM flags here keep HotSpot small
# and thread-light for a single-vCPU cooperative guest.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD_DIR="${UK_BUILD_DIR:-$SAMPLE_DIR/workdir/build}"
INITRD="${INITRD:-$SAMPLE_DIR/workdir/initrd.cpio}"
HOST_PORT="${HOST_PORT:-8080}"
MEM="${MEM:-3072}"

JAVA_ARGS="${JAVA_ARGS:-java --enable-native-access=ALL-UNNAMED -XX:+UseSerialGC -XX:TieredStopAtLevel=1 -XX:ActiveProcessorCount=1 -XX:-UsePerfData -Xmx768m -Xss512k -Djava.net.preferIPv4Stack=true -Djava.security.egd=file:/dev/urandom -jar /app/netkraft-demo.jar}"

KERNEL=$(find "$BUILD_DIR" -maxdepth 1 -name '*qemu-x86_64' \
	-not -name '*.*' -type f | head -n 1)
[ -n "$KERNEL" ] || { echo "No kernel image in $BUILD_DIR. Run make first." >&2; exit 1; }
[ -f "$INITRD" ] || { echo "No initrd at $INITRD. Run ./build_initrd.sh." >&2; exit 1; }

echo "netkraft-spring: booting $KERNEL"
echo "netkraft-spring: JVM args: $JAVA_ARGS"
# +pdpe1gb: libukpaging on this core requires 1GiB page support, which
# the default qemu64 CPU model does not advertise. +rdrand/+rdseed:
# ukrandom needs an entropy source to seed its ChaCha20 generator;
# without them uk_random_fill_buffer fails with -ENODEV. Both flags
# work under TCG and KVM.
exec qemu-system-x86_64 \
	-cpu qemu64,+pdpe1gb,+rdrand,+rdseed \
	-kernel "$KERNEL" \
	-initrd "$INITRD" \
	-append "$JAVA_ARGS" \
	-m "$MEM" \
	-netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${HOST_PORT}-:80" \
	-device "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56,disable-modern=on,disable-legacy=off" \
	${DUMP:+-object filter-dump,id=dump0,netdev=net0,file=$SAMPLE_DIR/workdir/dump.pcap} \
	-nographic -no-reboot
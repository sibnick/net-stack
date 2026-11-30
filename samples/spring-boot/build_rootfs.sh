#!/bin/sh
# Assemble the guest root filesystem under workdir/rootfs.
#
# The JVM ships as a jlink runtime image linked down to the modules a
# Spring Boot web app needs (same recipe as the proven java-vertx
# benchmark in the website repository: ~60 MB instead of a 270 MB full
# JDK copy). Set FULL_JDK=1 to ship the whole distro JDK instead.
#
# The layout mirrors the host's OpenJDK install under the same absolute
# paths, so ld.so and the java binary's $ORIGIN RPATH resolve without
# any ld.so.cache. NetKraft's guest address is the QEMU user-netting
# default 10.0.2.15; the host side is 10.0.2.2 (SLIRP) with DNS at
# 10.0.2.3.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOTFS="$SAMPLE_DIR/workdir/rootfs"
JAR="$SAMPLE_DIR/app/target/netkraft-demo.jar"

JVM_SRC="${JVM_SRC:-/usr/lib/jvm/java-25-openjdk-amd64}"
JVM_DIR="/usr/lib/jvm/java-25-openjdk-amd64"
LIBDIR_HOST=/lib/x86_64-linux-gnu
LIBS='libc.so.6 libm.so.6 libgcc_s.so.1 libstdc++.so.6 libz.so.1'
LD_SO=/lib64/ld-linux-x86-64.so.2

# Module set for the demo app. Verified on the host: java.desktop is
# needed (java.beans classes in Spring's property binder), java.security.jgss
# is needed (Tomcat's default realm resolves GSSException). Extend when a
# new app feature reports a missing module, like the java-vertx recipe does.
JVM_MODULES="${JVM_MODULES:-java.base,java.logging,java.naming,java.management,java.management.rmi,java.instrument,java.sql,java.sql.rowset,java.desktop,java.security.jgss,java.security.sasl,java.xml,java.xml.crypto,jdk.unsupported,jdk.net,jdk.management,jdk.crypto.ec,jdk.security.auth,jdk.security.jgss,jdk.xml.dom,jdk.zipfs,jdk.nio.mapmode,jdk.charsets,jdk.httpserver,jdk.naming.dns,jdk.naming.rmi}"

[ -x "$JVM_SRC/bin/java" ] || { echo "No JVM at $JVM_SRC (set JVM_SRC=)" >&2; exit 1; }
[ -f "$JAR" ] || { echo "Run ./build_app.sh first" >&2; exit 1; }

rm -rf "$ROOTFS"
mkdir -p "$ROOTFS$LIBDIR_HOST" "$ROOTFS/lib64" \
	"$ROOTFS/etc/ssl/certs" "$ROOTFS/app" "$ROOTFS/tmp" "$ROOTFS/root" \
	"$ROOTFS/var/tmp"

if [ "${FULL_JDK:-0}" = "1" ]; then
	mkdir -p "$ROOTFS$JVM_DIR"
	# Whole distro JDK: everything except build-only trees. tar keeps
	# the symlinks (jexec, libjvm.so -> server/libjvm.so) intact.
	( cd "$JVM_SRC" && tar cf - --exclude=./jmods --exclude=./demo \
		--exclude=./include --exclude=./man --exclude=./docs . ) \
		| ( cd "$ROOTFS$JVM_DIR" && tar xf - )
else
	[ -d "$JVM_SRC/jmods" ] || { echo "$JVM_SRC has no jmods; use FULL_JDK=1" >&2; exit 1; }
	"$JVM_SRC/bin/jlink" --module-path "$JVM_SRC/jmods" \
		--add-modules "$JVM_MODULES" --output "$ROOTFS$JVM_DIR" \
		--strip-debug --no-header-files --no-man-pages --compress=zip-6
fi

# glibc runtime: copy resolved files under their SONAME names, matching
# the paths PT_INTERP and DT_NEEDED ask for.
for so in $LIBS; do
	src=$(ldd "$ROOTFS$JVM_DIR/bin/java" "$ROOTFS$JVM_DIR/lib/server/libjvm.so" 2>/dev/null \
		| awk -v lib="$so" '$1 == lib {print $3; exit}')
	[ -n "$src" ] && [ -f "$src" ] || src="$LIBDIR_HOST/$so"
	[ -f "$src" ] || { echo "Missing shared library: $so" >&2; exit 1; }
	cp -L "$src" "$ROOTFS$LIBDIR_HOST/$so"
done
ld_src=$(find /lib /usr/lib -name 'ld-linux-x86-64.so.2' -type f 2>/dev/null | head -n 1)
[ -n "$ld_src" ] || { echo "Missing ld-linux-x86-64.so.2" >&2; exit 1; }
cp -L "$ld_src" "$ROOTFS$LD_SO"

# The jar the JVM runs.
cp "$JAR" "$ROOTFS/app/netkraft-demo.jar"

# Fake /proc/self/exe: the Ubuntu libjli launcher resolves the JDK root
# with readlink("/proc/self/exe") and execs the result. Without a
# procfs it execs NULL and posix-process aborts the boot. A plain
# symlink file answers the readlink on ramfs; HotSpot falls back for
# every other /proc reader.
mkdir -p "$ROOTFS/proc/self"
ln -s "$JVM_DIR/bin/java" "$ROOTFS/proc/self/exe"

# Minimal etc tree: identity, name resolution, time zone, CA store.
cat > "$ROOTFS/etc/hostname" <<-'EOF'
	netkraft
	EOF
cat > "$ROOTFS/etc/hosts" <<-'EOF'
	127.0.0.1	localhost
	10.0.2.15	netkraft
	10.0.2.2	host.guest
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
mkdir -p "$ROOTFS/usr/share/zoneinfo/Etc"
echo Etc/UTC > "$ROOTFS/etc/timezone"
cp /usr/share/zoneinfo/Etc/UTC "$ROOTFS/usr/share/zoneinfo/Etc/UTC" 2>/dev/null || true
cp -L /etc/localtime "$ROOTFS/etc/localtime" 2>/dev/null || true
cp -L /etc/ssl/certs/ca-certificates.crt "$ROOTFS/etc/ssl/certs/ca-certificates.crt" 2>/dev/null || true

find "$ROOTFS" -type f -printf '%s\n' | awk '{s+=$1} END {printf "netkraft-spring: rootfs assembled (%.1f MiB payload) -> %s\n", s/1048576, ROOTFS}' ROOTFS="$ROOTFS"
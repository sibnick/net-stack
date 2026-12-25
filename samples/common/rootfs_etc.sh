#!/bin/sh
# Populate standard /etc files for a NetKraft guest rootfs [Ticket 479290801a].
#
# Usage: ../common/rootfs_etc.sh <rootfs_dir>
set -eu

if [ $# -ne 1 ]; then
	echo "Usage: $0 <rootfs_dir>" >&2
	exit 1
fi

ROOTFS=$1
mkdir -p "$ROOTFS/etc" "$ROOTFS/tmp" "$ROOTFS/root"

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

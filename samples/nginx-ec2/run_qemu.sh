#!/bin/sh
# samples/nginx-ec2 builds an ENA-only unikernel (CONFIG_LIBENA=y,
# virtio disabled, static VPC IP 172.31.16.153/20, port 8080) for EC2.
# QEMU has no ENA PCI device; use samples/nginx/run_qemu.sh for local
# virtio QEMU testing. [Ticket 5a667c067c]
set -eu
echo "samples/nginx-ec2 is ENA-only for EC2 (virtio disabled). Use samples/nginx/run_qemu.sh for QEMU." >&2
exit 1
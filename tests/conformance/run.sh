#!/usr/bin/env bash
# One wrapper for every external target (ticket 729b145583). Runs a
# command inside the harness container with the flags the Phase 7
# plan fixes: --network=none, because the default podman network on
# the dev host joins a namespace that already owns tap0; NET_ADMIN
# and NET_RAW namespaced into the container; NET_RAW must be
# explicit because this podman drops it from the default set.
# net.ipv4.ip_forward is on for the packetdrill relay: peer frames
# arrive on tun0 and leave on nktap0, and back (ticket 1b2416a05d). The
# repository is mounted read-only at /netkraft; artifacts land in
# the bind-mounted writeable /artifacts directory under build/.
#
# Usage: run.sh <command> [args...]
# Set IMAGE_KEY to another tools.lock pin to run in a derived image.
# The QEMU tap target uses IMAGE_KEY=qemu_image_name.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${here}/../.." && pwd)"
lock() { sed -n "s/^${1}=//p" "${here}/tools.lock" | tail -1; }
image_name="$(lock "${IMAGE_KEY:-image_name}")"

artifacts="${repo}/build/conformance/artifacts"
mkdir -p "${artifacts}"

exec podman run --rm -i \
    --network=none \
    --device /dev/net/tun \
    --cap-add=NET_ADMIN \
    --cap-add=NET_RAW \
    --group-add keep-groups \
    --sysctl net.ipv4.ip_forward=1 \
    --sysctl net.ipv6.conf.all.forwarding=1 \
    -v "${repo}:/netkraft:ro" \
    -v "${artifacts}:/artifacts" \
    -w /netkraft \
    "${image_name}" "$@"
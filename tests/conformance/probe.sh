#!/usr/bin/env bash
# Permission probe for the external targets (ticket 729b145583).
# Exit 0 means the machine can run the harness. On failure prints
# one "SKIP <target>: <reason>" line and exits 1, so make targets
# report SKIP with a clear status instead of failing. Keep
# make conformance hermetic; nothing here is hermetic-required.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
lock() { sed -n "s/^${1}=//p" "${here}/tools.lock" | tail -1; }

target="${1:-test-tapnet}"
skip() {
    echo "SKIP ${target}: $1"
    exit 1
}

command -v podman >/dev/null 2>&1 || skip "podman is not installed"
[ -e /dev/net/tun ] || skip "the host has no /dev/net/tun device"
[ -w /dev/net/tun ] || skip "/dev/net/tun is not writable for this user (kernel.tun group access)"

image_name="$(lock image_name)"
podman image exists "${image_name}" 2>/dev/null \
    || skip "harness image not built; run: bash tests/conformance/setup.sh"

# Live check: create nothing, just prove the container sees the TUN
# node with the capability set the targets use.
podman run --rm \
    --network=none \
    --device /dev/net/tun \
    --cap-add=NET_ADMIN \
    --cap-add=NET_RAW \
    --group-add keep-groups \
    "${image_name}" test -w /dev/net/tun >/dev/null 2>&1 \
    || skip "rootless container cannot open /dev/net/tun (user namespaces or device access disabled)"

exit 0
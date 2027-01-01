#!/usr/bin/env bash
# Permission probe for the external targets (tickets 729b145583 and
# 89e1009af9). Exit 0 means the machine can run the harness. On
# failure prints one "SKIP <target>: <reason>" line and exits 1, so
# make targets report SKIP with a clear status instead of failing.
# Keep make conformance hermetic; nothing here is hermetic-required.
#
# IMAGE_KEY names the tools.lock pin that holds the image to check. It
# defaults to image_name. The QEMU tap target passes qemu_image_name.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
lock() { sed -n "s/^${1}=//p" "${here}/tools.lock" | tail -1; }

target="${1:-test-tapnet}"
image_key="${IMAGE_KEY:-image_name}"
skip() {
    echo "SKIP ${target}: $1"
    exit 1
}

command -v podman >/dev/null 2>&1 || skip "podman is not installed"
[ -e /dev/net/tun ] || skip "the host has no /dev/net/tun device"
[ -w /dev/net/tun ] || skip "/dev/net/tun is not writable for this user (kernel.tun group access)"

image_name="$(lock "${image_key}")"
if ! podman image exists "${image_name}" 2>/dev/null; then
    # Derived images (qemu, nginx, curl variants) sit on top of the
    # harness image. When one is missing, the harness is usually fine,
    # so name the image that is actually absent and point at the script
    # that builds it. The suite scripts build their own variant; the
    # umbrella setup.sh builds the QEMU variant.
    case "${image_key}" in
        nginx_image_name)
            skip "${image_name} not built; run: bash tests/conformance/nginx/build-image.sh"
            ;;
        curl_image_name)
            skip "${image_name} not built; run: bash tests/conformance/curl/build-image.sh"
            ;;
        qemu_image_name)
            skip "${image_name} not built; run: bash tests/conformance/setup.sh"
            ;;
        *)
            skip "harness image not built; run: bash tests/conformance/setup.sh"
            ;;
    esac
fi

# The QEMU variant has to carry the emulator: an image built before
# qemu/Containerfile landed is stale, so report it instead of failing
# the gate on a missing command.
if [ "${image_key}" = qemu_image_name ]; then
    podman run --rm "${image_name}" sh -c \
        'command -v qemu-system-x86_64 >/dev/null' 2>/dev/null \
        || skip "${image_name} has no qemu-system-x86_64; rebuild it with: bash tests/conformance/setup.sh"
fi

# The nginx variant has to carry the nginx binary, prove, and the
# upstream test tree: an image built before nginx/Containerfile landed
# is stale, so report it instead of failing the gate on missing files.
if [ "${image_key}" = nginx_image_name ]; then
    podman run --rm "${image_name}" sh -c \
        'command -v nginx prove patch >/dev/null && test -f /opt/nginx-tests/lib/Test/Nginx.pm' \
        2>/dev/null \
        || skip "${image_name} has no nginx or test tree; rebuild it with: bash tests/conformance/nginx/build-image.sh"
fi

# The curl variant has to carry the built curl, its sw test servers,
# and the harness Perl modules: an image built before
# curl/Containerfile landed is stale, so report it instead of failing
# the gate on missing files.
if [ "${image_key}" = curl_image_name ]; then
    podman run --rm "${image_name}" sh -c \
        'command -v perl patch gcc ip >/dev/null && test -x "$CURL_SRC/src/curl" && test -x "$CURL_SRC/tests/server/servers" && test -f "$CURL_SRC/tests/runtests.pl"' \
        2>/dev/null \
        || skip "${image_name} has no curl or sw test tree. Rebuild it with: bash tests/conformance/curl/build-image.sh"
fi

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
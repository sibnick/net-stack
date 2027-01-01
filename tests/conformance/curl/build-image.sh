#!/usr/bin/env bash
# Build the derived curl sw-test image (ticket 82729597d789).
# Reads pins from tools.lock. Needs podman and the harness image. The
# caller decides what a failure means. setup.sh may treat it as fatal,
# the gate wrapper treats it as a SKIP cause.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
conf="${here}/.."
lock() { sed -n "s/^${1}=//p" "${conf}/tools.lock" | tail -1; }

command -v podman >/dev/null 2>&1 || {
    echo "curl image build: podman is not installed" >&2
    exit 1
}

base_image="$(lock image_name)"
image_name="$(lock curl_image_name)"
podman image exists "${base_image}" 2>/dev/null || {
    echo "curl image build: ${base_image} not built; run: bash tests/conformance/setup.sh" >&2
    exit 1
}

echo "SETUP: building ${image_name} from ${base_image}"
podman build \
    --build-arg "HARNESS_IMAGE=${base_image}" \
    --build-arg "CURL_VERSION=$(lock curl_version)" \
    --build-arg "CURL_TARBALL_URL=$(lock curl_tarball_url)" \
    --build-arg "CURL_TARBALL_SHA256=$(lock curl_tarball_sha256)" \
    -t "${image_name}" "${here}"

echo "SETUP: verifying pins inside ${image_name}"
curl_version="$(lock curl_version)"
podman run --rm "${image_name}" sh -c \
    '"$CURL_SRC/src/curl" -V | head -1' | grep -F "curl ${curl_version}"
podman run --rm "${image_name}" sh -c \
    '"$CURL_SRC/tests/server/servers" --help >/dev/null 2>&1 || test -x "$CURL_SRC/tests/server/servers"'
podman run --rm "${image_name}" sh -c \
    'command -v perl patch gcc ip >/dev/null'
podman run --rm "${image_name}" perl -MIO::Socket -MDigest::SHA -e \
    'print "perl ok\n"'

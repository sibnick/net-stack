#!/usr/bin/env bash
# Build the derived nginx Test::Nginx image (ticket 6bca1e55cab0).
# Reads pins from tools.lock. Needs podman and the harness image; the
# caller decides what a failure means. setup.sh treats it as fatal, the
# gate wrapper treats it as a SKIP cause.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
conf="${here}/.."
lock() { sed -n "s/^${1}=//p" "${conf}/tools.lock" | tail -1; }

command -v podman >/dev/null 2>&1 || {
    echo "nginx image build: podman is not installed" >&2
    exit 1
}

base_image="$(lock image_name)"
image_name="$(lock nginx_image_name)"
podman image exists "${base_image}" 2>/dev/null || {
    echo "nginx image build: ${base_image} not built; run: bash tests/conformance/setup.sh" >&2
    exit 1
}

echo "SETUP: building ${image_name} from ${base_image}"
podman build \
    --build-arg "HARNESS_IMAGE=${base_image}" \
    --build-arg "NGINX_VERSION=$(lock nginx_version)" \
    --build-arg "NGINX_TARBALL_URL=$(lock nginx_tarball_url)" \
    --build-arg "NGINX_TARBALL_SHA256=$(lock nginx_tarball_sha256)" \
    --build-arg "NGINX_TESTS_REPO=$(lock nginx_tests_repo)" \
    --build-arg "NGINX_TESTS_REVISION=$(lock nginx_tests_revision)" \
    -t "${image_name}" "${here}"

echo "SETUP: verifying pins inside ${image_name}"
podman run --rm "${image_name}" sh -c \
    "nginx -v 2>&1 | grep -F 'nginx/${nginx_version}' \
     && command -v prove patch >/dev/null"
podman run --rm "${image_name}" test -f /opt/nginx-tests/lib/Test/Nginx.pm
podman run --rm "${image_name}" git -C /opt/nginx-tests rev-parse HEAD \
    | grep -F "$(lock nginx_tests_revision)"
podman run --rm "${image_name}" perl -MTest::More -MIO::Socket -MTime::HiRes \
    -e 'print "perl ok\n"'

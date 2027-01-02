#!/usr/bin/env bash
# Build the derived QUIC/HTTP/3 E2E image (ticket fac72b85f7).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
conf="${here}/.."
lock() { sed -n "s/^${1}=//p" "${conf}/tools.lock" | tail -1; }

command -v podman >/dev/null 2>&1 || {
    echo "http3 image build: podman is not installed" >&2
    exit 1
}

base_image="$(lock image_name)"
image_name="$(lock http3_image_name)"
podman image exists "${base_image}" 2>/dev/null || {
    echo "http3 image build: ${base_image} not built; run: bash tests/conformance/setup.sh" >&2
    exit 1
}

echo "SETUP: building ${image_name} from ${base_image}"
podman build \
    --build-arg "HARNESS_IMAGE=${base_image}" \
    --build-arg "OPENSSL_VERSION=$(lock openssl_version)" \
    --build-arg "OPENSSL_TARBALL_URL=$(lock openssl_tarball_url)" \
    --build-arg "OPENSSL_TARBALL_SHA256=$(lock openssl_tarball_sha256)" \
    --build-arg "NGHTTP3_VERSION=$(lock nghttp3_version)" \
    --build-arg "NGHTTP3_TARBALL_URL=$(lock nghttp3_tarball_url)" \
    --build-arg "NGHTTP3_TARBALL_SHA256=$(lock nghttp3_tarball_sha256)" \
    --build-arg "NGINX_VERSION=$(lock nginx_version)" \
    --build-arg "NGINX_TARBALL_URL=$(lock nginx_tarball_url)" \
    --build-arg "NGINX_TARBALL_SHA256=$(lock nginx_tarball_sha256)" \
    --build-arg "CURL_VERSION=$(lock curl_version)" \
    --build-arg "CURL_TARBALL_URL=$(lock curl_tarball_url)" \
    --build-arg "CURL_TARBALL_SHA256=$(lock curl_tarball_sha256)" \
    --build-arg "NGTCP2_VERSION=$(lock ngtcp2_version)" \
    --build-arg "NGTCP2_TARBALL_URL=$(lock ngtcp2_tarball_url)" \
    --build-arg "NGTCP2_TARBALL_SHA256=$(lock ngtcp2_tarball_sha256)" \
    -t "${image_name}" "${here}"

echo "SETUP: verifying HTTP/3 pins inside ${image_name}"
podman run --rm "${image_name}" sh -c 'nginx -V 2>&1 | grep -F -- "--with-http_v3_module"'
podman run --rm "${image_name}" sh -c 'curl --version | grep -F "HTTP3" && curl --version | grep -F "HTTP2"'

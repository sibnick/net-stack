#!/usr/bin/env bash
# Host-side gate wrapper for make test-curl-suite (ticket 82729597d789).
# Holds the shared tap lock the way external.sh does, builds the derived
# curl image when podman can, then probes and runs the suite driver in
# the container. probe.sh owns every SKIP: no podman, no /dev/net/tun,
# or a missing image print SKIP and exit 0.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
conf="${here}/../.."
target="${1:-test-curl-suite}"

# Serialize with the other tap users (same lock as external.sh).
lock_file="${TMPDIR:-/tmp}/netkraft-tapnet.lock"
if command -v flock >/dev/null 2>&1; then
    exec 9>"${lock_file}"
    flock 9
fi

# Build the derived image on demand. It needs podman and network
# access for the pinned curl tarball fetch. Without them the probe
# below SKIPs with the reason.
if command -v podman >/dev/null 2>&1; then
    image_name="$(sed -n 's/^curl_image_name=//p' "${conf}/tools.lock" | tail -1)"
    if ! podman image exists "${image_name}" 2>/dev/null; then
        bash "${conf}/curl/build-image.sh" \
            || echo "note: curl image build failed. The gate will SKIP"
    fi
fi

export IMAGE_KEY=curl_image_name
bash "${conf}/probe.sh" "${target}" || exit 0
exec bash "${conf}/run.sh" bash "/netkraft/tests/conformance/suites/curl-sw/run.sh"

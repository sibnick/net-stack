#!/usr/bin/env bash
# Host-side gate wrapper for make test-nginx-suite (ticket 6bca1e55cab0).
# Holds the shared tap lock the way external.sh does, builds the derived
# nginx image when podman can, then probes and runs the suite driver in
# the container. probe.sh owns every SKIP: no podman, no /dev/net/tun,
# or a missing image print SKIP and exit 0.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
conf="${here}/../.."
target="${1:-test-nginx-suite}"

# Serialize with the other tap users (same lock as external.sh).
lock_file="${TMPDIR:-/tmp}/netkraft-tapnet.lock"
if command -v flock >/dev/null 2>&1; then
    exec 9>"${lock_file}"
    flock 9
fi

# Build the derived image on demand. It needs podman and the harness
# image. Without them the probe below SKIPs with the reason.
if command -v podman >/dev/null 2>&1; then
    image_name="$(sed -n 's/^nginx_image_name=//p' "${conf}/tools.lock" | tail -1)"
    if ! podman image exists "${image_name}" 2>/dev/null; then
        bash "${conf}/nginx/build-image.sh" \
            || echo "note: nginx image build failed; the gate will SKIP"
    fi
fi

export IMAGE_KEY=nginx_image_name
bash "${conf}/probe.sh" "${target}" || exit 0
exec bash "${conf}/run.sh" bash "/netkraft/tests/conformance/suites/nginx-testnginx/run.sh"

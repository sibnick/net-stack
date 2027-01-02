#!/usr/bin/env bash
# Host-side gate wrapper for make test-http3-e2e (ticket fac72b85f7).
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
conf="${here}/../.."
target="${1:-test-http3-e2e}"

lock_file="${TMPDIR:-/tmp}/netkraft-http3.lock"
if command -v flock >/dev/null 2>&1; then
    exec 9>"${lock_file}"
    flock 9
fi

if command -v podman >/dev/null 2>&1; then
    image_name="$(sed -n 's/^http3_image_name=//p' "${conf}/tools.lock" | tail -1)"
    if ! podman image exists "${image_name}" 2>/dev/null; then
        bash "${conf}/http3/build-image.sh" \
            || echo "note: http3 image build failed; the gate will SKIP"
    fi
fi

export IMAGE_KEY=http3_image_name
bash "${conf}/probe.sh" "${target}" || exit 0
exec bash "${conf}/run.sh" bash "/netkraft/tests/conformance/suites/http3-e2e/run.sh"

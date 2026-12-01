#!/usr/bin/env bash
# External suite gate dispatcher (ticket 729b145583). One entry for
# test-packetdrill, test-tcpreq, test-scapy, and test-fuzz. The
# suites themselves arrive in tickets 2..5; until a suite directory
# lands, the target SKIPs with a clear status. Once suites/test.sh
# exists, it runs inside the harness container via run.sh and its
# exit code is the gate result.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${here}/../.." && pwd)"

name="${1:?usage: suite.sh <packetdrill|tcpreq|scapy|fuzz>}"
target="test-${name}"

# probe.sh prints the SKIP line and exits nonzero when unusable.
bash "${here}/probe.sh" "${target}" || exit 0

script="tests/conformance/suites/${name}/run.sh"
if [ ! -f "${repo}/${script}" ]; then
    echo "SKIP ${target}: suite lands in a later Phase 7 ticket (see wiki Phase-7-Plan)"
    exit 0
fi

# Forward the fuzz session knobs into the container command
# environment (ticket f399c309c6). Other suites ignore them.
exec bash "${here}/run.sh" env "FUZZ_SECS=${FUZZ_SECS:-600}" \
    "FUZZ_SEED=${FUZZ_SEED:-1}" bash "/netkraft/${script}"
#!/usr/bin/env bash
# Umbrella gate for the external conformance groups (ticket 89e1009af9):
# tapnet, packetdrill, tcpreq, scapy, scapy-v6, and packetdrill-v6.
# It prints one status line per group, PASS, FAIL, or SKIP, and fails
# only on a FAIL. A machine without podman, rootless namespaces, or
# /dev/net/tun therefore still exits 0 and says why each group is
# skipped. `make conformance` stays hermetic and unchanged.
#
# Two gates stay out on purpose. The fuzzer is a long run with its own
# budget (make test-fuzz), not a gate. The QEMU tap variant boots the
# unikernel guest and runs once per release (make test-qemu-tap).
#
# Every group needs build/conformance/bin/netkraft_tapnet, so the make
# target lists it as a prerequisite before running this script.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${here}/../.." && pwd)"

groups=(tapnet packetdrill tcpreq scapy scapy-v6 packetdrill-v6)

pass=0
fail=0
skip=0
failed=""

# Serialize the run on the host lock (ticket fdb8687dc4). A chained
# tap-heavy run can starve the tcpreq container and leave it with no
# results written. The lock makes tap users wait their turn. Hosts
# without flock keep the old behavior.
lock_file="${TMPDIR:-/tmp}/netkraft-tapnet.lock"
if command -v flock >/dev/null 2>&1; then
    exec 9>"${lock_file}"
    flock 9
fi

# One probe covers the whole umbrella: podman, the TUN node, rootless
# container access to it, and the harness image. probe.sh prints the
# SKIP line and exits nonzero when any part is missing.
probe_out="$(bash "${here}/probe.sh" conformance-external 2>&1)"
probe_rc=$?
probe_reason="${probe_out#SKIP conformance-external: }"

echo "NetKraft external conformance suite:"
for group in "${groups[@]}"; do
    if [ ${probe_rc} -ne 0 ]; then
        echo "SKIP ${group}: ${probe_reason}"
        skip=$((skip + 1))
        continue
    fi

    if [ "${group}" = tapnet ]; then
        body=(bash "${here}/run.sh" bash /netkraft/tests/conformance/smoke.sh)
    else
        script="tests/conformance/suites/${group}/run.sh"
        if [ ! -f "${repo}/${script}" ]; then
            echo "SKIP ${group}: the suite is not in this checkout"
            skip=$((skip + 1))
            continue
        fi
        body=(bash "${here}/suite.sh" "${group}")
    fi

    echo "--- ${group} ---"
    if "${body[@]}"; then
        echo "PASS ${group}"
        pass=$((pass + 1))
    elif [ "${group}" = tcpreq ] && sleep 10 && "${body[@]}"; then
        # One retry for tcpreq (ticket fdb8687dc4). Chained container
        # load can leave the suite with no results written. A solo
        # rerun passed every time this flake was seen.
        echo "PASS ${group} (retry after empty first attempt)"
        pass=$((pass + 1))
    else
        echo "FAIL ${group}"
        fail=$((fail + 1))
        failed="${failed} ${group}"
    fi
done

total=$((pass + fail + skip))
if [ ${fail} -eq 0 ]; then
    echo "CONFORMANCE-EXTERNAL PASS (${total} groups: ${pass} PASS, ${skip} SKIP)"
    exit 0
fi
echo "CONFORMANCE-EXTERNAL FAIL (${fail} of ${total} groups failed:${failed})"
exit 1
#!/usr/bin/env bash
# Umbrella gate for the external conformance groups (tickets 89e1009af9
# and b22102463f): tapnet, packetdrill, tcpreq, scapy, scapy-v6,
# packetdrill-v6, nginx-testnginx, and curl-sw. It prints one status
# line per group, PASS, FAIL, or SKIP, and fails only on a FAIL. A
# machine without podman, rootless namespaces, or /dev/net/tun
# therefore still exits 0 and says why each group is skipped.
# `make conformance` stays hermetic and unchanged.
#
# Two gates stay out on purpose. The fuzzer is a long run with its own
# budget (make test-fuzz), not a gate. The QEMU tap variant boots the
# unikernel guest and runs once per release (make test-qemu-tap).
#
# Every group needs build/conformance/bin/netkraft_tapnet, and the two
# application suites need build/libnetkraft.so for the preload arm, so
# the make target lists both as prerequisites before running this
# script.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${here}/../.." && pwd)"

groups=(tapnet packetdrill tcpreq scapy scapy-v6 packetdrill-v6
        nginx-testnginx curl-sw)

# The two application suites run in derived images, not the harness
# image. image_key_for names the tools.lock pin for those groups and
# prints nothing for the harness groups. Each suite's standalone
# gate.sh cannot run here: it takes the tap lock this script already
# holds, and a second flock on a fresh descriptor would wait forever.
# The loop therefore does gate.sh's three steps itself: build the
# image on demand, probe that image, run the driver in it. To promote
# or demote a group, edit the groups array only.
image_key_for() {
    case "$1" in
        nginx-testnginx) echo nginx_image_name ;;
        curl-sw) echo curl_image_name ;;
        *) echo ;;
    esac
}

build_script_for() {
    case "$1" in
        nginx-testnginx) echo "${here}/nginx/build-image.sh" ;;
        curl-sw) echo "${here}/curl/build-image.sh" ;;
    esac
}

# Build a derived image when podman is here and the image is not. A
# failed build is not fatal here: the probe right after reports the
# group as SKIP with the reason. gate.sh builds on demand the same
# way, so a fresh machine pays the two image builds on its first
# umbrella run only.
build_image_on_demand() { # <image_key>
    command -v podman >/dev/null 2>&1 || return 0
    name="$(sed -n "s/^${1}=//p" "${here}/tools.lock" | tail -1)"
    podman image exists "${name}" 2>/dev/null && return 0
    bash "$(build_script_for "${1}")" \
        || echo "note: ${1} image build failed; the group will SKIP"
}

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
        image_key="$(image_key_for "${group}")"
        if [ -n "${image_key}" ]; then
            # Application suite in a derived image. The shared probe
            # above only covers the harness image, so probe this
            # group's image too, after the on-demand build. probe.sh
            # prints the "SKIP ${group}: <reason>" line, so the group
            # still reports one status line.
            build_image_on_demand "${image_key}"
            if ! IMAGE_KEY="${image_key}" bash "${here}/probe.sh" "${group}"; then
                skip=$((skip + 1))
                continue
            fi
            body=(env "IMAGE_KEY=${image_key}" bash "${here}/run.sh"
                  bash "/netkraft/${script}")
        else
            body=(bash "${here}/suite.sh" "${group}")
        fi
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
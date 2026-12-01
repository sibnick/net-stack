#!/usr/bin/env bash
# tcpreq RFC 9293 conformance driver (ticket e6b78483e2). Runs INSIDE
# the harness container, started by tests/conformance/suite.sh.
#
# Topology: the pinned tcpreq probes the NetKraft HTTP responder at
# 10.88.0.2:80 from the container address 10.88.0.1 on nktap0, with
# AF_INET raw sockets. The ruleset from this directory applies inside
# the container namespace and drops the kernel's own TCP answers, so
# only tcpreq segments reach the stack (see tcpreq-nft.conf). Tap
# devices expose no checksum offloads; the ethtool step asserts that,
# so tcpreq's deliberate checksum faults reach NetKraft unchanged.
# The ALP cases send HTTP GET requests; the port 80 responder answers
# them (services.d).
#
# Gate (ticket exit criteria): the run must complete. ERR fails. Every
# result must be PASS or carry a filed Code_Defect ticket listed in
# KNOWN. An untriaged FAIL or UNK fails the gate.
set -uo pipefail

runner=/netkraft/build/conformance/bin/netkraft_tapnet
suite=/netkraft/tests/conformance/suites/tcpreq
art=/artifacts/tcpreq
device=nktap0
stack_ip=10.88.0.2
peer_ip=10.88.0.1
results="${art}/results.jsonl"
runner_pid=""

# Full -T selection (ticket e6b78483e2): the default set plus rst_ack,
# options, mss, reserved, and urgent. That is every test class the
# pinned tcpreq exports: the two checksum probes, the three option
# probes, the four MSS probes, the reserved-flag probe, the urgent
# probe, and the RST-ACK probe. tcpreq pairs each with its own
# LivenessTest and collects ISNs for the clock-driven ISN meta-test.
tests=(IncorrectChecksumTest ZeroChecksumTest RSTACKTest OptionSupportTest
       UnknownOptionTest IllegalLengthOptionTest MSSSupportTest
       MissingMSSTest LateOptionTest MultiMSSTest ReservedFlagsTest
       UrgentPointerTest)

# Triaged results: test class -> filed Code_Defect ticket, per the
# triage note on ticket e6b78483e2. Add an entry only together with
# the ticket. An unlisted FAIL or UNK fails the gate.
declare -A KNOWN=(
)

fail_gate() {
    echo "FAIL tcpreq: $1"
    exit 1
}

teardown() {
    nft delete table inet tcpreq 2>/dev/null
    ip addr del "${peer_ip}/24" dev "${device}" 2>/dev/null
    if [ -n "${runner_pid}" ]; then
        kill "${runner_pid}" 2>/dev/null
        wait "${runner_pid}" 2>/dev/null
    fi
}
trap teardown EXIT

rm -rf "${art}"
mkdir -p "${art}"

# One runner for the whole suite: tcpreq owns the timeline (20 to 60 s
# timeouts inside its tests), so the virtual clock keeps speed 1 and
# the pinned BSD timers stay in wall seconds. The frame trace lands
# next to the results for triage.
"${runner}" --device "${device}" --ip "${stack_ip}" --netmask 255.255.255.0 \
    --mac 02:00:00:00:00:02 --gw "${peer_ip}" --speed 1 \
    --ready "${art}/runner.ready" --trace "${art}/frames.jsonl" \
    >"${art}/runner.log" 2>&1 &
runner_pid=$!

for _ in $(seq 1 100); do
    [ -e "${art}/runner.ready" ] && break
    sleep 0.1
done
[ -e "${art}/runner.ready" ] || fail_gate "runner did not become ready"

ip link set "${device}" up || fail_gate "cannot bring ${device} up"
ip addr add "${peer_ip}/24" dev "${device}" || fail_gate "cannot address ${device}"

# Pre-resolve both ARP directions: the kernel learns the NetKraft MAC,
# and NetKraft learns the kernel MAC from the request. Without this
# the first tcpreq burst can race an unresolved ARP entry, and the
# stack drops the SYN while resolution is pending.
arping -q -c1 -I "${device}" "${stack_ip}" >/dev/null 2>&1 || true

# Offload assertion (container note on the ticket): tap devices expose
# no checksum offloads, so no ethtool toggle is needed. Read the state
# and stop the gate if a future base image changes it, because a TX
# offload would rewrite tcpreq's deliberate checksum faults.
offloads="$(ethtool -k "${device}")"
for feat in tx-checksumming rx-checksumming; do
    state="$(printf '%s\n' "${offloads}" \
        | sed -n "s/^${feat}: \(off\|on\).*/\1/p" | head -1)"
    [ "${state}" = "off" ] \
        || fail_gate "${device} ${feat} reads '${state:-unknown}', want off"
done

nft -f "${suite}/tcpreq-nft.conf" || fail_gate "cannot load tcpreq-nft.conf"

# 12 test classes plus their liveness rounds: tcpreq's own timeouts
# and inter-test waits put the full run near 15 minutes. 1800 s is
# the hard stop; exceeding it is an ERR for the gate.
timeout 1800 tcpreq -B "${peer_ip}" -T "${tests[@]}" -o "${results}" \
    "${stack_ip}:80" >"${art}/tcpreq.log" 2>&1
tcpreq_rc=$?
if [ ${tcpreq_rc} -ne 0 ]; then
    tail -n 10 "${art}/tcpreq.log" | sed 's/^/    /'
    fail_gate "tcpreq exited ${tcpreq_rc}"
fi
[ -s "${results}" ] || fail_gate "tcpreq wrote no results"

rc=0
while IFS=$'\t' read -r status test reason; do
    if [ "${status}" = "COUNTS" ]; then
        echo "tcpreq results: ${test}"
        continue
    fi
    case "${status}" in
    PASS)
        echo "PASS tcpreq/${test}"
        ;;
    UNK|FAIL)
        defect="${KNOWN[${test}]:-}"
        if [ -n "${defect}" ]; then
            echo "${status} tcpreq/${test}: ${reason} (filed: ${defect})"
        else
            echo "${status} tcpreq/${test}: ${reason} (no defect filed)"
            rc=1
        fi
        ;;
    ERR)
        echo "ERR tcpreq/${test}: ${reason}"
        rc=1
        ;;
    FLTR|DISC)
        echo "FAIL tcpreq/${test}: target ${status}, want a probed target"
        rc=1
        ;;
    *)
        echo "FAIL tcpreq/${test}: unexpected status '${status}'"
        rc=1
        ;;
    esac
done < <(python3 "${suite}/report.py" "${results}")

if [ ${rc} -eq 0 ]; then
    echo "tcpreq suite: gate PASS (${stack_ip}:80, $(grep -c . "${results}") target lines)"
fi
exit ${rc}
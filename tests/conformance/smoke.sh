#!/usr/bin/env bash
# ARP plus TCP echo smoke over the TAP device (ticket 729b145583).
# Runs INSIDE the harness container. Starts the host-build runner on
# a unique device name, addresses the interface from the container
# kernel, and drives the checks with smoke_peer.py. Artifacts land in
# the bind-mounted /artifacts directory.
set -uo pipefail

runner=/netkraft/build/conformance/bin/netkraft_tapnet
art=/artifacts
ready="${art}/runner.ready"
device=nktap0
stack_ip=10.88.0.2
peer_ip=10.88.0.1

rm -f "${ready}"
"${runner}" \
    --device "${device}" \
    --ip "${stack_ip}" \
    --netmask 255.255.255.0 \
    --mac 02:00:00:00:00:02 \
    --ready "${ready}" \
    --trace "${art}/tap-frames.jsonl" \
    >"${art}/runner.log" 2>&1 &
runner_pid=$!

fail() {
    echo "SMOKE FAIL: $1"
    tail -n 20 "${art}/runner.log" 2>/dev/null
    kill "${runner_pid}" 2>/dev/null
    wait "${runner_pid}" 2>/dev/null
    exit 1
}

for _ in $(seq 1 100); do
    [ -e "${ready}" ] && break
    sleep 0.1
done
[ -e "${ready}" ] || fail "runner did not become ready"

ip link set "${device}" up || fail "cannot bring ${device} up"
ip addr add "${peer_ip}/24" dev "${device}" || fail "cannot address ${device}"

python3 /netkraft/tests/conformance/smoke_peer.py "${stack_ip}"
rc=$?

kill "${runner_pid}" 2>/dev/null
wait "${runner_pid}" 2>/dev/null
if [ ${rc} -eq 0 ]; then
    echo "SMOKE PASS: tapnet ARP plus TCP echo over ${device}"
else
    echo "SMOKE FAIL: peer checks exited ${rc}"
fi
exit ${rc}
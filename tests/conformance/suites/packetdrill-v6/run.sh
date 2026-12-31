#!/usr/bin/env bash
# IPv6 packetdrill wire suite driver (ticket f85098f086).
# Runs INSIDE the harness container, started by tests/conformance/suite.sh.
#
# Topology (kernel relay): packetdrill peers from tun0 in local mode
# with remote_ip 2001:db8::55 and local_ip fd00:88::2, the NetKraft
# IPv6 address. The container kernel owns fd00:88::1/64 on nktap0 and
# forwards packets with net.ipv6.conf.all.forwarding=1.
#
# Each script starts a fresh dual-stack runner, pre-resolves NDP with
# one UDPv6 echo on port 7, and runs packetdrill --ip_version=ipv6.
set -uo pipefail

runner=/netkraft/build/conformance/bin/netkraft_tapnet
suite=/netkraft/tests/conformance/suites/packetdrill-v6
art=/artifacts/packetdrill-v6
device=nktap0
stack_ip=10.88.0.2
stack_ip6=fd00:88::2
peer_ip=10.88.0.1
peer_ip6=fd00:88::1
pd_remote6=2001:db8::55

rm -rf "${art}"
mkdir -p "${art}"

cfg() {
    case "$1" in
    handshake_options)   echo "1 15000" ;;
    scale_bounds)        echo "10 25000" ;;
    zero_window_persist) echo "10 25000" ;;
    rexmt_backoff)       echo "10 25000" ;;
    close_passive)       echo "1 15000" ;;
    reorder_gap)         echo "1 15000 reorder_gap" ;;
    duplicate_discard)   echo "1 15000 duplicate_discard" ;;
    *)                   echo "" ;;
    esac
}

scripts=(handshake_options scale_bounds zero_window_persist
         rexmt_backoff close_passive reorder_gap duplicate_discard)

run_one_script() {
    local name="$1"
    local speed="$2"
    local tol="$3"
    local scen="$4"
    local log="$5"
    local runner_log="$6"
    local trace="$7"
    local ready="$8"

    rm -f "${ready}"
    local args=(--device "${device}" --ip "${stack_ip}" --netmask 255.255.255.0
                --mac 02:00:00:00:00:02 --gw "${peer_ip}"
                --ipv6 "${stack_ip6}" --gw6 "${peer_ip6}"
                --speed "${speed}" --ready "${ready}" --trace "${trace}")
    if [ -n "${scen:-}" ]; then
        args+=(--scenario "${suite}/scenarios/${scen}.json")
    fi
    "${runner}" "${args[@]}" >"${runner_log}" 2>&1 &
    local rpid=$!

    for _ in $(seq 1 100); do
        [ -e "${ready}" ] && break
        sleep 0.1
    done
    if [ ! -e "${ready}" ]; then
        echo "runner did not become ready" >"${log}"
        kill "${rpid}" 2>/dev/null
        wait "${rpid}" 2>/dev/null
        return 125
    fi

    ip link set "${device}" up
    ip -6 addr add "${peer_ip6}/64" dev "${device}" nodad
    # Pre-resolve both NDP directions with one UDPv6 echo exchange.
    python3 -c '
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.settimeout(1.0)
for _ in range(3):
    s.sendto(b"ndp", ("'"${stack_ip6}"'", 7))
    try:
        data, _ = s.recvfrom(64)
        if data == b"ndp":
            break
    except socket.timeout:
        pass
s.close()
' || true

    timeout 90 packetdrill --ip_version=ipv6 --is_anyip \
        --local_ip="${stack_ip6}" --remote_ip="${pd_remote6}" \
        --bind_port=7 --connect_port=7 --tolerance_usecs="${tol}" \
        "${suite}/scripts/${name}.pkt" >"${log}" 2>&1
    local rc=$?

    kill "${rpid}" 2>/dev/null
    wait "${rpid}" 2>/dev/null
    ip -6 addr del "${peer_ip6}/64" dev "${device}" 2>/dev/null || true
    return ${rc}
}

pass=0
fail=0
failed=""
for name in "${scripts[@]}"; do
    log="${art}/${name}.log"
    ready="${art}/${name}.ready"
    trace="${art}/${name}.frames.jsonl"
    runner_log="${art}/${name}.runner.log"

    read -r speed tol scen <<<"$(cfg "${name}")"
    if [ -z "${speed}" ]; then
        echo "FAIL packetdrill-v6/${name}: no config entry"
        fail=$((fail + 1)); failed="${failed} ${name}"
        continue
    fi

    if run_one_script "${name}" "${speed}" "${tol}" "${scen}" \
            "${log}" "${runner_log}" "${trace}" "${ready}"; then
        echo "PASS packetdrill-v6/${name}"
        pass=$((pass + 1))
        continue
    else
        rc=$?
    fi

    cp -f "${log}" "${art}/${name}.attempt1.log" 2>/dev/null || true
    cp -f "${runner_log}" "${art}/${name}.attempt1.runner.log" 2>/dev/null || true
    echo "RETRY packetdrill-v6/${name}: attempt 1 exited ${rc} (saved ${name}.attempt1.log)"
    sleep 0.2

    if run_one_script "${name}" "${speed}" "${tol}" "${scen}" \
            "${log}" "${runner_log}" "${trace}" "${ready}"; then
        echo "PASS packetdrill-v6/${name} (after retry 1; first log saved in ${name}.attempt1.log)"
        pass=$((pass + 1))
    else
        rc=$?
        echo "FAIL packetdrill-v6/${name}: packetdrill exited ${rc} after retry"
        echo "    --- attempt 1 tail ---"
        tail -n 6 "${art}/${name}.attempt1.log" 2>/dev/null | sed 's/^/    /'
        echo "    --- attempt 2 tail ---"
        tail -n 8 "${log}" 2>/dev/null | sed 's/^/    /'
        fail=$((fail + 1)); failed="${failed} ${name}"
    fi
done

echo "packetdrill-v6 suite: ${pass} passed, ${fail} failed${failed:+ (failed:${failed})}"
[ ${fail} -eq 0 ]

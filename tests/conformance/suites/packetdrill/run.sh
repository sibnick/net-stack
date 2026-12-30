#!/usr/bin/env bash
# packetdrill wire suite driver (ticket 1b2416a05d). Runs INSIDE the
# harness container, started by tests/conformance/suite.sh.
#
# Topology (kernel relay): packetdrill peers from tun0 in local mode
# with remote_ip 192.0.2.55 and local_ip 10.88.0.2, the NetKraft
# address. The container kernel owns 10.88.0.1 on nktap0 and only
# routes: injected frames leave on nktap0 toward NetKraft, and
# NetKraft answers come back through tun0 for packetdrill to check.
#
# One run per script: a fresh runner, its scenario file, its virtual
# clock speed, and its own frame trace. Timer scripts run the runner
# clock at speed 10 so the pinned BSD timers (base RTO 6000 ms) fit a
# script timeline in wall seconds. Active opens come from the runner
# control port: a backtick event writes one command line to
# /dev/udp/10.88.0.2/9. That path never enters tun0, so packetdrill
# does not see it.
#
# Exit code: 0 only when every script passes.
set -uo pipefail

runner=/netkraft/build/conformance/bin/netkraft_tapnet
suite=/netkraft/tests/conformance/suites/packetdrill
art=/artifacts/packetdrill
device=nktap0
stack_ip=10.88.0.2
peer_ip=10.88.0.1
pd_remote=192.0.2.55

rm -rf "${art}"
mkdir -p "${art}"

# Per-script knobs: "<speed> <tolerance_usecs> [scenario-stem]".
# Speed scales the runner virtual clock. Tolerance covers the runner
# poll granularity (5 ms wall) plus shell start for control commands.
cfg() {
    case "$1" in
    handshake_options)   echo "1 15000" ;;
    scale_bounds)        echo "10 25000" ;;
    zero_window_persist) echo "10 25000" ;;
    rexmt_backoff)       echo "10 25000" ;;
    syn_rto_backoff)     echo "10 25000" ;;
    synack_accept)       echo "10 25000" ;;
    simultaneous_open)   echo "1 30000" ;;
    close_passive)       echo "1 15000" ;;
    close_race)          echo "1 50000" ;;
    close_unread_rst)    echo "1 50000" ;;
    reorder_gap)         echo "1 15000 reorder_gap" ;;
    duplicate_discard)   echo "1 15000 duplicate_discard" ;;
    *)                   echo "" ;;
    esac
}

scripts=(handshake_options scale_bounds zero_window_persist
         rexmt_backoff syn_rto_backoff synack_accept simultaneous_open
         close_passive close_race close_unread_rst reorder_gap duplicate_discard)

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
        echo "FAIL packetdrill/${name}: no config entry"
        fail=$((fail + 1)); failed="${failed} ${name}"
        continue
    fi

    # One runner per script: scenario rules and speed differ, and a
    # fresh runner resets the ARP cache and the timer clock.
    rm -f "${ready}"
    args=(--device "${device}" --ip "${stack_ip}" --netmask 255.255.255.0
          --mac 02:00:00:00:00:02 --gw "${peer_ip}"
          --speed "${speed}" --ready "${ready}" --trace "${trace}")
    if [ -n "${scen:-}" ]; then
        args+=(--scenario "${suite}/scenarios/${scen}.json")
    fi
    "${runner}" "${args[@]}" >"${runner_log}" 2>&1 &
    rpid=$!

    for _ in $(seq 1 100); do
        [ -e "${ready}" ] && break
        sleep 0.1
    done
    if [ ! -e "${ready}" ]; then
        echo "FAIL packetdrill/${name}: runner did not become ready"
        kill "${rpid}" 2>/dev/null
        wait "${rpid}" 2>/dev/null
        fail=$((fail + 1)); failed="${failed} ${name}"
        continue
    fi

    ip link set "${device}" up
    ip addr add "${peer_ip}/24" dev "${device}"
    # Pre-resolve both ARP directions: the kernel learns the NetKraft
    # MAC, and NetKraft learns the kernel MAC from the request. Without
    # this the first > event waits one ARP exchange and can miss its
    # timing window.
    arping -q -c1 -I "${device}" "${stack_ip}" >/dev/null 2>&1 || true

    timeout 90 packetdrill --is_anyip \
        --local_ip="${stack_ip}" --remote_ip="${pd_remote}" \
        --bind_port=7 --connect_port=7 --tolerance_usecs="${tol}" \
        "${suite}/scripts/${name}.pkt" >"${log}" 2>&1
    rc=$?

    kill "${rpid}" 2>/dev/null
    wait "${rpid}" 2>/dev/null
    ip addr del "${peer_ip}/24" dev "${device}" 2>/dev/null || true

    if [ ${rc} -eq 0 ]; then
        echo "PASS packetdrill/${name}"
        pass=$((pass + 1))
    else
        echo "FAIL packetdrill/${name}: packetdrill exited ${rc}"
        tail -n 8 "${log}" | sed 's/^/    /'
        fail=$((fail + 1)); failed="${failed} ${name}"
    fi
done

echo "packetdrill suite: ${pass} passed, ${fail} failed${failed:+ (failed:${failed})}"
[ ${fail} -eq 0 ]
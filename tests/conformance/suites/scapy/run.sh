#!/usr/bin/env bash
# Scapy robustness suite driver (ticket 1b632cfb7c). Runs INSIDE the
# harness container, started by tests/conformance/suite.sh.
#
# Topology: Scapy peers from nktap0 with AF_PACKET and crafts every
# frame itself, so the container kernel gets NO IP address on the
# device. With an address plus the run.sh ip_forward=1 the kernel
# forwards the injected probes to the tap again (duplicate SYNs) and
# answers the stack's SYN,ACK with its own "no socket" RST, which
# tears the suite's connections down. No address, no route: kernel
# IP processing stays fully passive while AF_PACKET still sends and
# sniffs. The stack learns the peer MAC from each probe's Ethernet
# source (dispatch arp.update), so no arping pre-resolve is needed
# either. One fresh tapnet runner per check resets the ARP cache, the
# descriptor table, and the timer clock, exactly like the packetdrill
# driver. The virtual clock stays at speed 1: every check asserts an
# immediate outcome, so no timer scaling is needed.
#
# Gate (ticket exit criteria): every check in checks.py passes. Each
# check asserts exactly one outcome per probe: silent discard, RST,
# challenge ACK, or the named normal reply. The frame exchange of
# each check lands in <check>.pcap for defect triage.
set -uo pipefail

runner=/netkraft/build/conformance/bin/netkraft_tapnet
suite=/netkraft/tests/conformance/suites/scapy
art=/artifacts/scapy
device=nktap0
stack_ip=10.88.0.2
peer_ip=10.88.0.1

checks=(baseline_echo rst_offedge_challenge rst_edge_reset
        rst_offwindow_silent closed_port_rst broadcast_no_answer
        bad_checksums malformed_ipv4 seq_overlap flag_edges
        paws_old_drop paws_wrap_accept syn_flood)

rm -rf "${art}"
mkdir -p "${art}"

pass=0
fail=0
failed=""
for name in "${checks[@]}"; do
    ready="${art}/${name}.ready"
    trace="${art}/${name}.frames.jsonl"
    runner_log="${art}/${name}.runner.log"

    # One runner per check: slots, ghosts, and ARP state must not
    # bleed from one hostile probe set into the next.
    rm -f "${ready}"
    "${runner}" --device "${device}" --ip "${stack_ip}" \
        --netmask 255.255.255.0 --mac 02:00:00:00:00:02 \
        --gw "${peer_ip}" --speed 1 \
        --ready "${ready}" --trace "${trace}" \
        >"${runner_log}" 2>&1 &
    rpid=$!

    for _ in $(seq 1 100); do
        [ -e "${ready}" ] && break
        sleep 0.1
    done
    if [ ! -e "${ready}" ]; then
        echo "FAIL scapy/${name}: runner did not become ready"
        kill "${rpid}" 2>/dev/null
        wait "${rpid}" 2>/dev/null
        fail=$((fail + 1)); failed="${failed} ${name}"
        continue
    fi

    ip link set "${device}" up
    # No ip addr add and no arping here: see the topology note above,
    # the kernel must stay out of the frame path.

    timeout 120 python3 "${suite}/checks.py" "${name}" "${art}"
    rc=$?

    kill "${rpid}" 2>/dev/null
    wait "${rpid}" 2>/dev/null

    if [ ${rc} -eq 0 ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); failed="${failed} ${name}"
    fi
done

echo "scapy suite: ${pass} passed, ${fail} failed${failed:+ (failed:${failed})}"
[ ${fail} -eq 0 ]
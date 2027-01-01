#!/usr/bin/env bash
# IPv6 Scapy robustness suite driver (ticket f85098f086).
# Runs INSIDE the harness container, started by tests/conformance/suite.sh.
#
# Topology: Scapy peers from nktap0 with AF_PACKET and crafts every
# frame itself. The container kernel holds no IPv4 or IPv6 address on
# the device, so kernel IP processing stays passive while AF_PACKET
# sends and captures frames. One fresh dual-stack tapnet runner starts
# per check to reset NDP, ARP, descriptor, and timer state.
#
# Gate: every check in checks.py passes. Each check saves its frame
# exchange to <artifact-dir>/<check>.pcap for triage.
set -uo pipefail

runner=/netkraft/build/conformance/bin/netkraft_tapnet
suite=/netkraft/tests/conformance/suites/scapy-v6
art="${NK_ARTIFACT_DIR:-/artifacts/scapy-v6}"
device="${NK_DEVICE:-nktap0}"
stack_ip="${NK_STACK_IP:-10.88.0.2}"
stack_ip6="${NK_STACK_IP6:-fd00:88::2}"
stack_mac="${NK_STACK_MAC:-02:00:00:00:00:02}"
peer_ip="${NK_PEER_IP:-10.88.0.1}"
peer_ip6="${NK_PEER_IP6:-fd00:88::1}"

export NK_DEVICE="${device}" NK_STACK_IP="${stack_ip}" NK_STACK_IP6="${stack_ip6}"
export NK_STACK_MAC="${stack_mac}" NK_PEER_IP="${peer_ip}" NK_PEER_IP6="${peer_ip6}"

checks=(ndp_ns_na ndp_bad_hlim_drop icmpv6_echo icmpv6_ptb_floor
        ext_rh0_policy ext_unknown_opt_actions bad_checksums_v6
        rst_rfc5961_v6 closed_port_v6 listen_rst_stray_ack_v6
        listen_rst_flag_mix_v6 flag_edges_v6 dual_stack_isolation
        frag_policy_pin icmp_redirect_ignore echo_reply_flood)

rm -rf "${art}"
mkdir -p "${art}"

pass=0
fail=0
failed=""
for name in "${checks[@]}"; do
    ready="${art}/${name}.ready"
    trace="${art}/${name}.frames.jsonl"
    runner_log="${art}/${name}.runner.log"

    rm -f "${ready}"
    if [ -n "${NK_START:-}" ]; then
        "${NK_START}" "${ready}" "${runner_log}" &
        rpid=$!
    else
        "${runner}" --device "${device}" --ip "${stack_ip}" \
            --netmask 255.255.255.0 --mac "${stack_mac}" \
            --gw "${peer_ip}" --ipv6 "${stack_ip6}" --gw6 "${peer_ip6}" \
            --speed 1 --ready "${ready}" --trace "${trace}" \
            >"${runner_log}" 2>&1 &
        rpid=$!
    fi

    for _ in $(seq 1 "${NK_READY_WAIT:-100}"); do
        [ -e "${ready}" ] && break
        sleep 0.1
    done
    if [ ! -e "${ready}" ]; then
        echo "FAIL scapy-v6/${name}: stack under test did not become ready"
        kill "${rpid}" 2>/dev/null
        wait "${rpid}" 2>/dev/null
        fail=$((fail + 1)); failed="${failed} ${name}"
        continue
    fi

    ip link set "${device}" up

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

echo "scapy-v6 suite: ${pass} passed, ${fail} failed${failed:+ (failed:${failed})}"
[ ${fail} -eq 0 ]

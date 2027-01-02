#!/usr/bin/env bash
# Scapy robustness suite driver (tickets 1b632cfb7c and 89e1009af9).
# Runs INSIDE the harness container. tests/conformance/suite.sh starts it
# for the host runner build. tests/conformance/qemu/run-tap.sh starts it
# for the unikernel guest on a bridged tap.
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
# Guest mode (ticket 89e1009af9): qemu/run-tap.sh exports NK_DEVICE,
# NK_STACK_IP, NK_STACK_MAC, NK_PEER_IP, and NK_ARTIFACT_DIR for the
# bridge topology, plus NK_START, a script that brings the stack under
# test up and writes the ready marker. With NK_START set, the loop runs
# that script instead of the host runner, and it boots one fresh guest
# per check. Every other step is the same, so one check list covers the
# host stack and the unikernel guest.
#
# Gate (ticket exit criteria): every check in checks.py passes. Each
# check asserts exactly one outcome per probe: silent discard, RST,
# challenge ACK, or the named normal reply. The frame exchange of
# each check lands in <check>.pcap for defect triage.
set -uo pipefail

runner=/netkraft/build/conformance/bin/netkraft_tapnet
suite=/netkraft/tests/conformance/suites/scapy
art="${NK_ARTIFACT_DIR:-/artifacts/scapy}"
device="${NK_DEVICE:-nktap0}"
stack_ip="${NK_STACK_IP:-10.88.0.2}"
stack_mac="${NK_STACK_MAC:-02:00:00:00:00:02}"
peer_ip="${NK_PEER_IP:-10.88.0.1}"
# checks.py reads the same addressing from the environment.
export NK_DEVICE="${device}" NK_STACK_IP="${stack_ip}"
export NK_STACK_MAC="${stack_mac}" NK_PEER_IP="${peer_ip}"

checks=(baseline_echo rst_offedge_challenge rst_edge_reset
        rst_offwindow_silent closed_port_rst listen_rst_stray_ack
        listen_rst_flag_mix
        broadcast_no_answer
        bad_checksums malformed_ipv4 seq_overlap flag_edges
        paws_old_drop paws_wrap_accept syn_flood
        pmtu_forged_quote frag_policy_pin icmp_redirect_ignore
        echo_reply_flood sack_panic_shape
        tfo_no_cookie tfo_valid_cookie tfo_bad_cookie
        tfo_client_cookie_early tfo_client_fallback)

rm -rf "${art}"
mkdir -p "${art}"

pass=0
fail=0
failed=""
for name in "${checks[@]}"; do
    ready="${art}/${name}.ready"
    trace="${art}/${name}.frames.jsonl"
    runner_log="${art}/${name}.runner.log"

    # TCP Fast Open checks (ticket 2fea09befc) run against a runner
    # with --tfo on the tcp-echo listener. Guest mode is out of scope
    # for this stage: skip when the stack boots through NK_START.
    tfo_args=()
    case "${name}" in
        tfo_*)
            if [ -n "${NK_START:-}" ]; then
                echo "SKIP scapy/${name} (guest mode: no Fast Open stage yet)"
                continue
            fi
            tfo_args=(--tfo 4)
            ;;
    esac

    # One stack per check: slots, ghosts, and ARP state must not bleed
    # from one hostile probe set into the next. Guest mode boots a fresh
    # unikernel. Host mode starts a fresh runner process.
    rm -f "${ready}"
    if [ -n "${NK_START:-}" ]; then
        "${NK_START}" "${ready}" "${runner_log}" &
        rpid=$!
    else
        "${runner}" --device "${device}" --ip "${stack_ip}" \
            --netmask 255.255.255.0 --mac "${stack_mac}" \
            --gw "${peer_ip}" --speed 1 \
            --ready "${ready}" --trace "${trace}" \
            ${tfo_args[@]+"${tfo_args[@]}"} \
            >"${runner_log}" 2>&1 &
        rpid=$!
    fi

    # Host runner ready in about a second. A tcg guest boot needs more.
    for _ in $(seq 1 "${NK_READY_WAIT:-100}"); do
        [ -e "${ready}" ] && break
        sleep 0.1
    done
    if [ ! -e "${ready}" ]; then
        echo "FAIL scapy/${name}: stack under test did not become ready"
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
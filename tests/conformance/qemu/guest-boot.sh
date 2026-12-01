#!/usr/bin/env bash
# Boot the pinned unikernel guest on the tap the bridge holds (ticket
# 89e1009af9). The Scapy driver starts one QEMU per check, so each check
# sees a fresh guest: a clean descriptor table, ghost table, and ARP
# cache. That is the same isolation a fresh runner process gives the
# host suites.
#
# QEMU runs inside the harness container with the tcg accelerator, so no
# KVM is needed. The netdev is the persistent tap run-tap.sh created and
# enslaved to the bridge. script=no and downscript=no stop QEMU from
# calling a bridge helper the image does not carry.
#
# Usage: guest-boot.sh <ready-file> [<boot-log>]
#   NK_KERNEL        guest kernel image           (default below)
#   NK_GUEST_DEVICE  tap name QEMU attaches to    (default nkguest)
#   NK_GUEST_MAC     guest MAC the checks target  (default below)
#   NK_BOOT_WAIT     ready poll count, 0.1 s each (default 600)
set -uo pipefail

ready="${1:?usage: guest-boot.sh <ready-file> [<boot-log>]}"
log="${2:-${NK_BOOT_LOG:-/artifacts/qemu-tap/guest.log}}"
kernel="${NK_KERNEL:-/netkraft/build/unikraft/unikraft_qemu-x86_64}"
device="${NK_GUEST_DEVICE:-nkguest}"
mac="${NK_GUEST_MAC:-52:54:00:12:34:56}"
boot_wait="${NK_BOOT_WAIT:-600}"

if [ ! -r "${kernel}" ]; then
    echo "FAIL qemu-guest: no readable guest image at ${kernel}" >&2
    echo "FAIL qemu-guest: build it with: make test-unikraft" >&2
    exit 1
fi

mkdir -p "$(dirname "${log}")"
qpid=""

stop_guest() {
    if [ -n "${qpid}" ]; then
        kill "${qpid}" 2>/dev/null
        wait "${qpid}" 2>/dev/null
    fi
}
# The driver stops the guest between checks by killing this script, so
# QEMU has to leave with it. Bash runs an EXIT trap for a signal only
# when that signal has its own trap, so trap TERM and INT as well.
trap 'stop_guest; exit 0' TERM INT
trap stop_guest EXIT

# One tap takes one reader. QEMU releases the tap as it exits, so a busy
# tap only means the previous check has not finished leaving: retry a few
# times before calling it a failure.
attempt=1
while :; do
    : > "${log}"
    qemu-system-x86_64 \
        -machine pc,accel=tcg \
        -m 128M \
        -nographic \
        -monitor none \
        -no-reboot \
        -kernel "${kernel}" \
        -netdev "tap,id=net0,ifname=${device},script=no,downscript=no" \
        -device "virtio-net-pci,netdev=net0,mac=${mac}" \
        >>"${log}" 2>&1 &
    qpid=$!

    # The guest prints NETKRAFT READY after its netdev is up and both
    # echo listeners are open: the marker the Phase 6 socket gate also
    # waits for. TCG has no hardware assist, so allow 60 seconds.
    seen=0
    for _ in $(seq 1 "${boot_wait}"); do
        if grep -q 'NETKRAFT READY' "${log}"; then
            seen=1
            break
        fi
        if ! kill -0 "${qpid}" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    if [ "${seen}" -eq 1 ]; then
        break
    fi

    stop_guest
    qpid=""
    if grep -q 'Device or resource busy' "${log}" && [ "${attempt}" -lt 10 ]; then
        attempt=$((attempt + 1))
        sleep 0.5
        continue
    fi
    echo "FAIL qemu-guest: the guest did not become ready (attempt ${attempt})" >&2
    tail -5 "${log}" >&2
    exit 1
done

: > "${ready}"
wait "${qpid}"
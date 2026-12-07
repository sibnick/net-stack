#!/usr/bin/env bash
# QEMU tap variant of the Scapy robustness suite (ticket 89e1009af9).
# Runs INSIDE the QEMU harness image, started by: make test-qemu-tap.
# The stack under test is the pinned Phase 6 unikernel guest, not the
# host runner build, so the same checks cross the real Unikraft netdev
# path. Run it once per release.
#
# Topology, all inside the harness container namespace (see run.sh):
#
#     Scapy peer  --  nkpeer   --  nkveth  --+
#              (veth pair)                   |-- nkbr0, no IP address
#     QEMU guest  --  nkguest (tap)  --------+
#
# QEMU attaches nkguest inside this namespace with the tcg accelerator,
# so no KVM is needed (guest-boot.sh). The peer side is a veth pair, not
# a second tap: a tap with no reader fd reports NO-CARRIER, and the
# bridge disables such a port, so peer frames would drop. The guest tap
# has QEMU as its reader, so its port turns to forwarding once the guest
# boots.
#
# The bridge holds no IP address and no route, so the container kernel
# never answers ARP or sends its own RST for the guest: it only switches
# Ethernet frames. Its own MAC is lower than every port MAC, so the
# kernel keeps it instead of adopting a port address, and a frame the
# guest sends to the peer MAC switches to the veth port instead of being
# delivered up the bridge device.
#
# The guest addressing mirrors tests/unikraft/guest.d: 10.0.2.15/24 and
# MAC 52:54:00:12:34:56. The peer takes 10.0.2.2 on the same /24, the
# same pair the Phase 6 socket gate uses.
set -uo pipefail

bridge=nkbr0
bridge_mac=02:00:00:00:00:00
guest_dev=nkguest
guest_mac=52:54:00:12:34:56
guest_ip=10.0.2.15
peer_dev=nkpeer
relay_dev=nkveth
relay_mac=02:00:00:00:00:01
guest_tap_mac=02:00:00:00:00:02
peer_ip=10.0.2.2

art=/artifacts/qemu-tap

teardown() {
    ip link set "${guest_dev}" nomaster 2>/dev/null
    ip link set "${relay_dev}" nomaster 2>/dev/null
    ip link del "${peer_dev}" 2>/dev/null     # removes both veth ends
    ip link del "${guest_dev}" 2>/dev/null
    ip link del "${bridge}" 2>/dev/null
    return 0
}
trap teardown EXIT
teardown    # drop any leftover from an earlier run in this container

rm -rf "${art}"
mkdir -p "${art}"

ip link add name "${bridge}" type bridge stp_state 0
ip link set dev "${bridge}" up

ip tuntap add dev "${guest_dev}" mode tap
ip link set dev "${guest_dev}" address "${guest_tap_mac}"
ip link set dev "${guest_dev}" master "${bridge}"
ip link set dev "${guest_dev}" up

ip link add "${peer_dev}" type veth peer name "${relay_dev}"
ip link set dev "${relay_dev}" address "${relay_mac}"
ip link set dev "${relay_dev}" master "${bridge}"
ip link set dev "${relay_dev}" up
ip link set dev "${peer_dev}" up

# Set the bridge address last and lowest: the kernel then keeps it
# instead of moving the bridge onto a port address.
ip link set dev "${bridge}" address "${bridge_mac}"

bridge_addr="$(cat "/sys/class/net/${bridge}/address")"
guest_addr="$(cat "/sys/class/net/${guest_dev}/address")"
relay_addr="$(cat "/sys/class/net/${relay_dev}/address")"
peer_addr="$(cat "/sys/class/net/${peer_dev}/address")"
echo "qemu-tap: bridge ${bridge} ${bridge_addr}, guest tap ${guest_dev} ${guest_addr}"
echo "qemu-tap: peer ${peer_dev} ${peer_addr}, relay ${relay_dev} ${relay_addr}"
if [ "${bridge_addr}" = "${guest_addr}" ] || [ "${bridge_addr}" = "${relay_addr}" ]; then
    echo "FAIL qemu-tap: the bridge shares a MAC with a port, so frames would not switch"
    exit 1
fi

# Hand the Scapy driver its peer side and the guest as the stack under
# test. guest-boot.sh boots one guest per check, which matches the one
# fresh runner per check the host driver uses.
export NK_DEVICE="${peer_dev}"
export NK_STACK_IP="${guest_ip}"
export NK_STACK_MAC="${guest_mac}"
export NK_PEER_IP="${peer_ip}"
export NK_BCAST_IP="10.0.2.255"
export NK_ARTIFACT_DIR="${art}"
export NK_START=/netkraft/tests/conformance/qemu/guest-boot.sh
export NK_GUEST_DEVICE="${guest_dev}"
export NK_GUEST_MAC="${guest_mac}"
# A tcg boot plus a busy-tap retry has to finish inside the driver
# wait: 60 s for the boot, then ten retries of 0.5 s.
export NK_READY_WAIT=900
# The guest uses RuntimeLimits (64 TCP slots) and keeps two descriptors
# open: the echo listener and one survivor per check. Sixty-two slots
# stay free for the SYN flood probe. The host runner keeps three open
# out of eight, so it gets five.
export NK_FLOOD_SYNACKS=62

bash /netkraft/tests/conformance/suites/scapy/run.sh
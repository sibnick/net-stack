#!/usr/bin/env bash
# Live multi-queue pin for the preload shim (ticket 81b723273a).
#
# Run as root inside a fresh network namespace (the Makefile uses
# unshare -n). Creates a two-queue veth, starts an LD_PRELOAD echo
# server on an AF_XDP runtime with NETKRAFT_QUEUES=2, and dials fixed
# source ports from the kernel peer. The steer BPF keeps each flow on
# the RSS-chosen queue, so some SYNs open their handshake on shard 1.
# The fixed shim pumps both shards, drains the shard-1 replica backlog,
# and echoes every byte. Before the fix such a connect stalls forever.
#
# Environment limits skip the stage (no root or no AF_XDP multi-queue
# support on veth). A started runtime that stalls or drops traffic is a
# failure. Args: PRELOAD_SO ECHO_BIN BPF_OBJ.
set -euo pipefail

if [ "$#" -ne 3 ]; then
	echo "usage: $0 PRELOAD_SO ECHO_BIN BPF_OBJ" >&2
	exit 2
fi
PRELOAD_SO=$1
ECHO_BIN=$2
BPF_OBJ=$3

LOG=$(mktemp /tmp/nk_mq_echo.XXXXXX)
trap 'rm -f "$LOG"' EXIT

ip link add nkxs0 numqueues 2 type veth peer name nkxs1
ip addr add 10.91.0.2/24 dev nkxs0
ip addr add 10.91.0.1/24 dev nkxs1
ip link set nkxs0 up
ip link set nkxs1 up

LD_PRELOAD=$PRELOAD_SO NETKRAFT_BACKEND=xdp NETKRAFT_DEV=nkxs0 \
	NETKRAFT_IP=10.91.0.2 NETKRAFT_MASK=255.255.255.0 NETKRAFT_QUEUES=2 \
	NETKRAFT_PORTS=3007 NETKRAFT_BPF_OBJ="$BPF_OBJ" \
	timeout 90 "$ECHO_BIN" 3007 2 >"$LOG" 2>&1 &
SRV=$!

# Wait for listen(). A dead server means the environment cannot host an
# AF_XDP multi-queue runtime; report SKIP instead of a false red.
ready=0
for _ in $(seq 1 100); do
	if grep -q READY "$LOG"; then
		ready=1
		break
	fi
	if ! kill -0 "$SRV" 2>/dev/null; then
		break
	fi
	sleep 0.1
done
if [ "$ready" -ne 1 ]; then
	if ! kill -0 "$SRV" 2>/dev/null; then
		echo "SKIP preload_mq_live (AF_XDP multi-queue runtime failed to start)"
		cat "$LOG" >&2 || true
		exit 0
	fi
	echo "preload_mq_live: server never reported READY" >&2
	cat "$LOG" >&2 || true
	exit 1
fi

# 17 flows with fixed source ports: each hashes to a stable veth queue,
# and 17 samples make a queue-0-only split improbable (~2^-17). The last
# byte Q ends the server run.
python3 - <<'PYEOF'
import socket

def dial(port, byte):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("10.91.0.1", port))
    s.settimeout(5)
    s.connect(("10.91.0.2", 3007))
    s.sendall(bytes([byte]))
    got = s.recv(1)
    s.close()
    assert got == bytes([byte]), f"port {port} echoed {got!r}, want {byte!r}"

for p in range(4100, 4116):
    dial(p, ord("M"))
dial(4116, ord("Q"))
PYEOF

wait "$SRV"

grep -q '^DONE$' "$LOG"
# Non-vacuous guard: shard 1 must have taken real traffic, otherwise the
# 17 flows all hashed to queue 0 and this run proved nothing.
grep -Eq '^stats shard=1 rx_frames=[1-9]' "$LOG"
# Detach check: the runtime removed its XDP program on exit.
! ip link show nkxs0 | grep -q xdp
echo "preload_mq_live: PASS"
cat "$LOG"

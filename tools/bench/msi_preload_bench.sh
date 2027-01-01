#!/usr/bin/env bash
# LD_PRELOAD throughput probe on the msi rig (ticket 8b62beedd4).
#
# Runs the unmodified POSIX epoll server (epoll_httpd.c) under
# LD_PRELOAD=libnetkraft_preload.so over AF_XDP on a veth pair, then
# drives it with wrk from the peer netns on the same machine. The rig
# follows docs/msi-preload-p2-80bd0e7c34.md. Step markers: a round that
# already has a row in the output CSV is skipped, so a killed run
# resumes where it stopped.
#
# Usage:
#   tools/bench/msi_preload_bench.sh --arm NAME --so-dir DIR \
#       [--rounds N | --round N] [--conns C] [--duration S] \
#       [--remote msi] [--out DIR]
#
# --so-dir must hold libnetkraft.so, libnetkraft.so.0,
# libnetkraft_preload.so, and xdp_port_steer.bpf.o.
# --rounds runs 1..N. --round runs one round, for interleaved A/B loops.
set -euo pipefail

ARM=""
SO_DIR=""
ROUNDS=3
ONLY_ROUND=""
CONNS=32
DURATION=8
REMOTE="msi"
OUT="/tmp/nkpgo-preload"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

while [ $# -gt 0 ]; do
  case "$1" in
    --arm) ARM=$2; shift 2 ;;
    --so-dir) SO_DIR=$2; shift 2 ;;
    --rounds) ROUNDS=$2; shift 2 ;;
    --round) ONLY_ROUND=$2; shift 2 ;;
    --conns) CONNS=$2; shift 2 ;;
    --duration) DURATION=$2; shift 2 ;;
    --remote) REMOTE=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$ARM" ] || [ -z "$SO_DIR" ]; then
  echo "usage: $0 --arm NAME --so-dir DIR [--rounds N]" >&2
  exit 2
fi
for f in libnetkraft.so libnetkraft_preload.so xdp_port_steer.bpf.o; do
  if [ ! -f "$SO_DIR/$f" ]; then
    echo "missing $SO_DIR/$f" >&2
    exit 1
  fi
done

mkdir -p "$OUT"
CSV="$OUT/preload-$ARM.csv"
REMOTE_DIR="/tmp/nkpgo-preload-$ARM"

ssh -o BatchMode=yes "$REMOTE" "mkdir -p $REMOTE_DIR"
rsync -az "$SO_DIR/libnetkraft.so" "$SO_DIR/libnetkraft_preload.so" \
  "$SO_DIR/xdp_port_steer.bpf.o" "$SCRIPT_DIR/epoll_httpd.c" \
  "$REMOTE:$REMOTE_DIR/"
# Ship the soname symlink so the rpath=$ORIGIN lookup finds the library.
ssh -o BatchMode=yes "$REMOTE" \
  "ln -sf libnetkraft.so $REMOTE_DIR/libnetkraft.so.0 \
   && gcc -std=c17 -O2 -Wall -Wextra -o $REMOTE_DIR/epoll_httpd $REMOTE_DIR/epoll_httpd.c"

for ROUND in $(if [ -n "$ONLY_ROUND" ]; then echo "$ONLY_ROUND"; else seq 1 "$ROUNDS"; fi); do
  if [ -f "$CSV" ] && grep -q "^$ROUND,$ARM," "$CSV"; then
    echo "round $ROUND arm $ARM: already recorded, skipping"
    continue
  fi
  echo "round $ROUND arm $ARM: running wrk -t2 -c$CONNS -d${DURATION}s"
  ssh -o BatchMode=yes "$REMOTE" "sudo SRV_IF=nkp0 CLI_IF=nkp1 CLI_NS=nkp-cli \
    SRV_IP=10.97.0.2 CLI_IP=10.97.0.1 DIR=$REMOTE_DIR CONNS=$CONNS DUR=$DURATION \
    bash -s" <<'REMOTE_SCRIPT'
set -euo pipefail
SERVER_PID=""
cleanup() {
  [ -n "$SERVER_PID" ] && kill -TERM "$SERVER_PID" 2>/dev/null || true
  ip link del "$SRV_IF" 2>/dev/null || true
  ip netns del "$CLI_NS" 2>/dev/null || true
}
trap cleanup EXIT INT TERM
ip link del "$SRV_IF" 2>/dev/null || true
ip netns del "$CLI_NS" 2>/dev/null || true
ip netns add "$CLI_NS"
ip link add "$SRV_IF" type veth peer name "$CLI_IF"
ip link set "$CLI_IF" netns "$CLI_NS"
ip addr add "$SRV_IP/24" dev "$SRV_IF"
ip link set "$SRV_IF" up
ip netns exec "$CLI_NS" ip addr add "$CLI_IP/24" dev "$CLI_IF"
ip netns exec "$CLI_NS" ip link set lo up
ip netns exec "$CLI_NS" ip link set "$CLI_IF" up
ip netns exec "$CLI_NS" ip route add default via "$SRV_IP" dev "$CLI_IF" || true
ethtool -K "$SRV_IF" tx off rx off tso off gso off gro off >/dev/null 2>&1 || true
ip netns exec "$CLI_NS" ethtool -K "$CLI_IF" tx off rx off tso off gso off gro off >/dev/null 2>&1 || true
ip netns exec "$CLI_NS" ping -c 1 -W 1 "$SRV_IP" >/dev/null 2>&1 || true
LD_PRELOAD="$DIR/libnetkraft_preload.so" \
  NETKRAFT_BACKEND=xdp NETKRAFT_DEV="$SRV_IF" NETKRAFT_IP="$SRV_IP" \
  NETKRAFT_MASK=255.255.255.0 NETKRAFT_PORTS=3000 \
  NETKRAFT_BPF_OBJ="$DIR/xdp_port_steer.bpf.o" NETKRAFT_SPIN_US=50 \
  timeout $((DUR + 60)) "$DIR/epoll_httpd" 3000 >/tmp/nkpgo-server.log 2>&1 &
SERVER_PID=$!
URL="http://$SRV_IP:3000/user/health"
READY=0
for _ in $(seq 1 40); do
  CODE=$(ip netns exec "$CLI_NS" curl -s -o /dev/null --max-time 2 -w "%{http_code}" "$URL" || echo 000)
  if [ "$CODE" = "200" ]; then READY=1; break; fi
  sleep 0.25
done
if [ "$READY" != "1" ]; then
  echo "ERROR health timeout; server log tail:"
  tail -5 /tmp/nkpgo-server.log || true
  exit 1
fi
ip netns exec "$CLI_NS" wrk -t2 -c"$CONNS" -d"${DUR}s" --latency \
  "http://$SRV_IP:3000/user/42" > /tmp/nkpgo-wrk.log 2>&1
cat /tmp/nkpgo-wrk.log
REMOTE_SCRIPT
  ssh -o BatchMode=yes "$REMOTE" "cat /tmp/nkpgo-wrk.log" > "$OUT/preload-$ARM-round$ROUND-wrk.log"
  REQ_S=$(sed -n 's/.*Requests\/sec: *\([0-9.]*\).*/\1/p' "$OUT/preload-$ARM-round$ROUND-wrk.log" | head -1)
  P50=$(sed -n -E 's/^[[:space:]]*50%[[:space:]]+([0-9.]+)(us|ms|s).*/\1\2/p' "$OUT/preload-$ARM-round$ROUND-wrk.log" | head -1)
  P99=$(sed -n -E 's/^[[:space:]]*99%[[:space:]]+([0-9.]+)(us|ms|s).*/\1\2/p' "$OUT/preload-$ARM-round$ROUND-wrk.log" | head -1)
  NON2XX=$(sed -n 's/.*Non-2xx or 3xx responses: \([0-9]*\).*/\1/p' "$OUT/preload-$ARM-round$ROUND-wrk.log" | head -1)
  SOCKERR=$(sed -n 's/.*Socket errors:.*(\([0-9]*\)).*/\1/p' "$OUT/preload-$ARM-round$ROUND-wrk.log" | head -1)
  if [ -z "$SOCKERR" ]; then
    # This wrk build prints "connect N, read N, write N, timeout N"
    # with no parenthesized total. Sum the four counts instead.
    SOCKERR=$(grep -m1 'Socket errors:' "$OUT/preload-$ARM-round$ROUND-wrk.log" \
      | grep -oE '[0-9]+' | awk '{s += $1} END {print s + 0}')
  fi
  [ -n "$REQ_S" ] || { echo "round $ROUND: no wrk result" >&2; exit 1; }
  echo "$ROUND,$ARM,$REQ_S,${P50/ /},${P99/ /},${NON2XX:-0},${SOCKERR:-0}" >> "$CSV"
done
echo "CSV: $CSV"
column -s, -t "$CSV"

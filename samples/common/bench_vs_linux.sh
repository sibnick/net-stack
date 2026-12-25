#!/usr/bin/env bash
# Shared NetKraft vs Linux QEMU/KVM dual-stack (IPv4 + IPv6) HTTP benchmark
# harness [Ticket 479290801a].
#
# Usage: ../common/bench_vs_linux.sh <sample_dir>
# Reads sample defaults from <sample_dir>/sample.env.
set -euo pipefail

unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY

SAMPLE_DIR=$(CDPATH= cd -- "${1:-$PWD}" && pwd)

_CALLER_NK_BIN="${NK_BIN:-}"
_CALLER_NK_INITRD="${NK_INITRD:-}"
_CALLER_LINUX_KERNEL="${LINUX_KERNEL:-}"
_CALLER_LINUX_BASE_INITRD="${LINUX_BASE_INITRD:-}"
_CALLER_LINUX_INITRD="${LINUX_INITRD:-}"
_CALLER_OUT_DIR="${OUT_DIR:-}"
_CALLER_DUR="${DUR:-}"
_CALLER_WARMUP="${WARMUP:-}"
_CALLER_BENCH_PROTOS="${BENCH_PROTOS:-}"

if [ -f "$SAMPLE_DIR/sample.env" ]; then
  # shellcheck disable=SC1091
  . "$SAMPLE_DIR/sample.env"
fi

SAMPLE_NAME="${SAMPLE_NAME:-$(basename "$SAMPLE_DIR")}"
BENCH_TITLE="${BENCH_TITLE:-$SAMPLE_NAME}"
EMBED_INITRD="${EMBED_INITRD:-0}"
GUEST_PORT="${GUEST_PORT:-3000}"
APP_ARGS="${APP_ARGS:-}"
LINUX_EXEC="${LINUX_EXEC:-$APP_ARGS}"
LINUX_ENV="${LINUX_ENV:-}"
BENCH_PROTOS="${_CALLER_BENCH_PROTOS:-${BENCH_PROTOS:-ipv4 ipv6}}"

NK_BIN="${_CALLER_NK_BIN:-$SAMPLE_DIR/workdir/build/elfloader_qemu-x86_64}"
NK_INITRD="${_CALLER_NK_INITRD:-$SAMPLE_DIR/workdir/initrd.cpio}"
LINUX_KERNEL="${_CALLER_LINUX_KERNEL:-/home/nikolay/projects/task/ticket-4e5a9bc1f5/assets/vmlinuz-6.8.0-151-generic}"
LINUX_BASE_INITRD="${_CALLER_LINUX_BASE_INITRD:-/home/nikolay/projects/task/ticket-4e5a9bc1f5/assets/initrd-nginx-w1.img}"
LINUX_INITRD="${_CALLER_LINUX_INITRD:-/tmp/${SAMPLE_NAME}-bench/initrd-${SAMPLE_NAME}.img}"
WRK="${WRK:-$(command -v wrk || echo /home/nikolay/bin/wrk)}"
OUT_DIR="${_CALLER_OUT_DIR:-/tmp/${SAMPLE_NAME}-bench/run-$(date +%Y%m%d-%H%M%S)}"
DUR="${_CALLER_DUR:-15s}"
WARMUP="${_CALLER_WARMUP:-3s}"

mkdir -p "$OUT_DIR/logs" "$OUT_DIR/results" "$(dirname "$LINUX_INITRD")"

# Build a minimal dual-stack Linux initrd overlaying the sample's rootfs.
build_linux_initrd() {
  local tmp="/tmp/${SAMPLE_NAME}-bench/linux-rootfs-$$"
  rm -rf "$tmp" && mkdir -p "$tmp"
  ( cd "$tmp" && (zcat "$LINUX_BASE_INITRD" 2>/dev/null || cat "$LINUX_BASE_INITRD") | cpio -idmu --quiet 2>/dev/null )
  for d in usr/bin usr/lib usr/local/lib lib app; do
    if [ -d "$SAMPLE_DIR/workdir/rootfs/$d" ]; then
      mkdir -p "$tmp/$d"
      cp -a "$SAMPLE_DIR/workdir/rootfs/$d/." "$tmp/$d/"
    fi
  done
  cat > "$tmp/init" <<INITEOF
#!/bin/sh
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sys /sys 2>/dev/null
mount -t devtmpfs dev /dev 2>/dev/null
mount -t tmpfs tmpfs /run 2>/dev/null
exec < /dev/console > /dev/console 2>&1
busybox hostname vm
ip link set lo up
ip link set eth0 up 2>/dev/null || true
ip addr add 10.0.2.15/24 dev eth0 2>/dev/null || true
ip route add default via 10.0.2.2 2>/dev/null || true
ip -6 addr add fd00::15/64 dev eth0 nodad 2>/dev/null || true
ip -6 route add default via fd00::2 2>/dev/null || true
busybox ping -6 -c 1 -W 1 fd00::2 >/dev/null 2>&1 || true
${LINUX_ENV}
exec ${LINUX_EXEC}
INITEOF
  chmod 0755 "$tmp/init"
  ( cd "$tmp" && find . -mindepth 1 | sort | cpio -o -H newc --quiet | gzip -1 ) > "$LINUX_INITRD"
  rm -rf "$tmp"
}

if [ ! -f "$LINUX_INITRD" ]; then
  echo "Building minimal Linux dual-stack initrd -> $LINUX_INITRD ..."
  build_linux_initrd
fi

TSV="$OUT_DIR/results.tsv"
printf 'proto\tcase\tcell\tconns\tdur\tready_s\treq_s\ttotal_reqs\tp50\tp99\tnon2xx\tsocket_errors\tcrash\n' > "$TSV"

cat > "$OUT_DIR/post.lua" <<'EOF'
wrk.method = "POST"
wrk.headers["Content-Length"] = "0"
EOF

vm_pid=""
passt_pid=""
passt_sock=""
cleanup() {
  if [[ -n "${vm_pid:-}" ]] && kill -0 "$vm_pid" 2>/dev/null; then
    kill "$vm_pid" 2>/dev/null || true
    wait "$vm_pid" 2>/dev/null || true
  fi
  if [[ -n "${passt_pid:-}" ]] && kill -0 "$passt_pid" 2>/dev/null; then
    kill "$passt_pid" 2>/dev/null || true
    wait "$passt_pid" 2>/dev/null || true
  fi
  if [[ -n "${passt_sock:-}" ]]; then
    rm -f "$passt_sock"
  fi
  vm_pid=""
  passt_pid=""
  passt_sock=""
}
trap cleanup EXIT INT TERM

start_passt() {
  local p4=$1 p6=$2
  passt_sock="$OUT_DIR/passt-${p4}.sock"
  rm -f "$passt_sock"
  passt -1 -f -q \
    -s "$passt_sock" \
    -m 1500 \
    -a 10.0.2.15 -n 24 -g 10.0.2.2 \
    -a fd00::15 -g fd00::2 \
    -t "127.0.0.1/${p4}:${GUEST_PORT}" \
    -t "::1/${p6}:${GUEST_PORT}" \
    </dev/null >/dev/null 2>&1 &
  passt_pid=$!
  local i=0
  while [ ! -S "$passt_sock" ] && [ $i -lt 50 ]; do
    sleep 0.05
    i=$((i + 1))
  done
}

boot_nk() {
  local p4=$1 p6=$2 ser=$3
  start_passt "$p4" "$p6"
  local -a extra=()
  if [ "$EMBED_INITRD" = "0" ]; then
    extra+=(-initrd "$NK_INITRD")
  fi
  if [ -n "$APP_ARGS" ]; then
    extra+=(-append "$APP_ARGS")
  fi
  qemu-system-x86_64 -machine pc,accel=kvm -cpu host -smp 1 -m 2048M -display none \
    -no-reboot -monitor none -serial "file:$ser" \
    -kernel "$NK_BIN" \
    "${extra[@]}" \
    -netdev "stream,id=n0,server=off,addr.type=unix,addr.path=$passt_sock" \
    -device "virtio-net-pci,netdev=n0,mac=52:54:00:12:34:56" \
    </dev/null >"$ser.qemu.err" 2>&1 &
  vm_pid=$!
}

boot_linux() {
  local p4=$1 p6=$2 ser=$3
  start_passt "$p4" "$p6"
  qemu-system-x86_64 -machine pc,accel=kvm -cpu host -smp 1 -m 2048M -display none \
    -no-reboot -monitor none -serial "file:$ser" \
    -kernel "$LINUX_KERNEL" \
    -initrd "$LINUX_INITRD" \
    -append "console=ttyS0,115200n8 net.ifnames=0 loglevel=3" \
    -netdev "stream,id=n0,server=off,addr.type=unix,addr.path=$passt_sock" \
    -device "virtio-net-pci,netdev=n0,mac=52:54:00:12:34:56" \
    </dev/null >"$ser.qemu.err" 2>&1 &
  vm_pid=$!
}

port="${BASE_PORT:-18800}"

run_cell() {
  local proto=$1 case_name=$2 path=$3 method=$4 conns=$5 cell=$6 boot_fn=$7
  local p4=$port p6=$((port + 1))
  local tag="${proto}-${case_name}-${cell}-c${conns}"
  local ser="$OUT_DIR/logs/${tag}.log"
  local w="$OUT_DIR/results/${tag}.wrk"
  local url curl_flag
  if [ "$proto" = "ipv6" ]; then
    url="http://[::1]:${p6}${path}"
    curl_flag="-6"
  else
    url="http://127.0.0.1:${p4}${path}"
    curl_flag="-4"
  fi

  $boot_fn "$p4" "$p6" "$ser"
  local t0=$SECONDS ready=-1 end=$((SECONDS + 45))
  while [ $SECONDS -lt $end ]; do
    if ! kill -0 "$vm_pid" 2>/dev/null; then break; fi
    local code
    code=$(curl --noproxy '*' "$curl_flag" -s -m 1 -o /dev/null -w '%{http_code}' \
      "$([ "$proto" = "ipv6" ] && echo "http://[::1]:${p6}/" || echo "http://127.0.0.1:${p4}/")" 2>/dev/null || true)
    if [ "$code" = "200" ]; then
      ready=$((SECONDS - t0))
      break
    fi
    sleep 0.2
  done

  if [ "$ready" = "-1" ]; then
    printf '%s\t%s\t%s\t%s\t%s\t-1\t0\t0\t-\t-\t0\tboot-fail\tyes\n' \
      "$proto" "$case_name" "$cell" "$conns" "$DUR" >> "$TSV"
    echo "  [$tag] BOOT FAIL"
    cleanup
    port=$((port + 2))
    return
  fi

  if [ "$method" = "POST" ]; then
    curl --noproxy '*' "$curl_flag" -sf -X POST "$url" >/dev/null
    "$WRK" -t2 -c16 -d"$WARMUP" -s "$OUT_DIR/post.lua" "$url" >/dev/null 2>&1 || true
    "$WRK" -t4 -c"$conns" -d"$DUR" --latency -s "$OUT_DIR/post.lua" "$url" >"$w" 2>&1 || true
  else
    curl --noproxy '*' "$curl_flag" -sf "$url" >/dev/null
    "$WRK" -t2 -c16 -d"$WARMUP" "$url" >/dev/null 2>&1 || true
    "$WRK" -t4 -c"$conns" -d"$DUR" --latency "$url" >"$w" 2>&1 || true
  fi

  local reqs total p50 p99 n2 ec crash
  reqs=$(grep -oP 'Requests/sec:\s+\K[\d.]+' "$w" | head -n1 || true); reqs=${reqs:-0}
  total=$(grep -oP '^\s*\K[\d,]+(?= requests in)' "$w" | head -n1 | tr -d ',' || true); total=${total:-0}
  p50=$(grep -oP '^\s+50%\s+\K\S+' "$w" | head -n1 || true); p50=${p50:--}
  p99=$(grep -oP '^\s+99%\s+\K\S+' "$w" | head -n1 || true); p99=${p99:--}
  n2=$(grep -oP 'Non-2xx or 3xx responses: \K\d+' "$w" | head -n1 || true); n2=${n2:-0}
  ec=$(grep -oP 'Socket errors: \K.*' "$w" | head -n1 || true); ec=${ec:-none}

  cleanup
  sleep 1

  if grep -Eqi 'Unikraft Crash|Assertion failure|SIGFAULT|panic|Fatal' "$ser" 2>/dev/null; then
    crash=yes
  else
    crash=no
  fi

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$proto" "$case_name" "$cell" "$conns" "$DUR" "$ready" "$reqs" "$total" "$p50" "$p99" "$n2" "$ec" "$crash" >> "$TSV"
  echo "  [$tag] req/s=$reqs p50=$p50 p99=$p99 non2xx=$n2 err=[$ec] crash=$crash"
  port=$((port + 2))
}

echo "=== $BENCH_TITLE NetKraft vs Linux Benchmark ==="
echo "OUT_DIR=$OUT_DIR  DUR=$DUR  WARMUP=$WARMUP  load=$(cut -d' ' -f1 /proc/loadavg)"

for proto in $BENCH_PROTOS; do
  echo ""
  echo "================ $proto ================"
  for c in 32 64 256; do
    echo "--- $proto GET / (c=$c) ---"
    run_cell "$proto" "get-root" "/" "GET" "$c" "netkraft" boot_nk
    run_cell "$proto" "get-root" "/" "GET" "$c" "linux"    boot_linux
  done

  echo "--- $proto GET /user/alice (c=64) ---"
  run_cell "$proto" "get-user" "/user/alice" "GET" 64 "netkraft" boot_nk
  run_cell "$proto" "get-user" "/user/alice" "GET" 64 "linux"    boot_linux

  echo "--- $proto POST /user (c=64) ---"
  run_cell "$proto" "post-user" "/user" "POST" 64 "netkraft" boot_nk
  run_cell "$proto" "post-user" "/user" "POST" 64 "linux"    boot_linux
done

echo ""
echo "=== SUMMARY ($TSV) ==="
column -t -s $'\t' "$TSV"

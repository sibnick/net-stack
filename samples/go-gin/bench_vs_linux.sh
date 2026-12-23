#!/usr/bin/env bash
# Go Gin NetKraft vs Linux QEMU/KVM user-net benchmark.
# Runs the exact same static PIE go-gin binary on NetKraft (Unikraft) and
# minimal Linux (vmlinuz-6.8.0-151-generic + initrd-go-gin.img), serially,
# with a fresh VM per cell.
set -euo pipefail

unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
NK_BIN="${NK_BIN:-$SAMPLE_DIR/workdir/build/elfloader_qemu-x86_64}"
LINUX_KERNEL="${LINUX_KERNEL:-/home/nikolay/projects/task/ticket-4e5a9bc1f5/assets/vmlinuz-6.8.0-151-generic}"
LINUX_INITRD="${LINUX_INITRD:-/tmp/go-gin-bench/initrd-go-gin.img}"
WRK="${WRK:-$(command -v wrk || echo /home/nikolay/bin/wrk)}"
OUT_DIR="${OUT_DIR:-/tmp/go-gin-bench/run-$(date +%Y%m%d-%H%M%S)}"
DUR="${DUR:-15s}"
WARMUP="${WARMUP:-3s}"

mkdir -p "$OUT_DIR/logs" "$OUT_DIR/results"
TSV="$OUT_DIR/results.tsv"
printf 'case\tcell\tconns\tdur\tready_s\treq_s\ttotal_reqs\tp50\tp99\tnon2xx\tsocket_errors\tcrash\n' > "$TSV"

cat > "$OUT_DIR/post.lua" <<'EOF'
wrk.method = "POST"
wrk.headers["Content-Length"] = "0"
EOF

vm_pid=""
cleanup() {
  if [[ -n "${vm_pid:-}" ]] && kill -0 "$vm_pid" 2>/dev/null; then
    kill "$vm_pid" 2>/dev/null || true
    wait "$vm_pid" 2>/dev/null || true
  fi
  vm_pid=""
}
trap cleanup EXIT INT TERM

boot_nk() {
  local port=$1 ser=$2
  qemu-system-x86_64 -machine pc,accel=kvm -cpu host -smp 1 -m 2048M -display none \
    -no-reboot -monitor none -serial "file:$ser" \
    -kernel "$NK_BIN" -append "go-gin" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${port}-:3000" \
    -device "virtio-net-pci,netdev=n0" \
    </dev/null >"$ser.qemu.err" 2>&1 &
  vm_pid=$!
}

boot_linux() {
  local port=$1 ser=$2
  qemu-system-x86_64 -machine pc,accel=kvm -cpu host -smp 1 -m 2048M -display none \
    -no-reboot -monitor none -serial "file:$ser" \
    -kernel "$LINUX_KERNEL" \
    -initrd "$LINUX_INITRD" \
    -append "console=ttyS0,115200n8 net.ifnames=0 loglevel=3" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${port}-:3000" \
    -device virtio-net-pci,netdev=n0 \
    </dev/null >"$ser.qemu.err" 2>&1 &
  vm_pid=$!
}

port=18700

run_cell() {
  local case_name=$1 path=$2 method=$3 conns=$4 cell=$5 boot_fn=$6
  local tag="${case_name}-${cell}-c${conns}"
  local ser="$OUT_DIR/logs/${tag}.log"
  local w="$OUT_DIR/results/${tag}.wrk"

  $boot_fn "$port" "$ser"
  local t0=$SECONDS ready=-1 end=$((SECONDS + 45))
  while [ $SECONDS -lt $end ]; do
    if ! kill -0 "$vm_pid" 2>/dev/null; then break; fi
    local code
    code=$(curl --noproxy '*' -s -m 1 -o /dev/null -w '%{http_code}' "http://127.0.0.1:${port}/" 2>/dev/null || true)
    if [ "$code" = "200" ]; then
      ready=$((SECONDS - t0))
      break
    fi
    sleep 0.2
  done

  if [ "$ready" = "-1" ]; then
    printf '%s\t%s\t%s\t%s\t-1\t0\t0\t-\t-\t0\tboot-fail\tyes\n' "$case_name" "$cell" "$conns" "$DUR" >> "$TSV"
    cleanup
    port=$((port + 1))
    return
  fi

  # Verify target endpoint before measurement
  if [ "$method" = "POST" ]; then
    curl --noproxy '*' -sf -X POST "http://127.0.0.1:${port}${path}" >/dev/null
    "$WRK" -t2 -c16 -d"$WARMUP" -s "$OUT_DIR/post.lua" "http://127.0.0.1:${port}${path}" >/dev/null 2>&1 || true
    "$WRK" -t4 -c"$conns" -d"$DUR" --latency -s "$OUT_DIR/post.lua" "http://127.0.0.1:${port}${path}" >"$w" 2>&1 || true
  else
    curl --noproxy '*' -sf "http://127.0.0.1:${port}${path}" >/dev/null
    "$WRK" -t2 -c16 -d"$WARMUP" "http://127.0.0.1:${port}${path}" >/dev/null 2>&1 || true
    "$WRK" -t4 -c"$conns" -d"$DUR" --latency "http://127.0.0.1:${port}${path}" >"$w" 2>&1 || true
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

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$case_name" "$cell" "$conns" "$DUR" "$ready" "$reqs" "$total" "$p50" "$p99" "$n2" "$ec" "$crash" >> "$TSV"
  echo "  [$tag] req/s=$reqs p50=$p50 p99=$p99 non2xx=$n2 err=[$ec] crash=$crash"
  port=$((port + 1))
}

echo "=== Go Gin NetKraft vs Linux Benchmark ==="
echo "OUT_DIR=$OUT_DIR  DUR=$DUR  WARMUP=$WARMUP  load=$(cut -d' ' -f1 /proc/loadavg)"

for c in 32 64 256; do
  echo "--- GET / (c=$c) ---"
  run_cell "get-root" "/" "GET" "$c" "netkraft" boot_nk
  run_cell "get-root" "/" "GET" "$c" "linux"    boot_linux
done

echo "--- GET /user/alice (c=64) ---"
run_cell "get-user" "/user/alice" "GET" 64 "netkraft" boot_nk
run_cell "get-user" "/user/alice" "GET" 64 "linux"    boot_linux

echo "--- POST /user (c=64) ---"
run_cell "post-user" "/user" "POST" 64 "netkraft" boot_nk
run_cell "post-user" "/user" "POST" 64 "linux"    boot_linux

echo ""
echo "=== SUMMARY ($TSV) ==="
column -t -s $'\t' "$TSV"

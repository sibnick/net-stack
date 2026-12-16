#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="$(cd "$ROOT/../.." && pwd)"
UK_ROOT="${UK_ROOT:-$REPO/.unikraft/unikraft}"
UK_BUILD="${UK_BUILD:-$REPO/build/tfb-ena-qemu}"
HOST_PORT="${HOST_PORT:-18080}"
QEMU="${QEMU:-qemu-system-x86_64}"
KERNEL="$UK_BUILD/tfb-ena_qemu-x86_64"
LOG="${TFB_QEMU_LOG:-/tmp/opencode/tfb-ena-qemu.log}"

if [[ -r "$HOME/dlang/ldc-1.43.0/activate" ]]; then
  # The root gate uses LDC 1.43 for Unikraft D objects.
  # shellcheck disable=SC1091
  source "$HOME/dlang/ldc-1.43.0/activate"
fi

make -C "$ROOT" all \
  UK_ROOT="$UK_ROOT" \
  UK_BUILD="$UK_BUILD" \
  UK_DEFCONFIG=defconfig \
  TFB_SHARDS=1

test -x "$(command -v "$QEMU")" || {
  echo "QEMU executable not found: $QEMU" >&2
  exit 1
}

"$QEMU" \
  -machine q35 \
  -accel tcg \
  -cpu max \
  -smp 1 \
  -m 1G \
  -display none \
  -monitor none \
  -no-reboot \
  -kernel "$KERNEL" \
  -serial "file:$LOG" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${HOST_PORT}-:8080" \
  -device virtio-net-pci,netdev=net0,csum=off,gso=off,guest_csum=off,guest_tso4=off,guest_tso6=off,host_tso4=off,host_tso6=off,guest_ecn=off,host_ecn=off &
QEMU_PID=$!

cleanup() {
  kill "$QEMU_PID" 2>/dev/null || true
  wait "$QEMU_PID" 2>/dev/null || true
}
trap cleanup EXIT

python3 "$ROOT/scripts/tfb_validate.py" 127.0.0.1 "$HOST_PORT"
sleep 2.2
python3 - "$LOG" <<'PY'
import re
import sys
from pathlib import Path

log = Path(sys.argv[1]).read_text(errors="replace")
if "tfb-ena: READY" not in log:
    raise SystemExit("QEMU guest did not report READY")
stats = re.findall(
    r"tfb-ena: core \d+ resplife n=(\d+) drop=(\d+) mod=(\d+) outev=(\d+)",
    log,
)
if not stats:
    raise SystemExit("QEMU log has no response-lifetime stats")
if max(int(row[0]) for row in stats) == 0:
    raise SystemExit("QEMU did not drain any response nodes")
if max(int(row[3]) for row in stats) == 0:
    print("QEMU log has no EPOLLOUT response retry:", file=sys.stderr)
    print("\n".join(log.splitlines()[-40:]), file=sys.stderr)
    raise SystemExit(1)
print("PASS QEMU drained response nodes and retried output on EPOLLOUT")
PY

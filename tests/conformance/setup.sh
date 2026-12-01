#!/usr/bin/env bash
# Build the pinned harness image for the Phase 7 wire suites (ticket
# 729b145583). Reads every pin from tools.lock, builds the image,
# then verifies the pins inside it. No sudo: podman runs rootless.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
lock() { sed -n "s/^${1}=//p" "${here}/tools.lock" | tail -1; }

base_image="$(lock base_image)"
image_name="$(lock image_name)"
packetdrill_repo="$(lock packetdrill_repo)"
packetdrill_revision="$(lock packetdrill_revision)"
packetdrill_binary="$(lock packetdrill_binary)"
tcpreq_repo="$(lock tcpreq_repo)"
tcpreq_revision="$(lock tcpreq_revision)"
scapy_repo="$(lock scapy_repo)"
scapy_revision="$(lock scapy_revision)"
scapy_version="$(lock scapy_version)"

command -v podman >/dev/null 2>&1 || {
    echo "SETUP FAIL: podman is not installed" >&2
    exit 1
}

echo "SETUP: building ${image_name} from ${base_image}"
podman build \
    --build-arg "BASE_IMAGE=${base_image}" \
    --build-arg "PACKETDRILL_REPO=${packetdrill_repo}" \
    --build-arg "PACKETDRILL_REVISION=${packetdrill_revision}" \
    --build-arg "PACKETDRILL_BINARY=${packetdrill_binary}" \
    --build-arg "TCPREQ_REPO=${tcpreq_repo}" \
    --build-arg "TCPREQ_REVISION=${tcpreq_revision}" \
    --build-arg "SCAPY_REPO=${scapy_repo}" \
    --build-arg "SCAPY_REVISION=${scapy_revision}" \
    -t "${image_name}" "${here}"

echo "SETUP: verifying pins inside ${image_name}"
# packetdrill has no --version flag; a bare run prints usage.
podman run --rm "${image_name}" sh -c \
    'command -v packetdrill >/dev/null && packetdrill 2>&1 | grep -qi usage'
# The vendored local active-open deviation is in the built tree
# (ticket 1b2416a05d).
podman run --rm "${image_name}" grep -q "netkraft: local active open" \
    /opt/packetdrill/gtests/net/packetdrill/run_packet.c
podman run --rm "${image_name}" /opt/venv/bin/python - \
    "${scapy_version}" <<'PY'
import sys
import scapy
want = sys.argv[1]
assert scapy.__version__ == want, f"scapy {scapy.__version__}, want {want}"
print("scapy", scapy.__version__, "ok")
PY
podman run --rm "${image_name}" /usr/local/bin/tcpreq -h >/dev/null
# The vendored SO_RCVBUFFORCE fallback is in the built tree
# (ticket e6b78483e2).
podman run --rm "${image_name}" grep -q "netkraft: the harness runs tcpreq" \
    /opt/tcpreq/tcpreq/net.py
podman run --rm "${image_name}" grep -q "netkraft: Python 3.10 removed the loop keyword" \
    /opt/tcpreq/tcpreq/__main__.py
podman run --rm "${image_name}" sh -c \
    'command -v ip nft ethtool tcpdump arping ping >/dev/null'
echo "SETUP OK: ${image_name}"
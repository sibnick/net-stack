#!/usr/bin/env bash
# Build the pinned harness images for the Phase 7 wire suites (tickets
# 729b145583 and 89e1009af9). Reads every pin from tools.lock, builds
# the harness image, verifies the pins inside it, then builds the QEMU
# variant on top of it for the unikernel tap gate. No sudo: podman runs
# rootless.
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
qemu_image_name="$(lock qemu_image_name)"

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
# -i is required: without it podman leaves stdin closed, python reads an
# empty script, and the pin check reports success without running.
podman run --rm -i "${image_name}" /opt/venv/bin/python - \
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

# The QEMU variant (ticket 89e1009af9) carries the emulator the tap
# gate boots the guest with, plus the same tools and venv the Scapy
# suite needs. It builds on the harness image, so no tool is built
# twice.
echo "SETUP: building ${qemu_image_name} from ${image_name}"
podman build \
    --build-arg "HARNESS_IMAGE=${image_name}" \
    -f "${here}/qemu/Containerfile" \
    -t "${qemu_image_name}" "${here}"

echo "SETUP: verifying the QEMU variant inside ${qemu_image_name}"
podman run --rm "${qemu_image_name}" sh -c \
    'qemu-system-x86_64 --version | head -1 && command -v bridge >/dev/null'
podman run --rm "${qemu_image_name}" python3 -c \
    'import scapy; print("scapy", scapy.__version__, "ok")'

# The nginx Test::Nginx variant (ticket 6bca1e55cab0) builds on the
# harness image the same way QEMU does. Its own script builds and
# verifies it so make test-nginx-suite can reuse the same steps.
bash "${here}/nginx/build-image.sh"

# The curl sw-suite variant (ticket 82729597d789) follows the same
# pattern: its own script builds and verifies the image so make
# test-curl-suite can reuse the same steps.
bash "${here}/curl/build-image.sh"

echo "SETUP OK: ${image_name}, ${qemu_image_name}, $(lock nginx_image_name), $(lock curl_image_name)"
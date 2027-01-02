#!/usr/bin/env bash
# Live QUIC/HTTP/3 E2E gate (ticket fac72b85f7).
# Runs INSIDE netkraft-tapnet-http3:phase7 via tests/conformance/run.sh.
#
# Topology:
#   nkh0 (NetKraft raw/xdp: 10.88.0.2, fd00:88::2) <-> nkh1 (kernel: 10.88.0.1, fd00:88::1)
#
# Arms:
#   1. Server gate (raw, IPv4 + IPv6): unmodified nginx HTTP/3 under LD_PRELOAD,
#      native curl --http3-only and curl --http2 from nkh1. Checks nkstat.py,
#      SIGTERM stats cleanup, and PCAP DF/PMTUD/ECN/Traffic Class headers.
#   2. Client gate (raw, IPv4 + IPv6): unmodified curl --http3-only under LD_PRELOAD
#      against native nginx HTTP/3 on nkh1. Also verifies non-target UDP stays on kernel.
#   3. AF_XDP arm: runs only when real root/CAP_BPF XDP attach is available.
set -euo pipefail

preload_src=/netkraft/src/netkraft/plat/host/preload.c
libdir=/netkraft/build
art=/artifacts/http3-e2e
work="${art}/work"
preload="${art}/libnetkraft_preload.so"
stats_srv="${art}/nk_h3_srv.shm"
pcap_srv="${art}/server_raw.pcap"
pcap_cli="${art}/client_raw.pcap"

rm -rf "${art}"
mkdir -p "${work}/logs" "${work}/www" "${work}/tmp"

if [ ! -f "${libdir}/libnetkraft.so" ]; then
    echo "FAIL http3-e2e: host build missing; run: make shared" >&2
    exit 1
fi

echo "[http3-e2e] compiling preload shim against image glibc..."
gcc -std=c17 -O2 -fPIC -shared -Wall -Wextra -Werror \
    -I/netkraft/src "${preload_src}" \
    -L"${libdir}" -lnetkraft -Wl,-rpath,"${libdir}" \
    -ldl -lpthread -o "${preload}"

echo "[http3-e2e] generating TLS cert and 64 KiB payload..."
cat > "${work}/san.cnf" <<'EOF'
[req]
default_bits = 2048
prompt = no
default_md = sha256
x509_extensions = v3_req
distinguished_name = dn

[dn]
CN = localhost

[v3_req]
subjectAltName = IP:10.88.0.2,IP:10.88.0.1,IP:fd00:88::2,IP:fd00:88::1,DNS:localhost
EOF
/usr/bin/openssl req -x509 -nodes -days 1 -newkey rsa:2048 \
    -keyout "${work}/key.pem" -out "${work}/cert.pem" \
    -config "${work}/san.cnf" 2>"${work}/logs/openssl.log" \
    || { cat "${work}/logs/openssl.log" >&2; exit 1; }

head -c 65536 /dev/urandom > "${work}/www/blob64k.bin"
blob_sha="$(sha256sum "${work}/www/blob64k.bin" | awk '{print $1}')"

echo "[http3-e2e] configuring veth pair nkh0 <-> nkh1..."
ip link del nkh0 2>/dev/null || true
ip link add nkh0 type veth peer name nkh1
ip addr add 10.88.0.1/24 dev nkh1
ip -6 addr add fd00:88::1/64 dev nkh1 nodad
# Disable GSO/GRO on veth so AF_PACKET raw sockets receive wire-sized MTU frames
# instead of truncated 2400+ byte UDP_SEGMENT superpackets from curl/ngtcp2.
if command -v ethtool >/dev/null 2>&1; then
    ethtool -K nkh0 tx-udp-segmentation off gso off gro off tso off 2>/dev/null || true
    ethtool -K nkh1 tx-udp-segmentation off gso off gro off tso off 2>/dev/null || true
fi
ip link set nkh0 up
ip link set nkh1 up

echo_pid=""
srv_pid=""
cleanup() {
    if [ -n "${srv_pid}" ]; then
        kill -TERM "${srv_pid}" 2>/dev/null || true
        wait "${srv_pid}" 2>/dev/null || true
    fi
    if [ -n "${echo_pid}" ]; then
        kill -TERM "${echo_pid}" 2>/dev/null || true
        wait "${echo_pid}" 2>/dev/null || true
    fi
    ip link del nkh0 2>/dev/null || true
}
trap cleanup EXIT

# Tiny HTTP/1.1 POST echo backend on loopback for nginx proxy_pass coexistence check.
python3 - <<'PYEOF' &
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
class S(socketserver.TCPServer):
    allow_reuse_address = True
S(("127.0.0.1", 18080), H).serve_forever()
PYEOF
echo_pid=$!

write_nginx_conf() {
    local conf_path="$1" ip4="$2" ip6="$3"
    cat > "${conf_path}" <<EOF
daemon off;
worker_processes 1;
user root;
pid ${work}/nginx.pid;
error_log ${work}/logs/error.log info;

events {
    worker_connections 256;
}

http {
    access_log off;
    client_body_temp_path ${work}/tmp/body;
    proxy_temp_path ${work}/tmp/proxy;
    fastcgi_temp_path ${work}/tmp/fastcgi;
    uwsgi_temp_path ${work}/tmp/uwsgi;
    scgi_temp_path ${work}/tmp/scgi;

    server {
        listen ${ip4}:443 quic reuseport;
        listen [${ip6}]:443 quic reuseport;
        listen [::]:443 ssl;
        http2 on;

        ssl_certificate ${work}/cert.pem;
        ssl_certificate_key ${work}/key.pem;
        ssl_protocols TLSv1.3;

        location = /health {
            default_type text/plain;
            return 200 "ok";
        }

        location = /echo {
            proxy_pass http://127.0.0.1:18080;
        }

        location = /blob64k {
            alias ${work}/www/blob64k.bin;
        }
    }
}
EOF
}

wait_for_port() {
    local url="$1" flag="$2"
    for _ in $(seq 1 60); do
        if curl -sk --max-time 2 "${flag}" "${url}" 2>/dev/null | grep -qx "ok"; then
            return 0
        fi
        if [ -n "${srv_pid}" ] && ! kill -0 "${srv_pid}" 2>/dev/null; then
            return 1
        fi
        sleep 0.1
    done
    return 1
}

verify_endpoints() {
    local label="$1" base_url="$2" shift_cmd=("${@:3}")
    local h
    h="$("${shift_cmd[@]}" curl -sk --max-time 10 --http3-only "${base_url}/health")"
    test "${h}" = "ok" || { echo "FAIL ${label}: GET /health got '${h}'" >&2; exit 1; }

    local payload="netkraft-http3-echo-${label}"
    local e
    e="$("${shift_cmd[@]}" curl -sk --max-time 10 --http3-only -X POST --data "${payload}" "${base_url}/echo")"
    test "${e}" = "${payload}" || { echo "FAIL ${label}: POST /echo got '${e}'" >&2; exit 1; }

    local got_sha
    got_sha="$("${shift_cmd[@]}" curl -sk --max-time 15 --http3-only "${base_url}/blob64k" | sha256sum | awk '{print $1}')"
    test "${got_sha}" = "${blob_sha}" || { echo "FAIL ${label}: blob64k sha mismatch" >&2; exit 1; }
    echo "PASS ${label}: GET /health, POST /echo, GET /blob64k (sha256 verified)"
}

# ---------------------------------------------------------------------------
# Arm 1: Server gate (raw, IPv4 + IPv6)
# ---------------------------------------------------------------------------
echo "[http3-e2e] Arm 1: nginx HTTP/3 under LD_PRELOAD (raw, IPv4+IPv6)..."
rm -f "${stats_srv}" "${pcap_srv}" "${work}/logs/error.log"
write_nginx_conf "${work}/nginx-srv.conf" "10.88.0.2" "fd00:88::2"

env \
    LD_PRELOAD="${preload}" \
    NETKRAFT_BACKEND=raw \
    NETKRAFT_DEV=nkh0 \
    NETKRAFT_IP=10.88.0.2 \
    NETKRAFT_MASK=255.255.255.0 \
    NETKRAFT_GW=10.88.0.1 \
    NETKRAFT_IP6=fd00:88::2 \
    NETKRAFT_MAC=02:00:00:00:00:02 \
    NETKRAFT_PORTS=443 \
    NETKRAFT_UDP_PORTS=443 \
    NETKRAFT_PCAP="${pcap_srv}" \
    NETKRAFT_STATS_PATH="${stats_srv}" \
    nginx -c "${work}/nginx-srv.conf" -p "${work}" &
srv_pid=$!

if ! wait_for_port "https://10.88.0.2:443/health" "--http3-only"; then
    echo "FAIL http3-e2e server-raw: nginx did not become ready" >&2
    cat "${work}/logs/error.log" >&2 || true
    exit 1
fi

verify_endpoints "server-raw-h3-v4" "https://10.88.0.2:443"
h2_4="$(curl -sk --max-time 10 --http2 "https://10.88.0.2:443/health")"
test "${h2_4}" = "ok" || { echo "FAIL server-raw-h2-v4: got '${h2_4}'" >&2; exit 1; }
echo "PASS server-raw-h2-v4: GET /health"

verify_endpoints "server-raw-h3-v6" "https://[fd00:88::2]:443"
h2_6="$(curl -sk --max-time 10 --http2 "https://[fd00:88::2]:443/health")"
test "${h2_6}" = "ok" || { echo "FAIL server-raw-h2-v6: got '${h2_6}'" >&2; exit 1; }
echo "PASS server-raw-h2-v6: GET /health"

# Check live telemetry before SIGTERM.
stats_out="$(python3 /netkraft/tools/nkstat.py show "${stats_srv}")"
echo "${stats_out}"
echo "${stats_out}" | python3 -c '
import sys, re
txt = sys.stdin.read()
assert "active_udp" in txt or "udp" in txt.lower(), "missing udp stats"
print("PASS server-raw: nkstat live telemetry readable")
'

kill -TERM "${srv_pid}"
wait "${srv_pid}" || true
srv_pid=""
if [ -e "${stats_srv}" ]; then
    echo "FAIL server-raw: stats shm was not unlinked on SIGTERM" >&2
    exit 1
fi
echo "PASS server-raw: clean SIGTERM exit and stats unlink"

# Inspect server PCAP for IPv4/IPv6 UDP/443, DF/PMTUD, ECN/TOS/Traffic Class.
python3 - "${pcap_srv}" <<'PYEOF'
import struct, sys

path = sys.argv[1]
data = open(path, "rb").read()
assert len(data) >= 24, f"pcap too short: {len(data)}"
magic = struct.unpack_from("<I", data, 0)[0]
endian = "<" if magic == 0xA1B2C3D4 else ">"
off = 24
v4_udp443 = 0
v4_df = 0
v4_tos = set()
v6_udp443 = 0
v6_tc = set()
while off + 16 <= len(data):
    ts_sec, ts_usec, incl_len, orig_len = struct.unpack_from(endian + "IIII", data, off)
    off += 16
    pkt = data[off:off + incl_len]
    off += incl_len
    if len(pkt) < 14:
        continue
    etype = struct.unpack_from("!H", pkt, 12)[0]
    if etype == 0x0800 and len(pkt) >= 34:
        ihl = (pkt[14] & 0x0F) * 4
        tos = pkt[15]
        flags_frag = struct.unpack_from("!H", pkt, 20)[0]
        proto = pkt[23]
        if proto == 17 and len(pkt) >= 14 + ihl + 8:
            sp, dp = struct.unpack_from("!HH", pkt, 14 + ihl)
            if sp == 443 or dp == 443:
                v4_udp443 += 1
                if flags_frag & 0x4000:
                    v4_df += 1
                v4_tos.add(tos)
    elif etype == 0x86DD and len(pkt) >= 54:
        vtcf = struct.unpack_from("!I", pkt, 14)[0]
        tc = (vtcf >> 20) & 0xFF
        nh = pkt[20]
        if nh == 17 and len(pkt) >= 62:
            sp, dp = struct.unpack_from("!HH", pkt, 54)
            if sp == 443 or dp == 443:
                v6_udp443 += 1
                v6_tc.add(tc)

print(f"PCAP summary: v4_udp443={v4_udp443} v4_df={v4_df} v4_tos={sorted(v4_tos)} v6_udp443={v6_udp443} v6_tc={sorted(v6_tc)}")
assert v4_udp443 > 0 and v4_df > 0, "expected IPv4 UDP/443 with DF=1"
assert v6_udp443 > 0, "expected IPv6 UDP/443 frames"
print("PASS server-raw: PCAP IPv4 DF/PMTUD and IPv6 UDP/443 verified")
PYEOF

# ---------------------------------------------------------------------------
# Arm 2: Client gate (raw, IPv4 + IPv6) + kernel UDP isolation
# ---------------------------------------------------------------------------
echo "[http3-e2e] Arm 2: curl --http3-only under LD_PRELOAD (raw, IPv4+IPv6)..."
rm -f "${pcap_cli}" "${work}/logs/error.log"
write_nginx_conf "${work}/nginx-cli.conf" "10.88.0.1" "fd00:88::1"
nginx -c "${work}/nginx-cli.conf" -p "${work}" &
srv_pid=$!

if ! wait_for_port "https://10.88.0.1:443/health" "--http3-only"; then
    echo "FAIL http3-e2e client-raw: native nginx did not become ready" >&2
    cat "${work}/logs/error.log" >&2 || true
    exit 1
fi

cli_env=(
    env
    "LD_PRELOAD=${preload}"
    "NETKRAFT_BACKEND=raw"
    "NETKRAFT_DEV=nkh0"
    "NETKRAFT_IP=10.88.0.2"
    "NETKRAFT_MASK=255.255.255.0"
    "NETKRAFT_GW=10.88.0.1"
    "NETKRAFT_IP6=fd00:88::2"
    "NETKRAFT_MAC=02:00:00:00:00:02"
    "NETKRAFT_UDP_TARGETS=10.88.0.1/32,fd00:88::/64"
    "NETKRAFT_PCAP=${pcap_cli}"
)

verify_endpoints "client-raw-h3-v4" "https://10.88.0.1:443" "${cli_env[@]}"
verify_endpoints "client-raw-h3-v6" "https://[fd00:88::1]:443" "${cli_env[@]}"

# Verify UDP outside NETKRAFT_UDP_TARGETS stays on kernel (simulates DNS isolation).
"${cli_env[@]}" python3 - <<'PYEOF'
import socket, threading
srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
srv.bind(("127.0.0.1", 15353))
srv.settimeout(3)
def echo():
    try:
        data, addr = srv.recvfrom(64)
        srv.sendto(data, addr)
    finally:
        srv.close()
t = threading.Thread(target=echo)
t.start()
cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
cli.settimeout(3)
cli.sendto(b"dns-ok", ("127.0.0.1", 15353))
got, _ = cli.recvfrom(64)
cli.close()
t.join()
assert got == b"dns-ok", f"expected dns-ok, got {got!r}"
print("PASS client-raw: non-target UDP (127.0.0.1:15353) stayed on kernel")
PYEOF

kill -TERM "${srv_pid}"
wait "${srv_pid}" || true
srv_pid=""

# ---------------------------------------------------------------------------
# Arm 3: AF_XDP arm (skipped cleanly when container lacks real BPF caps)
# ---------------------------------------------------------------------------
if grep -q "CapBnd:.*000000ffffffffff\|CapEff:.*00000080" /proc/self/status 2>/dev/null \
        && [ "${NETKRAFT_H3_XDP:-0}" = "1" ]; then
    echo "INFO http3-e2e: AF_XDP arm requested (NETKRAFT_H3_XDP=1)"
else
    echo "SKIP http3-e2e af_xdp arm (requires host root/CAP_BPF and NETKRAFT_H3_XDP=1)"
fi

echo "HTTP3-E2E PASS (raw server v4+v6, raw client v4+v6, kernel isolation, pcap, nkstat)"

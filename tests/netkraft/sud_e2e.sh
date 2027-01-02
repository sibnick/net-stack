#!/usr/bin/env bash
# End-to-end verification suite for netkraft-run (SUD) [Ticket ed3f9b85f5].
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RUN="$ROOT/build/netkraft-run"
STAT_EXEC="$ROOT/build/netkraft_sud_static_exec"
STAT_PIE="$ROOT/build/netkraft_sud_static_pie"
GO_GIN="$ROOT/samples/go-gin/workdir/bin/go-gin"
NKSTAT="$ROOT/tools/nkstat.py"

test -x "$RUN"
test -x "$STAT_EXEC"
test -x "$STAT_PIE"

echo "[sud-e2e] Arm 1: static ET_EXEC over loopback (TCP + UDPv4 + UDPv6 + QUIC cmsgs + Go guards)"
NETKRAFT_BACKEND=loopback \
NETKRAFT_IP6=fd00::5 \
NETKRAFT_PORTS=3100 \
NETKRAFT_CONNECT_TARGETS=10.88.0.0/24 \
NETKRAFT_UDP_PORTS=5400 \
NETKRAFT_UDP_TARGETS=10.88.0.0/24,fd00::/64 \
NETKRAFT_SUD_TEST_MODE=loopback \
"$RUN" "$STAT_EXEC"
echo "PASS sud-arm1-static-exec-loopback"

echo "[sud-e2e] Arm 2: static-PIE ET_DYN (no PT_INTERP) over loopback"
NETKRAFT_BACKEND=loopback \
NETKRAFT_PORTS=3100 \
NETKRAFT_CONNECT_TARGETS=10.88.0.0/24 \
NETKRAFT_UDP_PORTS=5400 \
NETKRAFT_UDP_TARGETS=10.88.0.0/24 \
NETKRAFT_SUD_TEST_MODE=smoke \
"$RUN" "$STAT_PIE"
echo "PASS sud-arm2-static-pie-loopback"

if unshare -Urn true 2>/dev/null; then
	echo "[sud-e2e] Arm 3: static ET_EXEC over raw veth (TCP + UDPv4 + UDPv6 + kernel isolation + nkstat)"
	unshare -Urn bash -euo pipefail -c "
		ip link set lo up
		ip link add nks0 type veth peer name nks1
		ip addr add 10.88.0.1/24 dev nks1
		ip -6 addr add fd00:88::1/64 dev nks1 nodad
		ip link set nks0 up
		ip link set nks1 up
		SHM=/tmp/nk_sud_arm3_\$\$.stats
		READY=/tmp/nk_sud_arm3_\$\$.ready
		rm -f \"\$SHM\" \"\$READY\"
		python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
s.bind((\"127.0.0.1\", 15354))
open(sys.argv[1], \"w\").close()
d, _ = s.recvfrom(64)
assert d == b\"iso\", d
s.close()
' \"\$READY\" &
		ISO_PID=\$!
		for i in \$(seq 1 50); do [ -f \"\$READY\" ] && break; sleep 0.05; done
		test -f \"\$READY\"
		rm -f \"\$READY\"
		NETKRAFT_BACKEND=raw \
		NETKRAFT_DEV=nks0 \
		NETKRAFT_IP=10.88.0.2 \
		NETKRAFT_MASK=255.255.255.0 \
		NETKRAFT_GW=10.88.0.1 \
		NETKRAFT_IP6=fd00:88::2 \
		NETKRAFT_MAC=02:00:00:00:00:02 \
		NETKRAFT_PORTS=3100 \
		NETKRAFT_UDP_PORTS=5400 \
		NETKRAFT_STATS_PATH=\"\$SHM\" \
		NETKRAFT_SUD_TEST_MODE=raw-veth \
		'$RUN' '$STAT_EXEC' &
		SUD_PID=\$!
		sleep 0.3
		python3 -c '
import socket
t = socket.create_connection((\"10.88.0.2\", 3100), timeout=5)
t.sendall(b\"ping-tcp\")
assert t.recv(64) == b\"ping-tcp\"
t.close()
u4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u4.settimeout(5)
u4.sendto(b\"ping-u4\", (\"10.88.0.2\", 5400))
d4, _ = u4.recvfrom(64)
assert d4 == b\"ping-u4\", d4
u4.close()
u6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
u6.settimeout(5)
u6.sendto(b\"ping-u6\", (\"fd00:88::2\", 5400))
d6, _ = u6.recvfrom(64)
assert d6 == b\"ping-u6\", d6
u6.close()
'
		wait \$ISO_PID
		wait \$SUD_PID
		test ! -e \"\$SHM\"
	"
	echo "PASS sud-arm3-static-exec-raw-veth"
else
	echo "SKIP sud-arm3-static-exec-raw-veth (unshare -Urn unavailable)"
fi

if [ -x "$GO_GIN" ] && unshare -Urn true 2>/dev/null; then
	echo "[sud-e2e] Arm 4: unmodified Go PIE ELF (samples/go-gin) over raw veth"
	unshare -Urn bash -euo pipefail -c "
		ip link set lo up
		ip link add nkg0 type veth peer name nkg1
		ip addr add 10.88.0.1/24 dev nkg1
		ip link set nkg0 up
		ip link set nkg1 up
		SHM=/tmp/nk_sud_gogin_\$\$.stats
		LOG=/tmp/nk_sud_gogin_\$\$.log
		rm -f \"\$SHM\" \"\$LOG\"
		PORT=3000 \
		NETKRAFT_BACKEND=raw \
		NETKRAFT_DEV=nkg0 \
		NETKRAFT_IP=10.88.0.2 \
		NETKRAFT_MASK=255.255.255.0 \
		NETKRAFT_GW=10.88.0.1 \
		NETKRAFT_MAC=02:00:00:00:00:02 \
		NETKRAFT_PORTS=3000 \
		NETKRAFT_STATS_PATH=\"\$SHM\" \
		'$RUN' '$GO_GIN' >\"\$LOG\" 2>&1 &
		GPID=\$!
		trap 'kill -TERM \$GPID 2>/dev/null || true; wait \$GPID 2>/dev/null || true; rm -f \"\$SHM\" \"\$LOG\"' EXIT
		ready=0
		for i in \$(seq 1 50); do
			code=\$(curl -sS -m 1 -o /dev/null -w '%{http_code}' http://10.88.0.2:3000/ 2>/dev/null || true)
			if [ \"\$code\" = '200' ]; then ready=1; break; fi
			sleep 0.1
		done
		if [ \"\$ready\" != '1' ]; then
			echo 'go-gin failed readiness check; log:' >&2
			cat \"\$LOG\" >&2 || true
			exit 1
		fi
		body=\$(curl -sS -m 3 http://10.88.0.2:3000/user/alice)
		test \"\$body\" = 'alice'
		pcode=\$(curl -sS -m 3 -o /dev/null -w '%{http_code}' -X POST http://10.88.0.2:3000/user)
		test \"\$pcode\" = '200'
		stats=\$(python3 '$NKSTAT' show \"\$SHM\")
		echo \"\$stats\"
		echo \"\$stats\" | awk 'NR==3 && \$1 == 0 { ok = ((\$2+0) > 0 && (\$3+0) > 0 && (\$7+0) >= 1) } END { exit !ok }'
	"
	echo "PASS sud-arm4-go-gin-raw-veth"
else
	echo "SKIP sud-arm4-go-gin-raw-veth (go-gin missing or unshare -Urn unavailable)"
fi

if [ "$(id -u)" -eq 0 ] && [ "${NETKRAFT_SUD_XDP:-0}" = "1" ]; then
	echo "SKIP sud-arm5-af-xdp (implement host root XDP smoke when NETKRAFT_SUD_XDP=1)"
else
	echo "SKIP sud-arm5-af-xdp (requires host root/CAP_BPF and NETKRAFT_SUD_XDP=1)"
fi

if [ -n "${NETKRAFT_SUD_GO_QUIC_BIN:-}" ] && [ -x "${NETKRAFT_SUD_GO_QUIC_BIN}" ]; then
	echo "[sud-e2e] Arm 6: external quic-go binary (${NETKRAFT_SUD_GO_QUIC_BIN})"
	"$RUN" "${NETKRAFT_SUD_GO_QUIC_BIN}"
	echo "PASS sud-arm6-external-quic-go"
else
	echo "SKIP sud-arm6-external-quic-go (host lacks go toolchain; set NETKRAFT_SUD_GO_QUIC_BIN to run)"
fi

echo "SUD-E2E PASS"

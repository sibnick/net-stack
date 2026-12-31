#!/usr/bin/env bash
# nginx Test::Nginx two-arm driver (ticket 6bca1e55cab0). Runs INSIDE
# the harness container, started by tests/conformance/run.sh (host side:
# suites/nginx-testnginx/gate.sh).
#
# Topology: Arm A runs each manifest test natively: nginx and the Perl
# client on kernel TCP over 127.0.0.1, no preload. Arm B runs the same
# test with nginx under LD_PRELOAD=libnetkraft_preload.so on the tap
# backend. The driver creates nktap0 and addresses the container kernel
# as 10.88.0.1; the preload opens the device and NetKraft serves
# 10.88.0.2. The Perl client stays on kernel TCP and connects to
# 10.88.0.2, so every request crosses the stack. The client cannot join
# the preload: libnetkraft_preload interposes bind, listen, and accept
# for target ports, not connect, so a preloaded client would still dial
# through the kernel.
#
# The gate FAILs when Arm B fails a test that Arm A passed (a stack
# delta). Arm A failures are baseline environment failures and are
# tolerated.
#
# Exit code: 0 when the delta is empty.
set -uo pipefail

suite=/netkraft/tests/conformance/suites/nginx-testnginx
preload_src=/netkraft/src/netkraft/plat/host/preload.c
libdir=/netkraft/build
tests_src=/opt/nginx-tests
nginx_bin=/usr/local/nginx/sbin/nginx
art=/artifacts/nginx-testnginx
work="${art}/work"
device=nktap0
stack_ip=10.88.0.2
peer_ip=10.88.0.1
per_test_timeout=180

rm -rf "${art}"
mkdir -p "${art}/armA" "${art}/armB"

if [ ! -f "${libdir}/libnetkraft.so" ]; then
    echo "FAIL nginx-testnginx: host build missing; run: make preload"
    exit 1
fi

# Compile the preload shim inside the image so it links against the
# image glibc. The host-built shim can reference symbols newer than
# Debian bookworm carries, for example __isoc23_strtoul from glibc
# 2.38. libnetkraft.so itself stays host-built: the static D runtime
# pins it to glibc 2.34 references, which the image satisfies.
preload="${art}/libnetkraft_preload.so"
if ! gcc -std=c17 -O2 -fPIC -shared -Wall -Wextra \
        -I/netkraft/src "${preload_src}" \
        -L"${libdir}" -lnetkraft -Wl,-rpath,"${libdir}" \
        -ldl -lpthread -o "${preload}"; then
    echo "FAIL nginx-testnginx: preload compile failed"
    exit 1
fi

# Upstream tree stays pristine in the image. Work on a copy, then apply
# the one adaptation patch.
cp -a "${tests_src}" "${work}"
if ! patch -s -d "${work}" -p1 -i "${suite}/nginx-testnginx-adapt.patch"; then
    echo "FAIL nginx-testnginx: adaptation patch does not apply"
    exit 1
fi

tests=()
while IFS= read -r line; do
    case "${line}" in ''|'#'*) continue ;; esac
    tests+=("${line}")
done < "${suite}/manifest.txt"
if [ ${#tests[@]} -eq 0 ]; then
    echo "FAIL nginx-testnginx: manifest is empty"
    exit 1
fi

# Intercept every 8xxx port the manifest tests mention. Port() falls
# back to a random port only when the literal one is taken, and within
# one test process the literal ports stay free, so this list covers the
# listeners nginx binds.
ports="$(grep -hoE '\b8[0-9]{3}\b' "${work}/${tests[@]}" 2>/dev/null \
    | sort -u | head -n 64 | paste -sd, -)"

# Arm B nginx: same binary, wrapped with the preload environment.
cat > "${art}/nginx-nk" <<EOF
#!/bin/sh
exec env \\
    LD_PRELOAD=${preload} \\
    NETKRAFT_BACKEND=tap \\
    NETKRAFT_DEV=${device} \\
    NETKRAFT_IP=${stack_ip} \\
    NETKRAFT_MASK=255.255.255.0 \\
    NETKRAFT_GW=${peer_ip} \\
    NETKRAFT_MAC=02:00:00:00:00:02 \\
    NETKRAFT_PORTS=${ports} \\
    ${nginx_bin} "\$@"
EOF
chmod +x "${art}/nginx-nk"

run_one() {
    # run_one <arm dir> <test> [nginx binary] [server addr]
    local artdir="$1" t="$2" binary="$3" addr="$4"
    local log="${artdir}/${t}.log"
    (
        cd "${work}" || exit 9
        # The container user is root in its own namespace. nginx defaults
        # its workers to nobody, and nobody cannot read the root-owned
        # test directories. Pin the workers to root on both arms so the
        # baseline and the preload arm stay symmetric.
        export TEST_NGINX_GLOBALS="user root;"
        if [ -n "${addr}" ]; then
            TEST_NGINX_BINARY="${binary}" TEST_NGINX_SERVER_ADDR="${addr}" \
                timeout "${per_test_timeout}" prove -I lib "${t}"
        else
            TEST_NGINX_BINARY="${binary}" \
                timeout "${per_test_timeout}" prove -I lib "${t}"
        fi
    ) > "${log}" 2>&1
}

declare -A rcA rcB

# Arm A: native baseline. No preload, no NetKraft.
echo "arm A: native nginx, kernel TCP on 127.0.0.1"
for t in "${tests[@]}"; do
    run_one "${art}/armA" "${t}" "${nginx_bin}" ""
    rcA["${t}"]=$?
    echo "arm A: ${t} rc=${rcA[${t}]}"
    pkill -x nginx 2>/dev/null
done

# Arm B: nginx under the preload on the tap backend. The preload
# creates nktap0 lazily on the first intercepted bind, so pre-create
# the device here and address the kernel end.
ip tuntap add dev "${device}" mode tap >/dev/null 2>&1 \
    || echo "note: ${device} already present"
ip link set "${device}" up
ip addr add "${peer_ip}/24" dev "${device}" 2>/dev/null || true

echo "arm B: nginx under LD_PRELOAD on ${device}, NetKraft ${stack_ip}"
for t in "${tests[@]}"; do
    run_one "${art}/armB" "${t}" "${art}/nginx-nk" "${stack_ip}"
    rcB["${t}"]=$?
    echo "arm B: ${t} rc=${rcB[${t}]}"
    pkill -x nginx 2>/dev/null
done

# Delta report. A test that Arm A failed may fail in Arm B too; that is
# a baseline failure. A test Arm A passed must pass in Arm B.
total=0
pass_both=0
base_fail=0
delta=0
base_list=""
delta_list=""
for t in "${tests[@]}"; do
    total=$((total + 1))
    a_ok=0; b_ok=0
    [ "${rcA[${t}]}" -eq 0 ] && a_ok=1
    [ "${rcB[${t}]}" -eq 0 ] && b_ok=1
    if [ ${a_ok} -eq 1 ] && [ ${b_ok} -eq 1 ]; then
        echo "PASS(both) nginx-testnginx/${t}"
        pass_both=$((pass_both + 1))
    elif [ ${a_ok} -eq 0 ] && [ ${b_ok} -eq 0 ]; then
        echo "FAIL(baseline) nginx-testnginx/${t}: arm A rc=${rcA[${t}]}, arm B rc=${rcB[${t}]}"
        base_fail=$((base_fail + 1)); base_list="${base_list} ${t}"
    elif [ ${a_ok} -eq 0 ]; then
        echo "FAIL(baseline) nginx-testnginx/${t}: arm A rc=${rcA[${t}]}, arm B passed"
        base_fail=$((base_fail + 1)); base_list="${base_list} ${t}"
    else
        echo "FAIL(delta) nginx-testnginx/${t}: arm A passed, arm B rc=${rcB[${t}]}"
        tail -n 8 "${art}/armB/${t}.log" | sed 's/^/    /'
        delta=$((delta + 1)); delta_list="${delta_list} ${t}"
    fi
done

echo "nginx-testnginx suite: ${total} tests, ${pass_both} passed both," \
    "${base_fail} baseline-only failures${base_list:+ (baseline:${base_list})}," \
    "${delta} delta failures${delta_list:+ (delta:${delta_list})}"
[ ${delta} -eq 0 ]

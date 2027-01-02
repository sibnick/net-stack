#!/usr/bin/env bash
# curl sw-test two-arm driver (ticket 82729597d789). Runs INSIDE the
# harness container, started by tests/conformance/run.sh (host side:
# suites/curl-sw/gate.sh). Mirrors suites/nginx-testnginx/run.sh.
#
# Topology: Arm A runs the upstream curl sw tests natively: sws and
# curl on kernel TCP over 127.0.0.1, no preload. Arm B runs the same
# tests over NetKraft on a tap bridge. The driver creates nkbr0 with
# two tap ports and addresses the bridge as 10.0.0.2. The sws server
# runs under LD_PRELOAD=libnetkraft_preload.so on nktap0, and NetKraft
# serves 10.0.0.1. The curl client runs under the same preload on
# nktap1 with NETKRAFT_CONNECT_TARGETS=10.0.0.1: its connect() to the
# server address leaves through a second NetKraft stack, so the client
# carries the active-open path and the server carries the passive
# path. The servers.pm patch makes %HOSTIP render 10.0.0.1, so curl
# dials the real stack address; no wrapper rewrites URLs or connects.
# All other sockets in both processes pass to glibc.
#
# The gate FAILs when Arm B fails a test that Arm A passed (a stack
# delta). Arm A failures are baseline environment failures and are
# tolerated.
#
# Exit code: 0 when the delta is empty.
set -uo pipefail

suite=/netkraft/tests/conformance/suites/curl-sw
preload_src=/netkraft/src/netkraft/plat/host/preload.c
libdir=/netkraft/build
curl_src="${CURL_SRC:-/usr/local/curl-8.24.0}"
art=/artifacts/curl-sw
work="${art}/work"
bridge=nkbr0
device=nktap0
client_device=nktap1
# Arm B uses 10.0.0.0/24. The server address ends with .0.0.1 because
# sws cookie tests suffix-match literal domains like ".0.0.1" against
# %HOSTIP, exactly as they do against 127.0.0.1 on Arm A. The curl
# container's own network is 10.0.2.0/24, so nothing collides.
stack_ip=10.0.0.1
client_ip=10.0.0.3
peer_ip=10.0.0.2
http_port="${NK_HTTP_PORT:-8080}"
run_timeout="${NK_CURL_RUN_TIMEOUT:-3600}"

rm -rf "${art}"
mkdir -p "${art}/armA" "${art}/armB"

if [ ! -f "${libdir}/libnetkraft.so" ]; then
    echo "FAIL curl-sw: host build missing. Run: make preload"
    exit 1
fi
if [ ! -f "${curl_src}/tests/runtests.pl" ] ||
   [ ! -x "${curl_src}/src/curl" ] ||
   [ ! -x "${curl_src}/tests/server/servers" ]; then
    echo "FAIL curl-sw: built curl or test servers missing under ${curl_src}"
    exit 1
fi

# Compile the preload shim inside the image so it links against the
# image glibc, exactly like the nginx suite. The host-built shim can
# reference symbols newer than the image carries. libnetkraft.so
# itself stays host-built: the static D runtime pins it to old glibc
# references, which the image satisfies. The bind mount at /netkraft
# is read-only, so the shim lands in the artifacts volume.
preload="${art}/libnetkraft_preload.so"
if ! gcc -std=c17 -O2 -fPIC -shared -Wall -Wextra \
        -I/netkraft/src "${preload_src}" \
        -L"${libdir}" -lnetkraft -Wl,-rpath,"${libdir}" \
        -ldl -lpthread -o "${preload}"; then
    echo "FAIL curl-sw: preload compile failed"
    exit 1
fi

# The built tree stays pristine in the image. Work on a copy, then
# apply the one adaptation patch: it lets the harness fix the sws port
# through NK_HTTP_PORT and prefix the server command through
# NK_SERVER_PREFIX.
cp -a "${curl_src}" "${work}"
if ! patch -s -d "${work}" -p1 -i "${suite}/adapt-8.24.0.patch"; then
    echo "FAIL curl-sw: adaptation patch does not apply"
    exit 1
fi
tests_dir="${work}/tests"

# ---------------------------------------------------------------------
# Selection: HTTP-only scan of tests/data, then the curated manifest.
# The scan keeps tests whose command line is curl against the HTTP
# server with HTTPPORT only. manifest.txt lists the reviewed seed.
# ---------------------------------------------------------------------
perl - "${tests_dir}/data" "${art}/candidates.txt" <<'PL'
my ($dir, $out) = @ARGV;
opendir(my $dh, $dir) or die "opendir: $!";
my @n;
for my $f (grep { /^test\d+$/ } readdir($dh)) {
    my $n = $f; $n =~ s/^test//;
    open(my $fh, "<", "$dir/$f") or next;
    my $txt = do { local $/; <$fh> };
    close $fh;
    my @cmds = $txt =~ /<command>\s*(.*?)\s*<\/command>/gs;
    next unless @cmds;
    my $skip = 0;
    my %ports;
    for my $c (@cmds) {
        $skip = 1 if $c =~ /^\s*(?:client|perl|python|\$\{?PERL)/;
        $skip = 1 if $c =~ /%(?:FTP|SMTP|POP3|IMAP|LDAP|RTSP|TELNET|DICT|MQTT|SOCKS|HTTP2|HTTP3|HTTPS|HTTP6|FTPPORT|PROXY|UNIX|RESOLVE|LIBTESTS|SSHSRV)/;
        $skip = 1 if $c =~ /(stunnel|tlsv|--ssl|-k\b|--cacert|--cert|--ciphers|https:\/\/|--http2|--http3|--ws|--wss)/;
        $ports{$_} = 1 for $c =~ /%([A-Z0-9_]+PORT[A-Z0-9_]*)/g;
    }
    next if $skip;
    my @srv = map { split /\s+/ } $txt =~ /<server>\s*(.*?)\s*<\/server>/gs;
    @srv = grep { length } @srv;
    next unless @srv;
    next if grep { $_ ne "http" } @srv;
    my ($kw) = $txt =~ m{<keywords>(.*?)</keywords>}s;
    next if defined $kw && $kw =~ /\b(?:libtest|unittest|tunittest|client|curltest)/i;
    my @feat = map { split /\s+/ } $txt =~ m{<features>(.*?)</features>}gs;
    my %badfeat = map { $_ => 1 } qw(
        ssl openssl schannel securetransport secure_transport gnutls winssl
        http/2 http/3 unixsockets crypto digest ntlm sspi spnego negotiate
        oauth2 rtmp libidn gss
    );
    my $badf = 0;
    for my $f (grep { length && !/^!/ } @feat) { $badf = 1 if $badfeat{lc $f}; }
    next if $badf;
    next unless $ports{HTTPPORT};
    next if grep { $_ ne "HTTPPORT" } keys %ports;
    push @n, $n;
}
open(my $oh, ">", $out) or die "open $out: $!";
print $oh "$_\n" for sort { $a <=> $b } @n;
close $oh;
PL

perl - "${art}/candidates.txt" "${suite}/manifest.txt" "${art}/selected.txt" <<'PL'
my ($cand, $manifest, $out) = @ARGV;
my %c;
open(my $fh, "<", $cand) or die "open $cand: $!";
$c{$1 + 0} = 1 while <$fh> =~ /^\s*(\d+)/;
close $fh;
my %want;
open(my $mh, "<", $manifest) or die "open $manifest: $!";
while (<$mh>) {
    s/#.*//;
    $want{$1 + 0} = 1 if /^\s*(\d+)/;
}
close $mh;
my @pick = sort { $a <=> $b } grep { $c{$_} } keys %want;
open(my $oh, ">", $out) or die "open $out: $!";
print $oh "$_\n" for @pick;
close $oh;
printf STDERR "curl-sw: scan=%d manifest=%d selected=%d\n",
    scalar(keys %c), scalar(keys %want), scalar(@pick);
PL

tests=()
while IFS= read -r line; do
    case "${line}" in ''|'#'*) continue ;; esac
    tests+=("${line}")
done < "${art}/selected.txt"
if [ "${#tests[@]}" -eq 0 ]; then
    echo "FAIL curl-sw: selection is empty"
    exit 1
fi

# ---------------------------------------------------------------------
# Result parser: turns one runtests.out into "PASS n" / "FAIL n why".
# A test passes only when runtests printed its "OK (n out of m" verdict
# line and the run reached TESTDONE. Tests that never started (no such
# data file) or were cut short by the timeout get "no-verdict".
# ---------------------------------------------------------------------
parse_log() {
    # parse_log <runtests.out>
    "${NK_PERL:-perl}" - "$1" "${tests[@]}" <<'PL'
my $log = shift;
my %skip;      # test -> skip reason
my %failed;    # test -> the final summary said failed
my %ok;        # test -> saw its "OK (n out of m" verdict line
my $done = 0;  # TESTDONE seen: the run finished, no test cut short
my $cur = -1;
if(open(my $fh, "<", $log)) {
    while(<$fh>) {
        $skip{$1 + 0} = $2 if m{^test\s+(\d+)\s+SKIPPED:\s*(.*)};
        # runtests prints only the first three SKIPPED lines per reason;
        # the TESTINFO summary names all of them.
        if(m{^TESTINFO: "(.*)" \d+ times? \(([\d, ]+)\)$}) {
            my $why = $1;
            for my $n (split /,\s*/, $2) { $skip{$n + 0} = $why; }
        }
        if(m{^TESTFAIL: These test cases failed:\s*([\d\s]+)$}) {
            $failed{$_ + 0} = 1 for split ' ', $1;
        }
        $cur = $1 + 0 if m{^test\s+(\d+)\s};
        $ok{$cur} = 1 if m{^[-a-z]*\s*OK \(\d+\s+out of} && $cur > 0;
        $done = 1 if m{^TESTDONE:};
    }
    close $fh;
}
for my $t (sort { $a <=> $b } @ARGV) {
    if($failed{$t}) { print "FAIL $t failed\n"; }
    elsif($skip{$t}) { print "FAIL $t skipped ($skip{$t})\n"; }
    elsif($done && $ok{$t}) { print "PASS $t\n"; }
    else { print "FAIL $t no-verdict\n"; }
}
PL
}

# ---------------------------------------------------------------------
# Arm A: native baseline. No preload, no NetKraft. Random ports stay
# upstream behavior: the patch is gated on NK_HTTP_PORT, which stays
# unset here.
# ---------------------------------------------------------------------
echo "arm A: native sws + curl, kernel TCP on 127.0.0.1"
(
    cd "${tests_dir}" || exit 9
    timeout --preserve-status -k 30 "${run_timeout}" \
        perl ./runtests.pl -a "${tests[@]}"
) > "${art}/armA/runtests.out" 2>&1
echo "arm A: runtests exit=$?"
parse_log "${art}/armA/runtests.out" > "${art}/armA/results.txt"
grep -c '^PASS' "${art}/armA/results.txt" | sed 's/^/arm A: pass=/'

# ---------------------------------------------------------------------
# Arm B: sws under the preload on nktap0, curl under the preload on
# nktap1. Both stacks attach to nkbr0, whose kernel end carries
# 10.88.0.1. The preload opens a device lazily on the first
# intercepted bind or in-policy connect, so pre-create the bridge and
# both tap ports here.
# ---------------------------------------------------------------------
ip link add "${bridge}" type bridge >/dev/null 2>&1 \
    || echo "note: ${bridge} already present"
ip tuntap add dev "${device}" mode tap >/dev/null 2>&1 \
    || echo "note: ${device} already present"
ip tuntap add dev "${client_device}" mode tap >/dev/null 2>&1 \
    || echo "note: ${client_device} already present"
ip link set "${device}" master "${bridge}"
ip link set "${client_device}" master "${bridge}"
ip link set "${device}" up
ip link set "${client_device}" up
ip link set "${bridge}" up
ip addr add "${peer_ip}/24" dev "${bridge}" 2>/dev/null || true

# The runtests shell carries the client environment: runtests (perl),
# its checks, and the curl client inherit it, so every curl connect()
# to ${stack_ip} leaves through the client stack on ${client_device}.
# NETKRAFT_CONNECT_TARGETS keeps every other dial on glibc. The
# server command gets its own env chain through NK_SERVER_PREFIX: it
# re-points the device to ${device}, adds NETKRAFT_PORTS, and drops
# NETKRAFT_CONNECT_TARGETS, so a server never takes the connect path.
nk_env="env -u NETKRAFT_CONNECT_TARGETS \
LD_PRELOAD=${preload} \
NETKRAFT_BACKEND=tap \
NETKRAFT_DEV=${device} \
NETKRAFT_IP=${stack_ip} \
NETKRAFT_MASK=255.255.255.0 \
NETKRAFT_GW=${peer_ip} \
NETKRAFT_MAC=02:00:00:00:00:02 \
NETKRAFT_PORTS=${http_port}"

echo "arm B: sws on ${device} ${stack_ip}:${http_port}, curl on ${client_device}," \
    "connecting to ${stack_ip} through the stack"
(
    cd "${tests_dir}" || exit 9
    unset NETKRAFT_QUEUES
    export LD_PRELOAD="${preload}"
    export NETKRAFT_BACKEND=tap
    export NETKRAFT_DEV="${client_device}"
    export NETKRAFT_IP="${client_ip}"
    export NETKRAFT_MASK=255.255.255.0
    export NETKRAFT_GW="${peer_ip}"
    export NETKRAFT_MAC=02:00:00:00:00:03
    export NETKRAFT_CONNECT_TARGETS="${stack_ip}"
    export NK_HTTP_PORT="${http_port}"
    export NK_SERVER_PREFIX="${nk_env}"
    export NK_HOSTIP="${stack_ip}"
    export NK_CLIENTIP="${stack_ip}"
    timeout --preserve-status -k 30 "${run_timeout}" \
        perl ./runtests.pl -a "${tests[@]}"
) > "${art}/armB/runtests.out" 2>&1
echo "arm B: runtests exit=$?"
parse_log "${art}/armB/runtests.out" > "${art}/armB/results.txt"
grep -c '^PASS' "${art}/armB/results.txt" | sed 's/^/arm B: pass=/'

# ---------------------------------------------------------------------
# Delta report. A test that Arm A failed may fail in Arm B too; that
# is a baseline failure. A test Arm A passed must pass in Arm B.
# ---------------------------------------------------------------------
verdict() {
    # verdict <arm results file> <test> -> PASS or the FAIL reason
    awk -v t="$2" '$2 == t { if ($1 == "PASS") print "PASS"; \
        else { sub(/^FAIL [0-9]+ /, ""); print } }' "$1" | head -1
}

total=0
pass_both=0
base_fail=0
delta=0
base_list=""
delta_list=""
for t in "${tests[@]}"; do
    total=$((total + 1))
    va="$(verdict "${art}/armA/results.txt" "${t}")"
    vb="$(verdict "${art}/armB/results.txt" "${t}")"
    a_ok=0; b_ok=0
    [ "${va}" = PASS ] && a_ok=1
    [ "${vb}" = PASS ] && b_ok=1
    if [ ${a_ok} -eq 1 ] && [ ${b_ok} -eq 1 ]; then
        echo "PASS(both) curl-sw/${t}"
        pass_both=$((pass_both + 1))
    elif [ ${a_ok} -eq 0 ]; then
        echo "FAIL(baseline) curl-sw/${t}: arm A ${va}, arm B ${vb}"
        base_fail=$((base_fail + 1)); base_list="${base_list} ${t}"
    else
        echo "FAIL(delta) curl-sw/${t}: arm A passed, arm B ${vb}"
        tpad="$(printf '%04d' "${t}")"
        awk -v pat="^test ${tpad} " '
            $0 ~ pat { inb = 1 }
            /^test [0-9]{4} / && $0 !~ pat { inb = 0 }
            inb
        ' "${art}/armB/runtests.out" | tail -n 12 | sed 's/^/    /'
        delta=$((delta + 1)); delta_list="${delta_list} ${t}"
    fi
done

echo "curl-sw suite: ${total} tests, ${pass_both} passed both," \
    "${base_fail} baseline-only failures${base_list:+ (baseline:${base_list})}," \
    "${delta} delta failures${delta_list:+ (delta:${delta_list})}"
[ ${delta} -eq 0 ] || exit 1

# ---------------------------------------------------------------------
# Live curl --tcp-fastopen client verification (ticket b11a904f5e).
# Uses unmodified curl --tcp-fastopen on nktap1 against a TFO-armed
# Python HTTP server on nktap0, capturing client wire frames via PCAP.
# ---------------------------------------------------------------------
tfo_port=8089
tfo_pcap="${art}/curl_tfo_client.pcap"
tfo_srv_log="${art}/curl_tfo_srv.log"
rm -f "${tfo_pcap}" "${tfo_srv_log}"
LD_PRELOAD="${preload}" \
NETKRAFT_BACKEND=tap \
NETKRAFT_DEV="${device}" \
NETKRAFT_IP="${stack_ip}" \
NETKRAFT_MASK=255.255.255.0 \
NETKRAFT_GW="${peer_ip}" \
NETKRAFT_MAC=02:00:00:00:00:02 \
NETKRAFT_PORTS="${tfo_port}" \
python3 - "${stack_ip}" "${tfo_port}" >"${tfo_srv_log}" 2>&1 <<'PY' &
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((host, port))
s.listen(16)
s.setsockopt(socket.IPPROTO_TCP, 23, 8)  # TCP_FASTOPEN
for _ in range(2):
    c, _ = s.accept()
    data = c.recv(4096)
    body = b"ok\n"
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n" + body)
    c.close()
s.close()
PY
tfo_spid=$!
sleep 0.5
LD_PRELOAD="${preload}" \
NETKRAFT_BACKEND=tap \
NETKRAFT_DEV="${client_device}" \
NETKRAFT_IP="${client_ip}" \
NETKRAFT_MASK=255.255.255.0 \
NETKRAFT_GW="${peer_ip}" \
NETKRAFT_MAC=02:00:00:00:00:03 \
NETKRAFT_CONNECT_TARGETS="${stack_ip}" \
NETKRAFT_PCAP="${tfo_pcap}" \
"${curl_src}/src/curl" -sS --max-time 5 \
    --tcp-fastopen --no-keepalive "http://${stack_ip}:${tfo_port}/tfo1" \
    --next --tcp-fastopen --no-keepalive "http://${stack_ip}:${tfo_port}/tfo2" \
    >/dev/null
curl_tfo_rc=$?
wait "${tfo_spid}" 2>/dev/null || true
if [ ${curl_tfo_rc} -ne 0 ]; then
    echo "FAIL curl-sw/tfo-client: curl exit=${curl_tfo_rc}"
    cat "${tfo_srv_log}" >&2 || true
    exit 1
fi
python3 - "${tfo_pcap}" "${tfo_port}" <<'PY'
import struct, sys
pcap, port = sys.argv[1], int(sys.argv[2])
def tfo_opt(tcp):
    doff = (tcp[12] >> 4) * 4
    i = 20
    while i + 2 <= doff and i + 2 <= len(tcp):
        k = tcp[i]
        if k == 0:
            break
        if k == 1:
            i += 1
            continue
        ln = tcp[i + 1]
        if ln < 2:
            break
        if k == 34:
            return tcp[i + 2 : i + ln]
        i += ln
    return None
data = open(pcap, "rb").read()
off = 24
syns = []
synacks = []
while off + 16 <= len(data):
    _, _, incl, _ = struct.unpack_from("<IIII", data, off)
    off += 16
    f = data[off : off + incl]
    off += incl
    if len(f) < 54 or f[12:14] != b"\x08\x00" or f[23] != 6:
        continue
    ihl = (f[14] & 0x0F) * 4
    tot = struct.unpack_from("!H", f, 16)[0]
    tcp = f[14 + ihl : 14 + tot]
    if len(tcp) < 20:
        continue
    sp, dp, _, _, doff_b, fl = struct.unpack_from("!HHIIBB", tcp, 0)
    doff = (doff_b >> 4) * 4
    payload = tcp[doff:]
    opt = tfo_opt(tcp)
    if dp == port and (fl & 0x12) == 0x02:
        syns.append((opt, payload))
    elif sp == port and (fl & 0x12) == 0x12:
        synacks.append(opt)
assert len(syns) >= 2, f"expected >=2 SYNs, got {syns}"
assert len(synacks) >= 1 and synacks[0] is not None and len(synacks[0]) == 8, f"bad synacks: {synacks}"
cookie = synacks[0]
assert syns[0][0] == b"" and len(syns[0][1]) == 0, f"syn1 mismatch: {syns[0]}"
assert syns[1][0] == cookie and b"GET /tfo2" in syns[1][1], f"syn2 mismatch: {syns[1]} want cookie={cookie!r}"
print("PASS curl-sw/tfo-client: conn1 cookie request + grant, conn2 cookie + early GET /tfo2")
PY
[ $? -eq 0 ]

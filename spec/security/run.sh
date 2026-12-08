#!/usr/bin/env bash
# Symbolic Dolev-Yao verification runner for NetKraft DDoS schemes (ticket b3ea1b68e9).
# Reports SKIP when proverif, tamarin-prover, or maude is missing so make conformance
# stays hermetic. Fails with exit 1 on any falsified, incomplete, or errored proof.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PROVERIF="${PROVERIF:-proverif}"
TAMARIN="${TAMARIN:-tamarin-prover}"
MAUDE="${MAUDE:-maude}"

pv_models=(
    udp_token.pv
    syn_cookie.pv
    quic_dcid.pv
    quic_dcid_unlinkability.pv
)

spthy_models=(
    udp_token.spthy
    syn_cookie.spthy
    quic_dcid.spthy
)

pass=0
fail=0
skip=0

echo "NetKraft DDoS security specification suite:"

if ! command -v "${PROVERIF}" >/dev/null 2>&1; then
    echo "SKIP proverif: ${PROVERIF} is not installed"
    skip=$((skip + 1))
else
    for model in "${pv_models[@]}"; do
        path="${here}/${model}"
        if out="$("${PROVERIF}" "${path}" 2>&1)"; then
            rc=0
        else
            rc=$?
        fi
        results="$(printf '%s\n' "${out}" | grep '^RESULT ' || true)"
        if [ "${rc}" -eq 0 ] \
            && [ -n "${results}" ] \
            && ! printf '%s\n' "${results}" | grep -qE 'is false\.|cannot be proved\.'; then
            count="$(printf '%s\n' "${results}" | wc -l | tr -d ' ')"
            echo "PASS proverif/${model} (${count} queries)"
            pass=$((pass + 1))
        else
            echo "FAIL proverif/${model} (exit ${rc})"
            printf '%s\n' "${out}" | tail -n 20
            fail=$((fail + 1))
        fi
    done
fi

tamarin_missing=""
if ! command -v "${TAMARIN}" >/dev/null 2>&1; then
    tamarin_missing="${TAMARIN}"
elif ! command -v "${MAUDE}" >/dev/null 2>&1; then
    tamarin_missing="${MAUDE}"
fi

if [ -n "${tamarin_missing}" ]; then
    echo "SKIP tamarin: ${tamarin_missing} is not installed"
    skip=$((skip + 1))
else
    for model in "${spthy_models[@]}"; do
        path="${here}/${model}"
        if out="$("${TAMARIN}" --derivcheck-timeout=30 --prove "${path}" 2>&1)"; then
            rc=0
        else
            rc=$?
        fi
        summary="$(printf '%s\n' "${out}" | awk '/^analyzed:/{flag=1} flag{print} /^====/{if(flag) exit}')"
        if [ "${rc}" -eq 0 ] \
            && [ -n "${summary}" ] \
            && printf '%s\n' "${summary}" | grep -q 'verified (' \
            && ! printf '%s\n' "${summary}" | grep -qE 'falsified|analysis incomplete|WARNING:'; then
            count="$(printf '%s\n' "${summary}" | grep -c 'verified (' || true)"
            echo "PASS tamarin/${model} (${count} lemmas)"
            pass=$((pass + 1))
        else
            echo "FAIL tamarin/${model} (exit ${rc})"
            printf '%s\n' "${out}" | tail -n 30
            fail=$((fail + 1))
        fi
    done
fi

if [ "${fail}" -gt 0 ]; then
    echo "SECURITY-SPEC FAIL (${fail} failed, ${pass} passed, ${skip} skipped)"
    exit 1
fi

if [ "${skip}" -gt 0 ]; then
    echo "SECURITY-SPEC SKIP (${pass} PASS, ${skip} SKIP)"
    exit 0
fi

echo "SECURITY-SPEC PASS (${pass} models verified)"
exit 0

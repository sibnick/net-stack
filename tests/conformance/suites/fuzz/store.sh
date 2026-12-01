#!/usr/bin/env bash
# Store fuzz reports and crash artifacts with fossil uv (ticket
# f399c309c6). Runs on the HOST after make test-fuzz or soak.sh. The
# Makefile touches .run-start before the container starts; a report
# older than that marker belongs to an earlier run, so a SKIPped gate
# stores nothing. Fossil is required only here, never in the
# container.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${here}/../../../.." && pwd)"
art="${repo}/build/conformance/artifacts/fuzz"

command -v fossil >/dev/null 2>&1 || {
    echo "SKIP fuzz store: fossil is not installed"
    exit 0
}
if [ ! -f "${art}/report.txt" ]; then
    echo "SKIP fuzz store: no report (the harness SKIPped or ended early)"
    exit 0
fi
if [ -f "${art}/.run-start" ] && [ "${art}/report.txt" -ot "${art}/.run-start" ]; then
    echo "SKIP fuzz store: the report predates this run"
    exit 0
fi

label="${FUZZ_LABEL:-gate}"
ts="$(date -u +%Y%m%dT%H%M%SZ)"
cd "${repo}"
fossil uv add "${art}/report.txt" \
    --as "reports/phase7-fuzz/${label}-${ts}-report.txt"
if [ -f "${art}/coverage.json" ]; then
    fossil uv add "${art}/coverage.json" \
        --as "reports/phase7-fuzz/${label}-${ts}-coverage.json"
fi
for f in "${art}"/crash-* "${art}"/replay-report.txt "${art}"/replay.pcap; do
    [ -e "${f}" ] || continue
    fossil uv add "${f}" \
        --as "reports/phase7-fuzz/${label}-${ts}-$(basename "${f}")"
done
echo "fuzz store: stored reports/phase7-fuzz/${label}-${ts}-*"
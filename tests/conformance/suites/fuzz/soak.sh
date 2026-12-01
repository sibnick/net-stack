#!/usr/bin/env bash
# Nightly soak for the frame mutation fuzzer (ticket f399c309c6). A
# longer budget than the gate, plus the fossil uv store. The fuzzer
# never joins a conformance gate; a scheduler calls this off-cycle.
# Example crontab line, run from a Fossil checkout on the dev host:
#
#     0 3 * * * cd ~/projects/net-stack && \
#         bash tests/conformance/suites/fuzz/soak.sh >> build/fuzz-soak.cron.log 2>&1
#
# Override the budget with FUZZ_SECS. The 30-minute exit-gate soak is:
#
#     FUZZ_SECS=1800 bash tests/conformance/suites/fuzz/soak.sh
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${here}/../../../.." && pwd)"

export FUZZ_SECS="${FUZZ_SECS:-1800}"
export FUZZ_LABEL="soak"

mkdir -p "${repo}/build/conformance/artifacts/fuzz"
touch "${repo}/build/conformance/artifacts/fuzz/.run-start"

cd "${repo}"
bash tests/conformance/suite.sh fuzz
rc=$?
bash tests/conformance/suites/fuzz/store.sh
exit ${rc}
#!/usr/bin/env bash
# Frame mutation fuzz driver (ticket f399c309c6). Runs INSIDE the
# harness container, started by tests/conformance/suite.sh.
#
# The fuzzer owns the runner: fuzz.py starts one tapnet runner on
# nktap0, replays the pinned scenarios, seeds the corpus, injects
# mutated frames, and watchdogs the runner itself. A hang or a crash
# stops the loop, saves the frame ring under /artifacts/fuzz, and
# exits nonzero, so this container exits and podman stops it. The
# outer timeout is the backstop against the fuzzer itself wedging;
# fuzz.py turns SIGTERM into an orderly stop that still frees the
# runner.
#
# Knobs arrive as container environment from suite.sh: FUZZ_SECS is
# the session budget, FUZZ_SEED the mutation RNG seed.
set -uo pipefail

art=/artifacts/fuzz
secs="${FUZZ_SECS:-600}"
seed="${FUZZ_SEED:-1}"
rm -rf "${art}"
mkdir -p "${art}"

timeout --foreground --kill-after=10 $((secs + 300)) \
    python3 /netkraft/tests/conformance/suites/fuzz/fuzz.py \
    --secs "${secs}" --seed "${seed}" --out "${art}"
rc=$?
if [ ${rc} -eq 124 ]; then
    echo "FAIL fuzz: the watchdog timeout stopped the session (rc 124)"
fi
exit ${rc}
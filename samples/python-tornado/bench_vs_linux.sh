#!/bin/sh
exec "$(dirname -- "$0")/../common/bench_vs_linux.sh" "$(dirname -- "$0")" "$@"

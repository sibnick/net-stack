#!/bin/sh
exec "$(dirname -- "$0")/../common/run_qemu.sh" "$(dirname -- "$0")" "$@"

#!/bin/sh
# Boot the locally built kernel with QEMU. [Ticket b726e4f015]
#
# Usage: ./run_qemu.sh [netkraft|lwip]
# The argument selects the build directory (default: netkraft).
set -eu
SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
STACK=${1:-netkraft}
UK_BUILD_DIR="$SAMPLE_DIR/workdir/build-$STACK" \
	exec "$SAMPLE_DIR/../common/run_qemu.sh" "$SAMPLE_DIR"

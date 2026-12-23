#!/bin/sh
# Compile the Go Gin benchmark app as a pure static PIE linux/amd64 ELF.
#
# Uses $GO if set, then a system go, then ~/sdk/go/bin/go.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC_DIR="$SAMPLE_DIR/app"
OUT_DIR="$SAMPLE_DIR/workdir/bin"
OUT="$OUT_DIR/go-gin"

if [ -n "${GO:-}" ]; then
	go_bin="$GO"
elif command -v go >/dev/null 2>&1; then
	go_bin=go
elif [ -x "$HOME/sdk/go/bin/go" ]; then
	go_bin="$HOME/sdk/go/bin/go"
fi
[ -n "${go_bin:-}" ] || { echo "No go toolchain found. Set GO=/path/to/go." >&2; exit 1; }

mkdir -p "$OUT_DIR"
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
export GOFLAGS=-trimpath GOPATH="${GOPATH:-$SAMPLE_DIR/workdir/gopath}"

if [ "${STRIP:-1}" = 1 ]; then
	ldflags="-s -w"
else
	ldflags=""
fi

"$go_bin" -C "$SRC_DIR" mod tidy
"$go_bin" -C "$SRC_DIR" build -buildmode=pie ${ldflags:+-ldflags="$ldflags"} -o "$OUT" .

if readelf -d "$OUT" 2>/dev/null | grep -q NEEDED; then
	echo "netkraft-go-gin: $OUT has DT_NEEDED entries: not static" >&2
	file "$OUT" >&2
	exit 1
fi
if ! readelf -h "$OUT" 2>/dev/null | grep -q "Type:[[:space:]]*DYN"; then
	echo "netkraft-go-gin: $OUT is not ET_DYN: app-elfloader would reject it" >&2
	exit 1
fi
echo "netkraft-go-gin: static PIE binary at $OUT"
file "$OUT"

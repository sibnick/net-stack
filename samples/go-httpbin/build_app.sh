#!/bin/sh
# Compile mccutchen/go-httpbin as a pure static linux/amd64 ELF.
#
# CGO_ENABLED=0 keeps the binary on the Go runtime's own syscall path:
# no glibc, no dynamic loader. app-elfloader then loads it directly, so
# the mmap-relocation crash surface that dynamic guests carry is out of
# scope here. Run ./fetch_deps.sh first.
#
# Uses $GO if set, then a system go, then ~/sdk/go/bin/go (the layout
# the build rigs use). The toolchain must be 1.23 or newer: the pinned
# go-httpbin v2.9.2 requires it.
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC_DIR="$SAMPLE_DIR/workdir/libs/go-httpbin"
OUT_DIR="$SAMPLE_DIR/workdir/bin"
OUT="$OUT_DIR/go-httpbin"

if [ -n "${GO:-}" ]; then
	go_bin="$GO"
elif command -v go >/dev/null 2>&1; then
	go_bin=go
elif [ -x "$HOME/sdk/go/bin/go" ]; then
	go_bin="$HOME/sdk/go/bin/go"
fi
[ -n "${go_bin:-}" ] || { echo "No go toolchain found. Set GO=/path/to/go." >&2; exit 1; }

[ -d "$SRC_DIR" ] || { echo "Run ./fetch_deps.sh first" >&2; exit 1; }

mkdir -p "$OUT_DIR"
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
export GOFLAGS=-trimpath GOPATH="${GOPATH:-$SAMPLE_DIR/workdir/gopath}"
"$go_bin" -C "$SRC_DIR" build -o "$OUT" ./cmd/go-httpbin

# Confirm the ticket's static-ELF contract: no ELF interpreter means
# nothing is loaded at exec time. A dynamic build here is a build bug,
# not a runtime surprise to debug inside the guest.
if readelf -l "$OUT" 2>/dev/null | grep -q INTERP; then
	echo "netkraft-go: $OUT has a program interpreter: not static" >&2
	file "$OUT" >&2
	exit 1
fi
echo "netkraft-go: static binary at $OUT"
file "$OUT"
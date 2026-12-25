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
SRC_DIR="${NETKRAFT_DEPS_DIR:-$SAMPLE_DIR/../.deps}/go-httpbin"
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
# STRIP=1 drops the Go debug sections (~3 MB on v2.9.2) at the cost of
# undecodable stack traces if the Go runtime ever faults. Off by
# default: fault diagnosis is the point of a Go-runtime sample.
if [ "${STRIP:-0}" = 1 ]; then
	ldflags="-s -w"
else
	ldflags=""
fi
# -buildmode=pie: app-elfloader's loader rejects non-position-
# independent images ("ELF executable is not position-independent").
# Go answers with an ET_DYN binary: no libc, zero DT_NEEDED entries,
# so the loader only relocates it and jumps.
"$go_bin" -C "$SRC_DIR" build -buildmode=pie ${ldflags:+-ldflags="$ldflags"} -o "$OUT" ./cmd/go-httpbin

# Confirm the ticket's static contract a different way than PT_INTERP:
# a Go PIE always carries the ld.so hint, but with zero DT_NEEDED
# entries the loader has no library to resolve; it only relocates the
# image and jumps. A DT_NEEDED here means a dynamic build crept in -
# a build bug, not a runtime surprise to debug inside the guest.
if readelf -d "$OUT" 2>/dev/null | grep -q NEEDED; then
	echo "netkraft-go: $OUT has DT_NEEDED entries: not static" >&2
	file "$OUT" >&2
	exit 1
fi
# The loader requires ET_DYN: fail fast, not as a guest boot error.
if ! readelf -h "$OUT" 2>/dev/null | grep -q "Type:[[:space:]]*DYN"; then
	echo "netkraft-go: $OUT is not ET_DYN: app-elfloader would reject it" >&2
	exit 1
fi
echo "netkraft-go: static binary at $OUT"
file "$OUT"
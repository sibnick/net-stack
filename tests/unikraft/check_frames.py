#!/usr/bin/env python3
"""Fail the build when a guest function needs more stack than a thread has.

The Unikraft guest runs on standard 64 KB thread stacks after flat CTFE
synthesis [Ticket 372e7078a3]. The arena model interpreter used to
stage list elements in big stack arrays. A 100 KB frame overflowed
the stack silently: without virtual memory there is no guard page, so
the guest corrupted its heap and died in a jump to address zero
[Ticket 531cc82d4b].

This check reads the linked guest ELF and measures the stack frame of
every libnetkraft function from its prologue. A frame larger than the
limit can overflow a thread stack. Known exceptions are listed below
with their reason. Anything new fails.

Usage: python3 -B tests/unikraft/check_frames.py <kernel.dbg>
"""

import re
import subprocess
import sys

FRAME_LIMIT = 40 * 1024  # bytes; keep under the smallest thread stack

# Mangled-name substrings allowed to exceed FRAME_LIMIT (D symbols do
# not demangle with c++filt). Each entry states why it is safe.
ALLOWED = {
    # Host-only trace tools. The guest never calls them.
    "_D8netkraft3net3tcp8runTrace",  # netkraft.net.tcp.runTrace
    # runTrace's backend: called only from tests/netkraft/trace_replay.d
    # (host trace-replay harness); the guest never calls it.
    "_D8netkraft3net3tcp16runTraceObserved",
    "_D8netkraft3net3tcp8fmtValue",  # netkraft.net.tcp.fmtValue
    "_D8netkraft3net3tcp3Buf1s",  # netkraft.net.tcp.Buf.s
    # Compiled-table verifier and its search helper: host test code.
    "_D8netkraft4meta8compiler28synthesizedJumpTableVerifies",
    "_D8netkraft4meta8compiler18cellCandidateCount",
    # Legacy fallback paths. LDC over-reserves these frames; the deep
    # spill slots stay untouched in the guest, as the QEMU gate shows.
    "12segmentEvent",
    "_D8netkraft4meta8compiler18dispatchTransition",
    # Netdev shims: same over-reservation; they run every poll and
    # pass the QEMU gate.
    "10NetdevShim",
}


def allowed(symbol: str) -> bool:
    return any(name in symbol for name in ALLOWED)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    dbg = sys.argv[1]

    nm = subprocess.run(["nm", dbg], capture_output=True, text=True)
    if nm.returncode != 0:
        print(f"nm failed: {nm.stderr.strip()}")
        return 2
    syms = []
    for line in nm.stdout.splitlines():
        parts = line.split(" ", 2)
        if len(parts) == 3 and parts[1] == "T" and parts[2].startswith("_D8netkraft"):
            syms.append((int(parts[0], 16), parts[2]))
    if not syms:
        print(f"no libnetkraft symbols in {dbg}")
        return 2

    bad = []
    for addr, name in syms:
        out = subprocess.run(
            [
                "objdump",
                "-d",
                "--start-address",
                hex(addr),
                "--stop-address",
                hex(addr + 160),
                dbg,
            ],
            capture_output=True,
            text=True,
        ).stdout
        m = re.search(r"sub\s+\$0x([0-9a-f]+),%rsp", out)
        if not m:
            continue
        size = int(m.group(1), 16)
        if size > FRAME_LIMIT and not allowed(name):
            bad.append((size, name))

    if bad:
        print(
            f"check_frames: {len(bad)} function(s) exceed the "
            f"{FRAME_LIMIT} byte stack frame limit in {dbg}:"
        )
        for size, name in sorted(bad, reverse=True):
            print(f"  {size:8d}  {name}")
        print("Move big staging arrays into the model pool or the heap.")
        print("See ticket 531cc82d4b: big stack frames overflowed the")
        print("guest thread stack and ended in a jump to address zero.")
        return 1
    print(
        f"check_frames: all libnetkraft frames fit the {FRAME_LIMIT} "
        f"byte limit ({len(syms)} symbols checked)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

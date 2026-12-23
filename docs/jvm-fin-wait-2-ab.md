# FIN_WAIT_2 JVM A/B Validation

Ticket `7b9efad76a` records the runtime A/B check for the integrated
FIN_WAIT_2 patch set.

## Revisions and Build

The baseline is `fca1da105f`. The timer-integrated revision is
`d22fc30feb`. Separate clean checkouts and build directories were used.
Both images used the same Spring Boot rootfs, initrd, JVM arguments, and
Unikraft core. The baseline kernel is in
`/tmp/opencode/jvm-baseline-build/kernel`. The integrated kernel is in
`/tmp/opencode/jvm-patched-build/kernel`.

## Runtime Checks

The QEMU smoke test booted each image and checked `/api/status`, `/`, and
three requests with `Connection: close`. Both revisions returned HTTP 200
for every check. The index contained `Spring Boot on NetKraft`, and the
status route contained `netkraft-demo`. QEMU exited with status 0 after
the test. Neither log contained `Unikraft Crash`, `panic`, `SIGSEGV`, or
an assertion failure.

Result files are `/tmp/opencode/jvm-baseline-result.json` and
`/tmp/opencode/jvm-patched-result.json`. Logs are
`/tmp/opencode/jvm-baseline-qemu.log` and
`/tmp/opencode/jvm-patched-qemu.log`.

## Scope

This run validates JVM boot and closed-connection behavior. It does not
observe the 600000 ms max-idle expiry. Host regressions cover timer
arming, refresh, deadline caching, and expiry release. No claim of
formal POSIX equivalence to Netsem is made.

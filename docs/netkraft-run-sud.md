# Bare Linux `netkraft-run` (SUD) Launcher

`build/netkraft-run` runs unmodified Go, static, and static-PIE Linux x86-64 ELF binaries over NetKraft.
It uses Linux `PR_SET_SYSCALL_USER_DISPATCH` (SUD) instead of Unikraft or `LD_PRELOAD` glibc interposition.

## Why SUD

Plain `LD_PRELOAD` does not catch Go network calls because Go issues raw `SYSCALL` instructions.
Static Go binaries also have no dynamic loader.
SUD traps syscalls outside a small allow range into an in-process `SIGSYS` handler.

## Architecture

1. **`build/libnetkraft_sud.so`** links against `libnetkraft_preload.so` and `libnetkraft.so`.
   - `sud_asm.S` defines the `.text.nk_sud_allow` range containing only `nk_raw_syscall6` and `nk_sud_clone_trampoline`.
   - `sud_trap.c` compiles with `-fno-stack-protector` and makes zero glibc or TLS calls.
   - `sud_worker.c` runs 32 detached glibc worker threads with SUD disabled and intact `%fs` TCBs.
2. **`build/netkraft-run`** inspects the target ELF64 headers.
   - For dynamic or PIE binaries with `PT_INTERP`, it sets `NETKRAFT_SUD_ACTIVE=1`, prepends `libnetkraft_sud.so` to `LD_PRELOAD`, and calls `execv`.
   - For static `ET_EXEC` and static-PIE `ET_DYN` binaries without `PT_INTERP`, it maps `PT_LOAD` segments, applies `R_X86_64_RELATIVE` relocations, builds the SysV stack, arms SUD, and jumps to `e_entry`.

## Go Runtime Safety

- `SYS_rt_sigaction(SIGSYS)` is emulated so Go does not replace the SUD handler.
- `SYS_rt_sigaction`, `SYS_rt_sigprocmask`, and `SYS_rt_sigsuspend` clear the `SIGSYS` bit from masks.
- `SYS_rt_sigaction` rewrites `k_sa_restorer` for active handlers to `nk_sud_sigreturn_restorer` inside `.text.nk_sud_allow` so `rt_sigreturn` never traps.
- `SIGSYS` runs on a 64 KiB alternate stack with `SA_NODEFER`.
- `SYS_sigaltstack` updates `uc->uc_stack` with `UC_SIGCONTEXT_SS` because Linux returns `EPERM` while `SA_ONSTACK` is active.
- `SYS_clone` with a child stack runs through `nk_sud_clone_trampoline`. The child re-arms `PR_SET_SYSCALL_USER_DISPATCH` before returning to guest code and keeps Go's `CLONE_SETTLS` `%fs`.
- `SYS_clone3` returns `-ENOSYS` so runtimes fall back to `SYS_clone`.
- `SYS_exit_group` triggers `netkraft_preload_shutdown()` once before exiting.

## Usage and Tests

```bash
make LDC2=~/dlang/ldc-1.43.0/bin/ldc2 netkraft-run test-sud
```

Run a binary directly with the same environment variables as `libnetkraft_preload.so`:

```bash
NETKRAFT_BACKEND=raw NETKRAFT_DEV=eth0 NETKRAFT_IP=10.88.0.2 \
  NETKRAFT_MASK=255.255.255.0 NETKRAFT_GW=10.88.0.1 \
  NETKRAFT_PORTS=3000 NETKRAFT_UDP_PORTS=443 \
  build/netkraft-run /path/to/app
```

## Notes

- `sud-arm5-af-xdp` skips without host root or `CAP_BPF` and `NETKRAFT_SUD_XDP=1`.
- `sud-arm6-external-quic-go` skips when the host lacks a `go` toolchain. Set `NETKRAFT_SUD_GO_QUIC_BIN` to run a prebuilt `quic-go` binary.

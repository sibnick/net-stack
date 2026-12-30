---
name: nktest
description: Run and analyze NetKraft sample test matrices across QEMU (local or msi host), AWS EC2 ENA, and Google Cloud gVNIC with minimal effort.
---

# Running NetKraft Sample Tests with `nktest`

Use `tools/nktest/nktest.py` to build and test NetKraft samples across QEMU, AWS EC2 ENA, and GCP gVNIC. It compiles kernels locally, caches builds by content hash, runs tests, cleans up cloud resources, and writes a compact JSON report.

---

## 1. One-Time Setup

Create `~/.config/nktest/env.toml` from the template and fill in your `msi`, AWS, and GCP values:

```bash
tools/nktest/nktest.py init-config
```

You can also point to a custom file with `--config <path>` or `NKTEST_CONFIG=<path>`.

---

## 2. Standard Agent Workflow (2 Steps)

### Step A: Preview a Matrix Before Spending Cloud Money

Always run `--dry-run` first when targeting `ec2` or `gcp`:

```bash
tools/nktest/nktest.py run \
  --sample nginx \
  --env qemu:msi,ec2,gcp \
  --vcpus 1,2,4 \
  --queues 1,2,4 \
  --suite smoke,bench \
  --dry-run
```

Or use a preset from `tools/nktest/matrices/`:

```bash
tools/nktest/nktest.py run --matrix tools/nktest/matrices/scaling-qemu-msi.toml --dry-run
```

### Step B: Execute and Read Only `summary.json`

Remove `--dry-run` (optionally add `--max-cost 1.50` for cloud runs):

```bash
tools/nktest/nktest.py run \
  --matrix tools/nktest/matrices/scaling-qemu-msi.toml
```

The command prints the paths to `summary.json` and `summary.md` and exits `0` only if every cell passed.

1. Read `summary.json` first. It contains status, `req_s`, `p50_ms`, `p99_ms`, `non2xx`, `socket_errors`, `guest_panic`, and the last 15 lines of serial output (`serial_tail`) for each cell.
2. Open `<cell>/serial.log` or `<cell>/build.log` only for failing cells.
3. After fixing a bug, re-run only the failed cells with `--resume`:

```bash
tools/nktest/nktest.py run \
  --matrix tools/nktest/matrices/scaling-qemu-msi.toml \
  --resume build/nktest/<previous-run-id>
```

---

## 3. Useful Commands

| Goal | Command |
| :--- | :--- |
| List detected samples | `tools/nktest/nktest.py list --json` |
| Run without Unikraft (unprivileged loopback) | `tools/nktest/nktest.py run --sample host --env host:loopback --suite smoke` |
| Run without Unikraft (TAP on `msi` host) | `tools/nktest/nktest.py run --sample host --env host:msi --suite smoke,bench` |
| Run a single local QEMU smoke check | `tools/nktest/nktest.py run --sample nginx --env qemu --vcpus 1 --queues 1 --suite smoke` |
| Run on `msi` host with multi-queue tap | `tools/nktest/nktest.py run --sample nginx --env qemu:msi --vcpus 4 --queues 4 --suite smoke,bench` |
| Run a host-compiled app natively on `msi` | `tools/nktest/nktest.py run --sample micro-httpd --variants linux-gcc --env linux:msi --suite smoke,bench` |
| Run a Linux QEMU guest (same topology as unikernels) | `tools/nktest/nktest.py run --matrix tools/nktest/matrices/micro-httpd-linuxqemu-msi.toml` |
| Run NetKraft as a native userspace stack over TAP | `tools/nktest/nktest.py run --matrix tools/nktest/matrices/micro-httpd-nk-host-msi.toml` |
| Archive report in Fossil `uv` | Add `--uv` to `nktest.py run` |
| Clean up leaked cloud resources | `tools/nktest/nktest.py gc --max-age 60` (add `--dry-run` to preview) |

---

## 4. Variants, Bench Paths, and Preflight

**Build variants.** A sample may declare `variants.toml` with named
build variants (one defconfig plus make variables each, for example a
different Unikraft core or stack library). Matrix files list them with
`variants = [...]`; the CLI takes `--variants a,b`. Each variant is a
separate cell: the variant name joins the cell id and the build hash,
so variant builds never collide in the cache. A variant with
`build = "host"` compiles the app natively through the sample Makefile
`host` target and pairs with the `linux[:host]` environment: the
baseline side of a stack comparison, no unikernel involved.

**Bench per path.** `bench_paths` (matrix key) or `--bench-paths`
(CSV) runs one wrk pass per target instead of only the health path.
Entries are `/path` or `METHOD /path` (for example
`"/", "/user/42", "POST /user"`). Per-path rows land in
`summary.json` under `bench` and in a `Bench per path` table in
`summary.md`. The top-level cell metrics mirror the first path.

**Preflight smoke.** `preflight_smoke = true` (matrix) or
`--preflight-smoke` gates remote QEMU cells: the freshly built kernel
boots locally and must pass smoke before nktest syncs it to the remote
host. A broken build fails the cell as
`FAIL: preflight smoke failed: ...` in seconds, with local serial and
passt logs, instead of costing a remote boot and bench.

**Functional E2E suite.** Pass `--suite functional` (or add
`"functional"` to `suites` in a matrix TOML file) to run
`tools/nktest/nktest/functional.py`. It tests keep-alive reuse,
sequential connection churn past `RuntimeLimits` (72 connections),
byte-by-byte slowloris requests, abrupt client RST, half-close
(`SHUT_WR`), and optional large download/upload SHA-256 and TCP/UDP
echo checks. Configure optional sample defaults in `sample.env`
(`FUNCTIONAL_DOWNLOAD_PATH`, `FUNCTIONAL_UPLOAD_PATH`,
`FUNCTIONAL_TCP_ECHO_PORT`, `FUNCTIONAL_UDP_ECHO_PORT`) or override
them in a matrix `[functional]` table. When `BENCH_PROTOS` includes
`ipv6`, `QemuDriver` also forwards `::1` via `passt` and runs IPv6
functional checks.

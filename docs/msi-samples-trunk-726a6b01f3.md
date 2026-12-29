# NetKraft versus Linux performance — MSI

## Method

- Trunk: `726a6b01f3`
- Host: `ssh msi`
- Duration: 10 seconds per cell
- Warmup: 2 seconds per cell
- Existing sample benchmark scripts
- Topology limitation: the 4-vCPU/2-queue section records requested-topology attempts. MSI QEMU user networking, `passt`, and TAP offered only one active queue pair. These runs are not valid two-queue comparisons.

## Result 1vCPU + 1 Queue

### go-gin

| Proto | Case | Connections | NetKraft req/s | Linux req/s | Ratio | NetKraft p50 | NetKraft p99 | Linux p50 | Linux p99 | Errors |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- | --- | --- |
| - | get-root | 32 | 47,697.33 | 28,969.28 | 1.65x | 608.00us | 234.82ms | 1.01ms | 62.43ms | NK: errors none; crash no / Linux: errors none; crash no |
| - | get-root | 64 | 52,968.84 | 31,051.03 | 1.71x | 1.10ms | 413.41ms | 1.38ms | 365.45ms | NK: errors none; crash no / Linux: errors connect 0, read 0, write 0, timeout 7; crash no |
| - | get-root | 256 | 55,270.92 | 34,862.53 | 1.59x | 1.95ms | 56.99ms | 3.57ms | 14.64ms | NK: errors connect 0, read 0, write 0, timeout 14; crash no / Linux: errors connect 0, read 0, write 0, timeout 15; crash no |
| - | get-user | 64 | 53,195.48 | 27,485.56 | 1.94x | 0.97ms | 504.07ms | 1.76ms | 260.25ms | NK: errors connect 0, read 0, write 0, timeout 4; crash no / Linux: errors connect 0, read 0, write 0, timeout 4; crash no |
| - | post-user | 64 | 53,889.46 | 30,883.50 | 1.74x | 0.96ms | 525.60ms | 1.64ms | 389.04ms | NK: errors connect 0, read 0, write 0, timeout 6; crash no / Linux: errors connect 0, read 0, write 0, timeout 7; crash no |

### nodejs

| Proto | Case | Connections | NetKraft req/s | Linux req/s | Ratio | NetKraft p50 | NetKraft p99 | Linux p50 | Linux p99 | Errors |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- | --- | --- |
| ipv4 | get-root | 32 | 10,554.12 | 18,460.44 | 0.57x | 2.98ms | 3.83ms | 1.64ms | 4.11ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | get-root | 64 | 27,248.00 | 18,300.99 | 1.49x | 2.35ms | 17.35ms | 3.32ms | 11.08ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | get-root | 256 | 27,222.87 | 19,130.56 | 1.42x | 9.31ms | 13.55ms | 13.16ms | 500.65ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | get-user | 64 | 9,152.28 | 18,878.91 | 0.48x | 6.88ms | 8.82ms | 3.33ms | 12.16ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | post-user | 64 | 37,742.10 | 20,570.64 | 1.83x | 1.62ms | 18.41ms | 2.92ms | 11.68ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | get-root | 32 | 37,374.69 | 18,104.13 | 2.06x | 814.00us | 16.65ms | 1.63ms | 4.47ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | get-root | 64 | 21,493.66 | 18,548.76 | 1.16x | 2.91ms | 3.92ms | 3.32ms | 9.00ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | get-root | 256 | 29,731.28 | 17,793.41 | 1.67x | 8.63ms | 12.66ms | 13.66ms | 509.36ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | get-user | 64 | 28,187.51 | 17,426.50 | 1.62x | 2.23ms | 3.15ms | 3.56ms | 10.57ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | post-user | 64 | 30,843.09 | 18,182.56 | 1.70x | 2.01ms | 7.81ms | 3.39ms | 18.82ms | NK: errors none; crash no / Linux: errors none; crash no |

### python-tornado

| Proto | Case | Connections | NetKraft req/s | Linux req/s | Ratio | NetKraft p50 | NetKraft p99 | Linux p50 | Linux p99 | Errors |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- | --- | --- |
| ipv4 | get-root | 32 | 1,880.95 | 2,027.12 | 0.93x | 16.90ms | 19.00ms | 15.16ms | 18.94ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | get-root | 64 | 1,832.73 | 1,923.38 | 0.95x | 34.42ms | 40.47ms | 33.54ms | 41.52ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | get-root | 256 | 1,806.91 | 1,969.13 | 0.92x | 138.45ms | 151.12ms | 124.17ms | 152.56ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | get-user | 64 | 1,781.33 | 1,841.08 | 0.97x | 35.80ms | 38.12ms | 32.05ms | 41.86ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | post-user | 64 | 1,949.01 | 1,969.27 | 0.99x | 32.65ms | 35.94ms | 34.31ms | 38.37ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | get-root | 32 | 1,920.66 | 2,071.54 | 0.93x | 16.53ms | 17.94ms | 15.19ms | 18.47ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | get-root | 64 | 1,918.14 | 1,949.96 | 0.98x | 33.10ms | 39.00ms | 31.42ms | 38.65ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | get-root | 256 | 1,802.35 | 1,992.80 | 0.90x | 141.75ms | 165.39ms | 126.13ms | 146.07ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | get-user | 64 | 1,785.60 | 1,853.66 | 0.96x | 35.67ms | 37.85ms | 33.72ms | 39.22ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | post-user | 64 | 1,948.56 | 2,160.46 | 0.90x | 32.70ms | 35.26ms | 29.19ms | 36.33ms | NK: errors none; crash no / Linux: errors none; crash no |

### nginx

| Proto | Case | Connections | NetKraft req/s | Linux req/s | Ratio | NetKraft p50 | NetKraft p99 | Linux p50 | Linux p99 | Errors |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- | --- | --- |
| - | static-doc | 32 | 57,858.75 | 21,986.32 | 2.63x | 502.00us | 415.65ms | 1.46ms | 196.75ms | NK: errors none; crash not-recorded; status ok; doc 582fa88b3ba4e508 / Linux: errors none; crash not-recorded; status ok; doc 582fa88b3ba4e508 |
| - | static-doc | 64 | 58,717.81 | 22,508.50 | 2.61x | 0.94ms | 330.19ms | 2.45ms | 469.17ms | NK: errors connect 0, read 0, write 0, timeout 4; crash not-recorded; status INVALID; doc 582fa88b3ba4e508 / Linux: errors connect 0, read 0, write 0, timeout 5; crash not-recorded; status INVALID; doc 582fa88b3ba4e508 |
| - | static-doc | 256 | 60,017.63 | 23,966.24 | 2.50x | 1.60ms | 181.53ms | 6.41ms | 258.32ms | NK: errors connect 0, read 0, write 0, timeout 18; crash not-recorded; status INVALID; doc 582fa88b3ba4e508 / Linux: errors connect 0, read 0, write 0, timeout 19; crash not-recorded; status INVALID; doc 582fa88b3ba4e508 |

### vertx

| Proto | Case | Connections | NetKraft req/s | Linux req/s | Ratio | NetKraft p50 | NetKraft p99 | Linux p50 | Linux p99 | Errors |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- | --- | --- |
| - | user/0 | 16 | 71,247.79 | 39,404.63 | 1.81x | 191.00us | 22.61ms | 274.00us | 2.34ms | NK: errors none; crash no; status ok; validate 1/1 / Linux: errors none; crash no; status ok; validate 1/1 |
| - | user/0 | 64 | 76,916.06 | 48,264.70 | 1.59x | 728.00us | 3.26s | 842.00us | 3.14s | NK: errors none; crash no; status ok; validate 1/1 / Linux: errors none; crash no; status ok; validate 1/1 |
| - | user/0 | 128 | 71,145.44 | 51,309.51 | 1.39x | 1.56ms | 2.76s | 1.47ms | 2.16s | NK: errors none; crash no; status ok; validate 1/1 / Linux: errors none; crash no; status ok; validate 1/1 |
| - | user/0 | 256 | 69,666.97 | 42,128.26 | 1.65x | 2.18ms | 1.65s | 3.52ms | 1.62s | NK: errors none; crash no; status ok; validate 1/1 / Linux: errors none; crash no; status ok; validate 1/1 |
| - | user/0 | 512 | 63,153.40 | 43,600.88 | 1.45x | 3.57ms | 651.87ms | 4.53ms | 2.35s | NK: errors none; crash no; status ok; validate 1/1 / Linux: errors none; crash no; status ok; validate 1/1 |

## Result 4vCPU + 2 Queues

### go-gin

| Proto | Case | Connections | NetKraft req/s | Linux req/s | Ratio | NetKraft p50 | NetKraft p99 | Linux p50 | Linux p99 | Errors |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- | --- | --- |
| - | get-root | 32 | 0.00 | 33,250.64 | - | - | - | 777.00us | 525.36ms | NK: errors none; crash yes / Linux: errors connect 0, read 0, write 0, timeout 1; crash no |
| - | get-root | 64 | 0.00 | 25,670.74 | - | - | - | 1.73ms | 178.00ms | NK: errors none; crash yes / Linux: errors connect 0, read 0, write 0, timeout 5; crash no |
| - | get-root | 256 | 0.00 | 34,504.15 | - | - | - | 2.16ms | 8.90ms | NK: errors none; crash yes / Linux: errors connect 0, read 0, write 0, timeout 9; crash no |
| - | get-user | 64 | 0.00 | 28,754.75 | - | 0.00us | 0.00us | 1.58ms | 563.78ms | NK: errors connect 0, read 17, write 784938, timeout 0; crash yes / Linux: errors connect 0, read 0, write 0, timeout 5; crash no |
| - | post-user | 64 | 0.00 | 50,005.82 | - | - | - | 828.00us | 581.65ms | NK: errors none; crash yes / Linux: errors connect 0, read 0, write 0, timeout 5; crash no |

### nodejs

| Proto | Case | Connections | NetKraft req/s | Linux req/s | Ratio | NetKraft p50 | NetKraft p99 | Linux p50 | Linux p99 | Errors |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- | --- | --- |
| ipv4 | get-root | 32 | 5,249.03 | 12,811.81 | 0.41x | 4.96ms | 146.70ms | 2.31ms | 6.42ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | get-root | 64 | 6,781.38 | 14,252.51 | 0.48x | 7.87ms | 270.85ms | 4.15ms | 15.84ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | get-root | 256 | 7,182.50 | 15,243.30 | 0.47x | 29.05ms | 730.71ms | 15.35ms | 350.55ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | get-user | 64 | 14,346.70 | 19,600.68 | 0.73x | 3.73ms | 221.46ms | 3.23ms | 7.15ms | NK: errors none; crash no / Linux: errors none; crash no |

### python-tornado

| Proto | Case | Connections | NetKraft req/s | Linux req/s | Ratio | NetKraft p50 | NetKraft p99 | Linux p50 | Linux p99 | Errors |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- | --- | --- |
| ipv4 | get-root | 32 | 1,356.07 | 1,894.29 | 0.72x | 22.41ms | 32.07ms | 17.14ms | 19.81ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | get-root | 64 | 1,177.92 | 1,841.11 | 0.64x | 45.60ms | 199.62ms | 35.18ms | 40.17ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | get-root | 256 | 1,329.38 | 1,577.10 | 0.84x | 180.59ms | 307.49ms | 156.89ms | 186.29ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | get-user | 64 | 1,517.77 | 1,887.06 | 0.80x | 40.95ms | 60.04ms | 35.12ms | 41.52ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv4 | post-user | 64 | 1,183.15 | 2,039.56 | 0.58x | 53.94ms | 165.09ms | 30.17ms | 36.27ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | get-root | 32 | 1,588.21 | 2,024.17 | 0.78x | 19.83ms | 26.78ms | 15.52ms | 20.17ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | get-root | 64 | 1,084.70 | 1,969.64 | 0.55x | 53.72ms | 115.95ms | 32.67ms | 43.28ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | get-root | 256 | 1,529.77 | 1,950.11 | 0.78x | 164.44ms | 189.91ms | 124.58ms | 157.16ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | get-user | 64 | 1,520.86 | 1,841.84 | 0.83x | 41.12ms | 55.17ms | 34.94ms | 40.94ms | NK: errors none; crash no / Linux: errors none; crash no |
| ipv6 | post-user | 64 | 1,464.32 | 2,148.86 | 0.68x | 40.49ms | 53.80ms | 29.28ms | 36.06ms | NK: errors none; crash no / Linux: errors none; crash no |

### nginx

| Proto | Case | Connections | NetKraft req/s | Linux req/s | Ratio | NetKraft p50 | NetKraft p99 | Linux p50 | Linux p99 | Errors |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- | --- | --- |
| - | static-doc | 32 | 30,362.67 | 27,784.42 | 1.09x | 555.00us | 399.29ms | 1.09ms | 7.45ms | NK: errors connect 0, read 0, write 0, timeout 4; crash not-recorded; status INVALID; doc 582fa88b3ba4e508 / Linux: errors none; crash not-recorded; status ok; doc 582fa88b3ba4e508 |
| - | static-doc | 64 | 44,475.50 | 20,789.74 | 2.14x | 0.86ms | 7.44ms | 1.72ms | 475.02ms | NK: errors connect 0, read 0, write 0, timeout 4; crash not-recorded; status INVALID; doc 582fa88b3ba4e508 / Linux: errors connect 0, read 0, write 0, timeout 8; crash not-recorded; status INVALID; doc 582fa88b3ba4e508 |
| - | static-doc | 256 | 14,688.26 | 22,919.34 | 0.64x | 7.21ms | 20.84ms | 5.29ms | 218.63ms | NK: errors connect 0, read 0, write 0, timeout 11; crash not-recorded; status INVALID; doc 582fa88b3ba4e508 / Linux: errors connect 0, read 0, write 0, timeout 21; crash not-recorded; status INVALID; doc 582fa88b3ba4e508 |

### vertx

| Proto | Case | Connections | NetKraft req/s | Linux req/s | Ratio | NetKraft p50 | NetKraft p99 | Linux p50 | Linux p99 | Errors |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- | --- | --- |
| - | user/0 | 16 | 55,554.55 | 43,983.20 | 1.26x | 288.00us | 579.00us | 303.00us | 3.63ms | NK: errors none; crash no; status ok; validate 1/1 / Linux: errors none; crash no; status ok; validate 1/1 |
| - | user/0 | 64 | 57,076.49 | 50,692.06 | 1.13x | 1.06ms | 3.30ms | 0.97ms | 6.86ms | NK: errors none; crash no; status ok; validate 1/1 / Linux: errors none; crash no; status ok; validate 1/1 |
| - | user/0 | 128 | 59,317.55 | 54,057.96 | 1.10x | 1.93ms | 1.64s | 1.37ms | 2.08s | NK: errors none; crash no; status ok; validate 1/1 / Linux: errors none; crash no; status ok; validate 1/1 |
| - | user/0 | 256 | 55,848.98 | 50,790.34 | 1.10x | 3.15ms | 1.69s | 2.35ms | 2.28s | NK: errors none; crash no; status ok; validate 1/1 / Linux: errors none; crash no; status ok; validate 1/1 |
| - | user/0 | 512 | 54,916.78 | 47,434.79 | 1.16x | 3.74ms | 1.80s | 4.59ms | 1.98s | NK: errors none; crash no; status ok; validate 1/1 / Linux: errors none; crash no; status ok; validate 1/1 |

# MSI build findings — verified

1. Shared initrd path
   - `samples/common/elfloader.mk` copies each sample initrd to `samples/.deps/elfloader/initrd.cpio`.
   - Concurrent Go builds overwrote the shared file. Go httpbin embedded the Go Gin initrd and failed to execute `/usr/bin/go-httpbin`.
   - A clean sequential rebuild fixed the test. Each sample needs a private initrd path.

2. Bare `make` target
   - `merge-defconfig` is the first target in `samples/common/elfloader.mk`.
   - Bare `make` stops there and returns success without producing a kernel.
   - Use `make all` until the default goal is fixed.

3. Parallel initrd race
   - `ALL_PREQ` includes `initrd appfiles`, but `appfiles` does not depend on `initrd`.
   - `make all -j` can copy a missing initrd.
   - Use serial `make all` until the dependency is declared.

4. Go Gin kernel argument
   - `samples/go-gin/sample.env` leaves `APP_ARGS` empty.
   - The shared QEMU runner then omits `-append go-gin`.
   - The guest stops after `Calling main`.
   - The benchmark script uses `-append "go-gin"`, and the runtime test passed with `APP_ARGS=go-gin`.

5. Dependency setup
   - The pinned Unikraft commit required a direct fetch.
   - The external musl download failed, so a verified existing tarball was used.
   - These are environment notes, not sample runtime failures.

6. Benchmark harness adjustments
   - `samples/common/bench_vs_linux.sh` places the `passt` socket under `OUT_DIR`.
   - `passt` cannot create that socket in the task directory, so the socket now uses `/tmp`.
   - The 45-second readiness timeout was too short for the Node.js initrd.
   - The rerun uses a 180-second readiness allowance.

7. Linux IPv6 reference setup
   - The generated Linux init used `ip -6 addr add ... nodad`.
   - A debug initrd without `nodad` allowed the Linux IPv6 reference to answer HTTP 200.
   - The benchmark generator now omits `nodad` and keeps the readiness curl error handling intact.

8. Vert.x initrd and FFM setup
   - The reduced Vert.x JDK lacked modules required by Gradle and the JVM.
   - The full MSI JDK supplied the missing modules, but its hardlinks broke cpio extraction.
   - The copied initrd now uses the full JDK with hardlinks broken into independent files.
   - The current combined FFM jar was built with the full JDK.
   - The old FFM activation-marker check was removed because the current runtime does not emit it.
   - The Vert.x glue now registers ABI v2 because it implements only the older slots.
   - The first current Vert.x cell passed with `status=ok`.
   - The guest also emitted `libukpaging` `ffree` warnings; the serial log is retained as evidence.

# Coverage and limitations

- `go-gin`: 4-vCPU/2-queue build completed. The SMP runtime crashed with `SIGSEGV`; the result is retained as a failure.
- `nodejs`: 4-vCPU/2-queue build completed. IPv4 GET results are included; the POST cell failed with a connection reset and is not a valid measurement.
- `python-tornado`: 4-vCPU/2-queue build and benchmark completed. Results are included with the backend limitation.
- `nginx`: 4-vCPU/2-queue build and benchmark completed. Timeout statuses are retained.
- `vertx`: 4-vCPU/2-queue build and benchmark completed. All five comparison pairs are included with the backend limitation.
- `host`: not applicable. The host sample has no Unikraft vCPU or queue topology.
- `http-serve`: no matched 4-vCPU/2-queue benchmark was run.
- `tfb-ena`: no matched 4-vCPU/2-queue benchmark was run.
- `ena-sharded`: EC2/ENA-only. No MSI runtime test was run.

## Multi-queue backend limitation

- QEMU user networking, `passt` stream networking, and TAP all reported `up to 1 queue pairs` and `1 queue pair(s) active`.
- The requested 4-vCPU/2-queue runs are therefore attempts with 4 vCPUs and 1 active queue pair.
- The aggregated report states this limitation instead of claiming valid two-queue comparisons.

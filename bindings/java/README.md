# NetKraft Java 25 FFM Bindings

Direct Java 25 Foreign Function & Memory (FFM) bindings for the NetKraft
network stack on Unikraft. These modules call `struct netkraft_ffm_abi`
directly via `Linker.Option.critical(true)` and bypass POSIX sockets and epoll.

## Coordinates

- Group ID: `com.sibnick.netkraft`
- Version: `0.1.0`
- Modules:
  - `com.sibnick.netkraft:netkraft-ffm-core` — Zero-dependency `NetKraftFfm`
    binding for ABI v1 (144 bytes, 16 function slots, single shard) through
    ABI v8 (320 bytes, 38 function slots). Includes UDP slots 29..35 (`socketUdp`,
    `bindAddr`, `connectAddr`, `sendtoMeta`, `recvfromMeta`, `setSockopt`, `getMtu`),
    `nk_udp_meta` offsets, and IPv6 `connect6` / `localAddr6` slots 36..37.
  - `com.sibnick.netkraft:netkraft-ffm-netty` — Netty 4.2 `IoHandler` transport
    (`NetKraftIoHandler`, `NetKraftEventLoopGroup`, `NetKraftServerChannel`,
    `NetKraftSocketChannel`, `NetKraftDatagramChannel`,
    `NetKraftDatagramChannelConfig`).
  - `com.sibnick.netkraft:netkraft-ffm-vertx` — Vert.x 5 transport adapter and
    `NetKraftVertxLauncher` with NetKraft-backed TCP and UDP sockets.

## Build

Build all modules and the combined `build/libs/netkraft-ffm-all-*.jar`:

```bash
cd bindings/java
./gradlew build bundleJar
```

Run the FFM, Netty, and Vert.x UDP integration test against `build/libnetkraft.so`:

```bash
cd bindings/java
./gradlew testUdp
```

Publish to the local Maven repository (`~/.m2/repository`):

```bash
./gradlew publishToMavenLocal
```

## Run on Unikraft

Enable `CONFIG_LIBNETKRAFT_FFM=y` in your Unikraft guest config and call
`netkraft_ffm_publish_env()` before `execve()`. Start the JVM with
`--enable-native-access=ALL-UNNAMED`:

```bash
java --enable-native-access=ALL-UNNAMED \
  -cp /app/netkraft-ffm-all-0.1.0.jar:/app/server.jar \
  com.sibnick.netkraft.ffm.vertx.NetKraftVertxLauncher \
  benchmark.vertx.BenchmarkApplication -instances 1
```

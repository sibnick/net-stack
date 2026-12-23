# Go Gin on NetKraft (Go in Unikraft)

Sample: **gin-gonic/gin** HTTP benchmark server matching the Vert.x benchmark
endpoints (`the-benchmarker/web-frameworks` contract), running **inside** a
Unikraft unikernel on the Linux binary-compatibility layer and served by the
**NetKraft D network stack** with `ServeLimits` (2048 TCP descriptors, 1024
listen backlog) and inline `epoll_wait` draining.

## Endpoints (port 3000)

- `GET /` — `200 OK`, empty body
- `GET /user/:name` — `200 OK`, echoes `:name`
- `POST /user` — `200 OK`, empty body

## Build and run

```sh
./fetch_deps.sh
./build_app.sh
./build_rootfs.sh
./build_initrd.sh
make
./run_qemu.sh
```

Verify endpoints:

```sh
curl -sS -i http://127.0.0.1:3000/
curl -sS    http://127.0.0.1:3000/user/alice
curl -sS -i -X POST http://127.0.0.1:3000/user
```

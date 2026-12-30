#!/usr/bin/env python3
"""Standalone declarative HTTP/TCP/UDP functional E2E suite for nktest.

Uses only the Python standard library so it can be imported locally or
copied to remote hosts (for example msi) and invoked as a CLI.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import socket
import struct
import sys
import time
from dataclasses import asdict, dataclass
from typing import Any


_CHUNK_4K = (b"NetKraft-Functional-E2E-0123456789abcdef\n" * 105)[:4096]
_UPLOAD_SEND_BLOCK = 32768
_READ_BLOCK = 65536


@dataclass
class FunctionalCheckResult:
    name: str
    status: str  # "PASS" | "FAIL" | "SKIP"
    duration_ms: float
    detail: str = ""


@dataclass
class FunctionalConfig:
    health_path: str = "/"
    health_expect_status: int = 200
    health_expect_regex: str = ""
    keep_alive_requests: int = 60
    churn_connections: int = 72
    download_path: str = ""
    download_min_bytes: int = 1048576
    download_sha256: str = ""
    upload_path: str = ""
    upload_bytes: int = 1048576
    upload_verify_sha256: bool = False
    tcp_echo_port: int = 0
    udp_echo_port: int = 0
    timeout_s: float = 10.0


def format_url_host(host: str) -> str:
    """Bracket IPv6 literals for URLs and Host headers."""
    if ":" in host and not (host.startswith("[") and host.endswith("]")):
        return f"[{host}]"
    return host


def format_host_header(host: str, port: int) -> str:
    """Format an HTTP/1.1 Host header value for IPv4 or IPv6 hosts."""
    return f"{format_url_host(host)}:{port}"


def _connect_tcp(host: str, port: int, timeout_s: float, *, ipv6: bool = False) -> socket.socket:
    family = socket.AF_INET6 if (ipv6 or ":" in host) else socket.AF_INET
    addr_host = host.strip("[]")
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout_s)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        sock.connect((addr_host, port))
        return sock
    except Exception:
        sock.close()
        raise


def _check_response_match(
    status: int,
    body: bytes,
    cfg: FunctionalConfig,
) -> None:
    if status != cfg.health_expect_status:
        raise AssertionError(f"status {status} != {cfg.health_expect_status}")
    if cfg.health_expect_regex:
        text = body.decode("utf-8", errors="replace")
        if not re.search(cfg.health_expect_regex, text):
            raise AssertionError(
                f"body {text[:120]!r} does not match {cfg.health_expect_regex!r}"
            )


def _send_rst_close(sock: socket.socket) -> None:
    """Force an immediate TCP RST when closing the socket."""
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.close()


def _build_get_request(host: str, port: int, path: str, connection: str) -> bytes:
    return (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {format_host_header(host, port)}\r\n"
        f"Connection: {connection}\r\n"
        "\r\n"
    ).encode("ascii")


def _deterministic_payload(total_bytes: int) -> bytes:
    """Generate a repeatable byte sequence of exact length total_bytes."""
    full, rem = divmod(total_bytes, len(_CHUNK_4K))
    return _CHUNK_4K * full + _CHUNK_4K[:rem]


class _HttpConn:
    """Minimal buffered HTTP/1.1 client over a raw IPv4 or IPv6 socket."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self._buf = bytearray()

    def close(self) -> None:
        self.sock.close()

    def __enter__(self) -> "_HttpConn":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _recv_more(self) -> bytes:
        chunk = self.sock.recv(_READ_BLOCK)
        if chunk:
            self._buf.extend(chunk)
        return chunk

    def _read_until(self, marker: bytes) -> bytes:
        while True:
            idx = self._buf.find(marker)
            if idx != -1:
                end = idx + len(marker)
                out = bytes(self._buf[:end])
                del self._buf[:end]
                return out
            if not self._recv_more():
                raise ConnectionError(f"EOF waiting for {marker!r}")

    def _read_exact(
        self,
        nbytes: int,
        *,
        hasher: Any | None = None,
        store: bool = True,
    ) -> bytes:
        out = bytearray()
        remaining = nbytes
        while remaining > 0:
            if not self._buf:
                if not self._recv_more():
                    raise ConnectionError(
                        f"unexpected EOF with {remaining} body bytes remaining"
                    )
            take = min(remaining, len(self._buf))
            piece = bytes(self._buf[:take])
            del self._buf[:take]
            remaining -= take
            if hasher is not None:
                hasher.update(piece)
            if store:
                out.extend(piece)
        return bytes(out)

    def _read_to_eof(
        self,
        *,
        hasher: Any | None = None,
        store: bool = True,
    ) -> tuple[bytes, int]:
        out = bytearray()
        total = 0
        if self._buf:
            piece = bytes(self._buf)
            self._buf.clear()
            total += len(piece)
            if hasher is not None:
                hasher.update(piece)
            if store:
                out.extend(piece)
        while True:
            chunk = self.sock.recv(_READ_BLOCK)
            if not chunk:
                break
            total += len(chunk)
            if hasher is not None:
                hasher.update(chunk)
            if store:
                out.extend(chunk)
        return bytes(out), total

    def _read_chunked(
        self,
        *,
        hasher: Any | None = None,
        store: bool = True,
    ) -> tuple[bytes, int]:
        out = bytearray()
        total = 0
        while True:
            size_line = self._read_until(b"\r\n")[:-2]
            size_token = size_line.split(b";", 1)[0].strip()
            if not size_token:
                raise ValueError("empty chunk size line")
            chunk_len = int(size_token, 16)
            if chunk_len == 0:
                # Consume trailing headers (if any) up to the terminating CRLF.
                while True:
                    trailer = self._read_until(b"\r\n")
                    if trailer == b"\r\n":
                        break
                break
            data = self._read_exact(chunk_len, hasher=hasher, store=store)
            crlf = self._read_exact(2, store=True)
            if crlf != b"\r\n":
                raise ValueError(f"bad chunk terminator: {crlf!r}")
            total += chunk_len
            if store:
                out.extend(data)
        return bytes(out), total

    def read_response(
        self,
        *,
        stream_hash: bool = False,
    ) -> tuple[int, dict[str, str], bytes, int, str]:
        """Read one HTTP/1.1 response.

        Returns (status_code, lower_headers, body_bytes, body_len, sha256_hex).
        When stream_hash is True, body_bytes is empty and sha256_hex holds
        the digest of the streamed body.
        """
        raw_head = self._read_until(b"\r\n\r\n")[:-4]
        lines = raw_head.decode("iso-8859-1").split("\r\n")
        if not lines:
            raise ValueError("empty HTTP response")
        parts = lines[0].split(None, 2)
        if len(parts) < 2 or not parts[0].startswith("HTTP/"):
            raise ValueError(f"invalid status line: {lines[0]!r}")
        status = int(parts[1])

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

        hasher = hashlib.sha256() if stream_hash else None
        store = not stream_hash
        te = headers.get("transfer-encoding", "").lower()
        cl_raw = headers.get("content-length")

        if status in (204, 304) or (100 <= status < 200):
            body, body_len = b"", 0
        elif "chunked" in te:
            body, body_len = self._read_chunked(hasher=hasher, store=store)
        elif cl_raw is not None:
            body_len = int(cl_raw)
            if body_len < 0:
                raise ValueError(f"negative Content-Length: {body_len}")
            body = self._read_exact(body_len, hasher=hasher, store=store)
        else:
            body, body_len = self._read_to_eof(hasher=hasher, store=store)

        digest = hasher.hexdigest() if hasher is not None else hashlib.sha256(body).hexdigest()
        return status, headers, body, body_len, digest


def _single_get(host: str, port: int, cfg: FunctionalConfig, *, ipv6: bool = False) -> None:
    req = _build_get_request(host, port, cfg.health_path, "close")
    with _HttpConn(_connect_tcp(host, port, cfg.timeout_s, ipv6=ipv6)) as conn:
        conn.sock.sendall(req)
        status, _hdrs, body, _blen, _sha = conn.read_response()
        _check_response_match(status, body, cfg)


def _check_keep_alive_reuse(host: str, port: int, cfg: FunctionalConfig) -> str:
    req = _build_get_request(host, port, cfg.health_path, "keep-alive")
    with _HttpConn(_connect_tcp(host, port, cfg.timeout_s)) as conn:
        for i in range(cfg.keep_alive_requests):
            conn.sock.sendall(req)
            status, hdrs, body, _blen, _sha = conn.read_response()
            _check_response_match(status, body, cfg)
            if (
                i + 1 < cfg.keep_alive_requests
                and hdrs.get("connection", "").lower() == "close"
            ):
                raise AssertionError(
                    f"server sent Connection: close on request {i + 1}/{cfg.keep_alive_requests}"
                )
    return f"{cfg.keep_alive_requests} requests on 1 socket"


def _check_fd_churn_sequential(host: str, port: int, cfg: FunctionalConfig) -> str:
    req = _build_get_request(host, port, cfg.health_path, "close")
    for i in range(cfg.churn_connections):
        with _HttpConn(_connect_tcp(host, port, cfg.timeout_s)) as conn:
            conn.sock.sendall(req)
            status, _hdrs, body, _blen, _sha = conn.read_response()
            _check_response_match(status, body, cfg)
            # Drain to EOF to exercise orderly close path.
            try:
                leftover = conn.sock.recv(_READ_BLOCK)
            except (socket.timeout, TimeoutError) as exc:
                raise TimeoutError(
                    f"server did not close connection after Connection: close "
                    f"(conn {i + 1}/{cfg.churn_connections})"
                ) from exc
            if leftover:
                raise AssertionError(
                    f"unexpected trailing bytes on connection {i + 1}: {leftover[:32]!r}"
                )
    return f"{cfg.churn_connections} sequential connections"


def _check_slowloris_byte_by_byte(host: str, port: int, cfg: FunctionalConfig) -> str:
    req = _build_get_request(host, port, cfg.health_path, "close")
    with _HttpConn(_connect_tcp(host, port, cfg.timeout_s)) as conn:
        for idx in range(len(req)):
            conn.sock.sendall(req[idx : idx + 1])
            time.sleep(0.002)
        status, _hdrs, body, _blen, _sha = conn.read_response()
        _check_response_match(status, body, cfg)

    # Part B: partial request abandoned before terminator must not stall server.
    partial_sock = _connect_tcp(host, port, cfg.timeout_s)
    try:
        partial_sock.sendall(b"GET / HTTP/1.1\r\n")
        time.sleep(0.05)
    finally:
        partial_sock.close()

    _single_get(host, port, cfg)
    return f"{len(req)}-byte trickled GET + abandoned partial GET ok"


def _check_abrupt_client_rst(host: str, port: int, cfg: FunctionalConfig) -> str:
    # (a) Immediate RST right after connect.
    s1 = _connect_tcp(host, port, cfg.timeout_s)
    _send_rst_close(s1)

    # (b) RST after partial request.
    s2 = _connect_tcp(host, port, cfg.timeout_s)
    s2.sendall(b"GET ")
    _send_rst_close(s2)

    # (c) RST immediately after full GET without reading reply.
    s3 = _connect_tcp(host, port, cfg.timeout_s)
    s3.sendall(_build_get_request(host, port, cfg.health_path, "close"))
    _send_rst_close(s3)

    _single_get(host, port, cfg)
    return "3 RST subcases + follow-up GET ok"


def _check_half_close_shut_wr(host: str, port: int, cfg: FunctionalConfig) -> str:
    req = _build_get_request(host, port, cfg.health_path, "close")
    with _HttpConn(_connect_tcp(host, port, cfg.timeout_s)) as conn:
        conn.sock.sendall(req)
        conn.sock.shutdown(socket.SHUT_WR)
        status, _hdrs, body, _blen, _sha = conn.read_response()
        _check_response_match(status, body, cfg)
    return "SHUT_WR followed by full response ok"


def _check_large_download_sha256(host: str, port: int, cfg: FunctionalConfig) -> str:
    req = _build_get_request(host, port, cfg.download_path, "close")
    results: list[tuple[int, str]] = []
    for attempt in range(2):
        with _HttpConn(_connect_tcp(host, port, cfg.timeout_s)) as conn:
            conn.sock.sendall(req)
            status, _hdrs, _body, body_len, digest = conn.read_response(
                stream_hash=True
            )
            if status != 200:
                raise AssertionError(
                    f"download attempt {attempt + 1} status {status} != 200"
                )
            if body_len < cfg.download_min_bytes:
                raise AssertionError(
                    f"download attempt {attempt + 1} len {body_len} < {cfg.download_min_bytes}"
                )
            results.append((body_len, digest))

    (len1, sha1), (len2, sha2) = results
    if cfg.download_sha256:
        want = cfg.download_sha256.lower()
        if sha1 != want or sha2 != want:
            raise AssertionError(
                f"download sha256 mismatch: got {sha1}, {sha2}; want {want}"
            )
    elif sha1 != sha2 or len1 != len2:
        raise AssertionError(
            f"download mismatch across 2 fetches: ({len1}, {sha1}) != ({len2}, {sha2})"
        )
    return f"2x {len1} bytes sha256={sha1[:12]}"


def _check_large_upload_sha256(host: str, port: int, cfg: FunctionalConfig) -> str:
    payload = _deterministic_payload(cfg.upload_bytes)
    expected = hashlib.sha256(payload).hexdigest()
    head = (
        f"POST {cfg.upload_path} HTTP/1.1\r\n"
        f"Host: {format_host_header(host, port)}\r\n"
        "Content-Type: application/octet-stream\r\n"
        f"Content-Length: {len(payload)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")

    with _HttpConn(_connect_tcp(host, port, cfg.timeout_s)) as conn:
        conn.sock.sendall(head)
        view = memoryview(payload)
        for off in range(0, len(payload), _UPLOAD_SEND_BLOCK):
            conn.sock.sendall(view[off : off + _UPLOAD_SEND_BLOCK])
        status, _hdrs, body, _blen, _sha = conn.read_response()
        if not (200 <= status < 300):
            raise AssertionError(f"upload status {status} not in 2xx")
        if cfg.upload_verify_sha256:
            body_sha = hashlib.sha256(body).hexdigest()
            body_txt = body.decode("utf-8", errors="replace")
            if body_sha != expected and expected not in body_txt:
                raise AssertionError(
                    f"upload response did not match sha256 {expected}: {body_txt[:120]!r}"
                )
    return f"POST {len(payload)} bytes sha256={expected[:12]}"


def _check_tcp_echo(host: str, cfg: FunctionalConfig) -> str:
    payload = _deterministic_payload(8192)
    want_sha = hashlib.sha256(payload).hexdigest()
    with _connect_tcp(host, cfg.tcp_echo_port, cfg.timeout_s) as sock:
        sock.sendall(payload)
        got = bytearray()
        while len(got) < len(payload):
            chunk = sock.recv(_READ_BLOCK)
            if not chunk:
                raise ConnectionError(
                    f"TCP echo closed early at {len(got)}/{len(payload)} bytes"
                )
            got.extend(chunk)
    got_sha = hashlib.sha256(got).hexdigest()
    if got_sha != want_sha:
        raise AssertionError(f"TCP echo sha256 mismatch: {got_sha} != {want_sha}")
    return f"{len(payload)} bytes sha256={got_sha[:12]}"


def _check_udp_echo(host: str, cfg: FunctionalConfig) -> str:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    addr_host = host.strip("[]")
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(cfg.timeout_s)
        for size in (32, 1200):
            payload = _deterministic_payload(size)
            sock.sendto(payload, (addr_host, cfg.udp_echo_port))
            got, _ = sock.recvfrom(size + 256)
            if got != payload:
                raise AssertionError(
                    f"UDP echo {size}B mismatch: got {len(got)}B"
                )
    return "32B and 1200B datagrams echoed exact"


def _check_ipv6_functional(ipv6_host: str, ipv6_port: int, cfg: FunctionalConfig) -> str:
    # Readiness poll up to 15 s over AF_INET6.
    deadline = time.monotonic() + 15.0
    last_err = "timeout"
    while time.monotonic() < deadline:
        try:
            _single_get(ipv6_host, ipv6_port, cfg, ipv6=True)
            break
        except Exception as exc:
            last_err = str(exc)
            time.sleep(0.25)
    else:
        raise TimeoutError(f"IPv6 readiness timeout: {last_err}")

    # Keep-alive reuse (10 requests on one AF_INET6 socket).
    req_ka = _build_get_request(ipv6_host, ipv6_port, cfg.health_path, "keep-alive")
    with _HttpConn(_connect_tcp(ipv6_host, ipv6_port, cfg.timeout_s, ipv6=True)) as conn:
        for i in range(10):
            conn.sock.sendall(req_ka)
            status, hdrs, body, _blen, _sha = conn.read_response()
            _check_response_match(status, body, cfg)
            if i + 1 < 10 and hdrs.get("connection", "").lower() == "close":
                raise AssertionError(
                    f"IPv6 server sent Connection: close on request {i + 1}/10"
                )

    # Half-close SHUT_WR over IPv6.
    req_close = _build_get_request(ipv6_host, ipv6_port, cfg.health_path, "close")
    with _HttpConn(_connect_tcp(ipv6_host, ipv6_port, cfg.timeout_s, ipv6=True)) as conn:
        conn.sock.sendall(req_close)
        conn.sock.shutdown(socket.SHUT_WR)
        status, _hdrs, body, _blen, _sha = conn.read_response()
        _check_response_match(status, body, cfg)

    # Abrupt RST + follow-up GET over IPv6.
    s_rst = _connect_tcp(ipv6_host, ipv6_port, cfg.timeout_s, ipv6=True)
    s_rst.sendall(req_close)
    _send_rst_close(s_rst)
    _single_get(ipv6_host, ipv6_port, cfg, ipv6=True)

    return f"IPv6 [{ipv6_host.strip('[]')}]:{ipv6_port} keep-alive/SHUT_WR/RST ok"


def _run_one(name: str, fn: Any) -> FunctionalCheckResult:
    t0 = time.monotonic()
    try:
        detail = fn()
        return FunctionalCheckResult(
            name=name,
            status="PASS",
            duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
            detail=str(detail or ""),
        )
    except Exception as exc:
        return FunctionalCheckResult(
            name=name,
            status="FAIL",
            duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
            detail=f"{type(exc).__name__}: {exc}",
        )


def run_functional_suite(
    host: str,
    port: int,
    cfg: FunctionalConfig,
    *,
    ipv6_host: str = "",
    ipv6_port: int = 0,
) -> tuple[bool, list[dict[str, Any]], str]:
    """Run all configured functional E2E checks against host:port.

    Returns (all_ok, check_dicts, raw_log). SKIP does not fail the suite.
    """
    results: list[FunctionalCheckResult] = [
        _run_one("keep_alive_reuse", lambda: _check_keep_alive_reuse(host, port, cfg)),
        _run_one(
            "fd_churn_sequential",
            lambda: _check_fd_churn_sequential(host, port, cfg),
        ),
        _run_one(
            "slowloris_byte_by_byte",
            lambda: _check_slowloris_byte_by_byte(host, port, cfg),
        ),
        _run_one(
            "abrupt_client_rst",
            lambda: _check_abrupt_client_rst(host, port, cfg),
        ),
        _run_one(
            "half_close_shut_wr",
            lambda: _check_half_close_shut_wr(host, port, cfg),
        ),
    ]

    if cfg.download_path:
        results.append(
            _run_one(
                "large_download_sha256",
                lambda: _check_large_download_sha256(host, port, cfg),
            )
        )
    else:
        results.append(
            FunctionalCheckResult(
                name="large_download_sha256",
                status="SKIP",
                duration_ms=0.0,
                detail="no download_path configured",
            )
        )

    if cfg.upload_path:
        results.append(
            _run_one(
                "large_upload_sha256",
                lambda: _check_large_upload_sha256(host, port, cfg),
            )
        )
    else:
        results.append(
            FunctionalCheckResult(
                name="large_upload_sha256",
                status="SKIP",
                duration_ms=0.0,
                detail="no upload_path configured",
            )
        )

    if cfg.tcp_echo_port > 0:
        results.append(_run_one("tcp_echo", lambda: _check_tcp_echo(host, cfg)))
    if cfg.udp_echo_port > 0:
        results.append(_run_one("udp_echo", lambda: _check_udp_echo(host, cfg)))
    if ipv6_host and ipv6_port > 0:
        results.append(
            _run_one(
                "ipv6_functional",
                lambda: _check_ipv6_functional(ipv6_host, ipv6_port, cfg),
            )
        )

    all_ok = all(r.status in ("PASS", "SKIP") for r in results)
    logs = [
        f"[FUNC {r.status}] {r.name} ({r.duration_ms:.1f}ms): {r.detail}"
        for r in results
    ]
    return all_ok, [asdict(r) for r in results], "\n".join(logs)


def _config_from_dict(raw: dict[str, Any]) -> FunctionalConfig:
    valid = set(FunctionalConfig.__dataclass_fields__.keys())
    filtered = {k: v for k, v in raw.items() if k in valid}
    return FunctionalConfig(**filtered)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="functional.py",
        description="Run NetKraft functional HTTP/TCP/UDP E2E checks.",
    )
    parser.add_argument("--host", required=True, help="Target IPv4/host address.")
    parser.add_argument("--port", type=int, required=True, help="Target HTTP port.")
    parser.add_argument("--ipv6-host", default="", help="Optional IPv6 target host.")
    parser.add_argument("--ipv6-port", type=int, default=0, help="Optional IPv6 port.")
    parser.add_argument(
        "--config-json",
        default="{}",
        help="JSON object overriding FunctionalConfig fields.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON result to stdout.",
    )
    args = parser.parse_args(argv)

    cfg = _config_from_dict(json.loads(args.config_json))
    ok, checks, raw_log = run_functional_suite(
        args.host,
        args.port,
        cfg,
        ipv6_host=args.ipv6_host,
        ipv6_port=args.ipv6_port,
    )
    failed = [c["name"] for c in checks if c["status"] == "FAIL"]
    err = f"functional checks failed: {', '.join(failed)}" if failed else ""
    if args.json:
        print(
            json.dumps(
                {"functional_ok": ok, "checks": checks, "error": err},
                indent=2,
            )
        )
    else:
        print(raw_log)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

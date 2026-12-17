#!/usr/bin/env python3
"""Check TFB response bytes and HTTP connection behavior."""

import argparse
import re
import socket
import sys
import time
from email.utils import parsedate_to_datetime

PLAIN = b"Hello, World!"
JSON = b'{"message":"Hello, World!"}'
NOT_FOUND = b"Not Found"
LEGACY = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: text/plain; charset=utf-8\r\n"
    b"Content-Length: 14\r\n"
    b"Connection: keep-alive\r\n"
    b"Server: Unikraft-ENA-Benchmark-MC\r\n\r\n"
    b"Hello, World!\n"
)
DATE = re.compile(
    rb"^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-9]{2} "
    rb"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} "
    rb"[0-9]{2}:[0-9]{2}:[0-9]{2} GMT$"
)
TIMEOUT = 10.0


def parse_response(buf):
    end = buf.find(b"\r\n\r\n")
    if end < 0:
        return None
    head = buf[:end]
    lines = head.split(b"\r\n")
    status = lines[0]
    headers = {}
    for line in lines[1:]:
        if b":" not in line:
            raise ValueError("malformed response header")
        key, value = line.split(b":", 1)
        key = key.strip().lower()
        if key in headers:
            raise ValueError("duplicate response header")
        headers[key] = value.strip()
    if b"content-length" not in headers:
        raise ValueError("response has no Content-Length")
    if b"transfer-encoding" in headers:
        raise ValueError("response uses Transfer-Encoding")
    try:
        length = int(headers[b"content-length"])
    except ValueError as exc:
        raise ValueError("invalid Content-Length") from exc
    body_start = end + 4
    body_end = body_start + length
    if len(buf) < body_end:
        return None
    return status, headers, buf[body_start:body_end], buf[body_end:], buf[:body_end]


def receive_response(sock, buf=b""):
    while True:
        parsed = parse_response(buf)
        if parsed is not None:
            status, headers, body, rest, raw = parsed
            return status, headers, body, rest, raw
        chunk = sock.recv(65536)
        if not chunk:
            raise ValueError("connection closed before a full response")
        buf += chunk


def expected_response(status, content_type, body, date):
    return (
        b"HTTP/1.1 " + status + b"\r\n"
        b"Server: unikraft-httpreply\r\n"
        b"Date: " + date + b"\r\n"
        b"Content-Type: " + content_type + b"\r\n"
        b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body
    )


def check_route(raw, status, content_type, body):
    parsed = parse_response(raw)
    if parsed is None:
        raise ValueError("response is incomplete")
    got_status, headers, got_body, rest, actual = parsed
    if actual != raw:
        raise ValueError("response framing differs")
    if rest:
        raise ValueError("unexpected bytes after response")
    if got_status != b"HTTP/1.1 " + status:
        raise ValueError("unexpected status line: %r" % got_status)
    if got_body != body:
        raise ValueError("response body differs: %r" % got_body)
    date = headers.get(b"date", b"")
    if not DATE.fullmatch(date):
        raise ValueError("invalid Date header: %r" % date)
    stamp = parsedate_to_datetime(date.decode("ascii")).timestamp()
    if abs(time.time() - stamp) > 60:
        raise ValueError("Date header is not current: %r" % date)
    want = expected_response(status, content_type, body, date)
    if raw != want:
        raise ValueError("response bytes differ from the expected document")


def send_request(sock, path, extra=b""):
    sock.sendall(
        b"GET " + path + b" HTTP/1.1\r\nHost: tfb-validator\r\n" + extra + b"\r\n"
    )


def connect(host, port, retry=False):
    deadline = time.monotonic() + (30.0 if retry else TIMEOUT)
    last_error = None
    while time.monotonic() < deadline:
        try:
            sock = socket.create_connection((host, port), timeout=TIMEOUT)
            sock.settimeout(TIMEOUT)
            return sock
        except OSError as exc:
            last_error = exc
            if not retry:
                raise
            time.sleep(0.1)
    raise RuntimeError("could not connect to %s:%d: %s" % (host, port, last_error))


def check_endpoints(host, port):
    for path, status, ctype, body in (
        (b"/plaintext", b"200 OK", b"text/plain", PLAIN),
        (b"/json", b"200 OK", b"application/json", JSON),
        (b"/unknown-tfb-route", b"404 Not Found", b"text/plain", NOT_FOUND),
    ):
        with connect(host, port, retry=True) as sock:
            send_request(sock, path, b"Connection: close\r\n")
            status_line, headers, response_body, rest, raw = receive_response(sock)
            if status_line != b"HTTP/1.1 " + status or response_body != body or rest:
                raise ValueError(
                    "route %s returned an invalid response" % path.decode()
                )
            check_route(raw, status, ctype, body)
        print("PASS route %s has exact response bytes" % path.decode())

    with connect(host, port, retry=True) as sock:
        send_request(sock, b"/", b"Connection: close\r\n")
        status, headers, body, rest, raw = receive_response(sock)
        if (
            raw != LEGACY
            or status != b"HTTP/1.1 200 OK"
            or body != b"Hello, World!\n"
            or rest
        ):
            raise ValueError("legacy root response bytes differ")
    print("PASS route / has exact legacy response bytes")


def check_keep_alive(host, port):
    with connect(host, port, retry=True) as sock:
        buf = b""
        for path, status, ctype, body in (
            (b"/plaintext", b"200 OK", b"text/plain", PLAIN),
            (b"/json", b"200 OK", b"application/json", JSON),
        ):
            send_request(sock, path)
            got_status, headers, got_body, buf, raw = receive_response(sock, buf)
            check_route(raw, status, ctype, body)
            if got_status != b"HTTP/1.1 " + status or got_body != body:
                raise ValueError("keep-alive response differs")
    print("PASS two requests use one keep-alive connection")


def check_pipeline(host, port):
    sequence = [PLAIN if i % 2 == 0 else JSON for i in range(100)]
    paths = [b"/plaintext" if i % 2 == 0 else b"/json" for i in range(100)]
    with connect(host, port, retry=True) as sock:
        one = b"GET /plaintext HTTP/1.1\r\nHost: tfb-validator\r\n\r\n"
        two = b"GET /json HTTP/1.1\r\nHost: tfb-validator\r\n\r\n"
        sock.sendall(b"".join(one if path == b"/plaintext" else two for path in paths))
        buf = b""
        for expected_body in sequence:
            status, headers, body, buf, raw = receive_response(sock, buf)
            response_status = b"200 OK"
            ctype = b"text/plain" if expected_body == PLAIN else b"application/json"
            check_route(raw, response_status, ctype, expected_body)
            if status != b"HTTP/1.1 200 OK" or body != expected_body:
                raise ValueError("pipelined responses are out of order")
        if buf:
            raise ValueError("pipeline returned extra bytes")
    print("PASS 100 pipelined responses stay byte-exact and ordered")


def check_close(host, port):
    with connect(host, port, retry=True) as sock:
        send_request(sock, b"/plaintext", b"Connection: close\r\n")
        status, headers, body, rest, raw = receive_response(sock)
        check_route(raw, b"200 OK", b"text/plain", PLAIN)
        if status != b"HTTP/1.1 200 OK" or body != PLAIN or rest:
            raise ValueError("Connection: close response is invalid")
        if sock.recv(1) != b"":
            raise ValueError("server sent data after Connection: close")
    print("PASS Connection: close drains one response and closes")


def check_split_request(host, port):
    with connect(host, port, retry=True) as sock:
        sock.sendall(b"GET /plaintext HTTP/1.1\r\n")
        time.sleep(0.1)
        sock.sendall(b"Host: tfb-validator\r\nConnection: close\r\n\r\n")
        status, headers, body, rest, raw = receive_response(sock)
        check_route(raw, b"200 OK", b"text/plain", PLAIN)
        if status != b"HTTP/1.1 200 OK" or body != PLAIN or rest:
            raise ValueError("split request response is invalid")
    print("PASS split request returns one exact response")


def check_http10(host, port):
    with connect(host, port, retry=True) as sock:
        sock.sendall(b"GET /plaintext HTTP/1.0\r\nHost: tfb-validator\r\n\r\n")
        status, headers, body, rest, raw = receive_response(sock)
        check_route(raw, b"200 OK", b"text/plain", PLAIN)
        if status != b"HTTP/1.1 200 OK" or body != PLAIN or rest:
            raise ValueError("HTTP/1.0 response is invalid")
    print("PASS HTTP/1.0 request returns one exact response")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    parser.add_argument("port", nargs="?", type=int, default=8080)
    args = parser.parse_args()

    print("TFB validator target %s:%d" % (args.host, args.port))
    try:
        check_endpoints(args.host, args.port)
        check_keep_alive(args.host, args.port)
        check_pipeline(args.host, args.port)
        check_close(args.host, args.port)
        check_split_request(args.host, args.port)
        check_http10(args.host, args.port)
    except (OSError, ValueError, RuntimeError) as exc:
        print("FAIL %s" % exc, file=sys.stderr)
        return 1
    print("TFB validator passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

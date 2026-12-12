#!/usr/bin/env python3
"""gen-response.py — generate app-http/response.bin: HTTP/1.1 headers +
the byte-identical 327 B ruler document from ticket 4e5a9bc1f5
(sha256 582fa88b...). [initiative-netkraft-throughput-20261206]"""

import hashlib
import pathlib

DOC = pathlib.Path("/home/nikolay/projects/task/ticket-4e5a9bc1f5/assets/index.html")
OUT = pathlib.Path(__file__).resolve().parent.parent / "app-http" / "response.bin"

doc = DOC.read_bytes()
assert len(doc) == 327, f"ruler doc changed: {len(doc)} B"
head = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: netkraft\r\n"
    b"Date: Fri, 05 Dec 2026 12:00:00 GMT\r\n"
    b"Content-Type: text/html\r\n"
    b"Content-Length: 327\r\n"
    b"Connection: keep-alive\r\n"
    b"\r\n"
)
OUT.write_bytes(head + doc)
print(
    f"response.bin: {len(head) + len(doc)} B, doc sha256 "
    f"{hashlib.sha256(doc).hexdigest()[:16]}"
)

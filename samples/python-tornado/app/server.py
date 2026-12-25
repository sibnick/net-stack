#!/usr/bin/env python3
"""Minimal dual-stack Tornado HTTP server for NetKraft vs Linux benchmarks.

Endpoints match samples/nodejs and samples/go-gin:
  - GET /            -> 200, empty body
  - GET /user/<name> -> 200, text/plain body "<name>"
  - POST /user       -> 200, empty body
"""

import asyncio
import os
import socket

import tornado.httpserver
import tornado.web


class RootHandler(tornado.web.RequestHandler):
    def get(self):
        self.set_status(200)
        self.finish()


class UserPostHandler(tornado.web.RequestHandler):
    def post(self):
        self.set_status(200)
        self.finish()


class UserGetHandler(tornado.web.RequestHandler):
    def get(self, name: str):
        self.set_header("Content-Type", "text/plain")
        self.finish(name)


def make_app() -> tornado.web.Application:
    return tornado.web.Application(
        [
            (r"/", RootHandler),
            (r"/user", UserPostHandler),
            (r"/user/([^/]+)", UserGetHandler),
        ],
        log_function=lambda _handler: None,
    )


async def main() -> None:
    port = int(os.environ.get("PORT", "3000"))
    app = make_app()

    # Bind one dual-stack AF_INET6 socket with IPV6_V6ONLY=0 so a single
    # epoll listener serves both IPv4 (10.0.2.15) and IPv6 (fd00::15).
    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setblocking(False)
    sock.bind(("::", port))
    sock.listen(1024)

    server = tornado.httpserver.HTTPServer(app, no_keep_alive=False)
    server.add_sockets([sock])
    print(f"netkraft-python-tornado: listening on [::]:{port} (dual-stack)", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())

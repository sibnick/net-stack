/* Minimal POSIX epoll HTTP server for the LD_PRELOAD throughput probe
 * (ticket 8b62beedd4). The server includes only standard headers and has
 * zero knowledge of NetKraft. libnetkraft_preload.so interposes its
 * socket calls, exactly as in the P2.4 gate (docs/msi-preload-p2-80bd0e7c34.md).
 *
 * Routes (same shape as the P2.4 server):
 *   GET /user/health   -> 200, body "health"
 *   GET /user/<id>     -> 200, body "<id>"
 *   GET /blob/64       -> 200, body 64 bytes
 *   POST /user         -> 200, empty body
 *   anything else      -> 404, empty body
 *
 * Build: gcc -std=c17 -O2 -Wall -Wextra -o epoll_httpd epoll_httpd.c
 * Run:   ./epoll_httpd [port]   (default 3000)
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define MAX_EVENTS 128
#define REQ_MAX 8192

struct conn {
	int fd;
	char req[REQ_MAX];
	size_t len;
};

static int listen_port(int port)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		perror("socket");
		exit(1);
	}
	int on = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_ANY);
	sa.sin_port = htons((uint16_t)port);
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		perror("bind");
		exit(1);
	}
	if (listen(fd, 1024) < 0) {
		perror("listen");
		exit(1);
	}
	return fd;
}

/* Reply to one complete request. Return 0 to keep the connection, -1 to close. */
static int handle(struct conn *c)
{
	char method[8], path[64];
	int n = sscanf(c->req, "%7s %63s", method, path);
	if (n != 2) {
		return -1;
	}
	size_t hdr_len = strlen(c->req);
	if (strcmp(method, "POST") == 0) {
		/* Drain the body so keep-alive stays in sync. A real
		 * Content-Length parse is unnecessary: wrk sends no body. */
		char *body = strstr(c->req, "\r\n\r\n");
		if (body) {
			size_t used = (size_t)(body - c->req) + 4;
			memmove(c->req, c->req + used, hdr_len - used + 1);
			c->len = hdr_len - used;
		} else {
			c->len = 0;
			c->req[0] = '\0';
		}
		const char *ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
			"Connection: keep-alive\r\n\r\n";
		if (write(c->fd, ok, strlen(ok)) < 0) {
			return -1;
		}
		return 0;
	}
	char body[128];
	const char *text;
	size_t text_len;
	if (strcmp(path, "/user/health") == 0) {
		text = "health";
		text_len = 6;
	} else if (strncmp(path, "/user/", 6) == 0 && path[6] != '\0') {
		snprintf(body, sizeof(body), "%s", path + 6);
		text = body;
		text_len = strlen(body);
	} else if (strcmp(path, "/blob/64") == 0) {
		memset(body, 'x', 64);
		text = body;
		text_len = 64;
	} else {
		const char *nf = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
			"Connection: keep-alive\r\n\r\n";
		if (write(c->fd, nf, strlen(nf)) < 0) {
			return -1;
		}
		c->len = 0;
		c->req[0] = '\0';
		return 0;
	}
	char resp[256];
	int rn = snprintf(resp, sizeof(resp),
		"HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n"
		"Connection: keep-alive\r\n\r\n", text_len);
	if (rn < 0 || (size_t)rn > sizeof(resp)) {
		return -1;
	}
	struct iovec iov[2] = {
		{ .iov_base = resp, .iov_len = (size_t)rn },
		{ .iov_base = (void *)text, .iov_len = text_len },
	};
	struct msghdr msg = {0};
	msg.msg_iov = iov;
	msg.msg_iovlen = 2;
	if (sendmsg(c->fd, &msg, 0) < 0) {
		return -1;
	}
	c->len = 0;
	c->req[0] = '\0';
	return 0;
}

int main(int argc, char **argv)
{
	int port = (argc > 1) ? atoi(argv[1]) : 3000;
	int lfd = listen_port(port);
	int ep = epoll_create1(0);
	struct epoll_event ev = { .events = EPOLLIN, .data.fd = lfd };
	epoll_ctl(ep, EPOLL_CTL_ADD, lfd, &ev);
	static struct conn conns[4096];
	for (int i = 0; i < 4096; i++) {
		conns[i].fd = -1;
	}
	printf("epoll_httpd listening on %d\n", port);
	fflush(stdout);
	struct epoll_event events[MAX_EVENTS];
	for (;;) {
		int nfds = epoll_wait(ep, events, MAX_EVENTS, -1);
		if (nfds < 0) {
			if (errno == EINTR) {
				continue;
			}
			perror("epoll_wait");
			return 1;
		}
		for (int i = 0; i < nfds; i++) {
			if (events[i].data.fd == lfd) {
				int cfd = accept(lfd, NULL, NULL);
				if (cfd < 0) {
					continue;
				}
				for (int s = 0; s < 4096; s++) {
					if (conns[s].fd == -1) {
						conns[s].fd = cfd;
						conns[s].len = 0;
						conns[s].req[0] = '\0';
						struct epoll_event cev = { .events = EPOLLIN,
							.data.fd = cfd };
						epoll_ctl(ep, EPOLL_CTL_ADD, cfd, &cev);
						break;
					}
				}
				continue;
			}
			int fd = events[i].data.fd;
			struct conn *c = NULL;
			for (int s = 0; s < 4096; s++) {
				if (conns[s].fd == fd) {
					c = &conns[s];
					break;
				}
			}
			if (!c) {
				close(fd);
				continue;
			}
			ssize_t r = read(fd, c->req + c->len, REQ_MAX - c->len - 1);
			if (r <= 0) {
				epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
				close(fd);
				c->fd = -1;
				continue;
			}
			c->len += (size_t)r;
			c->req[c->len] = '\0';
			while (strstr(c->req, "\r\n\r\n")) {
				if (handle(c) < 0) {
					epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
					close(fd);
					c->fd = -1;
					break;
				}
				if (c->fd == -1) {
					break;
				}
			}
			if (c->fd != -1 && c->len >= REQ_MAX - 1) {
				epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
				close(fd);
				c->fd = -1;
			}
		}
	}
	return 0;
}

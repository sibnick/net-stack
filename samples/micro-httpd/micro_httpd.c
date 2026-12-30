/*
 * micro-httpd: a micro HTTP server that reproduces the apex 1.3 benchmark
 * entry from the-benchmarker/web-frameworks (c/apex/server.c). [Ticket
 * b726e4f015] It serves three routes on port 3000:
 *
 *   GET  /           -> 200, empty body
 *   GET  /user/:id   -> 200, body is the :id segment
 *   POST /user       -> 200, empty body
 *   anything else    -> 404
 *
 * The app uses only POSIX sockets and level-triggered epoll. Both the
 * NetKraft AF_INET driver (src/netkraft/plat/unikraft/posix_netsock_abi.c)
 * and lib-lwip register AF_INET through lib/posix-socket, so this one
 * source builds unchanged against either stack.
 *
 * Style: single thread, non-blocking fds, no allocation per request.
 * Static routes reply from pre-baked buffers. The echo route builds its
 * reply into a per-connection buffer, so pipelined bytes stay in the
 * request buffer untouched.
 *
 * The file also builds on Linux (make host) as the native baseline in
 * the stack matrix: plain POSIX, no unikraft headers under __linux__.
 */

#ifdef __linux__
#define _GNU_SOURCE /* accept4, SOCK_NONBLOCK; scoped so unikraft builds keep their exact header environment */
#endif
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/socket.h>

#ifndef __linux__
#include <uk/config.h>
#endif

#ifndef TCP_NODELAY
#define TCP_NODELAY 1
#endif

#define APP_NAME "micro-httpd"
#define DEFAULT_PORT 3000

/* One slot per open fd. Fds above the bound are refused at accept. */
#define MAX_CONNS 4096

/* A request header block must finish inside this buffer. A block that
 * fills the buffer without a terminator is rejected with 400. */
#define REQ_BUF_SZ 1600

/* Longest :id echoed back. Longer ids answer 404. The reply buffer
 * holds the echo header (88 B) plus the id. */
#define MAX_ID_LEN 128
#define REPLY_BUF_SZ 256

struct response {
	const char *data;
	size_t len;
};

struct conn {
	int used;
	int want_close;
	char req[REQ_BUF_SZ];
	size_t req_len;
	char reply[REPLY_BUF_SZ]; /* echo replies only */
	const char *out;          /* pending response bytes */
	size_t out_len;
	size_t out_off;
};

static struct conn conns[MAX_CONNS];

static struct response resp_ok;
static struct response resp_not_found;
static struct response resp_bad_request;

static void init_responses(void)
{
	static const char ok[] =
		"HTTP/1.1 200 OK\r\n"
		"Content-Length: 0\r\n"
		"Connection: keep-alive\r\n"
		"\r\n";
	static const char nf[] =
		"HTTP/1.1 404 Not Found\r\n"
		"Content-Length: 9\r\n"
		"Connection: keep-alive\r\n"
		"\r\n"
		"not found";
	static const char br[] =
		"HTTP/1.1 400 Bad Request\r\n"
		"Content-Length: 11\r\n"
		"Connection: close\r\n"
		"\r\n"
		"bad request";

	resp_ok.data = ok;
	resp_ok.len = sizeof(ok) - 1;
	resp_not_found.data = nf;
	resp_not_found.len = sizeof(nf) - 1;
	resp_bad_request.data = br;
	resp_bad_request.len = sizeof(br) - 1;
}

static const char *stack_label(void)
{
#if defined(__linux__)
	return "linux";
#elif defined(CONFIG_LIBNETKRAFT)
	return "netkraft";
#elif defined(CONFIG_LIBLWIP)
	return "lwip";
#else
	return "posix-socket";
#endif
}

/* nolibc has no memmem. Small substring search over fixed buffers. */
static const char *mem_find(const char *haystack, size_t hlen,
                            const char *needle, size_t nlen)
{
	size_t i;

	if (nlen > hlen)
		return NULL;
	for (i = 0; i + nlen <= hlen; i++) {
		if (memcmp(haystack + i, needle, nlen) == 0)
			return haystack + i;
	}
	return NULL;
}

static struct conn *conn_get(int fd)
{
	if (fd < 0 || fd >= MAX_CONNS)
		return NULL;
	return &conns[fd];
}

static void conn_reset(int fd)
{
	struct conn *c = conn_get(fd);

	if (c == NULL)
		return;
	memset(c, 0, sizeof(*c));
	c->used = 1;
}

/*
 * Route one complete header block given as [block, block + block_len).
 * On the echo route the function builds the full reply into c->reply
 * and returns a response pointing at it, so the caller may compact the
 * request buffer afterwards. Every other route returns a static
 * response.
 */
static struct response route_request(struct conn *c, const char *block,
                                     size_t block_len, int *close_after)
{
	static const char user_pfx[] = "/user/";
	const char *path;
	const char *path_end;
	size_t path_len;

	static const char close_hdr[] = "Connection: close";

	*close_after = mem_find(block, block_len, close_hdr,
	                        sizeof(close_hdr) - 1) != NULL;

	if (block_len < 5)
		return resp_not_found;

	if (memcmp(block, "GET ", 4) == 0) {
		path = block + 4;
		path_end = memchr(path, ' ', block_len - 4);
		if (path_end == NULL)
			return resp_bad_request;
		path_len = (size_t)(path_end - path);

		if (path_len == 1 && path[0] == '/')
			return resp_ok;

		if (path_len > 6 && memcmp(path, user_pfx, 6) == 0) {
			const char *id = path + 6;
			size_t id_len = path_len - 6;
			int n;

			if (memchr(id, '/', id_len) != NULL)
				return resp_not_found;
			if (id_len > MAX_ID_LEN)
				return resp_not_found;
			n = snprintf(c->reply, REPLY_BUF_SZ,
			             "HTTP/1.1 200 OK\r\n"
			             "Content-Length: %u\r\n"
			             "Connection: keep-alive\r\n"
			             "\r\n",
			             (unsigned int)id_len);
			if (n < 0 || (size_t)n + id_len > REPLY_BUF_SZ)
				return resp_not_found;
			memcpy(c->reply + n, id, id_len);
			return (struct response){ c->reply,
			                          (size_t)n + id_len };
		}
		return resp_not_found;
	}

	if (block_len >= 11 && memcmp(block, "POST /user ", 11) == 0)
		return resp_ok;

	return resp_not_found;
}

static int ep_mod(int epfd, int fd, uint32_t events)
{
	struct epoll_event ev;

	ev.events = events;
	ev.data.fd = fd;
	return epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &ev);
}

/* Write pending response bytes until the fd blocks. */
static void try_flush(int fd, struct conn *c)
{
	while (c->out != NULL && c->out_off < c->out_len) {
		ssize_t w = write(fd, c->out + c->out_off,
		                  c->out_len - c->out_off);

		if (w > 0) {
			c->out_off += (size_t)w;
			continue;
		}
		if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return;
		if (w < 0 && errno == EINTR)
			continue;
		return; /* the hangup path closes the connection */
	}
	if (c->out != NULL && c->out_off >= c->out_len) {
		c->out = NULL;
		c->out_len = 0;
		c->out_off = 0;
	}
}

/*
 * Parse complete requests from the connection buffer. Returns 0 to keep
 * the connection, -1 to close it.
 */
static int on_readable(int epfd, int fd, struct conn *c)
{
	for (;;) {
		const char *end;
		size_t head_len, consumed;
		struct response r;
		int close_after;

		if (c->out != NULL)
			return 0; /* drain the pending reply first */

		end = mem_find(c->req, c->req_len, "\r\n\r\n", 4);
		if (end == NULL) {
			if (c->req_len < REQ_BUF_SZ)
				return 0; /* partial request: read more */
			/* Header block fills the buffer: reject and close. */
			c->out = resp_bad_request.data;
			c->out_len = resp_bad_request.len;
			c->out_off = 0;
			try_flush(fd, c);
			return -1;
		}

		head_len = (size_t)(end + 4 - c->req);
		r = route_request(c, c->req, head_len, &close_after);
		consumed = head_len;
		if (consumed < c->req_len)
			memmove(c->req, c->req + consumed,
			        c->req_len - consumed);
		c->req_len -= consumed;

		c->out = r.data;
		c->out_len = r.len;
		c->out_off = 0;
		c->want_close = close_after;
		try_flush(fd, c);

		if (c->out != NULL) {
			if (ep_mod(epfd, fd, EPOLLIN | EPOLLOUT) < 0)
				return -1;
			return 0;
		}
		if (c->want_close)
			return -1;
		if (c->req_len == 0)
			return 0;
		/* A pipelined request may follow: loop parses it. */
	}
}

static void close_conn(int epfd, int fd)
{
	epoll_ctl(epfd, EPOLL_CTL_DEL, fd, NULL);
	close(fd);
	if (conn_get(fd) != NULL)
		memset(conn_get(fd), 0, sizeof(struct conn));
}

static void on_accept(int epfd, int lfd)
{
	for (;;) {
		int fd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK);
		struct epoll_event ev;
		int one = 1;

		if (fd < 0) {
			if (errno == EINTR)
				continue;
			return; /* EAGAIN or a fatal accept error */
		}
		if (fd >= MAX_CONNS) {
			close(fd);
			continue;
		}
		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		conn_reset(fd);
		ev.events = EPOLLIN;
		ev.data.fd = fd;
		if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
			close(fd);
			continue;
		}
	}
}

/*
 * Listen on port. Port 0 asks for an ephemeral port; the real one is
 * written to *bound_port so the caller can report it.
 */
static int listen_socket(int port, int *bound_port)
{
	struct sockaddr_in addr;
	int fd, one = 1;
	socklen_t alen = sizeof(addr);

	fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	if (fd < 0) {
		fprintf(stderr, APP_NAME ": socket failed: %s\n",
			strerror(errno));
		return -1;
	}
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = htons((uint16_t)port);
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		fprintf(stderr, APP_NAME ": bind :%d failed: %s\n", port,
			strerror(errno));
		close(fd);
		return -1;
	}
	if (listen(fd, 2048) < 0) {
		fprintf(stderr, APP_NAME ": listen failed: %s\n",
			strerror(errno));
		close(fd);
		return -1;
	}
	if (port == 0 && getsockname(fd, (struct sockaddr *)&addr, &alen) == 0)
		port = ntohs(addr.sin_port);
	*bound_port = port;
	return fd;
}

int main(int argc, char **argv)
{
	int port = DEFAULT_PORT;
	int lfd, epfd;
	struct epoll_event ev;

	if (argc > 1)
		port = atoi(argv[1]);
	init_responses();

	lfd = listen_socket(port, &port);
	if (lfd < 0)
		return 1;

	epfd = epoll_create1(0);
	if (epfd < 0) {
		fprintf(stderr, APP_NAME ": epoll_create1 failed\n");
		return 1;
	}
	ev.events = EPOLLIN;
	ev.data.fd = lfd;
	if (epoll_ctl(epfd, EPOLL_CTL_ADD, lfd, &ev) < 0) {
		fprintf(stderr, APP_NAME ": epoll_ctl add failed\n");
		return 1;
	}

	printf(APP_NAME ": serving on :%d over %s\n", port, stack_label());
	fflush(stdout);

	for (;;) {
		struct epoll_event events[64];
		int n, i;

		n = epoll_wait(epfd, events, 64, -1);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, APP_NAME ": epoll_wait failed\n");
			return 1;
		}
		for (i = 0; i < n; i++) {
			int fd = events[i].data.fd;
			struct conn *c;

			if (fd == lfd) {
				on_accept(epfd, lfd);
				continue;
			}
			c = conn_get(fd);
			if (c == NULL || !c->used)
				continue;
			if (events[i].events & (EPOLLERR | EPOLLHUP)) {
				close_conn(epfd, fd);
				continue;
			}
			if (events[i].events & EPOLLOUT) {
				try_flush(fd, c);
				if (c->out != NULL)
					continue; /* still pending */
				if (c->want_close) {
					close_conn(epfd, fd);
					continue;
				}
				if (ep_mod(epfd, fd, EPOLLIN) < 0) {
					close_conn(epfd, fd);
					continue;
				}
				if (c->req_len > 0 &&
				    on_readable(epfd, fd, c) < 0)
					close_conn(epfd, fd);
				continue;
			}
			if (events[i].events & EPOLLIN) {
				ssize_t got;
				size_t space = REQ_BUF_SZ - c->req_len;

				if (space == 0)
					continue;
				got = read(fd, c->req + c->req_len, space);
				if (got > 0) {
					c->req_len += (size_t)got;
					if (on_readable(epfd, fd, c) < 0)
						close_conn(epfd, fd);
					continue;
				}
				if (got == 0) {
					close_conn(epfd, fd);
					continue;
				}
				if (errno != EAGAIN && errno != EWOULDBLOCK &&
				    errno != EINTR)
					close_conn(epfd, fd);
			}
		}
	}
	return 0;
}

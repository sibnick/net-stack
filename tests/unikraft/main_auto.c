/*
 * Pure POSIX dual-stack UDP and TCP echo server on port 7 for the
 * auto-runtime IPv6 QEMU gate (ticket fc2ddde967).
 *
 * Built when CONFIG_LIBNETKRAFT_AUTO_RUNTIME=y. The built-in NetKraft
 * runtime constructor brings up IPv4 + IPv6 before main() starts.
 */
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef IPPROTO_IPV6
#define IPPROTO_IPV6 41
#endif
#ifndef IPV6_V6ONLY
#define IPV6_V6ONLY 26
#endif

#define ECHO_PORT 7
#define MAX_CLIENTS 32
#define BUF_SZ 2048

struct client {
	int used;
	int fd;
	int peer_eof;
	uint8_t tx[BUF_SZ];
	size_t tx_off;
	size_t tx_len;
};

static struct client clients[MAX_CLIENTS];

static uint16_t nk_htons(uint16_t v)
{
	return (uint16_t)((v >> 8) | (v << 8));
}

static int set_nonblock(int fd)
{
	return fcntl(fd, F_SETFL, O_NONBLOCK);
}

static int bind_dual_stack(int type, uint16_t port)
{
	int fd = socket(AF_INET6, type, 0);
	int off = 0;
	struct sockaddr_in6 addr;

	if (fd < 0)
		return -1;
	if (set_nonblock(fd) != 0) {
		close(fd);
		return -1;
	}
	if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off)) != 0) {
		close(fd);
		return -1;
	}
	memset(&addr, 0, sizeof(addr));
	addr.sin6_family = AF_INET6;
	addr.sin6_port = nk_htons(port);
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static struct client *find_client(int fd)
{
	for (int i = 0; i < MAX_CLIENTS; i++) {
		if (clients[i].used && clients[i].fd == fd)
			return &clients[i];
	}
	return NULL;
}

static struct client *alloc_client(int fd)
{
	for (int i = 0; i < MAX_CLIENTS; i++) {
		if (!clients[i].used) {
			memset(&clients[i], 0, sizeof(clients[i]));
			clients[i].used = 1;
			clients[i].fd = fd;
			return &clients[i];
		}
	}
	return NULL;
}

static void close_client(int epfd, struct client *c)
{
	epoll_ctl(epfd, EPOLL_CTL_DEL, c->fd, NULL);
	close(c->fd);
	c->used = 0;
	c->fd = -1;
}

static int update_events(int epfd, struct client *c)
{
	struct epoll_event ev;

	ev.events = EPOLLIN;
	if (c->tx_off < c->tx_len)
		ev.events |= EPOLLOUT;
	ev.data.fd = c->fd;
	return epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd, &ev);
}

static int flush_client(int epfd, struct client *c)
{
	while (c->tx_off < c->tx_len) {
		ssize_t sent = send(c->fd, c->tx + c->tx_off,
				    c->tx_len - c->tx_off, 0);
		if (sent > 0) {
			c->tx_off += (size_t)sent;
			continue;
		}
		if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			break;
		close_client(epfd, c);
		return -1;
	}
	if (c->tx_off == c->tx_len) {
		c->tx_off = 0;
		c->tx_len = 0;
		if (c->peer_eof) {
			close_client(epfd, c);
			return -1;
		}
	}
	return 0;
}

static void handle_udp(int udp_fd)
{
	static uint8_t buf[BUF_SZ];

	for (;;) {
		struct sockaddr_storage peer;
		socklen_t peer_len = sizeof(peer);
		ssize_t n = recvfrom(udp_fd, buf, sizeof(buf), 0,
				     (struct sockaddr *)&peer, &peer_len);
		if (n <= 0)
			break;
		(void)sendto(udp_fd, buf, (size_t)n, 0,
			     (struct sockaddr *)&peer, peer_len);
	}
}

static void handle_accept(int epfd, int tcp_fd)
{
	for (;;) {
		int cfd = accept(tcp_fd, NULL, NULL);
		struct client *c;
		struct epoll_event ev;

		if (cfd < 0)
			break;
		if (set_nonblock(cfd) != 0) {
			close(cfd);
			continue;
		}
		c = alloc_client(cfd);
		if (!c) {
			close(cfd);
			continue;
		}
		ev.events = EPOLLIN;
		ev.data.fd = cfd;
		if (epoll_ctl(epfd, EPOLL_CTL_ADD, cfd, &ev) != 0) {
			close(cfd);
			c->used = 0;
		}
	}
}

static void handle_client(int epfd, struct client *c, uint32_t events)
{
	if ((events & EPOLLOUT) && c->tx_off < c->tx_len) {
		if (flush_client(epfd, c) != 0)
			return;
	}
	if (events & (EPOLLERR | EPOLLHUP)) {
		if (c->tx_off < c->tx_len)
			(void)flush_client(epfd, c);
		if (c->used)
			close_client(epfd, c);
		return;
	}
	if (events & EPOLLIN) {
		for (;;) {
			size_t room = BUF_SZ - c->tx_len;
			ssize_t n;

			if (room == 0) {
				if (flush_client(epfd, c) != 0)
					return;
				room = BUF_SZ - c->tx_len;
				if (room == 0)
					break;
			}
			n = recv(c->fd, c->tx + c->tx_len, room, 0);
			if (n > 0) {
				c->tx_len += (size_t)n;
				if (flush_client(epfd, c) != 0)
					return;
				continue;
			}
			if (n == 0) {
				c->peer_eof = 1;
				if (flush_client(epfd, c) != 0)
					return;
				break;
			}
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			close_client(epfd, c);
			return;
		}
	}
	if (c->used)
		(void)update_events(epfd, c);
}

int main(int argc __attribute__((unused)), char *argv[] __attribute__((unused)))
{
	int udp_fd, tcp_fd, epfd;
	struct epoll_event ev;
	struct epoll_event events[MAX_CLIENTS];

	udp_fd = bind_dual_stack(SOCK_DGRAM, ECHO_PORT);
	if (udp_fd < 0) {
		printf("NETKRAFT FAIL udp_bind %d\n", errno);
		fflush(stdout);
		return 1;
	}
	tcp_fd = bind_dual_stack(SOCK_STREAM, ECHO_PORT);
	if (tcp_fd < 0) {
		printf("NETKRAFT FAIL tcp_bind %d\n", errno);
		fflush(stdout);
		close(udp_fd);
		return 1;
	}
	if (listen(tcp_fd, 16) != 0) {
		printf("NETKRAFT FAIL listen %d\n", errno);
		fflush(stdout);
		close(tcp_fd);
		close(udp_fd);
		return 1;
	}
	epfd = epoll_create1(0);
	if (epfd < 0) {
		printf("NETKRAFT FAIL epoll_create %d\n", errno);
		fflush(stdout);
		close(tcp_fd);
		close(udp_fd);
		return 1;
	}
	ev.events = EPOLLIN;
	ev.data.fd = udp_fd;
	if (epoll_ctl(epfd, EPOLL_CTL_ADD, udp_fd, &ev) != 0) {
		printf("NETKRAFT FAIL epoll_add_udp %d\n", errno);
		fflush(stdout);
		return 1;
	}
	ev.events = EPOLLIN;
	ev.data.fd = tcp_fd;
	if (epoll_ctl(epfd, EPOLL_CTL_ADD, tcp_fd, &ev) != 0) {
		printf("NETKRAFT FAIL epoll_add_tcp %d\n", errno);
		fflush(stdout);
		return 1;
	}

	printf("NETKRAFT READY\n");
	printf("NETKRAFT ECHO udp6:7 tcp6:7\n");
	fflush(stdout);

	for (;;) {
		int nfds = epoll_wait(epfd, events, MAX_CLIENTS, 50);

		for (int i = 0; i < nfds; i++) {
			int fd = events[i].data.fd;

			if (fd == udp_fd) {
				handle_udp(udp_fd);
			} else if (fd == tcp_fd) {
				handle_accept(epfd, tcp_fd);
			} else {
				struct client *c = find_client(fd);
				if (c)
					handle_client(epfd, c, events[i].events);
			}
		}
	}
}

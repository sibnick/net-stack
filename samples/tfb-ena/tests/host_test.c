/* SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include "../tfb_http.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uint64_t test_now;
static uint64_t drained_count;
static uint64_t drain_time_errors;
struct tfb_resp;
static void test_node_drained(struct tfb_resp *r);

#define TFB_RESPQ_PROF 1
#define TFB_RESPQ_NOW() test_now
#define TFB_RESPQ_NODE_DRAINED(r) test_node_drained(r)
#include "../tfb_respq.h"

#define CHECK(expr)                                                            \
	do {                                                                   \
		if (!(expr)) {                                                 \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, \
				#expr);                                           \
			return 1;                                              \
		}                                                              \
	} while (0)

static void test_node_drained(struct tfb_resp *r)
{
	if (r->t_prof == 0 || r->t_prof > test_now)
		drain_time_errors++;
	drained_count++;
}

static int test_response_bytes(void)
{
	static const char date[] = "Thu, 01 Jan 1970 00:00:00 GMT";
	static const char plain[] =
		"HTTP/1.1 200 OK\r\n"
		"Server: unikraft-httpreply\r\n"
		"Date: Thu, 01 Jan 1970 00:00:00 GMT\r\n"
		"Content-Type: text/plain\r\n"
		"Content-Length: 13\r\n\r\n"
		"Hello, World!";
	static const char json[] =
		"HTTP/1.1 200 OK\r\n"
		"Server: unikraft-httpreply\r\n"
		"Date: Thu, 01 Jan 1970 00:00:00 GMT\r\n"
		"Content-Type: application/json\r\n"
		"Content-Length: 27\r\n\r\n"
		"{\"message\":\"Hello, World!\"}";
	static const char missing[] =
		"HTTP/1.1 404 Not Found\r\n"
		"Server: unikraft-httpreply\r\n"
		"Date: Thu, 01 Jan 1970 00:00:00 GMT\r\n"
		"Content-Type: text/plain\r\n"
		"Content-Length: 9\r\n\r\nNot Found";
	static const char legacy[] =
		"HTTP/1.1 200 OK\r\n"
		"Content-Type: text/plain; charset=utf-8\r\n"
		"Content-Length: 14\r\n"
		"Connection: keep-alive\r\n"
		"Server: Unikraft-ENA-Benchmark-MC\r\n\r\n"
		"Hello, World!\n";
	char out[TFB_MAX_RESP];
	int n;

	n = tfb_compose_legacy(out, sizeof(out));
	CHECK(n == (int)sizeof(legacy) - 1);
	CHECK(memcmp(out, legacy, sizeof(legacy) - 1) == 0);

	n = tfb_compose_plain(out, sizeof(out), date);
	CHECK(n == (int)sizeof(plain) - 1);
	CHECK(memcmp(out, plain, sizeof(plain) - 1) == 0);

	n = tfb_compose_json(out, sizeof(out), date);
	CHECK(n == (int)sizeof(json) - 1);
	CHECK(memcmp(out, json, sizeof(json) - 1) == 0);

	n = tfb_compose_404(out, sizeof(out), date);
	CHECK(n == (int)sizeof(missing) - 1);
	CHECK(memcmp(out, missing, sizeof(missing) - 1) == 0);
	return 0;
}

static int test_date_bytes(void)
{
	char out[TFB_DATE_LEN + 1];

	CHECK(tfb_render_date(out, sizeof(out), 0) == TFB_DATE_LEN);
	CHECK(strcmp(out, "Thu, 01 Jan 1970 00:00:00 GMT") == 0);
	CHECK(tfb_render_date(out, sizeof(out), -1) == TFB_DATE_LEN);
	CHECK(strcmp(out, "Thu, 01 Jan 1970 00:00:00 GMT") == 0);
	return 0;
}

static int test_parse_and_pipeline(void)
{
	static const char stream[] =
		"GET /plaintext?x=1 HTTP/1.1\r\nHost: local\r\n\r\n"
		"GET /json HTTP/1.1\r\nHost: local\r\n\r\n"
		"GET /not-found HTTP/1.1\r\nHost: local\r\n"
		"Connection: close\r\n\r\n";
	static const char partial[] = "GET /json HTTP/1.1\r\nHost: local\r\n";
	static const char body[] =
		"POST /json HTTP/1.1\r\nContent-Length: 1\r\n\r\nx";
	struct tfb_request req;
	size_t off = 0;
	int n;

	CHECK(tfb_parse_request(partial, sizeof(partial) - 1, &req) == 0);
	CHECK(tfb_parse_request(body, sizeof(body) - 1, &req) == -1);

	n = tfb_parse_request(stream + off, sizeof(stream) - 1 - off, &req);
	CHECK(n > 0 && req.route == TFB_ROUTE_PLAIN && req.keep_alive == 1);
	off += (size_t)n;
	n = tfb_parse_request(stream + off, sizeof(stream) - 1 - off, &req);
	CHECK(n > 0 && req.route == TFB_ROUTE_JSON && req.keep_alive == 1);
	off += (size_t)n;
	n = tfb_parse_request(stream + off, sizeof(stream) - 1 - off, &req);
	CHECK(n > 0 && req.route == TFB_ROUTE_NOT_FOUND && req.keep_alive == 0);
	off += (size_t)n;
	CHECK(off == sizeof(stream) - 1);
	return 0;
}

static int test_100_request_pipeline(void)
{
	static const char plain[] = "GET /plaintext HTTP/1.1\r\nHost: x\r\n\r\n";
	static const char json[] = "GET /json HTTP/1.1\r\nHost: x\r\n\r\n";
	char stream[50 * ((sizeof(plain) - 1) + (sizeof(json) - 1))];
	size_t len = 0;

	for (unsigned i = 0; i < 50; i++) {
		memcpy(stream + len, plain, sizeof(plain) - 1);
		len += sizeof(plain) - 1;
		memcpy(stream + len, json, sizeof(json) - 1);
		len += sizeof(json) - 1;
	}

	for (unsigned i = 0; i < 100; i++) {
		struct tfb_request req;
		int n = tfb_parse_request(stream, len, &req);
		enum tfb_route want =
			(i % 2 == 0) ? TFB_ROUTE_PLAIN : TFB_ROUTE_JSON;

		CHECK(n > 0 && req.route == want && req.keep_alive == 1);
		len -= (size_t)n;
		memmove(stream, stream + n, len);
	}
	CHECK(len == 0);
	return 0;
}

static int set_nonblock(int fd)
{
	int flags = fcntl(fd, F_GETFL, 0);

	return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int test_response_queue_backpressure(void)
{
	struct tfb_resp slots[TFB_RESPQ_CAP];
	struct tfb_resp_pool pool;
	struct tfb_respq queue = {0};
	unsigned char received[TFB_RESPQ_CAP * TFB_MAX_RESP];
	unsigned char response[TFB_MAX_RESP];
	size_t received_len = 0;
	int pair[2], rc, pass;
	int send_size = 1024;

	tfb_pool_init(&pool, slots, TFB_RESPQ_CAP);
	for (unsigned i = 0; i < TFB_RESPQ_CAP; i++) {
		memset(response, (int)('A' + (i % 26)), sizeof(response));
		test_now = i + 1;
		CHECK(tfb_respq_push(&queue, &pool, (const char *)response,
				     (int)sizeof(response)) == 0);
	}
	CHECK(queue.count == TFB_RESPQ_CAP);
	CHECK(pool.free_count == 0);
	CHECK(tfb_respq_room(&queue, &pool) == 0);
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	CHECK(set_nonblock(pair[0]) == 0 && set_nonblock(pair[1]) == 0);
	CHECK(setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &send_size,
			 sizeof(send_size)) == 0);

	rc = tfb_respq_send(&queue, &pool, pair[0]);
	CHECK(rc == 1);
	CHECK(queue.count > 0);

	for (pass = 0; pass < 10000 && queue.head; pass++) {
		for (;;) {
			ssize_t n = recv(pair[1], received + received_len,
					 sizeof(received) - received_len, 0);

			if (n > 0) {
				received_len += (size_t)n;
				continue;
			}
			if (n < 0 && errno == EINTR)
				continue;
			CHECK(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
			break;
		}
		test_now++;
		rc = tfb_respq_send(&queue, &pool, pair[0]);
		CHECK(rc >= 0);
	}

	for (;;) {
		ssize_t n = recv(pair[1], received + received_len,
				 sizeof(received) - received_len, 0);

		if (n > 0) {
			received_len += (size_t)n;
			continue;
		}
		if (n < 0 && errno == EINTR)
			continue;
		CHECK(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
		break;
	}

	CHECK(queue.head == NULL && queue.tail == NULL && queue.count == 0);
	CHECK(pool.free_count == TFB_RESPQ_CAP);
	CHECK(received_len == sizeof(received));
	CHECK(drained_count == TFB_RESPQ_CAP);
	CHECK(drain_time_errors == 0);
	for (unsigned i = 0; i < TFB_RESPQ_CAP; i++) {
		memset(response, (int)('A' + (i % 26)), sizeof(response));
		CHECK(memcmp(received + i * TFB_MAX_RESP, response,
			     TFB_MAX_RESP) == 0);
	}
	close(pair[0]);
	close(pair[1]);
	return 0;
}

int main(void)
{
	if (test_date_bytes() || test_response_bytes() ||
	    test_parse_and_pipeline() || test_100_request_pipeline() ||
	    test_response_queue_backpressure())
		return 1;
	puts("tfb-ena host checks passed: exact bytes, 100-request pipeline, queue retry, lifetime");
	return 0;
}

/* transport_proxy 代理协商状态机单元测试（socketpair 对端模拟代理）。 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

#include <sys/socket.h>
#include <unistd.h>
#include <string.h>
#include <arpa/inet.h>

#include "../../src/transport.h"
#include "../../src/transport_proxy.h"
#include "../../src/net.h"

static int make_pair(int fds[2]) {
	int rc = socketpair(AF_UNIX, SOCK_STREAM, 0, fds);

	if(rc == 0) {
		int flags = fcntl(fds[0], F_GETFL, 0);
		fcntl(fds[0], F_SETFL, flags | O_NONBLOCK);
	}

	return rc;
}

static sockaddr_t target_v4(void) {
	sockaddr_t sa = {0};
	sa.in.sin_family = AF_INET;
	sa.in.sin_port = htons(655);
	inet_pton(AF_INET, "192.0.2.1", &sa.in.sin_addr);
	return sa;
}

/* 驱动握手直到阻塞/DONE/失败。 */
static tr_result_t drive(transport_t *t) {
	tr_result_t tr = TR_OK;

	for(int i = 0; i < 16; i++) {
		tr = transport_handshake_step(t);

		if(tr != TR_OK) {
			return tr;
		}

		if(transport_handshake_done(t)) {
			return TR_OK;
		}
	}

	return tr;
}

/* 读对端（模拟代理侧）全部当前可读字节。 */
static size_t peer_read(int fd, char *buf, size_t len) {
	int flags = fcntl(fd, F_GETFL, 0);
	fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	ssize_t n = read(fd, buf, len);
	fcntl(fd, F_SETFL, flags);
	return n > 0 ? (size_t)n : 0;
}

/* HTTP：请求格式正确、200 后 DONE、隧道尾字节恰好交付一次。 */
static void test_http_connect_ok(void **state) {
	(void)state;
	int fds[2];
	assert_int_equal(0, make_pair(fds));
	sockaddr_t tgt = target_v4();

	transport_t *px = transport_proxy_new(transport_raw_new(fds[0]), PROXY_HTTP, NULL, NULL, &tgt);
	assert_non_null(px);

	/* 第一步应写出 CONNECT 请求。 */
	tr_result_t tr = transport_handshake_step(px);
	char req[512] = {0};
	size_t n = peer_read(fds[1], req, sizeof(req) - 1);
	assert_true(n > 0);
	assert_non_null(strstr(req, "CONNECT 192.0.2.1:655 HTTP/1.1\r\n"));
	assert_non_null(strstr(req, "Host: 192.0.2.1:655\r\n"));
	(void)tr;

	/* 响应与隧道首字节同读：尾字节必须保留交付。 */
	const char resp[] = "HTTP/1.1 200 Connection Established\r\n\r\nTAIL";
	assert_int_equal((ssize_t)sizeof(resp) - 1, write(fds[1], resp, sizeof(resp) - 1));

	assert_int_equal(TR_OK, drive(px));
	assert_true(transport_handshake_done(px));

	char buf[16] = {0};
	size_t nread = 0;
	assert_int_equal(TR_OK, transport_read(px, buf, sizeof(buf), &nread));
	assert_int_equal(4, nread);
	assert_memory_equal(buf, "TAIL", 4);

	transport_free_chain(px);
	close(fds[1]);
}

/* HTTP：407 失败且 DONE 不为真。 */
static void test_http_407_fail(void **state) {
	(void)state;
	int fds[2];
	assert_int_equal(0, make_pair(fds));
	sockaddr_t tgt = target_v4();

	transport_t *px = transport_proxy_new(transport_raw_new(fds[0]), PROXY_HTTP, NULL, NULL, &tgt);
	assert_non_null(px);
	transport_handshake_step(px);
	char drain[512];
	peer_read(fds[1], drain, sizeof(drain));

	const char resp[] = "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
	assert_int_equal((ssize_t)sizeof(resp) - 1, write(fds[1], resp, sizeof(resp) - 1));
	assert_int_equal(TR_ERR, drive(px));
	assert_false(transport_handshake_done(px));

	transport_free_chain(px);
	close(fds[1]);
}

/* HTTP：1xx 后 2xx 成功；101 拒绝。 */
static void test_http_informational(void **state) {
	(void)state;
	int fds[2];
	assert_int_equal(0, make_pair(fds));
	sockaddr_t tgt = target_v4();

	transport_t *px = transport_proxy_new(transport_raw_new(fds[0]), PROXY_HTTP, NULL, NULL, &tgt);
	transport_handshake_step(px);
	char drain[512];
	peer_read(fds[1], drain, sizeof(drain));

	const char resp[] = "HTTP/1.1 100 Continue\r\nX: y\r\n\r\nHTTP/1.0 200 OK\r\n\r\n";
	assert_int_equal((ssize_t)sizeof(resp) - 1, write(fds[1], resp, sizeof(resp) - 1));
	assert_int_equal(TR_OK, drive(px));
	assert_true(transport_handshake_done(px));
	transport_free_chain(px);
	close(fds[1]);

	/* 101 必须失败。 */
	assert_int_equal(0, make_pair(fds));
	px = transport_proxy_new(transport_raw_new(fds[0]), PROXY_HTTP, NULL, NULL, &tgt);
	transport_handshake_step(px);
	peer_read(fds[1], drain, sizeof(drain));
	const char r101[] = "HTTP/1.1 101 Switching Protocols\r\n\r\n";
	assert_int_equal((ssize_t)sizeof(r101) - 1, write(fds[1], r101, sizeof(r101) - 1));
	assert_int_equal(TR_ERR, drive(px));
	transport_free_chain(px);
	close(fds[1]);
}

/* SOCKS4：请求结构正确、授权响应后 DONE。 */
static void test_socks4_ok(void **state) {
	(void)state;
	int fds[2];
	assert_int_equal(0, make_pair(fds));
	sockaddr_t tgt = target_v4();

	transport_t *px = transport_proxy_new(transport_raw_new(fds[0]), PROXY_SOCKS4, "user1", NULL, &tgt);
	assert_non_null(px);
	transport_handshake_step(px);

	uint8_t req[64] = {0};
	size_t n = peer_read(fds[1], (char *)req, sizeof(req));
	assert_true(n >= 9);
	assert_int_equal(4, req[0]);    /* VN */
	assert_int_equal(1, req[1]);    /* CD=CONNECT */
	assert_int_equal(655, (req[2] << 8) | req[3]);
	assert_memory_equal(req + 4, "\xc0\x00\x02\x01", 4);    /* 192.0.2.1 */
	assert_memory_equal(req + 8, "user1", 5);
	assert_int_equal(0, req[13]);   /* NUL 结尾 */

	uint8_t resp[8] = {0, 0x5a, 0, 0, 0, 0, 0, 0};
	assert_int_equal(8, write(fds[1], resp, 8));
	assert_int_equal(TR_OK, drive(px));
	assert_true(transport_handshake_done(px));

	transport_free_chain(px);
	close(fds[1]);
}

/* SOCKS4：拒绝与 IPv6 目标构造失败。 */
static void test_socks4_fail(void **state) {
	(void)state;
	int fds[2];
	assert_int_equal(0, make_pair(fds));
	sockaddr_t tgt = target_v4();

	transport_t *px = transport_proxy_new(transport_raw_new(fds[0]), PROXY_SOCKS4, NULL, NULL, &tgt);
	transport_handshake_step(px);
	char drain[64];
	peer_read(fds[1], drain, sizeof(drain));

	uint8_t resp[8] = {0, 0x5b, 0, 0, 0, 0, 0, 0};
	assert_int_equal(8, write(fds[1], resp, 8));
	assert_int_equal(TR_ERR, drive(px));
	transport_free_chain(px);
	close(fds[1]);

	/* IPv6 目标不得构造 SOCKS4 层。 */
	sockaddr_t t6 = {0};
	t6.in6.sin6_family = AF_INET6;
	px = transport_proxy_new(transport_raw_new(fds[0]), PROXY_SOCKS4, NULL, NULL, &t6);
	assert_null(px);
	close(fds[0]);
}

/* SOCKS5 匿名全流程；CONNECT 请求与回复 ATYP=IPv4。 */
static void test_socks5_anon(void **state) {
	(void)state;
	int fds[2];
	assert_int_equal(0, make_pair(fds));
	sockaddr_t tgt = target_v4();

	transport_t *px = transport_proxy_new(transport_raw_new(fds[0]), PROXY_SOCKS5, NULL, NULL, &tgt);
	assert_non_null(px);
	transport_handshake_step(px);

	uint8_t buf[64] = {0};
	size_t n = peer_read(fds[1], (char *)buf, sizeof(buf));
	assert_int_equal(3, n);
	assert_memory_equal(buf, "\x05\x01\x00", 3);     /* 仅提供匿名 */

	/* 方法选择 + 读 CONNECT 请求。 */
	assert_int_equal(2, write(fds[1], "\x05\x00", 2));
	transport_handshake_step(px);
	n = peer_read(fds[1], (char *)buf, sizeof(buf));
	assert_true(n >= 10);
	assert_int_equal(5, buf[0]);
	assert_int_equal(1, buf[1]);    /* CONNECT */
	assert_int_equal(1, buf[3]);    /* ATYP=IPv4 */
	assert_memory_equal(buf + 4, "\xc0\x00\x02\x01", 4);

	/* 回复 ATYP=IPv4。 */
	uint8_t resp[10] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
	assert_int_equal(10, write(fds[1], resp, 10));
	assert_int_equal(TR_OK, drive(px));
	assert_true(transport_handshake_done(px));

	transport_free_chain(px);
	close(fds[1]);
}

/* SOCKS5 用户密码：认证失败不发 CONNECT；0xff 方法失败。 */
static void test_socks5_auth_fail(void **state) {
	(void)state;
	int fds[2];
	assert_int_equal(0, make_pair(fds));
	sockaddr_t tgt = target_v4();

	transport_t *px = transport_proxy_new(transport_raw_new(fds[0]), PROXY_SOCKS5, "u", "p", &tgt);
	assert_non_null(px);
	transport_handshake_step(px);
	uint8_t buf[64];
	peer_read(fds[1], (char *)buf, sizeof(buf));

	assert_int_equal(2, write(fds[1], "\x05\x02", 2));
	transport_handshake_step(px);
	size_t n = peer_read(fds[1], (char *)buf, sizeof(buf));
	assert_int_equal(5, n);         /* VER ULEN u PLEN p */
	assert_int_equal(1, buf[0]);
	assert_int_equal(1, buf[1]);
	assert_int_equal('u', buf[2]);
	assert_int_equal(1, buf[3]);
	assert_int_equal('p', buf[4]);

	/* 认证失败：状态非零，随后不得有任何 CONNECT 字节流出。 */
	assert_int_equal(2, write(fds[1], "\x01\x01", 2));
	assert_int_equal(TR_ERR, drive(px));
	n = peer_read(fds[1], (char *)buf, sizeof(buf));
	assert_int_equal(0, n);
	transport_free_chain(px);
	close(fds[1]);

	/* 0xff 无可用方法。 */
	assert_int_equal(0, make_pair(fds));
	px = transport_proxy_new(transport_raw_new(fds[0]), PROXY_SOCKS5, NULL, NULL, &tgt);
	transport_handshake_step(px);
	peer_read(fds[1], (char *)buf, sizeof(buf));
	assert_int_equal(2, write(fds[1], "\x05\xff", 2));
	assert_int_equal(TR_ERR, drive(px));
	transport_free_chain(px);
	close(fds[1]);
}

/* SOCKS5：域名型回复 ATYP 正确消费变长字节。 */
static void test_socks5_domain_reply(void **state) {
	(void)state;
	int fds[2];
	assert_int_equal(0, make_pair(fds));
	sockaddr_t tgt = target_v4();

	transport_t *px = transport_proxy_new(transport_raw_new(fds[0]), PROXY_SOCKS5, NULL, NULL, &tgt);
	transport_handshake_step(px);
	uint8_t buf[64];
	peer_read(fds[1], (char *)buf, sizeof(buf));
	assert_int_equal(2, write(fds[1], "\x05\x00", 2));
	transport_handshake_step(px);
	peer_read(fds[1], (char *)buf, sizeof(buf));

	/* ATYP=3 域名 "a.b" + port；尾部粘连隧道字节。 */
	uint8_t resp[] = {5, 0, 0, 3, 3, 'a', '.', 'b', 0, 0, 'Z'};
	assert_int_equal(sizeof(resp), write(fds[1], resp, sizeof(resp)));
	assert_int_equal(TR_OK, drive(px));
	assert_true(transport_handshake_done(px));

	char tail[4] = {0};
	size_t nread = 0;
	assert_int_equal(TR_OK, transport_read(px, tail, sizeof(tail), &nread));
	assert_int_equal(1, nread);
	assert_int_equal('Z', tail[0]);

	transport_free_chain(px);
	close(fds[1]);
}

/* 逐字节碎片投递：半包状态正确推进。 */
static void test_fragmented_response(void **state) {
	(void)state;
	int fds[2];
	assert_int_equal(0, make_pair(fds));
	sockaddr_t tgt = target_v4();

	transport_t *px = transport_proxy_new(transport_raw_new(fds[0]), PROXY_HTTP, NULL, NULL, &tgt);
	transport_handshake_step(px);
	char drain[512];
	peer_read(fds[1], drain, sizeof(drain));

	const char resp[] = "HTTP/1.1 200 OK\r\n\r\n";

	for(size_t i = 0; i < sizeof(resp) - 1; i++) {
		assert_int_equal(1, write(fds[1], resp + i, 1));
		tr_result_t tr = transport_handshake_step(px);

		if(i + 1 < sizeof(resp) - 1) {
			assert_false(transport_handshake_done(px));
			assert_true(tr == TR_WANT_READ || tr == TR_OK);
		}
	}

	assert_true(transport_handshake_done(px));
	transport_free_chain(px);
	close(fds[1]);
}

/* 就绪前拒绝上层 I/O。 */
static void test_io_before_ready(void **state) {
	(void)state;
	int fds[2];
	assert_int_equal(0, make_pair(fds));
	sockaddr_t tgt = target_v4();

	transport_t *px = transport_proxy_new(transport_raw_new(fds[0]), PROXY_HTTP, NULL, NULL, &tgt);
	char b[4];
	size_t n = 0;
	assert_int_equal(TR_WANT_READ, transport_read(px, b, sizeof(b), &n));
	assert_int_equal(TR_WANT_WRITE, transport_write(px, "x", 1, &n));

	transport_free_chain(px);
	close(fds[1]);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_http_connect_ok),
		cmocka_unit_test(test_http_407_fail),
		cmocka_unit_test(test_http_informational),
		cmocka_unit_test(test_socks4_ok),
		cmocka_unit_test(test_socks4_fail),
		cmocka_unit_test(test_socks5_anon),
		cmocka_unit_test(test_socks5_auth_fail),
		cmocka_unit_test(test_socks5_domain_reply),
		cmocka_unit_test(test_fragmented_response),
		cmocka_unit_test(test_io_before_ready),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}

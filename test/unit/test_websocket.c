/* WebSocket 传输层单元测试：socketpair 上驱动 client/server 握手与数据流。 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <signal.h>

#include "../../src/transport.h"
#include "../../src/websocket.h"

static int make_pair(int fd[2]) {
	int rc = socketpair(AF_UNIX, SOCK_STREAM, 0, fd);

	if(rc) {
		return rc;
	}

	for(int i = 0; i < 2; i++) {
		int flags = fcntl(fd[i], F_GETFL);
		fcntl(fd[i], F_SETFL, flags | O_NONBLOCK);
	}

	return 0;
}

/* 交替推进两侧握手直到都完成。 */
static bool drive_handshake(transport_t *client, transport_t *server) {
	for(int round = 0; round < 100; round++) {
		tr_result_t cr = transport_handshake_step(client);
		tr_result_t sr = transport_handshake_step(server);

		if(cr == TR_ERR || sr == TR_ERR) {
			return false;
		}

		if(transport_handshake_done(client) && transport_handshake_done(server)) {
			return true;
		}
	}

	return false;
}

/* client/server 升级握手 + 双向二进制数据流。 */
static void test_handshake_and_echo(void **state) {
	(void)state;
	int fd[2];
	assert_int_equal(0, make_pair(fd));

	transport_t *client = transport_ws_client_new(transport_raw_new(fd[0]), "example.com", "8080", "/tinc", NULL, NULL);
	transport_t *server = transport_ws_server_new(transport_raw_new(fd[1]), "/tinc");

	assert_true(drive_handshake(client, server));

	/* client → server */
	const char *msg = "hello websocket";
	size_t nw = 0;
	assert_int_equal(TR_OK, transport_write(client, msg, strlen(msg), &nw));
	assert_int_equal(strlen(msg), nw);

	char buf[64];
	size_t nr = 0;
	tr_result_t tr;

	for(int round = 0; round < 10; round++) {
		tr = transport_read(server, buf, sizeof(buf), &nr);

		if(tr == TR_OK) {
			break;
		}
	}

	assert_int_equal(TR_OK, tr);
	assert_int_equal(strlen(msg), nr);
	assert_memory_equal(buf, msg, nr);

	/* server → client（服务端帧不 mask） */
	const char *reply = "reply data";
	assert_int_equal(TR_OK, transport_write(server, reply, strlen(reply), &nw));

	for(int round = 0; round < 10; round++) {
		tr = transport_read(client, buf, sizeof(buf), &nr);

		if(tr == TR_OK) {
			break;
		}
	}

	assert_int_equal(TR_OK, tr);
	assert_int_equal(strlen(reply), nr);
	assert_memory_equal(buf, reply, nr);

	transport_free_chain(client);
	transport_free_chain(server);
}

/* 路径不匹配：服务端回 404 并失败，client 收到非 101 也失败。 */
static void test_path_mismatch_rejected(void **state) {
	(void)state;
	int fd[2];
	assert_int_equal(0, make_pair(fd));

	transport_t *client = transport_ws_client_new(transport_raw_new(fd[0]), "example.com", "80", "/wrong", NULL, NULL);
	transport_t *server = transport_ws_server_new(transport_raw_new(fd[1]), "/tinc");

	bool server_failed = false, client_failed = false;

	for(int round = 0; round < 100; round++) {
		if(transport_handshake_step(server) == TR_ERR) {
			server_failed = true;
		}

		if(transport_handshake_step(client) == TR_ERR) {
			client_failed = true;
		}

		if(server_failed) {
			break;
		}
	}

	assert_true(server_failed);
	assert_true(transport_ws_rejected(server));

	transport_free_chain(client);
	transport_free_chain(server);
}

/* 大数据帧传输：跨多帧边界读交付。 */
static void test_large_transfer(void **state) {
	(void)state;
	int fd[2];
	assert_int_equal(0, make_pair(fd));

	transport_t *client = transport_ws_client_new(transport_raw_new(fd[0]), "h", "80", "/", NULL, NULL);
	transport_t *server = transport_ws_server_new(transport_raw_new(fd[1]), "/");
	assert_true(drive_handshake(client, server));

	static uint8_t big[70000];

	for(size_t i = 0; i < sizeof(big); i++) {
		big[i] = (uint8_t)(i * 31 + 7);
	}

	size_t nw = 0;
	assert_int_equal(TR_OK, transport_write(client, big, sizeof(big), &nw));
	assert_int_equal(sizeof(big), nw);

	/* 读端小缓冲多次交付，内容按序一致。 */
	uint8_t recvbuf[70000];
	size_t total = 0;

	for(int round = 0; round < 10000 && total < sizeof(big); round++) {
		size_t nr = 0;
		tr_result_t tr = transport_read(server, recvbuf + total, sizeof(big) - total, &nr);

		if(tr == TR_OK) {
			total += nr;
		} else if(tr != TR_WANT_READ) {
			break;
		}
	}

	assert_int_equal(sizeof(big), total);
	assert_memory_equal(recvbuf, big, sizeof(big));

	transport_free_chain(client);
	transport_free_chain(server);
}

/* close 帧：对端读到 EOF。 */
static void test_close_eof(void **state) {
	(void)state;
	int fd[2];
	assert_int_equal(0, make_pair(fd));

	transport_t *client = transport_ws_client_new(transport_raw_new(fd[0]), "h", "80", "/", NULL, NULL);
	transport_t *server = transport_ws_server_new(transport_raw_new(fd[1]), "/");
	assert_true(drive_handshake(client, server));

	/* client 关闭链：发送 close 帧。 */
	transport_free_chain(client);

	char buf[16];
	size_t nr = 0;
	tr_result_t tr = TR_OK;

	for(int round = 0; round < 100; round++) {
		tr = transport_read(server, buf, sizeof(buf), &nr);

		if(tr != TR_WANT_READ) {
			break;
		}
	}

	assert_int_equal(TR_EOF, tr);
	transport_free_chain(server);
}

int main(void) {
	signal(SIGPIPE, SIG_IGN);
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_handshake_and_echo),
		cmocka_unit_test(test_path_mismatch_rejected),
		cmocka_unit_test(test_large_transfer),
		cmocka_unit_test(test_close_eof),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}

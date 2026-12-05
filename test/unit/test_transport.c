/* transport raw 层与链式语义单元测试。 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

#include <sys/socket.h>
#include <unistd.h>

#include "../../src/transport.h"
#include "../../src/buffer.h"
#include "../../src/xalloc.h"

static int make_pair(int fds[2]) {
	return socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
}

static void set_nonblock(int fd) {
	int flags = fcntl(fd, F_GETFL, 0);
	fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/* raw 读写直通：对端写入的数据可被读出，写出的数据对端可读。 */
static void test_raw_readwrite(void **state) {
	(void)state;
	int fds[2];
	assert_int_equal(0, make_pair(fds));

	transport_t *t = transport_raw_new(fds[0]);
	assert_non_null(t);
	assert_true(transport_handshake_done(t));
	assert_int_equal(TR_OK, transport_handshake_step(t));

	const char msg[] = "hello transport";
	size_t nwritten = 0;
	assert_int_equal(TR_OK, transport_write(t, msg, sizeof(msg), &nwritten));
	assert_int_equal(sizeof(msg), nwritten);

	char peerbuf[64] = {0};
	assert_int_equal((ssize_t)sizeof(msg), read(fds[1], peerbuf, sizeof(peerbuf)));
	assert_memory_equal(peerbuf, msg, sizeof(msg));

	assert_int_equal((ssize_t)sizeof(msg), write(fds[1], msg, sizeof(msg)));
	char buf[64] = {0};
	size_t nread = 0;
	assert_int_equal(TR_OK, transport_read(t, buf, sizeof(buf), &nread));
	assert_int_equal(sizeof(msg), nread);
	assert_memory_equal(buf, msg, sizeof(msg));

	transport_free_chain(t);
	close(fds[1]);
}

/* 非阻塞无数据时返回 TR_WANT_READ；对端关闭返回 TR_EOF。 */
static void test_raw_want_read_eof(void **state) {
	(void)state;
	int fds[2];
	assert_int_equal(0, make_pair(fds));
	set_nonblock(fds[0]);

	transport_t *t = transport_raw_new(fds[0]);
	char buf[16];
	size_t nread = 0;
	assert_int_equal(TR_WANT_READ, transport_read(t, buf, sizeof(buf), &nread));
	assert_int_equal(0, nread);

	close(fds[1]);
	assert_int_equal(TR_EOF, transport_read(t, buf, sizeof(buf), &nread));

	transport_free_chain(t);
}

/* close 幂等且释放后 fd 被关闭。 */
static void test_raw_close_once(void **state) {
	(void)state;
	int fds[2];
	assert_int_equal(0, make_pair(fds));

	transport_t *t = transport_raw_new(fds[0]);
	transport_free_chain(t);

	/* fd 已关闭：写入应失败。 */
	char c = 'x';
	errno = 0;
	assert_int_equal(-1, write(fds[0], &c, 1));
	close(fds[1]);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_raw_readwrite),
		cmocka_unit_test(test_raw_want_read_eof),
		cmocka_unit_test(test_raw_close_once),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}

/* WebSocket 帧编解码与 SHA-1 单元测试。 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

#include <string.h>

#include "../../src/wsframe.h"
#include "../../src/sha1.h"

/* RFC 3174 测试向量。 */
static void test_sha1_vectors(void **state) {
	(void)state;
	uint8_t digest[20];

	sha1("abc", 3, digest);
	static const uint8_t expect1[20] = {
		0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
		0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
	};
	assert_memory_equal(digest, expect1, 20);

	sha1("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, digest);
	static const uint8_t expect2[20] = {
		0x84, 0x98, 0x3e, 0x44, 0x1c, 0x3b, 0xd2, 0x6e, 0xba, 0xae,
		0x4a, 0xa1, 0xf9, 0x51, 0x29, 0xe5, 0xe5, 0x46, 0x70, 0xf1
	};
	assert_memory_equal(digest, expect2, 20);

	/* 分块更新与一次性结果一致（覆盖块边界与 padding）。 */
	sha1_ctx_t ctx;
	sha1_init(&ctx);
	char big[200];
	memset(big, 'a', sizeof(big));
	sha1_update(&ctx, big, 60);
	sha1_update(&ctx, big + 60, 140);
	sha1_final(&ctx, digest);
	uint8_t digest2[20];
	sha1(big, 200, digest2);
	assert_memory_equal(digest, digest2, 20);
}

/* RFC 6455 §1.3 握手示例：accept key 计算。 */
static void test_accept_key(void **state) {
	(void)state;
	char out[29];
	ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==", out);
	assert_string_equal(out, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

/* 客户端 mask 帧构造后解析还原。 */
static void test_masked_frame_roundtrip(void **state) {
	(void)state;
	uint8_t buf[256];
	uint8_t key[4] = {0x37, 0xfa, 0x21, 0x3d};
	const char *msg = "Hello";

	size_t len = ws_frame_build(buf, sizeof(buf), WS_OP_BIN, true, key, msg, 5);
	assert_true(len > 0);
	assert_true(buf[1] & 0x80); /* masked */

	ws_frame_t frame;
	bool incomplete = false;
	assert_true(ws_frame_parse(buf, len, SIZE_MAX, &frame, &incomplete));
	assert_int_equal(WS_OP_BIN, frame.opcode);
	assert_true(frame.fin);
	assert_int_equal(5, frame.payload_len);
	assert_memory_equal(frame.payload, "Hello", 5);
	assert_int_equal(len, frame.frame_len);
}

/* 服务端非 mask 帧；126/127 扩展长度边界。 */
static void test_extended_lengths(void **state) {
	(void)state;
	uint8_t buf[70000];
	uint8_t payload[300];
	memset(payload, 0x5a, sizeof(payload));

	size_t len = ws_frame_build(buf, sizeof(buf), WS_OP_BIN, true, NULL, payload, sizeof(payload));
	assert_true(len == 4 + sizeof(payload));
	assert_int_equal(126, buf[1] & 0x7f);

	ws_frame_t frame;
	bool incomplete = false;
	assert_true(ws_frame_parse(buf, len, SIZE_MAX, &frame, &incomplete));
	assert_int_equal(sizeof(payload), frame.payload_len);
	assert_memory_equal(frame.payload, payload, sizeof(payload));

	/* 64K+ 走 127 形式。 */
	static uint8_t big[66000];
	memset(big, 1, sizeof(big));
	len = ws_frame_build(buf, sizeof(buf), WS_OP_BIN, true, NULL, big, sizeof(big));
	assert_true(len == 10 + sizeof(big));
	assert_int_equal(127, buf[1] & 0x7f);
	assert_true(ws_frame_parse(buf, len, SIZE_MAX, &frame, &incomplete));
	assert_int_equal(sizeof(big), frame.payload_len);
}

/* 截断输入报 incomplete；控制帧分片/超长报错。 */
static void test_incomplete_and_control_rules(void **state) {
	(void)state;
	uint8_t buf[64];
	const char *msg = "ping";
	size_t len = ws_frame_build(buf, sizeof(buf), WS_OP_PING, true, NULL, msg, 4);

	ws_frame_t frame;
	bool incomplete = false;
	assert_false(ws_frame_parse(buf, len - 1, SIZE_MAX, &frame, &incomplete));
	assert_true(incomplete);

	/* ping 完整帧可解析。 */
	incomplete = false;
	assert_true(ws_frame_parse(buf, len, SIZE_MAX, &frame, &incomplete));
	assert_int_equal(WS_OP_PING, frame.opcode);

	/* 构造非法：控制帧 fin=false。 */
	uint8_t bad[8] = {0x09, 0x00}; /* fin=0 opcode=9 len=0 */
	incomplete = false;
	assert_false(ws_frame_parse(bad, 2, SIZE_MAX, &frame, &incomplete));
	assert_false(incomplete);
}


/* 审查修复回归：超大声明长度在头部齐全时即拒绝（不等待整帧到齐）；
   RSV 位、保留 opcode 一律协议错误。 */
static void test_header_validation(void **state) {
	(void)state;
	ws_frame_t frame;
	bool incomplete;

	/* 声明 127 形式超大长度（1MB+1），仅头部字节在场也必须立即报错而非 incomplete。 */
	uint8_t huge[10] = {0x82, 0x7f, 0, 0, 0, 0, 0, 0x10, 0x00, 0x01}; /* len = 0x100001 */
	incomplete = false;
	assert_false(ws_frame_parse(huge, sizeof(huge), 1024 * 1024, &frame, &incomplete));
	assert_false(incomplete);

	/* 同帧在 SIZE_MAX 上限下应报 incomplete（数据未到齐），证明上限语义生效。 */
	incomplete = false;
	assert_false(ws_frame_parse(huge, sizeof(huge), SIZE_MAX, &frame, &incomplete));
	assert_true(incomplete);

	/* 边界：声明长度恰好等于上限，合法（incomplete 等数据）。 */
	uint8_t exact[10] = {0x82, 0x7f, 0, 0, 0, 0, 0, 0x10, 0x00, 0x00}; /* len = 0x100000 */
	incomplete = false;
	assert_false(ws_frame_parse(exact, sizeof(exact), 1024 * 1024, &frame, &incomplete));
	assert_true(incomplete);

	/* RSV1 置位：协议错误。 */
	uint8_t rsv[2] = {0xC2, 0x00}; /* fin=1 rsv1=1 opcode=2 */
	incomplete = false;
	assert_false(ws_frame_parse(rsv, 2, SIZE_MAX, &frame, &incomplete));
	assert_false(incomplete);

	/* 保留 opcode 0x3 / 0xb：协议错误。 */
	uint8_t op3[2] = {0x83, 0x00};
	incomplete = false;
	assert_false(ws_frame_parse(op3, 2, SIZE_MAX, &frame, &incomplete));
	assert_false(incomplete);

	uint8_t opb[2] = {0x8b, 0x00};
	incomplete = false;
	assert_false(ws_frame_parse(opb, 2, SIZE_MAX, &frame, &incomplete));
	assert_false(incomplete);

	/* 控制帧 payload >125：协议错误（126 扩展形式声明 126 字节）。 */
	uint8_t ctl126[4] = {0x89, 126, 0, 126};
	incomplete = false;
	assert_false(ws_frame_parse(ctl126, 4, SIZE_MAX, &frame, &incomplete));
	assert_false(incomplete);
}

/* 容量不足返回 0。 */
static void test_build_capacity(void **state) {
	(void)state;
	uint8_t buf[8];
	const char *msg = "toolong";
	assert_int_equal(0, ws_frame_build(buf, sizeof(buf), WS_OP_BIN, true, NULL, msg, 7));
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_sha1_vectors),
		cmocka_unit_test(test_accept_key),
		cmocka_unit_test(test_masked_frame_roundtrip),
		cmocka_unit_test(test_extended_lengths),
		cmocka_unit_test(test_incomplete_and_control_rules),
		cmocka_unit_test(test_header_validation),
		cmocka_unit_test(test_build_capacity),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}

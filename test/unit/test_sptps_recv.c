/* SPTPS 接收结果分离单元测试（设计 §6.1）：
   进程内驱动两端握手，验证 OK / DUP / ERR 分类与序号暴露。 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

#include <string.h>
#include <signal.h>
#include <sys/time.h>
#include <stdio.h>

#include "../../src/sptps.h"
#include "../../src/ecdsa.h"
#include "../../src/ecdsagen.h"

typedef struct ep_t {
	sptps_t s;
	ecdsa_t *key;
	uint8_t outbuf[8192];
	size_t outlen;
	int records;
	uint16_t last_len;
} ep_t;

static bool ep_send(void *handle, uint8_t type, const void *data, size_t len) {
	(void)type;
	ep_t *ep = handle;

	if(ep->outlen + len > sizeof(ep->outbuf)) {
		return false;
	}

	memcpy(ep->outbuf + ep->outlen, data, len);
	ep->outlen += len;
	return true;
}

static bool ep_receive(void *handle, uint8_t type, const void *data, uint16_t len) {
	(void)type;
	(void)data;
	ep_t *ep = handle;

	/* 只统计应用记录（type < SPTPS_HANDSHAKE）；握手完成通知不计。 */
	if(type < SPTPS_HANDSHAKE) {
		ep->records++;
		ep->last_len = len;
	}

	return true;
}

/* 把 from 积压的输出喂给 to，返回 ex 结果（仅最后一条）。 */
static void pump(ep_t *from, ep_t *to, sptps_recv_info_t *info) {
	if(!from->outlen) {
		return;
	}

	/* datagram 模式每条输出是一个独立报文；握手期可能多条拼接。
	   逐条按长度前缀拆分不可行——datagram 模式无内部分帧，
	   但握手期每侧每次只产出一条，直接整包喂入。 */
	sptps_receive_data_ex(&to->s, from->outbuf, from->outlen, info);
	from->outlen = 0;
}

static void setup_pair(ep_t *a, ep_t *b) {
	memset(a, 0, sizeof(*a));
	memset(b, 0, sizeof(*b));
	a->key = ecdsa_generate();
	b->key = ecdsa_generate();
	assert_non_null(a->key);
	assert_non_null(b->key);

	const char label[] = "test label";

	assert_true(sptps_start(&a->s, a, true, true, a->key, b->key, label, strlen(label), ep_send, ep_receive));
	assert_true(sptps_start(&b->s, b, false, true, b->key, a->key, label, strlen(label), ep_send, ep_receive));

	/* 驱动握手直到双方 instate。 */
	for(int round = 0; round < 20 && (!a->s.instate || !b->s.instate); round++) {
		pump(a, b, NULL);
		pump(b, a, NULL);
	}

	assert_true(a->s.instate);
	assert_true(b->s.instate);
}

static void teardown_pair(ep_t *a, ep_t *b) {
	sptps_stop(&a->s);
	sptps_stop(&b->s);
	ecdsa_free(a->key);
	ecdsa_free(b->key);
}

/* 新包 OK + 序号有效；同字节重放 DUP；篡改密文 ERR/DECRYPT。 */
static void test_recv_classification(void **state) {
	(void)state;
	ep_t a, b;
	setup_pair(&a, &b);

	/* 发送一条应用记录。 */
	const char msg[] = "payload";
	assert_true(sptps_send_record(&a.s, 0, msg, sizeof(msg)));
	assert_true(a.outlen > 0);

	uint8_t pkt[8192];
	size_t pktlen = a.outlen;
	memcpy(pkt, a.outbuf, pktlen);
	a.outlen = 0;

	/* 第一次：OK，对端收到记录。 */
	sptps_recv_info_t info;
	size_t consumed = sptps_receive_data_ex(&b.s, pkt, pktlen, &info);
	assert_int_equal(pktlen, consumed);
	assert_int_equal(SPTPS_RECV_OK, info.result);
	assert_true(info.seqno_valid);
	assert_int_equal(1, b.records);
	uint32_t first_seqno = info.seqno;

	/* 同字节重放：DUP，不重复交付。 */
	memset(&info, 0, sizeof(info));
	consumed = sptps_receive_data_ex(&b.s, pkt, pktlen, &info);
	assert_int_equal(pktlen, consumed);
	assert_int_equal(SPTPS_RECV_DUP, info.result);
	assert_true(info.seqno_valid);
	assert_int_equal(first_seqno, info.seqno);
	assert_int_equal(1, b.records);

	/* 篡改密文：ERR + DECRYPT，序号无效。 */
	pkt[pktlen - 1] ^= 0x01;
	memset(&info, 0, sizeof(info));
	consumed = sptps_receive_data_ex(&b.s, pkt, pktlen, &info);
	assert_int_equal(0, consumed);
	assert_int_equal(SPTPS_RECV_ERR, info.result);
	assert_int_equal(SPTPS_RECV_REASON_DECRYPT, info.reason);
	assert_false(info.seqno_valid);
	assert_int_equal(1, b.records);

	teardown_pair(&a, &b);
}

/* 乱序迟到新包（非重复）仍判 OK。 */
static void test_late_packet_is_ok_not_dup(void **state) {
	(void)state;
	ep_t a, b;
	setup_pair(&a, &b);

	/* 发两条记录，先喂第二条再喂第一条。 */
	const char m1[] = "first";
	const char m2[] = "second";
	assert_true(sptps_send_record(&a.s, 0, m1, sizeof(m1)));
	uint8_t pkt1[8192];
	size_t len1 = a.outlen;
	memcpy(pkt1, a.outbuf, len1);
	a.outlen = 0;

	assert_true(sptps_send_record(&a.s, 0, m2, sizeof(m2)));
	uint8_t pkt2[8192];
	size_t len2 = a.outlen;
	memcpy(pkt2, a.outbuf, len2);
	a.outlen = 0;

	sptps_recv_info_t info;
	assert_int_equal(len2, sptps_receive_data_ex(&b.s, pkt2, len2, &info));
	assert_int_equal(SPTPS_RECV_OK, info.result);

	/* 迟到的 pkt1 序号小于已收最高但尚未收到：late 位仍为 1 → 新包 OK。 */
	assert_int_equal(len1, sptps_receive_data_ex(&b.s, pkt1, len1, &info));
	assert_int_equal(SPTPS_RECV_OK, info.result);
	assert_int_equal(2, b.records);

	/* 再喂 pkt1：此时位已清 → DUP。 */
	assert_int_equal(len1, sptps_receive_data_ex(&b.s, pkt1, len1, &info));
	assert_int_equal(SPTPS_RECV_DUP, info.result);
	assert_int_equal(2, b.records);

	teardown_pair(&a, &b);
}

int main(void) {
	signal(SIGPIPE, SIG_IGN);

	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_recv_classification),
		cmocka_unit_test(test_late_packet_is_ok_not_dup),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}

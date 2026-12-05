#include "unittest.h"
#include "../../src/pathctl.h"

static void fill_candidate(pathctl_candidate_t *candidate, uint8_t family) {
	memset(candidate, 0, sizeof(*candidate));
	candidate->family = family;
	candidate->kind = family == 4 ? PATHCTL_ADDR_PUBLIC_MAPPED : PATHCTL_ADDR_LOCAL_LAN;
	candidate->priority = 7;
	candidate->port = 655;

	if(family == 4) {
		candidate->ip[0] = 203;
		candidate->ip[1] = 0;
		candidate->ip[2] = 113;
		candidate->ip[3] = 9;
	} else {
		candidate->ip[0] = 0x20;
		candidate->ip[1] = 0x01;
		candidate->ip[15] = 1;
	}
}

static void test_punch_req_roundtrip(void **state) {
	(void)state;
	pathctl_message_t in = {
		.subtype = PATHCTL_PUNCH_REQ,
		.has_session_id = true,
		.session_id = UINT64_C(0x0123456789abcdef),
		.has_stream_idx = true,
		.stream_idx = 2,
		.has_nat_type = true,
		.nat_type = PATHCTL_NAT_EIM_LIKELY,
	};
	fill_candidate(&in.candidates[0], 4);
	fill_candidate(&in.candidates[1], 6);
	in.candidate_count = 2;

	uint8_t wire[512];
	int len = pathctl_format_message(&in, wire, sizeof(wire));
	assert_true(len > 0);

	pathctl_message_t out;
	assert_true(pathctl_parse_message(wire, (size_t)len, &out));
	assert_int_equal(in.subtype, out.subtype);
	assert_true(out.has_session_id);
	assert_int_equal(in.session_id, out.session_id);
	assert_true(out.has_stream_idx);
	assert_int_equal(in.stream_idx, out.stream_idx);
	assert_true(out.has_nat_type);
	assert_int_equal(in.nat_type, out.nat_type);
	assert_int_equal(2, out.candidate_count);
	assert_memory_equal(&in.candidates[0], &out.candidates[0], sizeof(in.candidates[0]));
	assert_memory_equal(&in.candidates[1], &out.candidates[1], sizeof(in.candidates[1]));
}

static void test_punch_nak_roundtrip(void **state) {
	(void)state;
	pathctl_message_t in = {
		.subtype = PATHCTL_PUNCH_NAK,
		.has_session_id = true,
		.session_id = UINT64_C(99),
		.has_stream_idx = true,
		.stream_idx = 0,
		.has_nak_reason = true,
		.nak_reason = PATHCTL_NAK_CONFLICT_LOST,
	};
	uint8_t wire[128];
	int len = pathctl_format_message(&in, wire, sizeof(wire));
	assert_true(len > 0);

	pathctl_message_t out;
	assert_true(pathctl_parse_message(wire, (size_t)len, &out));
	assert_true(out.has_nak_reason);
	assert_int_equal(PATHCTL_NAK_CONFLICT_LOST, out.nak_reason);
}

static void test_reject_bad_header_and_missing_required(void **state) {
	(void)state;
	uint8_t wire[64] = {PATHCTL_PUNCH_NAK, 1, 0, 0};
	assert_false(pathctl_parse_message(wire, 4, NULL));

	wire[1] = 0;
	wire[2] = 1;
	assert_false(pathctl_parse_message(wire, 4, NULL));

	wire[2] = 0;
	assert_false(pathctl_parse_message(wire, 3, NULL));
	assert_false(pathctl_parse_message(wire, 4, NULL));
}

static void test_reject_duplicate_and_truncated_tlv(void **state) {
	(void)state;
	uint8_t duplicate_session[] = {
		PATHCTL_PUNCH_NAK, 0, 0, 0,
		PATHCTL_TLV_SESSION_ID, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1,
		PATHCTL_TLV_SESSION_ID, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1,
	};
	assert_false(pathctl_parse_message(duplicate_session, sizeof(duplicate_session), NULL));

	uint8_t truncated[] = {
		PATHCTL_PUNCH_NAK, 0, 0, 0,
		PATHCTL_TLV_SESSION_ID, 0, 8, 0, 0,
	};
	assert_false(pathctl_parse_message(truncated, sizeof(truncated), NULL));
}

static void test_reject_invalid_values(void **state) {
	(void)state;
	pathctl_message_t msg = {
		.subtype = PATHCTL_PUNCH_REQ,
		.has_session_id = true,
		.session_id = 1,
		.has_stream_idx = true,
		.stream_idx = 0,
		.has_nat_type = true,
		.nat_type = PATHCTL_NAT_UNKNOWN,
	};
	fill_candidate(&msg.candidates[0], 6);
	msg.candidates[0].ip[0] = 0xfe;
	msg.candidates[0].ip[1] = 0x80;
	msg.candidate_count = 1;

	uint8_t wire[256];
	assert_int_equal(-1, pathctl_format_message(&msg, wire, sizeof(wire)));

	msg.candidates[0].ip[1] = 0x01;
	msg.stream_idx = 8;
	assert_int_equal(-1, pathctl_format_message(&msg, wire, sizeof(wire)));

	msg.stream_idx = 0;
	msg.candidate_count = PATHCTL_MAX_CANDIDATES + 1;
	assert_int_equal(-1, pathctl_format_message(&msg, wire, sizeof(wire)));
}

static void test_path_ping_roundtrip(void **state) {
	(void)state;
	pathctl_message_t in = {
		.subtype = PATHCTL_PATH_PING,
		.has_path_ping = true,
		.ping_path_id = 3,
		.ping_seq = 4242,
		.ping_tx_time_us = UINT64_C(12345678901234),
	};
	uint8_t wire[128];
	int len = pathctl_format_message(&in, wire, sizeof(wire));
	assert_true(len > 0);

	pathctl_message_t out;
	assert_true(pathctl_parse_message(wire, (size_t)len, &out));
	assert_true(out.has_path_ping);
	assert_int_equal(3, out.ping_path_id);
	assert_int_equal(4242, out.ping_seq);
	assert_int_equal(in.ping_tx_time_us, out.ping_tx_time_us);
}

static void test_path_pong_roundtrip(void **state) {
	(void)state;
	pathctl_message_t in = {
		.subtype = PATHCTL_PATH_PONG,
		.has_path_pong = true,
		.pong_path_id = 0,
		.pong_seq = 65535,
		.pong_echo_time_us = UINT64_C(98765432109876),
		.pong_hold_time_us = 123456,
	};
	uint8_t wire[128];
	int len = pathctl_format_message(&in, wire, sizeof(wire));
	assert_true(len > 0);

	pathctl_message_t out;
	assert_true(pathctl_parse_message(wire, (size_t)len, &out));
	assert_true(out.has_path_pong);
	assert_int_equal(0, out.pong_path_id);
	assert_int_equal(65535, out.pong_seq);
	assert_int_equal(in.pong_echo_time_us, out.pong_echo_time_us);
	assert_int_equal(123456, out.pong_hold_time_us);
}

static void test_path_report_roundtrip(void **state) {
	(void)state;
	pathctl_message_t in = {
		.subtype = PATHCTL_PATH_REPORT,
		.has_path_report = true,
		.report_seq = 777,
		.has_path_reorder = true,
		.reorder_report_seq = 777,
		.reorder_verdict = PATHCTL_REORDER_OK,
		.rx_window_packets = 1024,
		.sample_count = 555,
		.max_seq_lag = 12,
		.max_arrival_gap_us = 34000,
		.margin_packets = 128,
	};
	in.report_entries[0] = (pathctl_path_report_entry_t) {
		.path_id = 0, .rx_epoch = 9, .rx_probe = 1000, .rx_unique = 900, .rx_bytes = 123456, .rx_dup = 3,
	};
	in.report_entries[1] = (pathctl_path_report_entry_t) {
		.path_id = 2, .rx_epoch = 1, .rx_probe = 50, .rx_unique = 40, .rx_bytes = 999, .rx_dup = 0,
	};
	in.report_count = 2;

	uint8_t wire[512];
	int len = pathctl_format_message(&in, wire, sizeof(wire));
	assert_true(len > 0);
	/* 4 头 + 3+5+19*2 report + 3+26 reorder */
	assert_int_equal(4 + 3 + 5 + 19 * 2 + 3 + 26, len);

	pathctl_message_t out;
	assert_true(pathctl_parse_message(wire, (size_t)len, &out));
	assert_true(out.has_path_report);
	assert_int_equal(777, out.report_seq);
	assert_int_equal(2, out.report_count);
	assert_int_equal(9, out.report_entries[0].rx_epoch);
	assert_int_equal(1000, out.report_entries[0].rx_probe);
	assert_int_equal(123456, out.report_entries[0].rx_bytes);
	assert_int_equal(3, out.report_entries[0].rx_dup);
	assert_int_equal(2, out.report_entries[1].path_id);
	assert_true(out.has_path_reorder);
	assert_int_equal(777, out.reorder_report_seq);
	assert_int_equal(PATHCTL_REORDER_OK, out.reorder_verdict);
	assert_int_equal(1024, out.rx_window_packets);
	assert_int_equal(555, out.sample_count);
	assert_int_equal(12, out.max_seq_lag);
	assert_int_equal(34000, out.max_arrival_gap_us);
	assert_int_equal(128, out.margin_packets);
}

/* REORDER report_seq 与 REPORT 不一致必须整条拒绝。 */
static void test_reorder_seq_mismatch_rejected(void **state) {
	(void)state;
	pathctl_message_t in = {
		.subtype = PATHCTL_PATH_REPORT,
		.has_path_report = true,
		.report_seq = 100,
		.report_count = 1,
		.has_path_reorder = true,
		.reorder_report_seq = 99,
		.reorder_verdict = PATHCTL_REORDER_UNKNOWN,
	};
	in.report_entries[0] = (pathctl_path_report_entry_t) {
		.path_id = 0, .rx_epoch = 1, .rx_probe = 1, .rx_unique = 1, .rx_bytes = 1, .rx_dup = 0,
	};

	uint8_t wire[512];
	int len = pathctl_format_message(&in, wire, sizeof(wire));
	/* format 端 validate_required 应直接拒绝 mismatch */
	assert_int_equal(-1, len);
}

/* count == 0 拒绝。 */
static void test_report_zero_count_rejected(void **state) {
	(void)state;
	uint8_t wire[64] = {PATHCTL_PATH_REPORT, 0, 0, 0, PATHCTL_TLV_PATH_REPORT, 0, 5, 0, 0, 0, 1, 0};
	assert_false(pathctl_parse_message(wire, 12, NULL));
}

int main(void) {
	const struct CMUnitTest tests[] = {		cmocka_unit_test(test_path_ping_roundtrip),
		cmocka_unit_test(test_path_pong_roundtrip),
		cmocka_unit_test(test_path_report_roundtrip),
		cmocka_unit_test(test_reorder_seq_mismatch_rejected),
		cmocka_unit_test(test_report_zero_count_rejected),

		cmocka_unit_test(test_punch_req_roundtrip),
		cmocka_unit_test(test_punch_nak_roundtrip),
		cmocka_unit_test(test_reject_bad_header_and_missing_required),
		cmocka_unit_test(test_reject_duplicate_and_truncated_tlv),
		cmocka_unit_test(test_reject_invalid_values),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}

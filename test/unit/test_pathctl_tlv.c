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

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_punch_req_roundtrip),
		cmocka_unit_test(test_punch_nak_roundtrip),
		cmocka_unit_test(test_reject_bad_header_and_missing_required),
		cmocka_unit_test(test_reject_duplicate_and_truncated_tlv),
		cmocka_unit_test(test_reject_invalid_values),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}

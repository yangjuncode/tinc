#include "unittest.h"
#include "../../src/datachannel.h"

static void test_parse_valid_direct(void **state) {
	(void)state;
	tdc1_preamble_t p;
	const char line[] = "TDC1 direct 0000000000000000 alpha beta 0\n";

	assert_true(tdc1_parse_preamble(line, sizeof(line) - 1, &p));
	assert_int_equal(TDC1_MODE_DIRECT, p.mode);
	assert_int_equal(0, p.session_id);
	assert_string_equal("alpha", p.from_name);
	assert_string_equal("beta", p.to_name);
	assert_int_equal(0, p.stream_idx);
}

static void test_parse_valid_trunk_nonzero_sid(void **state) {
	(void)state;
	tdc1_preamble_t p;
	const char line[] = "TDC1 trunk 0123456789abcdef node_1 node_2 7\n";

	assert_true(tdc1_parse_preamble(line, sizeof(line) - 1, &p));
	assert_int_equal(TDC1_MODE_TRUNK, p.mode);
	assert_int_equal(0x0123456789abcdefULL, p.session_id);
	assert_string_equal("node_1", p.from_name);
	assert_string_equal("node_2", p.to_name);
	assert_int_equal(7, p.stream_idx);
}

static void reject_line(const char *line) {
	tdc1_preamble_t p;
	assert_false(tdc1_parse_preamble(line, strlen(line), &p));
}

static void test_parse_rejects_invalid_fields(void **state) {
	(void)state;

	reject_line("TDC1 Direct 0000000000000000 alpha beta 0\n");
	reject_line("TDC1 direct 000000000000000 alpha beta 0\n");
	reject_line("TDC1 direct 00000000000000000 alpha beta 0\n");
	reject_line("TDC1 direct 000000000000000A alpha beta 0\n");
	reject_line("TDC1 direct 0000000000000000 alpha-beta beta 0\n");
	reject_line("TDC1 direct 0000000000000000 alpha beta 8\n");
	reject_line("TDC1 direct 0000000000000000 alpha beta x\n");
	reject_line("TDC1 direct 0000000000000000 alpha beta 0");
	reject_line("TDC1  direct 0000000000000000 alpha beta 0\n");
	reject_line("TDC1 direct 0000000000000000 alpha beta 0 extra\n");
}

static void test_parse_rejects_overlong_line(void **state) {
	(void)state;
	char line[TDC1_PREAMBLE_MAX + 2];
	memset(line, 'a', sizeof(line));
	memcpy(line, "TDC1 ", 5);
	line[sizeof(line) - 1] = '\n';

	assert_false(tdc1_parse_preamble(line, sizeof(line), NULL));
}

static void test_format_roundtrip(void **state) {
	(void)state;
	char line[TDC1_PREAMBLE_MAX];
	tdc1_preamble_t in = {
		.mode = TDC1_MODE_TRUNK,
		.session_id = 0x0123456789abcdefULL,
		.stream_idx = 3,
	};
	tdc1_preamble_t out;

	strcpy(in.from_name, "alpha");
	strcpy(in.to_name, "beta");

	int len = tdc1_format_preamble(line, sizeof(line), &in);
	assert_true(len > 0);
	assert_true(tdc1_parse_preamble(line, (size_t)len, &out));
	assert_int_equal(in.mode, out.mode);
	assert_int_equal(in.session_id, out.session_id);
	assert_string_equal(in.from_name, out.from_name);
	assert_string_equal(in.to_name, out.to_name);
	assert_int_equal(in.stream_idx, out.stream_idx);
}

static void test_frame_header_validation(void **state) {
	(void)state;

	assert_false(tdc1_valid_frame_header(0, 0));
	assert_false(tdc1_valid_frame_header(12 + SPTPS_DATAGRAM_OVERHEAD - 1, 0));
	assert_true(tdc1_valid_frame_header(12 + SPTPS_DATAGRAM_OVERHEAD, 0));
	assert_true(tdc1_valid_frame_header(TDC1_MAX_PAYLOAD, 0));
	assert_false(tdc1_valid_frame_header(TDC1_MAX_PAYLOAD + 1, 0));

	assert_true(tdc1_valid_frame_header(13, 1));
	assert_false(tdc1_valid_frame_header(12, 1));
	assert_false(tdc1_valid_frame_header(14, 1));
	assert_false(tdc1_valid_frame_header(13, 2));
}

static void test_frame_parse_boundaries(void **state) {
	(void)state;
	uint8_t frame[3 + 13] = {0, 13, TDC1_FRAME_KEEPALIVE};
	uint16_t payload_len = 0;
	uint8_t kind = 0xff;

	assert_int_equal(0, tdc1_parse_frame(frame, 2, &payload_len, &kind));
	assert_int_equal(0, tdc1_parse_frame(frame, sizeof(frame) - 1, &payload_len, &kind));
	assert_int_equal(sizeof(frame), tdc1_parse_frame(frame, sizeof(frame), &payload_len, &kind));
	assert_int_equal(13, payload_len);
	assert_int_equal(TDC1_FRAME_KEEPALIVE, kind);

	frame[2] = 2;
	assert_int_equal(-1, tdc1_parse_frame(frame, sizeof(frame), &payload_len, &kind));
}

static void test_frame_parse_multiple_tail(void **state) {
	(void)state;
	uint8_t frames[] = {
		0, 13, TDC1_FRAME_KEEPALIVE,
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0,
		0, 13, TDC1_FRAME_KEEPALIVE,
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 1,
		0,
	};
	uint16_t payload_len = 0;
	uint8_t kind = 0;
	int first = tdc1_parse_frame(frames, sizeof(frames), &payload_len, &kind);

	assert_int_equal(16, first);
	assert_int_equal(16, tdc1_parse_frame(frames + first, sizeof(frames) - first, &payload_len, &kind));
	assert_int_equal(0, tdc1_parse_frame(frames + first * 2, sizeof(frames) - first * 2, &payload_len, &kind));
}

static void test_queue_limit_complete_frame(void **state) {
	(void)state;
	const size_t payload_len = sizeof(node_id_t) * 2 + 64;
	const size_t frame_len = payload_len + 3;

	assert_true(tdc1_queue_data_frame(0, payload_len, frame_len));
	assert_false(tdc1_queue_data_frame(1, payload_len, frame_len));
	assert_false(tdc1_queue_data_frame(0, payload_len, frame_len - 1));
	assert_false(tdc1_queue_data_frame(SIZE_MAX - 2, payload_len, SIZE_MAX));
}

static node_id_t make_id(uint8_t seed) {
	node_id_t id;
	memset(&id, 0, sizeof(id));
	for(size_t i = 0; i < sizeof(id); i++) {
		((uint8_t *)&id)[i] = seed + (uint8_t)i;
	}
	return id;
}

static void test_direction_binding_rejects_forgery(void **state) {
	(void)state;
	node_id_t self = make_id(1);
	node_id_t peer = make_id(9);
	node_id_t other = make_id(33);

	assert_true(tdc1_frame_direction_valid(DC_ROLE_DIRECT, &peer, &self, &self, &peer, true, true, false));
	assert_false(tdc1_frame_direction_valid(DC_ROLE_DIRECT, &peer, &self, &self, &other, true, true, false));
	assert_false(tdc1_frame_direction_valid(DC_ROLE_DIRECT, &peer, &self, &other, &peer, true, true, false));

	assert_true(tdc1_frame_direction_valid(DC_ROLE_TRUNK_SERVER, &peer, &self, &other, &peer, true, true, false));
	assert_false(tdc1_frame_direction_valid(DC_ROLE_TRUNK_SERVER, &peer, &self, &other, &other, true, true, false));
	assert_true(tdc1_frame_direction_valid(DC_ROLE_TRUNK_SERVER, &peer, &self, &other, &other, true, true, true));
	assert_false(tdc1_frame_direction_valid(DC_ROLE_TRUNK_SERVER, &peer, &self, &other, &other, false, true, true));

	assert_true(tdc1_frame_direction_valid(DC_ROLE_TRUNK_CLIENT, &peer, &self, &self, &other, true, true, false));
	assert_false(tdc1_frame_direction_valid(DC_ROLE_TRUNK_CLIENT, &peer, &self, &other, &other, true, true, false));
	assert_false(tdc1_frame_direction_valid(DC_ROLE_TRUNK_CLIENT, &peer, &self, &self, &other, false, true, false));
	assert_false(tdc1_frame_direction_valid(DC_ROLE_TRUNK_CLIENT, &peer, &self, &self, &other, true, false, false));
}


static void test_punch_sptps_role_uses_name_order(void **state) {
	(void)state;
	assert_true(tdc1_punch_sptps_initiator("alpha", "beta"));
	assert_false(tdc1_punch_sptps_initiator("beta", "alpha"));
	assert_false(tdc1_punch_sptps_initiator("alpha", "alpha"));
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_parse_valid_direct),
		cmocka_unit_test(test_parse_valid_trunk_nonzero_sid),
		cmocka_unit_test(test_parse_rejects_invalid_fields),
		cmocka_unit_test(test_parse_rejects_overlong_line),
		cmocka_unit_test(test_format_roundtrip),
		cmocka_unit_test(test_frame_header_validation),
		cmocka_unit_test(test_frame_parse_boundaries),
		cmocka_unit_test(test_frame_parse_multiple_tail),
		cmocka_unit_test(test_queue_limit_complete_frame),
		cmocka_unit_test(test_direction_binding_rejects_forgery),
		cmocka_unit_test(test_punch_sptps_role_uses_name_order),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}

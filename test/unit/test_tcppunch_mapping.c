#include "unittest.h"
#include "../../src/tcppunch.h"
#include "../../src/pathctl.h"

static void ip4(uint8_t ip[16], uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
	memset(ip, 0, 16);
	ip[0] = a;
	ip[1] = b;
	ip[2] = c;
	ip[3] = d;
}

static void test_single_observer_unknown_then_public(void **state) {
	(void)state;
	uint8_t local[16], observed[16];
	int observer = 1;
	ip4(local, 192, 0, 2, 10);
	ip4(observed, 203, 0, 113, 5);

	tcppunch_mapping_reset();
	assert_true(tcppunch_mapping_update(4, local, &observer, observed, 40000, 100));
	assert_int_equal(PATHCTL_NAT_UNKNOWN, tcppunch_mapping_nat_hint(4, local, 655));

	ip4(observed, 192, 0, 2, 10);
	assert_true(tcppunch_mapping_update(4, local, &observer, observed, 655, 101));
	assert_int_equal(PATHCTL_NAT_PUBLIC, tcppunch_mapping_nat_hint(4, local, 655));
}

static void test_two_observers_same_or_different_port(void **state) {
	(void)state;
	uint8_t local[16], observed[16];
	int observer_a = 1, observer_b = 2;
	ip4(local, 192, 0, 2, 10);
	ip4(observed, 203, 0, 113, 5);

	tcppunch_mapping_reset();
	assert_true(tcppunch_mapping_update(4, local, &observer_a, observed, 40000, 100));
	assert_true(tcppunch_mapping_update(4, local, &observer_b, observed, 40000, 101));
	assert_int_equal(PATHCTL_NAT_EIM_LIKELY, tcppunch_mapping_nat_hint(4, local, 655));

	assert_true(tcppunch_mapping_update(4, local, &observer_b, observed, 40001, 102));
	assert_int_equal(PATHCTL_NAT_SYMMETRIC_LIKELY, tcppunch_mapping_nat_hint(4, local, 655));
}

static void test_keys_do_not_merge(void **state) {
	(void)state;
	uint8_t local_a[16], local_b[16], observed[16];
	int observer_a = 1, observer_b = 2;
	ip4(local_a, 192, 0, 2, 10);
	ip4(local_b, 192, 0, 2, 11);
	ip4(observed, 203, 0, 113, 5);

	tcppunch_mapping_reset();
	assert_true(tcppunch_mapping_update(4, local_a, &observer_a, observed, 40000, 100));
	assert_true(tcppunch_mapping_update(4, local_b, &observer_a, observed, 40001, 100));
	assert_true(tcppunch_mapping_update(6, local_a, &observer_a, observed, 40002, 100));
	assert_true(tcppunch_mapping_update(4, local_a, &observer_b, observed, 40000, 100));

	assert_int_equal(PATHCTL_NAT_EIM_LIKELY, tcppunch_mapping_nat_hint(4, local_a, 655));
	assert_int_equal(PATHCTL_NAT_UNKNOWN, tcppunch_mapping_nat_hint(4, local_b, 655));
	assert_int_equal(PATHCTL_NAT_UNKNOWN, tcppunch_mapping_nat_hint(6, local_a, 655));
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_single_observer_unknown_then_public),
		cmocka_unit_test(test_two_observers_same_or_different_port),
		cmocka_unit_test(test_keys_do_not_merge),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}

#include "unittest.h"
#include "../../src/tcppunch.h"

static void test_initiator_name_orders_before_sid(void **state) {
	(void)state;
	assert_true(tcppunch_session_order_wins("alpha", UINT64_C(100), "beta", UINT64_C(1)));
	assert_false(tcppunch_session_order_wins("beta", UINT64_C(1), "alpha", UINT64_C(100)));
}

static void test_same_initiator_uses_numeric_sid(void **state) {
	(void)state;
	assert_true(tcppunch_session_order_wins("alpha", UINT64_C(1), "alpha", UINT64_C(2)));
	assert_false(tcppunch_session_order_wins("alpha", UINT64_C(2), "alpha", UINT64_C(1)));
	assert_false(tcppunch_session_order_wins("alpha", UINT64_C(2), "alpha", UINT64_C(2)));
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_initiator_name_orders_before_sid),
		cmocka_unit_test(test_same_initiator_uses_numeric_sid),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}

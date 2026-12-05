/* endpoint_t URL 解析与 DNS 候选排序单元测试。 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

#include <string.h>
#include <arpa/inet.h>

#include "../../src/endpoint.h"

/* ws:// 完整 URL 解析：scheme/host/port/path 分离，host 保留原始域名。 */
static void test_parse_ws_url(void **state) {
	(void)state;
	endpoint_t *ep = endpoint_parse("ws://vpn.example.com:8080/tinc");
	assert_non_null(ep);
	assert_int_equal(EP_WS, ep->scheme);
	assert_string_equal("vpn.example.com", ep->host);
	assert_string_equal("8080", ep->port);
	assert_string_equal("/tinc", ep->path);
	endpoint_free(ep);
}

/* wss:// 缺省端口 443、缺省路径 /。 */
static void test_parse_wss_defaults(void **state) {
	(void)state;
	endpoint_t *ep = endpoint_parse("wss://vpn.example.com");
	assert_non_null(ep);
	assert_int_equal(EP_WSS, ep->scheme);
	assert_string_equal("443", ep->port);
	assert_string_equal("/", ep->path);
	endpoint_free(ep);
}

/* ws:// 缺省端口 80；IPv6 字面量用方括号。 */
static void test_parse_ws_ipv6(void **state) {
	(void)state;
	endpoint_t *ep = endpoint_parse("ws://[2001:db8::1]:8080/ws");
	assert_non_null(ep);
	assert_int_equal(EP_WS, ep->scheme);
	assert_string_equal("2001:db8::1", ep->host);
	assert_string_equal("8080", ep->port);
	assert_string_equal("/ws", ep->path);
	endpoint_free(ep);
}

/* 裸地址（无 scheme）视为 EP_RAW，保持向下兼容。 */
static void test_parse_plain_raw(void **state) {
	(void)state;
	endpoint_t *ep = endpoint_parse("192.0.2.1");
	assert_non_null(ep);
	assert_int_equal(EP_RAW, ep->scheme);
	assert_string_equal("192.0.2.1", ep->host);
	assert_null(ep->path);
	endpoint_free(ep);
}

/* 非法输入返回 NULL。 */
static void test_parse_invalid(void **state) {
	(void)state;
	assert_null(endpoint_parse("ws://"));
	assert_null(endpoint_parse("ftp://example.com"));
	assert_null(endpoint_parse(""));
	assert_null(endpoint_parse(NULL));
}

/* 候选排序：最近成功地址优先，其余按地址族交错。 */
static void test_candidate_ordering(void **state) {
	(void)state;
	endpoint_t *ep = endpoint_parse("ws://example.com/");
	assert_non_null(ep);

	sockaddr_t addrs[4];
	memset(addrs, 0, sizeof(addrs));
	addrs[0].in.sin_family = AF_INET;
	addrs[0].in.sin_addr.s_addr = htonl(0x0a000001);
	addrs[1].in.sin_family = AF_INET;
	addrs[1].in.sin_addr.s_addr = htonl(0x0a000002);
	addrs[2].in6.sin6_family = AF_INET6;
	addrs[2].in6.sin6_addr.s6_addr[15] = 1;
	addrs[3].in6.sin6_family = AF_INET6;
	addrs[3].in6.sin6_addr.s6_addr[15] = 2;

	/* DNS 返回顺序 v4a v4b v6a v6b：交错后应为 v4a v6a v4b v6b。 */
	endpoint_set_candidates(ep, addrs, 4);

	const sockaddr_t *c1 = endpoint_next_candidate(ep);
	const sockaddr_t *c2 = endpoint_next_candidate(ep);
	const sockaddr_t *c3 = endpoint_next_candidate(ep);
	const sockaddr_t *c4 = endpoint_next_candidate(ep);
	assert_non_null(c1);
	assert_non_null(c2);
	assert_non_null(c3);
	assert_non_null(c4);
	assert_null(endpoint_next_candidate(ep));

	/* 交错：相邻两候选地址族不同（两族都有候选时）。 */
	assert_int_not_equal(c1->sa.sa_family, c2->sa.sa_family);
	assert_int_not_equal(c3->sa.sa_family, c4->sa.sa_family);

	/* 标记 c2 为最近成功后，下一轮它排第一。 */
	endpoint_mark_success(ep, c2);
	endpoint_reset_iteration(ep);
	const sockaddr_t *first = endpoint_next_candidate(ep);
	assert_true(first == c2 || !memcmp(first, c2, sizeof(sockaddr_t)));

	endpoint_free(ep);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_parse_ws_url),
		cmocka_unit_test(test_parse_wss_defaults),
		cmocka_unit_test(test_parse_ws_ipv6),
		cmocka_unit_test(test_parse_plain_raw),
		cmocka_unit_test(test_parse_invalid),
		cmocka_unit_test(test_candidate_ordering),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}

/* TLS 传输层单元测试：socketpair 上驱动 client/server TLS 握手、数据流与证书验证。
   内嵌仅用于测试的自签名证书（CN=localhost, SAN DNS:localhost）。 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <signal.h>

#include "../../src/transport.h"
#include "../../src/tls.h"

static const char test_cert[] =
"-----BEGIN CERTIFICATE-----\n"
"MIIC/jCCAeagAwIBAgIUGTrBKBeWkI/wIS+l3FvGBESQWegwDQYJKoZIhvcNAQEL\n"
"BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIwNTA2MDgwMloXDTM2MTIw\n"
"MjA2MDgwMlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF\n"
"AAOCAQ8AMIIBCgKCAQEAimEmwKnkEmqPgSMS22XJeetesJXd1q77oLhjGjO0Tf1k\n"
"83h5sxw4u344ZywrKR7lUvq12lLofoELx3RyHfxo8AQ4WZRTH1jrZRQP9sDgXZtQ\n"
"M9z7TikDDNFUWBLfYYKNzFRcbiYD4GVA3mlo9klQAGs8x9VDJyW1BxqBgPzqIXM9\n"
"ZsATLUOMK+u1I8Q/hEXrco2Qzl5f/IuGI/IjMDJqTmNIofSIUImb008mDBzih3gb\n"
"aoaq2Vtqa4iX53mXtfcYwINbsP1iv0lCSNmA4ASE08wHiS7d/HX28XYDLAWzooH8\n"
"3nVxdaHGJcMxGrI8Z2IlF3TC5WBoQBqLS9zdo6vBwwIDAQABo0gwRjAdBgNVHQ4E\n"
"FgQU+fYt14GQetyfrs8SWTBdpI0EEaIwDwYDVR0TAQH/BAUwAwEB/zAUBgNVHREE\n"
"DTALgglsb2NhbGhvc3QwDQYJKoZIhvcNAQELBQADggEBACMRk79mBaY5009lFyq7\n"
"NIw3t9I9n4IwNaa7grQjmKuc6mm9aqRdwdG47ylcrG8DPnnA3B+WH85RPU+YQ6DC\n"
"QMWLfHj0VgnBowIXIwCdiHjgUcA5KSNsy6lm+eX5UFQK/gYvdSvGXJKj4CSoC33Q\n"
"hLAXmcORymbCb8z3SppzzR6kKR2Wpc7XLKzuGKGKhYWZ3Lfny6PGHowryvrBZXuE\n"
"WoP8kaAyw7dVF+X2brhtRF9esFv4C4VMvATGJp3/RVfoJKjVjNckuDIdeho6ScA7\n"
"WmxveB5k+gTgYrhMJldrWCZv9iUH5Fgz9I7ucQBJ7rkUP1VcVYWilVdc9yyCJgsD\n"
"6aY=\n"
"-----END CERTIFICATE-----\n";

static const char test_key[] =
"-----BEGIN PRIVATE KEY-----\n"
"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCKYSbAqeQSao+B\n"
"IxLbZcl5616wld3WrvuguGMaM7RN/WTzeHmzHDi7fjhnLCspHuVS+rXaUuh+gQvH\n"
"dHId/GjwBDhZlFMfWOtlFA/2wOBdm1Az3PtOKQMM0VRYEt9hgo3MVFxuJgPgZUDe\n"
"aWj2SVAAazzH1UMnJbUHGoGA/Oohcz1mwBMtQ4wr67UjxD+ERetyjZDOXl/8i4Yj\n"
"8iMwMmpOY0ih9IhQiZvTTyYMHOKHeBtqhqrZW2priJfneZe19xjAg1uw/WK/SUJI\n"
"2YDgBITTzAeJLt38dfbxdgMsBbOigfzedXF1ocYlwzEasjxnYiUXdMLlYGhAGotL\n"
"3N2jq8HDAgMBAAECggEAEKP4LgkAFTrdQPE/zkRiQxgLzf5nq+5k8gHaYQdAsnQ7\n"
"VI/zSpelNt7J15ZXJl3BxAXEIpn/vV61VOnq4zI8SEipohQVHtrpi8Eq3kh5cqg/\n"
"r8zuJ4sFA+CUXPcAB9DUTnMCnnhR1QU4FMbmSV+tkC9VIs7BgY6mQ1Frq2A+o4Dz\n"
"5h5ijHqJ2e3fzQ4IOXETW8XSnjBQYfZfu3DnQ54rnA574DFyVDeeqdJfrZItKnOS\n"
"KB88kfs1KhYNfcV1kVI3y7nCuF+U3gZBhD8LotZyL1Eq67Z2hgROAonwb6lH0EQF\n"
"vN8KTbhJByaL0AMFzIWe4a4+XhI4jOny6+73/eajIQKBgQC/cpNVcFFMbSJB+kRQ\n"
"wdfr8LvLK4QpB7XpErPjc9NJifRwlvdaN3t41NGwJ9tsRSd0cnobi5MQGC16oFA1\n"
"mu963B77ym+RU+nKBaRDXrlhXoWQRfqqbXxSgpiZeBytQMj1M+1Rb5QC7mnVgia6\n"
"VaG3dW8NQYDEvEaWxQcVcIMHEwKBgQC5CdTzLWZ2j8rrnLDHPppouZ6he2M1z3yW\n"
"SM0enlfP2CWxqIWf/q43vIxKAjW+ezOf/rpShU25XKOZHA7drcNl9TuX/qWOMSi3\n"
"0NlREFB3C4fxul9MhcFpvbQHtscpenKjhiATZT4rs1GYc4T8MD1gwoBdTuDiqGuX\n"
"kEqPv5BAkQKBgQCJ79Btx64bxangJaRhFzkuWtXDjcf8E/0iQAJyR/qcypPfJzZy\n"
"vvTsW1H1fNIgkTbbNLv76rV77B+gca844DfZqo18Vx/Jcs9IaoYusCobGJJdH756\n"
"WsYvYL74HE11Gu9vlAlSGnVnI0YHum2S5a3N1AO+ZkqT9R9a8/ylmtodFwKBgDoY\n"
"PCOdPW479xnCOD5WCWSX4pYQhzV9zz/f24ahcDBxTGRa5Jk2/LvDFsilqPoE9FBn\n"
"SVhfQefQjgykIoa254I7XFp8OL5L8NzFVXV+CcVWeXgLa6A63l60kLFbUWxUZWmx\n"
"0qBESSCvTA7xNe93tc2LQ4IIIdMHzb/oLYC0RDYBAoGAVIpMPFgrovInntAbgEa8\n"
"Eo7aLSpn6Sp4hfrzrUefM0yTFgRGrq8UjQ8z58IQDWt7lRHZFT2/pCUuFmT+Rd1D\n"
"JwlPzWrV8rSTP9rK3VxhbWgNyD2slG7+YHFCOGTxiFCSo5OEzAILKmYeLVwqBYdE\n"
"HazjbLEOfYuJa9Ck9T90KAo=\n"
"-----END PRIVATE KEY-----\n";

static char test_dir[128] = {0};
static char cert_path[160];
static char key_path[160];

static int write_file(const char *path, const char *content) {
	FILE *f = fopen(path, "w");

	if(!f) {
		return -1;
	}

	fputs(content, f);
	fclose(f);
	return 0;
}

static void setup_files(void) {
	if(test_dir[0]) {
		return;
	}

	strcpy(test_dir, "/tmp/tinc-tls-test-XXXXXX");
	assert_non_null(mkdtemp(test_dir));
	snprintf(cert_path, sizeof(cert_path), "%s/cert.pem", test_dir);
	snprintf(key_path, sizeof(key_path), "%s/key.pem", test_dir);
	assert_int_equal(0, write_file(cert_path, test_cert));
	assert_int_equal(0, write_file(key_path, test_key));
}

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

/* 交替推进两侧 TLS 握手。 */
static bool drive_handshake(transport_t *client, transport_t *server) {
	for(int round = 0; round < 200; round++) {
		tr_result_t cr = transport_handshake_step(client);
		tr_result_t sr = transport_handshake_step(server);

		if(cr == TR_ERR || sr == TR_ERR) {
			return false;
		}

		if(transport_chain_handshake_done(client) && transport_chain_handshake_done(server)) {
			return true;
		}
	}

	return false;
}

/* 正确 CA + 正确主机名：握手成功且双向数据流通。 */
static void test_tls_handshake_and_echo(void **state) {
	(void)state;
	setup_files();
	assert_true(tls_server_configure(cert_path, key_path));

	int fd[2];
	assert_int_equal(0, make_pair(fd));

	transport_t *server = transport_tls_server_new(transport_raw_new(fd[1]));
	transport_t *client = transport_tls_client_new(transport_raw_new(fd[0]), "localhost", cert_path, false);
	assert_non_null(server);
	assert_non_null(client);
	assert_true(drive_handshake(client, server));

	const char msg[] = "hello tls";
	size_t nwritten = 0;
	assert_int_equal(TR_OK, transport_write(client, msg, sizeof(msg), &nwritten));
	assert_int_equal(sizeof(msg), nwritten);

	char buf[64] = {0};
	size_t nread = 0;

	for(int round = 0; round < 100 && !nread; round++) {
		transport_read(server, buf, sizeof(buf), &nread);
	}

	assert_int_equal(sizeof(msg), nread);
	assert_memory_equal(buf, msg, sizeof(msg));

	transport_free_chain(client);
	transport_free_chain(server);
}

/* 主机名不匹配：验证模式握手必须失败。 */
static void test_tls_hostname_mismatch_rejected(void **state) {
	(void)state;
	setup_files();
	assert_true(tls_server_configure(cert_path, key_path));

	int fd[2];
	assert_int_equal(0, make_pair(fd));

	transport_t *server = transport_tls_server_new(transport_raw_new(fd[1]));
	transport_t *client = transport_tls_client_new(transport_raw_new(fd[0]), "wrong.example.com", cert_path, false);
	assert_non_null(server);
	assert_non_null(client);
	assert_false(drive_handshake(client, server));

	transport_free_chain(client);
	transport_free_chain(server);
}

/* insecure 调试模式：主机名不匹配仍放行。 */
static void test_tls_insecure_allows_mismatch(void **state) {
	(void)state;
	setup_files();
	assert_true(tls_server_configure(cert_path, key_path));

	int fd[2];
	assert_int_equal(0, make_pair(fd));

	transport_t *server = transport_tls_server_new(transport_raw_new(fd[1]));
	transport_t *client = transport_tls_client_new(transport_raw_new(fd[0]), "wrong.example.com", NULL, true);
	assert_non_null(server);
	assert_non_null(client);
	assert_true(drive_handshake(client, server));

	transport_free_chain(client);
	transport_free_chain(server);
}

/* 不受信 CA（系统根证书不含自签名）：验证必须失败。 */
static void test_tls_untrusted_ca_rejected(void **state) {
	(void)state;
	setup_files();
	assert_true(tls_server_configure(cert_path, key_path));

	int fd[2];
	assert_int_equal(0, make_pair(fd));

	transport_t *server = transport_tls_server_new(transport_raw_new(fd[1]));
	/* 不提供 ca_file：系统根证书不含测试自签名 CA。 */
	transport_t *client = transport_tls_client_new(transport_raw_new(fd[0]), "localhost", NULL, false);
	assert_non_null(server);

	if(client) {
		assert_false(drive_handshake(client, server));
		transport_free_chain(client);
	}

	transport_free_chain(server);
}

int main(void) {
	signal(SIGPIPE, SIG_IGN);

	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_tls_handshake_and_echo),
		cmocka_unit_test(test_tls_hostname_mismatch_rejected),
		cmocka_unit_test(test_tls_insecure_allows_mismatch),
		cmocka_unit_test(test_tls_untrusted_ca_rejected),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}

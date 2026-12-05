/*
    tls.c -- TLS 传输层（OpenSSL 后端）
    Copyright (C) 2026 tinc development team

    设计文档 doc/multipath-websocket-design.md v4.7 §5.3。
*/

#include "system.h"

#include <limits.h>

#include "event.h"
#include "logger.h"
#include "tls.h"
#include "xalloc.h"

#ifdef HAVE_TLS_OPENSSL

#include <openssl/err.h>
#include <openssl/ssl.h>

typedef enum tls_hstate_t {
	TLS_H_HANDSHAKING = 0,
	TLS_H_DONE,
	TLS_H_FAILED,
} tls_hstate_t;

typedef struct tls_priv_t {
	SSL *ssl;
	SSL_CTX *ctx;           /* 客户端每连接一个；服务端共享全局（不释放） */
	bool own_ctx;
	tls_hstate_t hstate;
	bool server;
	bool insecure;          /* 调试模式：跳过验证结果检查 */
} tls_priv_t;

static SSL_CTX *tls_server_ctx;

static bool openssl_initialized;

static void tls_global_init(void) {
	if(!openssl_initialized) {
		SSL_library_init();
		SSL_load_error_strings();
		openssl_initialized = true;
	}
}

/* 将 SSL 错误映射为传输结果。 */
static tr_result_t tls_map_error(tls_priv_t *p, int ret, tr_result_t ok) {
	int err = SSL_get_error(p->ssl, ret);

	switch(err) {
	case SSL_ERROR_NONE:
		return ok;

	case SSL_ERROR_WANT_READ:
		return TR_WANT_READ;

	case SSL_ERROR_WANT_WRITE:
		return TR_WANT_WRITE;

	case SSL_ERROR_ZERO_RETURN:
		return TR_EOF;

	default:
		return TR_ERR;
	}
}

static tr_result_t tls_handshake_step(transport_t *t) {
	tls_priv_t *p = t->priv;

	if(p->hstate == TLS_H_DONE) {
		return TR_OK;
	}

	if(p->hstate == TLS_H_FAILED) {
		return TR_ERR;
	}

	int ret = SSL_do_handshake(p->ssl);

	if(ret == 1) {
		p->hstate = TLS_H_DONE;

		if(!p->server && !p->insecure) {
			long vresult = SSL_get_verify_result(p->ssl);

			if(vresult != X509_V_OK) {
				logger(DEBUG_CONNECTIONS, LOG_WARNING, "TLS certificate verification failed: %s",
				       X509_verify_cert_error_string(vresult));
				p->hstate = TLS_H_FAILED;
				return TR_ERR;
			}

			logger(DEBUG_CONNECTIONS, LOG_DEBUG, "TLS handshake completed, verify result OK");
		}

		return TR_OK;
	}

	tr_result_t tr = tls_map_error(p, ret, TR_OK);

	if(tr == TR_ERR || tr == TR_EOF) {
		unsigned long e = ERR_get_error();

		if(e) {
			logger(DEBUG_CONNECTIONS, LOG_WARNING, "TLS handshake error: %s", ERR_error_string(e, NULL));
		}

		p->hstate = TLS_H_FAILED;
		return TR_ERR;
	}

	return tr;
}

static int tls_want_events(transport_t *t) {
	tls_priv_t *p = t->priv;
	int want = IO_READ;

	if(!p) {
		return IO_READ;
	}

	if(p->hstate == TLS_H_HANDSHAKING) {
		/* 握手可能需要写（客户端首飞/重协商）。 */
		want |= IO_WRITE;
	}

	if(SSL_pending(p->ssl)) {
		/* 内部已解密数据优先交付，但仍需读底层。 */
	}

	return want;
}

static tr_result_t tls_read(transport_t *t, void *buf, size_t len, size_t *nread) {
	tls_priv_t *p = t->priv;
	*nread = 0;

	if(p->hstate != TLS_H_DONE) {
		return TR_ERR;
	}

	int ret = SSL_read(p->ssl, buf, len > INT_MAX ? INT_MAX : (int)len);

	if(ret > 0) {
		*nread = (size_t)ret;
		return TR_OK;
	}

	return tls_map_error(p, ret, TR_OK);
}

static tr_result_t tls_write(transport_t *t, const void *buf, size_t len, size_t *nwritten) {
	tls_priv_t *p = t->priv;
	*nwritten = 0;

	if(p->hstate != TLS_H_DONE) {
		return TR_ERR;
	}

	int ret = SSL_write(p->ssl, buf, len > INT_MAX ? INT_MAX : (int)len);

	if(ret > 0) {
		*nwritten = (size_t)ret;
		return TR_OK;
	}

	return tls_map_error(p, ret, TR_OK);
}

static tr_result_t tls_flush(transport_t *t) {
	/* OpenSSL 无内部待写队列（非阻塞模式下写要么成功要么 WANT）。 */
	return transport_flush(t->lower);
}

static bool tls_handshake_done(const transport_t *t) {
	const tls_priv_t *p = t->priv;
	return p && p->hstate == TLS_H_DONE;
}

static void tls_close(transport_t *t) {
	tls_priv_t *p = t->priv;

	if(!p) {
		return;
	}

	if(p->ssl) {
		if(p->hstate == TLS_H_DONE) {
			/* 尽力 close_notify；非阻塞语义下不保证完成。 */
			SSL_shutdown(p->ssl);
		}

		SSL_free(p->ssl);
		p->ssl = NULL;
	}

	if(p->own_ctx && p->ctx) {
		SSL_CTX_free(p->ctx);
		p->ctx = NULL;
	}

	free(p);
	t->priv = NULL;
}


/* ---- 非拥有型 BIO：TLS 下层为 proxy 等中间层时经 transport 读写 ----
   避免 SSL_set_fd 绕过下层已消费进缓存的尾字节（设计：wss+proxy 前置改造）。 */

static transport_t *bio_lower(const BIO *bio) {
	return BIO_get_data(bio) ? ((transport_t **)BIO_get_data(bio))[0] : NULL;
}

static int bio_tr_write(BIO *bio, const char *buf, int len) {
	transport_t *lower = bio_lower(bio);

	if(!lower || len <= 0) {
		return -1;
	}

	BIO_clear_retry_flags(bio);
	size_t nw = 0;
	tr_result_t tr = transport_write(lower, buf, (size_t)len, &nw);

	if(nw) {
		return (int)nw;
	}

	if(tr == TR_WANT_WRITE) {
		BIO_set_retry_write(bio);
		return -1;
	}

	if(tr == TR_WANT_READ) {
		BIO_set_retry_read(bio);
		return -1;
	}

	return -1;      /* EOF/ERR：非重试硬错误 */
}

static int bio_tr_read(BIO *bio, char *buf, int len) {
	transport_t *lower = bio_lower(bio);

	if(!lower || len <= 0) {
		return -1;
	}

	BIO_clear_retry_flags(bio);
	size_t nr = 0;
	tr_result_t tr = transport_read(lower, buf, (size_t)len, &nr);

	if(nr) {
		return (int)nr;
	}

	if(tr == TR_EOF) {
		return 0;       /* EOF 返回 0，非重试 */
	}

	if(tr == TR_WANT_READ) {
		BIO_set_retry_read(bio);
		return -1;
	}

	if(tr == TR_WANT_WRITE) {
		BIO_set_retry_write(bio);
		return -1;
	}

	return -1;
}

static long bio_tr_ctrl(BIO *bio, int cmd, long num, void *ptr) {
	(void)num;
	(void)ptr;
	transport_t *lower = bio_lower(bio);

	switch(cmd) {
	case BIO_CTRL_FLUSH:
		if(lower && transport_flush(lower) == TR_OK) {
			return 1;
		}

		return 0;

	case BIO_CTRL_PENDING:
	case BIO_CTRL_WPENDING:
		/* 保守报告 0：缓存尾字节由上层链驱动交付，不在此承诺。 */
		return 0;

	default:
		return 0;
	}
}

static int bio_tr_new(BIO *bio) {
	BIO_set_init(bio, 1);
	BIO_set_data(bio, NULL);
	return 1;
}

static int bio_tr_free(BIO *bio) {
	/* 不拥有 lower：链释放权在 transport_free_chain，这里什么都不做。 */
	if(!bio) {
		return 0;
	}

	free(BIO_get_data(bio));
	BIO_set_data(bio, NULL);
	BIO_set_init(bio, 0);
	return 1;
}

static BIO_METHOD *tls_transport_bio_method(void) {
	static BIO_METHOD *meth;

	if(meth) {
		return meth;
	}

	meth = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "tinc-transport");

	if(!meth) {
		return NULL;
	}

	BIO_meth_set_write(meth, bio_tr_write);
	BIO_meth_set_read(meth, bio_tr_read);
	BIO_meth_set_ctrl(meth, bio_tr_ctrl);
	BIO_meth_set_create(meth, bio_tr_new);
	BIO_meth_set_destroy(meth, bio_tr_free);
	return meth;
}

static BIO *tls_transport_bio_new(transport_t *lower) {
	BIO_METHOD *meth = tls_transport_bio_method();

	if(!meth) {
		return NULL;
	}

	BIO *bio = BIO_new(meth);

	if(!bio) {
		return NULL;
	}

	transport_t **slot = xzalloc(sizeof(*slot));
	*slot = lower;
	BIO_set_data(bio, slot);
	return bio;
}

static const transport_ops_t tls_ops = {
	.name = "tls",
	.want_events = tls_want_events,
	.handshake_step = tls_handshake_step,
	.read = tls_read,
	.write = tls_write,
	.flush = tls_flush,
	.handshake_done = tls_handshake_done,
	.close = tls_close,
};

static transport_t *tls_new(transport_t *lower, SSL_CTX *ctx, bool server, bool own_ctx) {
	if(!ctx) {
		return NULL;
	}

	transport_t *t = xzalloc(sizeof(*t));
	tls_priv_t *p = xzalloc(sizeof(*p));
	t->ops = &tls_ops;
	t->lower = lower;
	t->fd = -1;
	t->priv = p;
	p->ctx = ctx;
	p->own_ctx = own_ctx;
	p->server = server;
	p->hstate = TLS_H_HANDSHAKING;

	p->ssl = SSL_new(ctx);

	if(!p->ssl) {
		free(p);
		free(t);
		return NULL;
	}

	if(transport_is_raw(lower)) {
		/* raw 直通：fd 路径零额外拷贝。 */
		SSL_set_fd(p->ssl, lower->fd);
	} else {
		/* 中间层（proxy 等）：经 transport BIO 读写，
		   下层缓存的尾字节不会被绕过。 */
		BIO *bio = tls_transport_bio_new(lower);

		if(!bio) {
			SSL_free(p->ssl);
			free(p);
			free(t);
			return NULL;
		}

		SSL_set_bio(p->ssl, bio, bio);
	}
	SSL_set_mode(p->ssl, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

	if(server) {
		SSL_set_accept_state(p->ssl);
	} else {
		SSL_set_connect_state(p->ssl);
	}

	return t;
}

transport_t *transport_tls_client_new(transport_t *lower, const char *hostname,
                                      const char *ca_file, bool insecure) {
	tls_global_init();

	SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());

	if(!ctx) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not create TLS client context");
		return NULL;
	}

	if(insecure) {
		logger(DEBUG_ALWAYS, LOG_WARNING,
		       "WARNING: WebSocketInsecure=yes disables ALL TLS certificate verification for %s — debug use only!",
		       hostname ? hostname : "(unknown)");
		SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
	} else {
		SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

		bool roots_ok;

		if(ca_file && *ca_file) {
			roots_ok = SSL_CTX_load_verify_locations(ctx, ca_file, NULL) == 1;

			if(!roots_ok) {
				logger(DEBUG_ALWAYS, LOG_ERR, "Could not load WebSocketCAFile %s", ca_file);
			}
		} else {
			roots_ok = SSL_CTX_set_default_verify_paths(ctx) == 1;
		}

		if(!roots_ok) {
			SSL_CTX_free(ctx);
			return NULL;
		}
	}

	transport_t *t = tls_new(lower, ctx, false, true);

	if(!t) {
		SSL_CTX_free(ctx);
		return NULL;
	}

	tls_priv_t *p = t->priv;
	p->insecure = insecure;

	if(hostname && *hostname) {
		SSL_set_tlsext_host_name(p->ssl, hostname);

		if(!insecure) {
			/* 证书主机名验证：hostname 永远为原始 endpoint host（设计 §5.2）。 */
			SSL_set1_host(p->ssl, hostname);
		}
	}

	return t;
}

transport_t *transport_tls_server_new(transport_t *lower) {
	tls_global_init();

	if(!tls_server_ctx) {
		return NULL;
	}

	return tls_new(lower, tls_server_ctx, true, false);
}

bool tls_server_configure(const char *cert_file, const char *key_file) {
	tls_global_init();

	if(tls_server_ctx) {
		SSL_CTX_free(tls_server_ctx);
		tls_server_ctx = NULL;
	}

	if(!cert_file || !key_file) {
		return false;
	}

	SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());

	if(!ctx) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not create TLS server context");
		return false;
	}

	if(SSL_CTX_use_certificate_chain_file(ctx, cert_file) != 1) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not load TLSCertFile %s", cert_file);
		SSL_CTX_free(ctx);
		return false;
	}

	if(SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not load TLSKeyFile %s", key_file);
		SSL_CTX_free(ctx);
		return false;
	}

	if(SSL_CTX_check_private_key(ctx) != 1) {
		logger(DEBUG_ALWAYS, LOG_ERR, "TLSKeyFile %s does not match certificate", key_file);
		SSL_CTX_free(ctx);
		return false;
	}

	tls_server_ctx = ctx;
	logger(DEBUG_ALWAYS, LOG_INFO, "TLS server configured with %s", cert_file);
	return true;
}

bool tls_server_ready(void) {
	return tls_server_ctx != NULL;
}

bool tls_available(void) {
	return true;
}

#else /* !HAVE_TLS_OPENSSL */

/* tls=none 构建：wss 不可用但 ws 不受影响。 */

bool tls_available(void) {
	return false;
}

transport_t *transport_tls_client_new(transport_t *lower, const char *hostname,
                                      const char *ca_file, bool insecure) {
	(void)lower;
	(void)hostname;
	(void)ca_file;
	(void)insecure;
	logger(DEBUG_ALWAYS, LOG_ERR, "TLS support not compiled in (build with -Dtls=openssl); cannot use wss://");
	return NULL;
}

transport_t *transport_tls_server_new(transport_t *lower) {
	(void)lower;
	return NULL;
}

bool tls_server_configure(const char *cert_file, const char *key_file) {
	(void)cert_file;
	(void)key_file;
	return false;
}

bool tls_server_ready(void) {
	return false;
}

#endif

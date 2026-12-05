#ifndef TINC_SHA1_H
#define TINC_SHA1_H

/* 内嵌轻量 SHA-1（RFC 3174），供 WebSocket 握手在无外部 digest 库时使用。 */

#include <stddef.h>
#include <stdint.h>

typedef struct sha1_ctx_t {
	uint32_t state[5];
	uint64_t length;
	uint8_t block[64];
	size_t blocklen;
} sha1_ctx_t;

void sha1_init(sha1_ctx_t *ctx);
void sha1_update(sha1_ctx_t *ctx, const void *data, size_t len);
void sha1_final(sha1_ctx_t *ctx, uint8_t digest[20]);

/* 一次性计算便捷接口。 */
void sha1(const void *data, size_t len, uint8_t digest[20]);

#endif

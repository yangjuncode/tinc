#include "system.h"

#include <string.h>

#include "sha1.h"

#define SHA1_ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

static void sha1_compress(sha1_ctx_t *ctx, const uint8_t block[64]) {
	uint32_t w[80];

	for(unsigned int i = 0; i < 16; i++) {
		w[i] = (uint32_t)block[i * 4] << 24 | (uint32_t)block[i * 4 + 1] << 16
		       | (uint32_t)block[i * 4 + 2] << 8 | block[i * 4 + 3];
	}

	for(unsigned int i = 16; i < 80; i++) {
		w[i] = SHA1_ROTL(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
	}

	uint32_t a = ctx->state[0];
	uint32_t b = ctx->state[1];
	uint32_t c = ctx->state[2];
	uint32_t d = ctx->state[3];
	uint32_t e = ctx->state[4];

	for(unsigned int i = 0; i < 80; i++) {
		uint32_t f, k;

		if(i < 20) {
			f = (b & c) | (~b & d);
			k = 0x5a827999;
		} else if(i < 40) {
			f = b ^ c ^ d;
			k = 0x6ed9eba1;
		} else if(i < 60) {
			f = (b & c) | (b & d) | (c & d);
			k = 0x8f1bbcdc;
		} else {
			f = b ^ c ^ d;
			k = 0xca62c1d6;
		}

		uint32_t tmp = SHA1_ROTL(a, 5) + f + e + k + w[i];
		e = d;
		d = c;
		c = SHA1_ROTL(b, 30);
		b = a;
		a = tmp;
	}

	ctx->state[0] += a;
	ctx->state[1] += b;
	ctx->state[2] += c;
	ctx->state[3] += d;
	ctx->state[4] += e;
}

void sha1_init(sha1_ctx_t *ctx) {
	ctx->state[0] = 0x67452301;
	ctx->state[1] = 0xefcdab89;
	ctx->state[2] = 0x98badcfe;
	ctx->state[3] = 0x10325476;
	ctx->state[4] = 0xc3d2e1f0;
	ctx->length = 0;
	ctx->blocklen = 0;
}

void sha1_update(sha1_ctx_t *ctx, const void *data, size_t len) {
	const uint8_t *bytes = data;
	ctx->length += len;

	while(len) {
		size_t take = 64 - ctx->blocklen;

		if(take > len) {
			take = len;
		}

		memcpy(ctx->block + ctx->blocklen, bytes, take);
		ctx->blocklen += take;
		bytes += take;
		len -= take;

		if(ctx->blocklen == 64) {
			sha1_compress(ctx, ctx->block);
			ctx->blocklen = 0;
		}
	}
}

void sha1_final(sha1_ctx_t *ctx, uint8_t digest[20]) {
	uint64_t bitlen = ctx->length * 8;
	uint8_t pad = 0x80;
	sha1_update(ctx, &pad, 1);
	pad = 0;

	while(ctx->blocklen != 56) {
		sha1_update(ctx, &pad, 1);
	}

	uint8_t lenbuf[8];

	for(unsigned int i = 0; i < 8; i++) {
		lenbuf[i] = (uint8_t)(bitlen >> (56 - 8 * i));
	}

	sha1_update(ctx, lenbuf, 8);

	for(unsigned int i = 0; i < 5; i++) {
		digest[i * 4] = (uint8_t)(ctx->state[i] >> 24);
		digest[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
		digest[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
		digest[i * 4 + 3] = (uint8_t)ctx->state[i];
	}
}

void sha1(const void *data, size_t len, uint8_t digest[20]) {
	sha1_ctx_t ctx;
	sha1_init(&ctx);
	sha1_update(&ctx, data, len);
	sha1_final(&ctx, digest);
}

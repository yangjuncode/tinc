#include "system.h"

#include <string.h>

#include "random.h"
#include "sha1.h"
#include "utils.h"
#include "wsframe.h"

#define WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

size_t ws_frame_build(uint8_t *out, size_t cap, uint8_t opcode, bool fin,
                      const uint8_t mask_key[4], const void *payload, size_t payload_len) {
	size_t header = 2;

	if(payload_len >= 126 && payload_len <= 0xffff) {
		header += 2;
	} else if(payload_len > 0xffff) {
		header += 8;
	}

	if(mask_key) {
		header += 4;
	}

	if(header + payload_len > cap) {
		return 0;
	}

	out[0] = (fin ? 0x80 : 0) | (opcode & 0x0f);
	size_t pos = 2;

	if(payload_len < 126) {
		out[1] = (uint8_t)payload_len;
	} else if(payload_len <= 0xffff) {
		out[1] = 126;
		out[2] = (uint8_t)(payload_len >> 8);
		out[3] = (uint8_t)payload_len;
		pos = 4;
	} else {
		out[1] = 127;

		for(int i = 0; i < 8; i++) {
			out[2 + i] = (uint8_t)(payload_len >> (56 - 8 * i));
		}

		pos = 10;
	}

	if(mask_key) {
		out[1] |= 0x80;
		memcpy(out + pos, mask_key, 4);
		pos += 4;
		const uint8_t *in = payload;

		for(size_t i = 0; i < payload_len; i++) {
			out[pos + i] = in[i] ^ mask_key[i % 4];
		}
	} else if(payload_len) {
		memcpy(out + pos, payload, payload_len);
	}

	return pos + payload_len;
}

/* max_payload：声明长度一从头部分辨出来即与之比较（不待整帧到齐），超限即协议错误，
   防止对端用超大声明长度诱导接收方无界缓冲。 */
bool ws_frame_parse(uint8_t *buf, size_t len, size_t max_payload, ws_frame_t *frame, bool *incomplete) {
	*incomplete = false;

	if(len < 2) {
		*incomplete = true;
		return false;
	}

	frame->fin = (buf[0] & 0x80) != 0;
	frame->opcode = buf[0] & 0x0f;
	frame->masked = (buf[1] & 0x80) != 0;

	/* RFC 6455 §5.2：RSV1-3 必须为 0（未协商扩展时）。 */
	if(buf[0] & 0x70) {
		return false;
	}

	/* RFC 6455 §5.2：仅 0x0/0x1/0x2/0x8/0x9/0xa 为已定义 opcode，其余保留。 */
	if(!((frame->opcode <= 0x2) || (frame->opcode >= 0x8 && frame->opcode <= 0xa))) {
		return false;
	}

	uint64_t payload_len = buf[1] & 0x7f;
	size_t pos = 2;

	if(payload_len == 126) {
		if(len < 4) {
			*incomplete = true;
			return false;
		}

		payload_len = (uint64_t)buf[2] << 8 | buf[3];
		pos = 4;
	} else if(payload_len == 127) {
		if(len < 10) {
			*incomplete = true;
			return false;
		}

		payload_len = 0;

		for(int i = 0; i < 8; i++) {
			payload_len = payload_len << 8 | buf[2 + i];
		}

		pos = 10;
	}

	/* 声明长度上限：头部齐全即判定，避免为永不完整的超大帧持续缓冲。 */
	if(payload_len > max_payload) {
		return false;
	}

	/* 控制帧限制：长度 ≤125 且不得分片（RFC 6455 §5.5）。 */
	if(frame->opcode >= 0x8 && (payload_len > 125 || !frame->fin)) {
		return false;
	}

	size_t maskoff = 0;

	if(frame->masked) {
		if(len < pos + 4) {
			*incomplete = true;
			return false;
		}

		maskoff = pos;
		pos += 4;
	}

	if(payload_len > SIZE_MAX - pos || len < pos + (size_t)payload_len) {
		*incomplete = true;
		return false;
	}

	if(frame->masked && payload_len) {
		uint8_t *dst = buf + pos;
		const uint8_t *key = buf + maskoff;

		for(size_t i = 0; i < (size_t)payload_len; i++) {
			dst[i] ^= key[i % 4];
		}
	}

	frame->payload = buf + pos;
	frame->payload_len = (size_t)payload_len;
	frame->frame_len = pos + (size_t)payload_len;
	return true;
}

/* RFC 4648 标准 base64（带填充）。
 * 注意：tinc 自带的 b64encode_tinc 是其私有变体（位序非标准），不能用于 WebSocket。
 */
static size_t b64encode_standard(const void *src, char *dst, size_t length) {
	static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	const uint8_t *in = src;
	char *out = dst;

	while(length >= 3) {
		uint32_t v = in[0] << 16 | in[1] << 8 | in[2];
		*out++ = alphabet[v >> 18];
		*out++ = alphabet[(v >> 12) & 63];
		*out++ = alphabet[(v >> 6) & 63];
		*out++ = alphabet[v & 63];
		in += 3;
		length -= 3;
	}

	if(length == 2) {
		uint32_t v = in[0] << 16 | in[1] << 8;
		*out++ = alphabet[v >> 18];
		*out++ = alphabet[(v >> 12) & 63];
		*out++ = alphabet[(v >> 6) & 63];
		*out++ = '=';
	} else if(length == 1) {
		uint32_t v = in[0] << 16;
		*out++ = alphabet[v >> 18];
		*out++ = alphabet[(v >> 12) & 63];
		*out++ = '=';
		*out++ = '=';
	}

	*out = 0;
	return out - dst;
}

void ws_accept_key(const char *sec_key, char out[29]) {
	char concat[128];
	snprintf(concat, sizeof(concat), "%s%s", sec_key, WS_GUID);
	uint8_t digest[20];
	sha1(concat, strlen(concat), digest);
	b64encode_standard(digest, out, 20);
}

void ws_generate_key(char out[25]) {
	uint8_t raw[16];
	randomize(raw, sizeof(raw));
	b64encode_standard(raw, out, sizeof(raw));
}

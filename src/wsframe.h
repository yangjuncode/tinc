#ifndef TINC_WSFRAME_H
#define TINC_WSFRAME_H

/* RFC 6455 WebSocket 帧编解码纯模块：不依赖 IO，便于单元测试。
   客户端帧必须 mask，服务端帧不 mask；控制帧可穿插在分片数据帧之间。 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum ws_opcode_t {
	WS_OP_CONT = 0x0,
	WS_OP_TEXT = 0x1,
	WS_OP_BIN = 0x2,
	WS_OP_CLOSE = 0x8,
	WS_OP_PING = 0x9,
	WS_OP_PONG = 0xa,
} ws_opcode_t;

typedef struct ws_frame_t {
	uint8_t opcode;
	bool fin;
	bool masked;
	const uint8_t *payload; /* 指向输入缓冲区内部（已去 mask 时为写回后的原位） */
	size_t payload_len;
	size_t frame_len;       /* 含帧头的总长度 */
} ws_frame_t;

/* 构造一帧。mask=true 时用 mask_key 异或（客户端），否则明文（服务端）。
   返回总帧长，容量不足返回 0。 */
size_t ws_frame_build(uint8_t *out, size_t cap, uint8_t opcode, bool fin,
                      const uint8_t mask_key[4], const void *payload, size_t payload_len);

/* 解析一帧。返回 true 表示完整帧可用；incomplete==true 表示数据不足需要更多字节；
   出错返回 false 且 incomplete==false。mask 帧原位去 mask（写回 buf）。
   max_payload：声明长度超过该值即协议错误（头部齐全即判定，不待整帧到齐）。 */
bool ws_frame_parse(uint8_t *buf, size_t len, size_t max_payload, ws_frame_t *frame, bool *incomplete);

/* 计算 Sec-WebSocket-Accept：base64(sha1(key + GUID))。out 至少 29 字节。 */
void ws_accept_key(const char *sec_key, char out[29]);

/* 生成随机 Sec-WebSocket-Key（16 字节随机数的 base64，24 字符+NUL）。 */
void ws_generate_key(char out[25]);

#endif

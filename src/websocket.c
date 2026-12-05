/*
    websocket.c -- RFC 6455 WebSocket 传输层
    Copyright (C) 2026 tinc development team

    设计文档 doc/multipath-websocket-design.md v4.7 §5.3。
*/

#include "system.h"

#include <ctype.h>
#include <stdarg.h>

#include "event.h"
#include "list.h"
#include "logger.h"
#include "random.h"
#include "utils.h"
#include "websocket.h"
#include "wsframe.h"
#include "xalloc.h"

/* 帧层发送队列上限：超过则向上层反馈反压。 */
#define WS_TX_CAP (256 * 1024)
/* 握手头长度上限，防御内存滥用。 */
#define WS_MAX_HEADERS 8192
/* 单帧长度上限，防御内存滥用。 */
#define WS_MAX_FRAME (1024 * 1024)

typedef enum ws_hstate_t {
	WS_H_CLIENT_SEND_REQ = 0,
	WS_H_CLIENT_RECV_RESP,
	WS_H_SERVER_RECV_REQ,
	WS_H_SERVER_SEND_RESP,
	WS_H_DONE,
	WS_H_FAILED,
} ws_hstate_t;

typedef struct ws_priv_t {
	ws_side_t side;
	ws_hstate_t hstate;

	buffer_t hwrite;        /* 握手请求/响应待写字节 */
	buffer_t hread;         /* 握手读入字节（含升级后残余帧字节） */
	bool rejected;          /* 服务端路径不匹配已回 404 伪装 */

	char *path;             /* 客户端请求路径 / 服务端期望路径副本 */
	char key[25];           /* 客户端 Sec-WebSocket-Key */

	buffer_t rx;            /* 下层读入的原始帧字节 */
	buffer_t tx;            /* 待写往下层的帧字节 */
	buffer_t deliver;       /* 已重组待交付上层的数据 */
	buffer_t frag;          /* 分片重组缓冲 */
	bool in_frag;
	bool close_sent;
	bool close_received;

	timeout_t ping_ev;
	int ping_interval;
	bool ping_armed;
	char xff[128];          /* 服务端：升级请求中的 X-Forwarded-For 头值（有界截断） */
} ws_priv_t;

/* 逐行查找 HTTP 头（头名在行首，大小写不敏感）。返回 value 起始指针（跳过前导空格），
   未找到返回 NULL。value_len 返回去除行尾 \r 后的长度。 */
static const char *ws_find_header(const char *headers, const char *name, size_t *value_len) {
	size_t namelen = strlen(name);
	const char *p = headers;

	while(p && *p) {
		const char *eol = strstr(p, "\r\n");
		size_t linelen = eol ? (size_t)(eol - p) : strlen(p);

		if(linelen > namelen && !strncasecmp(p, name, namelen) && p[namelen] == ':') {
			const char *v = p + namelen + 1;

			while(*v == ' ' || *v == '\t') {
				v++;
			}

			if(value_len) {
				*value_len = linelen - (v - p);
			}

			return v;
		}

		if(!eol) {
			break;
		}

		p = eol + 2;
	}

	return NULL;
}

static void ws_queue_frame(transport_t *t, uint8_t opcode, bool fin, const void *payload, size_t len) {
	ws_priv_t *p = t->priv;

	uint8_t mask_key[4] = {0, 0, 0, 0};
	bool masked = p->side == WS_SIDE_CLIENT;

	if(masked) {
		randomize(mask_key, sizeof(mask_key));
	}

	size_t hlen = 2 + (masked ? 4 : 0);

	if(len >= 126) {
		hlen += len > 0xffff ? 8 : 2;
	}

	char *out = buffer_prepare(&p->tx, hlen + len);
	size_t frame_len = ws_frame_build((uint8_t *)out, hlen + len, opcode, fin, masked ? mask_key : NULL, payload, len);

	if(frame_len < hlen + len) {
		/* 构造失败（不应发生：容量精确）。回收未用空间。 */
		p->tx.len -= hlen + len - frame_len;
	}
}

/* 将 tx 队列尽量写入下层。 */
static void ws_flush_tx(transport_t *t) {
	ws_priv_t *p = t->priv;

	while(p->tx.len > p->tx.offset) {
		size_t nwritten = 0;
		tr_result_t tr = transport_write(t->lower, p->tx.data + p->tx.offset, p->tx.len - p->tx.offset, &nwritten);
		p->tx.offset += nwritten;

		if(p->tx.offset == p->tx.len) {
			p->tx.offset = 0;
			p->tx.len = 0;
		}

		if(tr != TR_OK || !nwritten) {
			break;
		}
	}
}

static int ws_want_events(transport_t *t) {
	ws_priv_t *p = t->priv;
	int want = IO_READ;

	if(!p) {
		return IO_READ;
	}

	if(p->hwrite.len > p->hwrite.offset || p->tx.len > p->tx.offset) {
		want |= IO_WRITE;
	}

	return want;
}

/* ---- 握手构造 ---- */

/* 追加格式化文本到定长缓冲。截断或错误返回 false（len 保持原值语义不再可靠，调用方应整体放弃）。 */
static bool ws_req_append(char *req, size_t cap, size_t *len, const char *fmt, ...) {
	if(*len >= cap) {
		return false;
	}

	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(req + *len, cap - *len, fmt, ap);
	va_end(ap);

	/* vsnprintf 截断时返回“本应写入”长度：>= 剩余容量即视为溢出，拒绝继续。 */
	if(n < 0 || (size_t)n >= cap - *len) {
		return false;
	}

	*len += (size_t)n;
	return true;
}

static void ws_build_client_request(transport_t *t, const char *host, const char *port,
                                    const char *path, const char *host_header, list_t *extra_headers) {
	ws_priv_t *p = t->priv;
	char req[2048];
	size_t len = 0;
	bool ok = true;

	ws_generate_key(p->key);

	const char *hostval = host_header && *host_header ? host_header : host;
	bool default_port = !port || !strcmp(port, "80");
	bool literal_v6 = hostval && strchr(hostval, ':') && hostval[0] != '[';

	if(literal_v6) {
		ok = ws_req_append(req, sizeof(req), &len, "GET %s HTTP/1.1\r\nHost: [%s]", path, hostval);
	} else {
		ok = ws_req_append(req, sizeof(req), &len, "GET %s HTTP/1.1\r\nHost: %s", path, hostval ? hostval : "");
	}

	if(ok && !default_port && !(host_header && *host_header)) {
		ok = ws_req_append(req, sizeof(req), &len, ":%s", port);
	}

	if(ok) {
		ok = ws_req_append(req, sizeof(req), &len,
		                   "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", p->key);
	}

	if(ok && extra_headers) {
		for list_each(char, hdr, extra_headers) {
			if(!(ok = ws_req_append(req, sizeof(req), &len, "%s\r\n", hdr))) {
				break;
			}
		}
	}

	if(ok) {
		ok = ws_req_append(req, sizeof(req), &len, "\r\n");
	}

	if(!ok) {
		/* 配置过长无法构造合法请求：直接置握手失败，绝不发送截断/越界内容。 */
		logger(DEBUG_CONNECTIONS, LOG_WARNING, "WebSocket client request too long, refusing to connect");
		p->hstate = WS_H_FAILED;
		return;
	}

	buffer_add(&p->hwrite, req, len);
}

/* 在 hread 中查找 HTTP 头结束；返回头总长度（相对 offset），未齐返回 0。 */
static size_t ws_headers_end(buffer_t *buf) {
	size_t avail = buf->len - buf->offset;

	if(avail < 4) {
		return 0;
	}

	for(size_t i = 0; i + 3 < avail; i++) {
		const char *d = buf->data + buf->offset + i;

		if(d[0] == '\r' && d[1] == '\n' && d[2] == '\r' && d[3] == '\n') {
			return i + 4;
		}
	}

	return 0;
}

static bool ws_client_validate(transport_t *t, const char *headers) {
	ws_priv_t *p = t->priv;

	if(strncasecmp(headers, "HTTP/1.1 101", 12) && strncasecmp(headers, "HTTP/1.0 101", 12)) {
		logger(DEBUG_CONNECTIONS, LOG_WARNING, "WebSocket upgrade rejected: %.40s", headers);
		return false;
	}

	size_t alen = 0;
	const char *accept = ws_find_header(headers, "Sec-WebSocket-Accept", &alen);

	if(!accept) {
		logger(DEBUG_CONNECTIONS, LOG_WARNING, "WebSocket 101 response missing Sec-WebSocket-Accept");
		return false;
	}

	char expect[29];
	ws_accept_key(p->key, expect);

	if(alen < 28 || strncmp(accept, expect, 28)) {
		logger(DEBUG_CONNECTIONS, LOG_WARNING, "WebSocket accept key mismatch");
		return false;
	}

	return true;
}

/* 服务端解析升级请求：校验方法/路径/Upgrade 头，提取 client key。
   路径不匹配时把 404 伪装页排入 hwrite 并置 rejected。 */
static bool ws_server_validate(transport_t *t, const char *headers, char key_out[64]) {
	ws_priv_t *p = t->priv;
	key_out[0] = 0;

	if(strncmp(headers, "GET ", 4)) {
		return false;
	}

	const char *path_start = headers + 4;
	const char *path_end = strchr(path_start, ' ');

	if(!path_end) {
		return false;
	}

	size_t pathlen = path_end - path_start;

	if(strlen(p->path) != pathlen || strncmp(path_start, p->path, pathlen)) {
		static const char notfound[] =
		        "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 151\r\nConnection: close\r\n\r\n"
		        "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>";
		buffer_add(&p->hwrite, notfound, sizeof(notfound) - 1);
		p->rejected = true;
		return false;
	}

	size_t ulen = 0;
	const char *upgrade = ws_find_header(headers, "Upgrade", &ulen);
	bool has_ws_token = false;

	if(upgrade) {
		/* Upgrade 头值内大小写不敏感查找 websocket token。 */
		for(size_t i = 0; i + 9 <= ulen && !has_ws_token; i++) {
			if(!strncasecmp(upgrade + i, "websocket", 9)) {
				has_ws_token = true;
			}
		}
	}

	if(!has_ws_token) {
		return false;
	}

	size_t klen = 0;
	const char *keyp = ws_find_header(headers, "Sec-WebSocket-Key", &klen);

	if(!keyp || !klen || klen >= 64) {
		return false;
	}

	memcpy(key_out, keyp, klen);
	key_out[klen] = 0;
		size_t xlen = 0;
	const char *xfp = ws_find_header(headers, "X-Forwarded-For", &xlen);

	if(xfp && xlen) {
		size_t copy = xlen < sizeof(p->xff) - 1 ? xlen : sizeof(p->xff) - 1;
		memcpy(p->xff, xfp, copy);
		p->xff[copy] = 0;
	}

	return true;
}

static void ws_server_build_response(transport_t *t, const char *client_key) {
	ws_priv_t *p = t->priv;
	char accept[29];
	ws_accept_key(client_key, accept);

	char resp[256];
	int len = snprintf(resp, sizeof(resp),
	                   "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
	                   accept);
	buffer_add(&p->hwrite, resp, len);
}

/* 头消费后将 hread 残余（升级后同包到达的帧字节）移交 rx。 */
static void ws_move_leftover(transport_t *t) {
	ws_priv_t *p = t->priv;
	size_t rest = p->hread.len - p->hread.offset;

	if(rest) {
		buffer_add(&p->rx, p->hread.data + p->hread.offset, rest);
	}

	buffer_clear(&p->hread);
}

/* 把 hwrite 尽量写出；写空返回 true。false 表示需等待可写或出错。 */
static tr_result_t ws_flush_hwrite(transport_t *t) {
	ws_priv_t *p = t->priv;

	while(p->hwrite.len > p->hwrite.offset) {
		size_t nwritten = 0;
		tr_result_t tr = transport_write(t->lower, p->hwrite.data + p->hwrite.offset, p->hwrite.len - p->hwrite.offset, &nwritten);
		p->hwrite.offset += nwritten;

		if(p->hwrite.offset == p->hwrite.len) {
			p->hwrite.offset = 0;
			p->hwrite.len = 0;
			break;
		}

		if(tr != TR_OK || !nwritten) {
			return tr == TR_WANT_WRITE ? TR_WANT_WRITE : TR_ERR;
		}
	}

	return TR_OK;
}

static tr_result_t ws_handshake_step(transport_t *t) {
	ws_priv_t *p = t->priv;

	if(p->hstate == WS_H_DONE) {
		return TR_OK;
	}

	if(p->hstate == WS_H_FAILED) {
		return TR_ERR;
	}

	/* 先推进写出。 */
	tr_result_t wr = ws_flush_hwrite(t);

	if(wr == TR_ERR) {
		p->hstate = WS_H_FAILED;
		return TR_ERR;
	}

	bool write_empty = p->hwrite.len == p->hwrite.offset;

	switch(p->hstate) {
	case WS_H_CLIENT_SEND_REQ:
		if(write_empty) {
			p->hstate = WS_H_CLIENT_RECV_RESP;
		}

		return wr == TR_WANT_WRITE ? TR_WANT_WRITE : TR_OK;

	case WS_H_SERVER_SEND_RESP:
		if(write_empty) {
			if(p->rejected) {
				/* 404 伪装页已发出，握手失败关闭。 */
				p->hstate = WS_H_FAILED;
				return TR_ERR;
			}

			p->hstate = WS_H_DONE;
			ws_move_leftover(t);
			return TR_OK;
		}

		return wr == TR_WANT_WRITE ? TR_WANT_WRITE : TR_OK;

	case WS_H_CLIENT_RECV_RESP:
	case WS_H_SERVER_RECV_REQ:
		break;

	default:
		return TR_ERR;
	}

	/* RECV 状态：读头直到 \r\n\r\n。 */
	for(;;) {
		size_t hlen = ws_headers_end(&p->hread);

		if(hlen) {
			/* 头拷贝到临时 NUL 结尾缓冲解析。 */
			char *headers = xmalloc(hlen + 1);
			memcpy(headers, p->hread.data + p->hread.offset, hlen);
			headers[hlen] = 0;
			p->hread.offset += hlen;

			bool ok;

			if(p->side == WS_SIDE_CLIENT) {
				ok = ws_client_validate(t, headers);

				if(ok) {
					p->hstate = WS_H_DONE;
					ws_move_leftover(t);
				} else {
					p->hstate = WS_H_FAILED;
				}
			} else {
				char key[64];
				ok = ws_server_validate(t, headers, key);

				if(ok) {
					ws_server_build_response(t, key);
					p->hstate = WS_H_SERVER_SEND_RESP;
				} else if(p->rejected) {
					p->hstate = WS_H_SERVER_SEND_RESP;
				} else {
					p->hstate = WS_H_FAILED;
				}
			}

			free(headers);
			return ok || p->hstate == WS_H_SERVER_SEND_RESP ? TR_OK : TR_ERR;
		}

		if(p->hread.len - p->hread.offset > WS_MAX_HEADERS) {
			logger(DEBUG_CONNECTIONS, LOG_WARNING, "WebSocket handshake headers too long");
			p->hstate = WS_H_FAILED;
			return TR_ERR;
		}

		char tmp[2048];
		size_t nread = 0;
		tr_result_t tr = transport_read(t->lower, tmp, sizeof(tmp), &nread);

		if(nread) {
			buffer_add(&p->hread, tmp, nread);
		}

		if(tr == TR_WANT_READ && !nread) {
			return TR_WANT_READ;
		}

		if(tr != TR_OK && tr != TR_WANT_READ) {
			p->hstate = WS_H_FAILED;
			return TR_ERR;
		}
	}
}

/* ---- 数据流 ---- */

/* 处理一个完整数据帧（payload 已去 mask），把数据放入 deliver。
   返回 false 表示协议错误（RFC 6455 §5.4 应关闭连接）。 */
static bool ws_deliver_frame(transport_t *t, const ws_frame_t *frame) {
	ws_priv_t *p = t->priv;

	if(frame->opcode == WS_OP_BIN || frame->opcode == WS_OP_TEXT) {
		if(p->in_frag) {
			/* 协议错误：新消息打断未完成分片。 */
			logger(DEBUG_CONNECTIONS, LOG_WARNING, "WebSocket new message interrupts fragmented message");
			return false;
		}

		if(frame->fin) {
			buffer_add(&p->deliver, (const char *)frame->payload, frame->payload_len);
		} else {
			p->in_frag = true;
			buffer_add(&p->frag, (const char *)frame->payload, frame->payload_len);
		}
	} else if(frame->opcode == WS_OP_CONT) {
		if(!p->in_frag) {
			logger(DEBUG_CONNECTIONS, LOG_WARNING, "WebSocket continuation frame without fragmented message");
			return false;
		}

		/* 分片聚合总量同样受单消息上限约束，防止对端用无限分片耗尽内存。 */
		if(p->frag.len - p->frag.offset + frame->payload_len > WS_MAX_FRAME) {
			logger(DEBUG_CONNECTIONS, LOG_WARNING, "WebSocket fragmented message too large");
			return false;
		}

		buffer_add(&p->frag, (const char *)frame->payload, frame->payload_len);

		if(frame->fin) {
			p->in_frag = false;
			buffer_add(&p->deliver, p->frag.data + p->frag.offset, p->frag.len - p->frag.offset);
			buffer_clear(&p->frag);
		}
	}

	return true;
}

/* 从 rx 解析帧，驱动控制帧响应与数据交付。返回 false 表示协议错误。 */
static bool ws_process_frames(transport_t *t) {
	ws_priv_t *p = t->priv;

	for(;;) {
		size_t avail = p->rx.len - p->rx.offset;

		if(avail < 2) {
			return true;
		}

		ws_frame_t frame;
		bool incomplete = false;

		/* ws_frame_parse 原位去 mask，需要可写拷贝：直接在 rx 缓冲上解析。
		   max_payload 使超大声明长度在头部齐全时即被拒绝，rx 缓冲因此有界。 */
		if(!ws_frame_parse((uint8_t *)p->rx.data + p->rx.offset, avail, WS_MAX_FRAME, &frame, &incomplete)) {
			if(incomplete) {
				return true;
			}

			logger(DEBUG_CONNECTIONS, LOG_WARNING, "WebSocket frame parse error");
			return false;
		}

		/* RFC 6455 §5.1 掩码方向：客户端发出的一切帧（含控制帧）必须 mask；
		   服务端发出的帧必须不 mask。违规即协议错误。 */
		if(p->side == WS_SIDE_SERVER && !frame.masked) {
			logger(DEBUG_CONNECTIONS, LOG_WARNING, "WebSocket server received unmasked client frame");
			return false;
		}

		if(p->side == WS_SIDE_CLIENT && frame.masked) {
			logger(DEBUG_CONNECTIONS, LOG_WARNING, "WebSocket client received masked server frame");
			return false;
		}

		/* 控制帧处理。 */
		if(frame.opcode == WS_OP_PING) {
			ws_queue_frame(t, WS_OP_PONG, true, frame.payload, frame.payload_len);
		} else if(frame.opcode == WS_OP_CLOSE) {
			p->close_received = true;

			if(!p->close_sent) {
				ws_queue_frame(t, WS_OP_CLOSE, true, frame.payload, frame.payload_len);
				p->close_sent = true;
			}
		} else if(frame.opcode == WS_OP_PONG) {
			/* 对端存活确认，无需处理。 */
		} else if(!ws_deliver_frame(t, &frame)) {
			return false;
		}

		p->rx.offset += frame.frame_len;

		if(p->rx.offset == p->rx.len) {
			p->rx.offset = 0;
			p->rx.len = 0;
		}
	}
}

static tr_result_t ws_read(transport_t *t, void *buf, size_t len, size_t *nread) {
	ws_priv_t *p = t->priv;
	*nread = 0;

	if(p->hstate != WS_H_DONE) {
		return TR_ERR;
	}

	for(;;) {
		/* 先交付已重组数据。 */
		size_t pending = p->deliver.len - p->deliver.offset;

		if(pending) {
			size_t n = MIN(pending, len);
			memcpy(buf, p->deliver.data + p->deliver.offset, n);
			p->deliver.offset += n;

			if(p->deliver.offset == p->deliver.len) {
				p->deliver.offset = 0;
				p->deliver.len = 0;
			}

			*nread = n;
			return TR_OK;
		}

		/* 处理 rx 中完整帧。 */
		if(!ws_process_frames(t)) {
			return TR_ERR;
		}

		pending = p->deliver.len - p->deliver.offset;

		if(pending) {
			continue;
		}

		if(p->close_received) {
			return TR_EOF;
		}

		/* 从下层补字节。 */
		char tmp[4096];
		size_t nr = 0;
		tr_result_t tr = transport_read(t->lower, tmp, sizeof(tmp), &nr);

		if(nr) {
			buffer_add(&p->rx, tmp, nr);
		}

		if(tr != TR_OK && tr != TR_WANT_READ) {
			return tr;
		}

		if(tr == TR_WANT_READ && !nr) {
			return TR_WANT_READ;
		}
	}
}

static tr_result_t ws_write(transport_t *t, const void *buf, size_t len, size_t *nwritten) {
	ws_priv_t *p = t->priv;
	*nwritten = 0;

	if(p->hstate != WS_H_DONE || p->close_sent) {
		return TR_ERR;
	}

	if(p->tx.len - p->tx.offset + len + 14 > WS_TX_CAP) {
		return TR_WANT_WRITE;
	}

	ws_queue_frame(t, WS_OP_BIN, true, buf, len);
	ws_flush_tx(t);

	*nwritten = len;
	return TR_OK;
}

static tr_result_t ws_flush(transport_t *t) {
	ws_flush_tx(t);
	return transport_flush(t->lower);
}

static bool ws_handshake_done(const transport_t *t) {
	const ws_priv_t *p = t->priv;
	return p && p->hstate == WS_H_DONE;
}

static void ws_ping_handler(void *data) {
	transport_t *t = data;
	ws_priv_t *p = t->priv;

	if(p->hstate != WS_H_DONE || p->close_sent) {
		return;
	}

	ws_queue_frame(t, WS_OP_PING, true, NULL, 0);
	ws_flush_tx(t);

	if(p->ping_armed) {
		timeout_set(&p->ping_ev, &(struct timeval) {
			p->ping_interval, 0
		});
	}
}

static void ws_close(transport_t *t) {
	ws_priv_t *p = t->priv;

	if(!p) {
		return;
	}

	if(p->ping_armed) {
		timeout_del(&p->ping_ev);
		p->ping_armed = false;
	}

	/* 尽力发送 close 帧；非阻塞语义下不保证到达。 */
	if(p->hstate == WS_H_DONE && !p->close_sent && !p->close_received) {
		ws_queue_frame(t, WS_OP_CLOSE, true, NULL, 0);
		p->close_sent = true;
		ws_flush_tx(t);
	}

	buffer_clear(&p->hwrite);
	buffer_clear(&p->hread);
	buffer_clear(&p->rx);
	buffer_clear(&p->tx);
	buffer_clear(&p->deliver);
	buffer_clear(&p->frag);
	free(p->path);
	free(p);
	t->priv = NULL;
}

static const transport_ops_t ws_ops = {
	.name = "ws",
	.want_events = ws_want_events,
	.handshake_step = ws_handshake_step,
	.read = ws_read,
	.write = ws_write,
	.flush = ws_flush,
	.handshake_done = ws_handshake_done,
	.close = ws_close,
};

static transport_t *ws_new(transport_t *lower, ws_side_t side, const char *path) {
	transport_t *t = xzalloc(sizeof(*t));
	ws_priv_t *p = xzalloc(sizeof(*p));
	t->ops = &ws_ops;
	t->lower = lower;
	t->fd = -1;
	t->priv = p;
	p->side = side;
	p->path = xstrdup(path && *path ? path : "/");
	p->hstate = side == WS_SIDE_CLIENT ? WS_H_CLIENT_SEND_REQ : WS_H_SERVER_RECV_REQ;
	p->ping_interval = 25;
	return t;
}

transport_t *transport_ws_client_new(transport_t *lower, const char *host, const char *port,
                                     const char *path, const char *host_header, list_t *extra_headers) {
	transport_t *t = ws_new(lower, WS_SIDE_CLIENT, path);
	ws_build_client_request(t, host, port, path, host_header, extra_headers);
	return t;
}

/* 将外层嗅探已消费的字节回填到握手读缓冲（仅创建后、首次握手推进前调用）。 */
void transport_ws_prefeed(transport_t *t, const void *data, size_t len) {
	ws_priv_t *p = t->priv;

	if(p && data && len) {
		buffer_add(&p->hread, data, len);
	}
}

transport_t *transport_ws_server_new(transport_t *lower, const char *expected_path) {
	return ws_new(lower, WS_SIDE_SERVER, expected_path);
}

bool transport_ws_rejected(const transport_t *t) {
	const ws_priv_t *p = t->priv;
	return p && p->rejected;
}

void transport_ws_set_ping_interval(transport_t *t, int seconds) {
	ws_priv_t *p = t->priv;

	if(!p) {
		return;
	}

	p->ping_interval = seconds;

	if(seconds <= 0) {
		if(p->ping_armed) {
			timeout_del(&p->ping_ev);
			p->ping_armed = false;
		}

		return;
	}

	if(!p->ping_armed) {
		timeout_add(&p->ping_ev, ws_ping_handler, t, &(struct timeval) {
			seconds, 0
		});
		p->ping_armed = true;
	} else {
		timeout_set(&p->ping_ev, &(struct timeval) {
			seconds, 0
		});
	}
}

/* 服务端：返回升级请求中捕获的 X-Forwarded-For 头值（无则 NULL）。
   采信与否由调用方按 WebSocketTrustProxy 判定。 */
const char *transport_ws_xff(const transport_t *t) {
	if(!t || t->ops != &ws_ops || !t->priv) {
		return NULL;
	}

	const ws_priv_t *p = t->priv;
	return p->xff[0] ? p->xff : NULL;
}

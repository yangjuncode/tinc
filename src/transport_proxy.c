#include "system.h"

#include <arpa/inet.h>
#include <string.h>

#include "buffer.h"
#include "event.h"
#include "logger.h"
#include "netutl.h"
#include "transport.h"
#include "transport_proxy.h"
#include "utils.h"
#include "xalloc.h"

/* HTTP 响应头总上限（含状态行与终止符），防御内存滥用。 */
#define PX_HTTP_MAX_HEADERS (16 * 1024)
/* 允许的 1xx 信息响应个数上限。 */
#define PX_HTTP_MAX_INFORMATIONAL 4
/* 控制缓冲硬上限：SOCKS5 认证请求与连接回复。 */
#define PX_S5_MAX_AUTH_REQ 513
#define PX_S5_MAX_CONN_RESP 262

typedef enum {
	/* 通用阶段值按类型解释；约定：写阶段为奇数前的偶数序列亦可，这里直接枚举。 */
	PXS_HTTP_SEND = 0,
	PXS_HTTP_READ,
	PXS_S4_SEND,
	PXS_S4_READ,
	PXS_S5_SEND_GREET,
	PXS_S5_READ_METHOD,
	PXS_S5_SEND_AUTH,
	PXS_S5_READ_AUTH,
	PXS_S5_SEND_CONN,
	PXS_S5_READ_CONNHDR,
	PXS_S5_READ_BIND,
	PXS_DONE,
	PXS_FAILED,
} px_stage_t;

typedef struct {
	proxytype_t type;
	px_stage_t stage;
	buffer_t out;           /* 待发协商字节（offset 支持短写） */
	buffer_t in;            /* 已读协商字节；DONE 后残余为隧道尾字节 */
	size_t bind_remaining;  /* SOCKS5 READ_BIND 阶段总需字节数（hdr 之后） */
	uint8_t bind_atyp;      /* SOCKS5 回复的地址类型 */
	bool bind_extended;     /* 域名型长度字节已扩展 */

	int informational;      /* HTTP 已吃掉的 1xx 个数 */
	sockaddr_t target;
	char *user;             /* 凭据快照；用完即擦除释放 */
	char *pass;
	bool failed;
} px_priv_t;

/* ---- 小工具 ---- */

/* 向 out 填入新一段协商消息（上一段必须已发完）。 */
static void px_stage_msg(px_priv_t *p, const void *data, size_t len) {
	buffer_clear(&p->out);
	buffer_add(&p->out, data, len);
	p->out.offset = 0;
}

/* 格式化 authority 形式 host:port（IPv6 加括号）。 */
static void px_format_authority(const sockaddr_t *sa, char *buf, size_t buflen) {
	char addr[INET6_ADDRSTRLEN + 8];

	if(sa->sa.sa_family == AF_INET) {
		inet_ntop(AF_INET, &sa->in.sin_addr, addr, sizeof(addr));
		snprintf(buf, buflen, "%s:%u", addr, ntohs(sa->in.sin_port));
	} else {
		inet_ntop(AF_INET6, &sa->in6.sin6_addr, addr, sizeof(addr));
		snprintf(buf, buflen, "[%s]:%u", addr, ntohs(sa->in6.sin6_port));
	}
}

/* ---- 消息构造 ---- */

static void px_build_http_connect(px_priv_t *p) {
	char authority[128];
	px_format_authority(&p->target, authority, sizeof(authority));

	char req[320];
	int len = snprintf(req, sizeof(req),
	                   "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority);
	px_stage_msg(p, req, (size_t)len);
}

static void px_build_socks4(px_priv_t *p) {
	/* VN=4 CD=1 port ip USERID NUL */
	uint8_t fixed[8] = {
		4, 1,
		(uint8_t)(ntohs(p->target.in.sin_port) >> 8), (uint8_t)(ntohs(p->target.in.sin_port) & 0xff),
		0, 0, 0, 0
	};
	memcpy(fixed + 4, &p->target.in.sin_addr, 4);

	buffer_clear(&p->out);
	buffer_add(&p->out, (const char *)fixed, sizeof(fixed));

	if(p->user && *p->user) {
		buffer_add(&p->out, p->user, strlen(p->user));
	}

	char nul = 0;
	buffer_add(&p->out, &nul, 1);
	p->out.offset = 0;
}

static void px_build_socks5_greet(px_priv_t *p) {
	/* 匿名仅提供 0x00；有凭据仅提供 0x02（不允许降级）。 */
	uint8_t greet[3] = {5, 1, (p->user || p->pass) ? 2 : 0};
	px_stage_msg(p, greet, sizeof(greet));
}

static void px_build_socks5_auth(px_priv_t *p) {
	/* RFC1929：VER=1 ULEN UNAME PLEN PASSWD */
	size_t ulen = p->user ? strlen(p->user) : 0;
	size_t plen = p->pass ? strlen(p->pass) : 0;
	size_t total = 3 + ulen + plen;

	if(total > PX_S5_MAX_AUTH_REQ) {
		total = PX_S5_MAX_AUTH_REQ;
	}

	char *req = xzalloc(total);
	req[0] = 1;
	req[1] = (char)ulen;

	if(ulen) {
		memcpy(req + 2, p->user, ulen);
	}

	req[2 + ulen] = (char)plen;

	if(plen) {
		memcpy(req + 3 + ulen, p->pass, plen);
	}

	px_stage_msg(p, req, total);
	memzero(req, total);
	free(req);
}

static void px_build_socks5_conn(px_priv_t *p) {
	uint8_t req[4 + 16 + 2];
	size_t len = 0;

	req[0] = 5;
	req[1] = 1;     /* CONNECT */
	req[2] = 0;

	if(p->target.sa.sa_family == AF_INET) {
		req[3] = 1;
		memcpy(req + 4, &p->target.in.sin_addr, 4);
		memcpy(req + 8, &p->target.in.sin_port, 2);
		len = 10;
	} else {
		req[3] = 4;
		memcpy(req + 4, &p->target.in6.sin6_addr, 16);
		memcpy(req + 20, &p->target.in6.sin6_port, 2);
		len = 22;
	}

	px_stage_msg(p, req, len);
}

/* ---- 阶段驱动 ---- */

/* 尝试写出 out 残余；写完返回 true。 */
static tr_result_t px_flush_out(transport_t *t, bool *drained) {
	px_priv_t *p = t->priv;
	*drained = false;

	while(p->out.offset < p->out.len) {
		size_t nw = 0;
		tr_result_t tr = transport_write(t->lower,
		                                 p->out.data + p->out.offset,
		                                 p->out.len - p->out.offset, &nw);

		if(nw) {
			p->out.offset += nw;
		}

		if(tr == TR_WANT_WRITE || tr == TR_WANT_READ) {
			return tr;
		}

		if(tr != TR_OK) {
			return TR_ERR;
		}

		if(!nw) {
			return TR_WANT_WRITE;
		}
	}

	*drained = true;
	return TR_OK;
}

/* 读入 count 字节以内追加到 in；返回下层结果。 */
static tr_result_t px_read_some(transport_t *t, size_t count, bool *got) {
	px_priv_t *p = t->priv;
	*got = false;

	if(!count) {
		return TR_OK;
	}

	char tmp[1024];

	if(count > sizeof(tmp)) {
		count = sizeof(tmp);
	}

	size_t nr = 0;
	tr_result_t tr = transport_read(t->lower, tmp, count, &nr);

	if(nr) {
		buffer_add(&p->in, tmp, nr);
		*got = true;
	}

	return tr;
}

/* HTTP：在 in 中找头终止符；返回块长（含 \r\n\r\n）或 0。 */
static size_t px_http_blocklen(const buffer_t *in) {
	size_t avail = in->len - in->offset;

	if(avail < 4) {
		return 0;
	}

	const char *d = in->data + in->offset;

	for(size_t i = 0; i + 3 < avail; i++) {
		if(d[i] == '\r' && d[i + 1] == '\n' && d[i + 2] == '\r' && d[i + 3] == '\n') {
			return i + 4;
		}
	}

	return 0;
}

/* 校验状态行并解析三位状态码；非法返回 -1。 */
static int px_http_status(const char *block, size_t len) {
	if(len < 12) {
		return -1;
	}

	if(strncmp(block, "HTTP/1.0 ", 9) && strncmp(block, "HTTP/1.1 ", 9)) {
		return -1;
	}

	if(block[9] < '0' || block[9] > '9' || block[10] < '0' || block[10] > '9' || block[11] < '0' || block[11] > '9') {
		return -1;
	}

	/* 状态码后必须是 SP（或省略 reason-phrase 直接 CR）——
	   否则 "200X" 这类非法状态行会被误接受。 */
	if(len > 12 && block[12] != ' ' && block[12] != '\r' && block[12] != '\n') {
		return -1;
	}

	/* 控制字符检查（\r\n\t 除外）。 */
	for(size_t i = 0; i < len; i++) {
		uint8_t ch = (uint8_t)block[i];

		if(ch < 0x20 && ch != '\r' && ch != '\n' && ch != '\t') {
			return -1;
		}
	}

	return (block[9] - '0') * 100 + (block[10] - '0') * 10 + (block[11] - '0');
}

static tr_result_t px_fail(px_priv_t *p) {
	p->stage = PXS_FAILED;
	p->failed = true;
	return TR_ERR;
}

/* 擦除凭据（认证发送完成/失败/关闭时）。 */
static void px_wipe_creds(px_priv_t *p) {
	if(p->user) {
		memzero(p->user, strlen(p->user));
		free(p->user);
		p->user = NULL;
	}

	if(p->pass) {
		memzero(p->pass, strlen(p->pass));
		free(p->pass);
		p->pass = NULL;
	}
}

/* 推进协商状态机；已在 I/O 就绪方向上被调用，可跨多状态直到阻塞/DONE/失败。 */
static tr_result_t px_step(transport_t *t) {
	px_priv_t *p = t->priv;

	if(p->stage == PXS_DONE) {
		return TR_OK;
	}

	if(p->stage == PXS_FAILED) {
		return TR_ERR;
	}

	for(int guard = 0; guard < 32; guard++) {
		switch(p->stage) {
		case PXS_HTTP_SEND:
		case PXS_S4_SEND:
		case PXS_S5_SEND_GREET:
		case PXS_S5_SEND_AUTH:
		case PXS_S5_SEND_CONN: {
			bool drained = false;
			tr_result_t tr = px_flush_out(t, &drained);

			if(!drained) {
				return tr;
			}

			/* 发送完成即擦除凭据并转入对应读阶段。 */
			if(p->stage == PXS_HTTP_SEND) {
				p->stage = PXS_HTTP_READ;
			} else if(p->stage == PXS_S4_SEND) {
				p->stage = PXS_S4_READ;
			} else if(p->stage == PXS_S5_SEND_GREET) {
				p->stage = PXS_S5_READ_METHOD;
			} else if(p->stage == PXS_S5_SEND_AUTH) {
				px_wipe_creds(p);
				p->stage = PXS_S5_READ_AUTH;
			} else {
				p->stage = PXS_S5_READ_CONNHDR;
			}

			continue;
		}

		case PXS_HTTP_READ: {
			size_t avail = p->in.len - p->in.offset;

			if(avail >= PX_HTTP_MAX_HEADERS) {
				return px_fail(p);
			}

			size_t blk = px_http_blocklen(&p->in);

			if(!blk) {
				bool got = false;
				tr_result_t tr = px_read_some(t, 1024, &got);

				if(px_http_blocklen(&p->in)) {
					continue;
				}

				if(p->in.len - p->in.offset >= PX_HTTP_MAX_HEADERS) {
					return px_fail(p);
				}

				if(tr == TR_WANT_READ || tr == TR_WANT_WRITE) {
					return tr;
				}

				if(tr != TR_OK) {
					return px_fail(p);      /* EOF/错误：半条响应即失败 */
				}

				if(!got) {
					return TR_WANT_READ;
				}

				continue;
			}

			const char *block = p->in.data + p->in.offset;
			int status = px_http_status(block, blk);

			if(status < 0) {
				return px_fail(p);
			}

			if(status >= 100 && status < 200) {
				if(status == 101 || ++p->informational > PX_HTTP_MAX_INFORMATIONAL) {
					return px_fail(p);
				}

				/* 吃掉信息响应块，继续读最终响应。 */
				p->in.offset += blk;
				buffer_compact(&p->in, PX_HTTP_MAX_HEADERS);
				continue;
			}

			if(status >= 200 && status < 300) {
				/* 空行后残余为隧道字节，保留在 in 中供就绪后交付。 */
				p->in.offset += blk;
				buffer_compact(&p->in, PX_HTTP_MAX_HEADERS);
				px_wipe_creds(p);
				p->stage = PXS_DONE;
				return TR_OK;
			}

			return px_fail(p);      /* 3xx/407/其他一律失败，不跟随 */
		}

		case PXS_S4_READ: {
			while(p->in.len - p->in.offset < 8) {
				size_t need = 8 - (p->in.len - p->in.offset);
				bool got = false;
				tr_result_t tr = px_read_some(t, need, &got);

				if(p->in.len - p->in.offset >= 8) {
					break;
				}

				if(tr == TR_WANT_READ || tr == TR_WANT_WRITE) {
					return tr;
				}

				if(tr != TR_OK) {
					return px_fail(p);
				}

				if(!got) {
					return TR_WANT_READ;
				}
			}

			const uint8_t *resp = (const uint8_t *)(p->in.data + p->in.offset);

			if(resp[0] != 0 || resp[1] != 0x5a) {
				return px_fail(p);
			}

			p->in.offset += 8;
			buffer_compact(&p->in, 256);
			px_wipe_creds(p);
			p->stage = PXS_DONE;
			return TR_OK;
		}

		case PXS_S5_READ_METHOD: {
			while(p->in.len - p->in.offset < 2) {
				bool got = false;
				tr_result_t tr = px_read_some(t, 2 - (p->in.len - p->in.offset), &got);

				if(p->in.len - p->in.offset >= 2) {
					break;
				}

				if(tr == TR_WANT_READ || tr == TR_WANT_WRITE) {
					return tr;
				}

				if(tr != TR_OK) {
					return px_fail(p);
				}

				if(!got) {
					return TR_WANT_READ;
				}
			}

			const uint8_t *resp = (const uint8_t *)(p->in.data + p->in.offset);
			uint8_t expect = (p->user || p->pass) ? 2 : 0;

			if(resp[0] != 5 || resp[1] != expect) {
				return px_fail(p);      /* 0xff/未提供方法/版本不符 */
			}

			p->in.offset += 2;
			buffer_compact(&p->in, 256);

			if(expect == 2) {
				px_build_socks5_auth(p);
				p->stage = PXS_S5_SEND_AUTH;
			} else {
				px_build_socks5_conn(p);
				p->stage = PXS_S5_SEND_CONN;
			}

			continue;
		}

		case PXS_S5_READ_AUTH: {
			while(p->in.len - p->in.offset < 2) {
				bool got = false;
				tr_result_t tr = px_read_some(t, 2 - (p->in.len - p->in.offset), &got);

				if(p->in.len - p->in.offset >= 2) {
					break;
				}

				if(tr == TR_WANT_READ || tr == TR_WANT_WRITE) {
					return tr;
				}

				if(tr != TR_OK) {
					return px_fail(p);
				}

				if(!got) {
					return TR_WANT_READ;
				}
			}

			const uint8_t *resp = (const uint8_t *)(p->in.data + p->in.offset);

			if(resp[0] != 1 || resp[1] != 0) {
				return px_fail(p);      /* 认证失败不发 CONNECT */
			}

			p->in.offset += 2;
			buffer_compact(&p->in, 256);
			px_build_socks5_conn(p);
			p->stage = PXS_S5_SEND_CONN;
			continue;
		}

		case PXS_S5_READ_CONNHDR: {
			while(p->in.len - p->in.offset < 4) {
				bool got = false;
				tr_result_t tr = px_read_some(t, 4 - (p->in.len - p->in.offset), &got);

				if(p->in.len - p->in.offset >= 4) {
					break;
				}

				if(tr == TR_WANT_READ || tr == TR_WANT_WRITE) {
					return tr;
				}

				if(tr != TR_OK) {
					return px_fail(p);
				}

				if(!got) {
					return TR_WANT_READ;
				}
			}

			const uint8_t *resp = (const uint8_t *)(p->in.data + p->in.offset);

			if(resp[0] != 5 || resp[1] != 0 || resp[2] != 0) {
				return px_fail(p);      /* 版本/REP/RSV 不符 */
			}

			size_t bindlen;

			if(resp[3] == 1) {
				bindlen = 4 + 2;
			} else if(resp[3] == 4) {
				bindlen = 16 + 2;
			} else if(resp[3] == 3) {
				bindlen = 1;            /* 先读域名长度字节，BIND 阶段再扩展 */
			} else {
				return px_fail(p);
			}

			p->bind_atyp = resp[3];
			p->bind_remaining = bindlen;
			p->bind_extended = resp[3] != 3;
			/* 消费 4 字节 hdr：此后 in 仅累计 BND.ADDR/PORT 字节，记账干净。 */
			p->in.offset += 4;
			buffer_compact(&p->in, PX_S5_MAX_CONN_RESP);
			p->stage = PXS_S5_READ_BIND;
			continue;
		}

		case PXS_S5_READ_BIND: {
			for(;;) {
				size_t have = p->in.len - p->in.offset;

				/* 域名型：首字节为长度，读到后扩展总需求（每次循环重评）。 */
				if(p->bind_atyp == 3 && !p->bind_extended && have >= 1) {
					uint8_t dlen = (uint8_t)p->in.data[p->in.offset];

					if(!dlen) {
						return px_fail(p);      /* 域名长度须非零 */
					}

					if(1 + (size_t)dlen + 2 > PX_S5_MAX_CONN_RESP) {
						return px_fail(p);
					}

					p->bind_remaining = 1 + dlen + 2;
					p->bind_extended = true;
				}

				size_t target = p->bind_remaining;

				if(have >= target) {
					/* BND.ADDR/PORT 按协议忽略（不得写回缓存）。 */
					p->in.offset += target;
					buffer_compact(&p->in, 256);
					px_wipe_creds(p);
					p->stage = PXS_DONE;
					return TR_OK;
				}

				bool got = false;
				tr_result_t tr = px_read_some(t, target - have, &got);

				if(p->in.len - p->in.offset > have) {
					continue;       /* 有进展：重评扩展与需求 */
				}

				if(tr == TR_WANT_READ || tr == TR_WANT_WRITE) {
					return tr;
				}

				if(tr != TR_OK) {
					return px_fail(p);
				}

				return TR_WANT_READ;
			}
		}

		case PXS_DONE:
			return TR_OK;

		case PXS_FAILED:
		default:
			return TR_ERR;
		}
	}

	return TR_ERR;  /* guard 耗尽视为内部错误 */
}

/* ---- ops ---- */

static int px_want_events(transport_t *t) {
	px_priv_t *p = t->priv;

	if(p->stage == PXS_FAILED) {
		return 0;
	}

	if(p->stage == PXS_DONE) {
		return transport_want_events(t->lower);
	}

	/* 协商期半双工：写阶段要 WRITE，读阶段要 READ。 */
	switch(p->stage) {
	case PXS_HTTP_SEND:
	case PXS_S4_SEND:
	case PXS_S5_SEND_GREET:
	case PXS_S5_SEND_AUTH:
	case PXS_S5_SEND_CONN:
		return IO_WRITE;

	default:
		return IO_READ;
	}
}

static bool px_handshake_done(const transport_t *t) {
	const px_priv_t *p = t->priv;
	return p->stage == PXS_DONE;
}

static tr_result_t px_read(transport_t *t, void *buf, size_t len, size_t *nread) {
	px_priv_t *p = t->priv;
	*nread = 0;

	if(p->stage != PXS_DONE) {
		return p->stage == PXS_FAILED ? TR_ERR : TR_WANT_READ;
	}

	/* 先交付协商期多读的隧道尾字节。 */
	size_t tail = p->in.len - p->in.offset;

	if(tail) {
		size_t copy = tail < len ? tail : len;
		memcpy(buf, p->in.data + p->in.offset, copy);
		p->in.offset += copy;
		*nread = copy;

		if(p->in.offset == p->in.len) {
			buffer_clear(&p->in);
		}

		return TR_OK;
	}

	return transport_read(t->lower, buf, len, nread);
}

static tr_result_t px_write(transport_t *t, const void *buf, size_t len, size_t *nwritten) {
	px_priv_t *p = t->priv;
	*nwritten = 0;

	if(p->stage != PXS_DONE) {
		return p->stage == PXS_FAILED ? TR_ERR : TR_WANT_WRITE;
	}

	return transport_write(t->lower, buf, len, nwritten);
}

static tr_result_t px_flush(transport_t *t) {
	px_priv_t *p = t->priv;

	if(p->stage != PXS_DONE) {
		return TR_OK;       /* 协商期由 handshake_step 驱动，flush 不偷跑 */
	}

	return transport_flush(t->lower);
}

static void px_close(transport_t *t) {
	px_priv_t *p = t->priv;

	if(p) {
		px_wipe_creds(p);
		buffer_clear(&p->out);
		buffer_clear(&p->in);
		free(p);
		t->priv = NULL;
	}
}

static const transport_ops_t px_ops = {
	.name = "proxy",
	.want_events = px_want_events,
	.handshake_step = px_step,
	.read = px_read,
	.write = px_write,
	.flush = px_flush,
	.handshake_done = px_handshake_done,
	.close = px_close,
};

transport_t *transport_proxy_new(transport_t *lower, proxytype_t type,
                                 const char *user, const char *pass,
                                 const sockaddr_t *target) {
	if(!lower || !target) {
		return NULL;
	}

	if(type != PROXY_HTTP && type != PROXY_SOCKS4 && type != PROXY_SOCKS5) {
		return NULL;        /* NONE/EXEC/SOCKS4A 不属于本层 */
	}

	if(target->sa.sa_family != AF_INET && target->sa.sa_family != AF_INET6) {
		return NULL;
	}

	if(type == PROXY_SOCKS4 && target->sa.sa_family != AF_INET) {
		return NULL;        /* SOCKS4 仅 IPv4 目标 */
	}

	/* 凭据长度硬校验：单参或超长属配置错误，不降级匿名。 */
	if(type == PROXY_SOCKS5 && (user || pass)) {
		if(!user || !pass || !*user || strlen(user) > 255 || strlen(pass) > 255) {
			return NULL;
		}
	}

	px_priv_t *p = xzalloc(sizeof(*p));
	p->type = type;
	p->target = *target;
	p->user = user ? xstrdup(user) : NULL;
	p->pass = pass ? xstrdup(pass) : NULL;

	transport_t *t = xzalloc(sizeof(*t));
	t->ops = &px_ops;
	t->fd = -1;             /* 不拥有 fd */
	t->priv = p;
	t->lower = lower;

	/* 预构造首条消息并定位初始阶段。 */
	if(type == PROXY_HTTP) {
		px_build_http_connect(p);
		p->stage = PXS_HTTP_SEND;
	} else if(type == PROXY_SOCKS4) {
		px_build_socks4(p);
		p->stage = PXS_S4_SEND;
	} else {
		px_build_socks5_greet(p);
		p->stage = PXS_S5_SEND_GREET;
	}

	return t;
}

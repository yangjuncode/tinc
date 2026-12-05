#ifndef TINC_ENDPOINT_H
#define TINC_ENDPOINT_H

/*
    endpoint.h -- ws/wss/raw 端点地址模型
    Copyright (C) 2026 tinc development team

    设计文档 doc/multipath-websocket-design.md v4.7 §5.2：
    保留全部 DNS A/AAAA 候选、地址族交错 failover、最近成功地址优先；
    Host/TLS SNI 永远使用原始 host，不得替换为解析出的 IP。
*/

#include "net.h"

typedef enum {
	EP_RAW = 0,
	EP_WS,
	EP_WSS,
} ep_scheme_t;

typedef struct endpoint_t {
	ep_scheme_t scheme;
	char *host;             /* 原始域名或 IP 字面量（Host 头与 TLS SNI） */
	char *port;
	char *path;             /* WS 路径；EP_RAW 时为 NULL */
	char *ca_file;
	bool insecure;
	char *host_override;    /* WebSocketHost：Host 头覆盖（TLS SNI 仍用 host） */
	list_t *headers;        /* 自定义 HTTP 头（char *；须以 free 为 delete action 分配） */

	sockaddr_t *candidates; /* DNS 解析出的全部候选地址 */
	size_t ncandidates;
	int recent_success;     /* 最近成功候选下标；-1 表示无 */

	size_t *order;          /* 交错排序后的下标序列 */
	size_t iter;            /* 当前迭代位置 */
} endpoint_t;

/* 解析 `ws://`/`wss://` URL 或裸地址（裸地址为 EP_RAW，向下兼容）。失败返回 NULL。 */
extern endpoint_t *endpoint_parse(const char *url) ATTR_MALLOC;
extern void endpoint_free(endpoint_t *ep);

/* 用 getaddrinfo 解析 host:port，保留全部 A/AAAA 候选。成功返回 true。 */
extern bool endpoint_resolve(endpoint_t *ep);

/* 测试/内部用：直接设置候选集（拷贝）。 */
extern void endpoint_set_candidates(endpoint_t *ep, const sockaddr_t *addrs, size_t n);

/* 迭代候选：最近成功地址优先，其余按地址族交错。耗尽返回 NULL。 */
extern const sockaddr_t *endpoint_next_candidate(endpoint_t *ep);
extern void endpoint_reset_iteration(endpoint_t *ep);

/* 连接成功后调用：将该地址标记为最近成功。 */
extern void endpoint_mark_success(endpoint_t *ep, const sockaddr_t *sa);

#endif

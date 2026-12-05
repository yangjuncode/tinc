/*
    endpoint.c -- ws/wss/raw 端点地址模型
    Copyright (C) 2026 tinc development team

    设计文档 doc/multipath-websocket-design.md v4.7 §5.2。
*/

#include "system.h"

#include <netdb.h>

#include "endpoint.h"
#include "netutl.h"
#include "xalloc.h"

static char *xstrndup_local(const char *s, size_t n) {
	char *r = xmalloc(n + 1);
	memcpy(r, s, n);
	r[n] = 0;
	return r;
}

/* 解析 host 部分：`[v6]:port`、 `host:port` 或裸 `host`。 */
static bool parse_hostport(const char *s, const char *end, char **host, char **port, const char *defport) {
	*host = NULL;
	*port = NULL;

	if(s == end) {
		return false;
	}

	const char *portp = NULL;

	if(*s == '[') {
		const char *close = memchr(s, ']', end - s);

		if(!close) {
			return false;
		}

		*host = xstrndup_local(s + 1, close - s - 1);

		if(close + 1 < end) {
			if(close[1] != ':') {
				free(*host);
				*host = NULL;
				return false;
			}

			portp = close + 2;
		}
	} else {
		const char *colon = memchr(s, ':', end - s);

		if(colon) {
			*host = xstrndup_local(s, colon - s);
			portp = colon + 1;
		} else {
			*host = xstrndup_local(s, end - s);
		}
	}

	if(!**host) {
		free(*host);
		*host = NULL;
		return false;
	}

	if(portp && portp < end) {
		*port = xstrndup_local(portp, end - portp);
	} else {
		*port = xstrdup(defport);
	}

	return true;
}

endpoint_t *endpoint_parse(const char *url) {
	if(!url || !*url) {
		return NULL;
	}

	ep_scheme_t scheme = EP_RAW;
	const char *rest = url;
	const char *defport = NULL;

	if(!strncmp(url, "ws://", 5)) {
		scheme = EP_WS;
		rest = url + 5;
		defport = "80";
	} else if(!strncmp(url, "wss://", 6)) {
		scheme = EP_WSS;
		rest = url + 6;
		defport = "443";
	} else if(strstr(url, "://")) {
		return NULL;
	}

	endpoint_t *ep = xzalloc(sizeof(*ep));
	ep->scheme = scheme;
	ep->recent_success = -1;

	const char *slash = strchr(rest, '/');
	const char *hostend = slash ? slash : rest + strlen(rest);

	char *host = NULL, *port = NULL;

	if(!parse_hostport(rest, hostend, &host, &port, defport ? defport : "655")) {
		free(host);
		free(port);
		free(ep);
		return NULL;
	}

	ep->host = host;
	ep->port = port;

	if(scheme != EP_RAW) {
		ep->path = xstrdup(slash ? slash : "/");
	}

	return ep;
}

void endpoint_free(endpoint_t *ep) {
	if(!ep) {
		return;
	}

	free(ep->host);
	free(ep->port);
	free(ep->path);
	free(ep->ca_file);
	free(ep->host_override);
	free(ep->candidates);
	free(ep->order);

	if(ep->headers) {
		/* 约定：headers 必须以 free 为 delete action 分配。 */
		list_free(ep->headers);
	}

	free(ep);
}

void endpoint_set_candidates(endpoint_t *ep, const sockaddr_t *addrs, size_t n) {
	free(ep->candidates);
	free(ep->order);
	ep->candidates = NULL;
	ep->order = NULL;
	ep->ncandidates = 0;
	ep->iter = 0;
	ep->recent_success = -1;

	if(!n) {
		return;
	}

	ep->candidates = xmalloc(n * sizeof(sockaddr_t));
	memcpy(ep->candidates, addrs, n * sizeof(sockaddr_t));
	ep->ncandidates = n;
}

bool endpoint_resolve(endpoint_t *ep) {
	struct addrinfo *ai = str2addrinfo(ep->host, ep->port, SOCK_STREAM);

	if(!ai) {
		return false;
	}

	size_t n = 0;

	for(struct addrinfo *aip = ai; aip; aip = aip->ai_next) {
		if(aip->ai_family == AF_INET || aip->ai_family == AF_INET6) {
			n++;
		}
	}

	if(!n) {
		freeaddrinfo(ai);
		return false;
	}

	sockaddr_t *addrs = xmalloc(n * sizeof(sockaddr_t));
	size_t i = 0;

	for(struct addrinfo *aip = ai; aip; aip = aip->ai_next) {
		if(aip->ai_family != AF_INET && aip->ai_family != AF_INET6) {
			continue;
		}

		memset(&addrs[i], 0, sizeof(sockaddr_t));
		memcpy(&addrs[i], aip->ai_addr, aip->ai_addrlen);
		i++;
	}

	freeaddrinfo(ai);

	int old_recent = ep->recent_success;
	sockaddr_t prev;

	if(old_recent >= 0 && (size_t)old_recent < ep->ncandidates) {
		memcpy(&prev, &ep->candidates[old_recent], sizeof(sockaddr_t));
	} else {
		old_recent = -1;
	}

	endpoint_set_candidates(ep, addrs, n);
	free(addrs);

	/* 解析刷新后尽量保留最近成功标记（按地址内容匹配）。 */
	if(old_recent >= 0) {
		for(size_t j = 0; j < ep->ncandidates; j++) {
			if(!memcmp(&ep->candidates[j], &prev, sizeof(sockaddr_t))) {
				ep->recent_success = (int)j;
				break;
			}
		}
	}

	return true;
}

/* 构造交错顺序：最近成功地址排最前；其余候选按地址族轮转交错。 */
static void build_order(endpoint_t *ep) {
	free(ep->order);
	ep->order = NULL;

	if(!ep->ncandidates) {
		return;
	}

	size_t n = ep->ncandidates;
	ep->order = xmalloc(n * sizeof(size_t));
	size_t out = 0;

	bool *used = xzalloc(n * sizeof(bool));

	if(ep->recent_success >= 0 && (size_t)ep->recent_success < n) {
		ep->order[out++] = (size_t)ep->recent_success;
		used[ep->recent_success] = true;
	}

	/* 族轮转：每次从首个候选的族开始，逐族取一个未用候选。 */
	for(;;) {
		bool progress = false;

		for(int pass = 0; pass < 2 && out < n; pass++) {
			sa_family_t want;

			if(pass == 0) {
				want = ep->candidates[0].sa.sa_family;
			} else {
				want = ep->candidates[0].sa.sa_family == AF_INET ? AF_INET6 : AF_INET;
			}

			for(size_t i = 0; i < n; i++) {
				if(used[i] || ep->candidates[i].sa.sa_family != want) {
					continue;
				}

				ep->order[out++] = i;
				used[i] = true;
				progress = true;
				break;
			}
		}

		if(!progress) {
			break;
		}
	}

	/* 兜底：其余未覆盖候选（非 INET/INET6 等异常情况）按原序补上。 */
	for(size_t i = 0; i < n; i++) {
		if(!used[i]) {
			ep->order[out++] = i;
		}
	}

	free(used);
}

const sockaddr_t *endpoint_next_candidate(endpoint_t *ep) {
	if(!ep->ncandidates) {
		return NULL;
	}

	if(!ep->order) {
		build_order(ep);
	}

	if(ep->iter >= ep->ncandidates) {
		return NULL;
	}

	return &ep->candidates[ep->order[ep->iter++]];
}

void endpoint_reset_iteration(endpoint_t *ep) {
	ep->iter = 0;
}

void endpoint_mark_success(endpoint_t *ep, const sockaddr_t *sa) {
	for(size_t i = 0; i < ep->ncandidates; i++) {
		if(!memcmp(&ep->candidates[i], sa, sizeof(sockaddr_t))) {
			ep->recent_success = (int)i;
			break;
		}
	}

	/* 顺序缓存失效，下次迭代重建。 */
	free(ep->order);
	ep->order = NULL;
}

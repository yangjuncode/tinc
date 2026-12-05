#include "system.h"

#include "conf.h"
#include "control_common.h"
#include "crypto.h"
#include "datachannel.h"
#include "event.h"
#include "list.h"
#include "random.h"
#include "connection.h"
#include "logger.h"
#include "net.h"
#include "endpoint.h"
#include "netutl.h"
#include "node.h"
#include "pathctl.h"
#include "protocol.h"
#include "tcppunch.h"
#include "utils.h"
#include "xalloc.h"

typedef struct tcp_mapping_entry_t {
	bool used;
	int family;
	uint8_t local_ip[16];
	const void *observer;
	uint8_t observed_ip[16];
	uint16_t observed_port;
	time_t updated;
} tcp_mapping_entry_t;

static tcp_mapping_entry_t mappings[TCPPUNCH_MAX_MAPPINGS];
static int tcppunch_mode = 1; /* 0=no, 1=yes, 2=always */
static int punch_timeout = 10;
static int punch_retry_ms = 200;
static int punch_connect_timeout = 1;
static int punch_max_concurrent = 4;

typedef enum punch_state_t {
	PUNCH_IDLE = 0,
	PUNCH_REQ_SENT,
	PUNCH_CONNECTING,
	PUNCH_HANDSHAKING,
	PUNCH_ACTIVE,
	PUNCH_FAILED,
} punch_state_t;

typedef struct punch_session_t {
	struct node_t *peer;
	unsigned int stream_idx;
	uint64_t sid;
	struct node_t *initiator;
	punch_state_t state;
	pathctl_candidate_t local_candidates[PATHCTL_MAX_CANDIDATES];
	unsigned int local_candidate_count;
	pathctl_candidate_t remote_candidates[PATHCTL_MAX_CANDIDATES];
	unsigned int remote_candidate_count;
	time_t remote_candidate_blocked_until[PATHCTL_MAX_CANDIDATES];
	unsigned int eaddr_streak;
	struct timeval deadline;
	struct timeval last_req;
	struct timeval next_attempt;
	unsigned int req_tx_count;
	unsigned int failures;
	time_t backoff_until;
	uint64_t recent_local_sids[4];
	struct timeval recent_local_until[4];
	time_t tarpit_window_start;
	unsigned int tarpit_count;
} punch_session_t;

typedef struct punch_attempt_t {
	io_t io;
	int fd;
	punch_session_t *session;
	sockaddr_t target;
	struct timeval deadline;
} punch_attempt_t;

static list_t *punch_session_list;
static list_t *punch_attempt_list;
static timeout_t punch_timer;

static void tcppunch_reload_config_limits(void);


void tcppunch_mapping_reset(void) {
	memset(mappings, 0, sizeof(mappings));
}

static bool mapping_same_key(const tcp_mapping_entry_t *entry, int family, const uint8_t local_ip[16], const void *observer) {
	return entry->used && entry->family == family && entry->observer == observer && !memcmp(entry->local_ip, local_ip, 16);
}

bool tcppunch_mapping_update(int family, const uint8_t local_ip[16], const void *observer, const uint8_t observed_ip[16], uint16_t observed_port, time_t updated) {
	if((family != 4 && family != 6) || !local_ip || !observer || !observed_ip || !observed_port) {
		return false;
	}

	tcp_mapping_entry_t *empty = NULL;

	for(size_t i = 0; i < TCPPUNCH_MAX_MAPPINGS; i++) {
		if(mapping_same_key(&mappings[i], family, local_ip, observer)) {
			empty = &mappings[i];
			break;
		}

		if(!mappings[i].used && !empty) {
			empty = &mappings[i];
		}
	}

	if(!empty) {
		return false;
	}

	/* 映射新增或变更意味着此前因陈旧候选地址失败的打洞可能现在能成功，
	   清除失败会话的退避等待使其立即重试（退避级数本身保留）。 */
	bool changed = !empty->used || memcmp(empty->observed_ip, observed_ip, 16) || empty->observed_port != observed_port;

	empty->used = true;
	empty->family = family;
	memcpy(empty->local_ip, local_ip, 16);
	empty->observer = observer;
	memcpy(empty->observed_ip, observed_ip, 16);
	empty->observed_port = observed_port;
	empty->updated = updated;

	if(changed && punch_session_list) {
		for list_each(punch_session_t, session, punch_session_list) {
			if(session->state == PUNCH_FAILED) {
				session->backoff_until = 0;
			}
		}
	}

	return true;
}

int tcppunch_mapping_nat_hint(int family, const uint8_t local_ip[16], uint16_t shared_listen_port) {
	if(!local_ip) {
		return PATHCTL_NAT_UNKNOWN;
	}

	const tcp_mapping_entry_t *first = NULL;
	unsigned int count = 0;
	bool same_port = true;
	bool all_public = true;

	for(size_t i = 0; i < TCPPUNCH_MAX_MAPPINGS; i++) {
		const tcp_mapping_entry_t *entry = &mappings[i];

		if(!entry->used || entry->family != family || memcmp(entry->local_ip, local_ip, 16)) {
			continue;
		}

		if(!first) {
			first = entry;
		} else if(entry->observed_port != first->observed_port) {
			same_port = false;
		}

		if(memcmp(entry->observed_ip, local_ip, 16) || entry->observed_port != shared_listen_port) {
			all_public = false;
		}

		count++;
	}

	if(!count) {
		return PATHCTL_NAT_UNKNOWN;
	}

	if(count == 1) {
		return all_public ? PATHCTL_NAT_PUBLIC : PATHCTL_NAT_UNKNOWN;
	}

	if(!same_port) {
		return PATHCTL_NAT_SYMMETRIC_LIKELY;
	}

	return all_public ? PATHCTL_NAT_PUBLIC : PATHCTL_NAT_EIM_LIKELY;
}

void tcppunch_reload_config(void) {
	char *value = NULL;
	tcppunch_mode = 1;

	if(get_config_string(lookup_config(&config_tree, "TCPHolePunch"), &value)) {
		if(!strcasecmp(value, "yes")) {
			tcppunch_mode = 1;
		} else if(!strcasecmp(value, "always")) {
			tcppunch_mode = 2;
		} else if(!strcasecmp(value, "no")) {
			tcppunch_mode = 0;
		} else {
			logger(DEBUG_ALWAYS, LOG_ERR, "Invalid value %s for TCPHolePunch, expected yes/always/no", value);
		}

		free(value);
	}

	tcppunch_reload_config_limits();
}

static void tcppunch_reload_config_limits(void) {
	get_config_int(lookup_config(&config_tree, "PunchTimeout"), &punch_timeout);
	get_config_int(lookup_config(&config_tree, "PunchRetryInterval"), &punch_retry_ms);
	get_config_int(lookup_config(&config_tree, "PunchConnectTimeout"), &punch_connect_timeout);
	get_config_int(lookup_config(&config_tree, "PunchMaxConcurrent"), &punch_max_concurrent);

	if(punch_timeout < 1) {
		punch_timeout = 1;
	}

	if(punch_retry_ms < 50) {
		punch_retry_ms = 50;
	}

	if(punch_connect_timeout < 1) {
		punch_connect_timeout = 1;
	}

	if(punch_max_concurrent < 1) {
		punch_max_concurrent = 1;
	}
}

bool tcppunch_enabled(void) {
	return tcppunch_mode != 0;
}

bool tcppunch_always(void) {
	return tcppunch_mode == 2;
}

static bool sockaddr_ip_bytes(const sockaddr_t *sa, int *family, uint8_t ip[16]) {
	memset(ip, 0, 16);

	if(sa->sa.sa_family == AF_INET) {
		*family = 4;
		memcpy(ip, &sa->in.sin_addr, 4);
		return true;
	}

	if(sa->sa.sa_family == AF_INET6) {
		*family = 6;
		memcpy(ip, &sa->in6.sin6_addr, 16);
		return true;
	}

	return false;
}

static bool connection_is_inbound_raw_tcp(const connection_t *c) {
	/* ws 升级连接可能是反代入源（设计 §5.3：经反代入站收到 REQ 回 NONE），
	   服务器无法可靠区分直连 ws 与反代 ws，保守起见一律不采信其观测地址。 */
	return c && !c->outgoing && !c->ws_upgraded && c->socket >= 0;
}

void tcppunch_meta_connected(connection_t *c) {
	if(!tcppunch_enabled() || !c || !c->node || !c->outgoing || proxytype != PROXY_NONE) {
		return;
	}

	if(c->ep_scheme == EP_WS || c->ep_scheme == EP_WSS) {
		/* ws/wss 出站的 NAT 观测语义未定义（可能对端经反代），不请求 TCP_ADDR_INFO。 */
		return;
	}

	if(!((c->node->options | c->node->cap_confirmed_mask) & OPTION_TCPPUNCH)) {
		return;
	}

	send_request(c, "%d REQ", TCP_ADDR_INFO);

	if(tcppunch_always()) {
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "TCP punch meta-connected evaluation for %s", c->node->name);
		tcppunch_try_peer(c->node);
	}
}

bool tcp_addr_info_h(connection_t *c, const char *request) {
	char op[MAX_STRING_SIZE];

	if(sscanf(request, "%*d " MAX_STRING, op) != 1) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got bad %s from %s (%s)", "TCP_ADDR_INFO", c->name, c->hostname);
		return false;
	}

	if(!strcmp(op, "REQ")) {
		if(!tcppunch_enabled() || !connection_is_inbound_raw_tcp(c)) {
			return send_request(c, "%d NONE", TCP_ADDR_INFO);
		}

		char *address = NULL;
		char *port = NULL;
		sockaddr2str(&c->address, &address, &port);
		bool result = send_request(c, "%d ANS %s %s", TCP_ADDR_INFO, address, port);
		free(address);
		free(port);
		return result;
	}

	if(!strcmp(op, "NONE")) {
		return true;
	}

	if(strcmp(op, "ANS")) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got bad %s from %s (%s): unknown operation", "TCP_ADDR_INFO", c->name, c->hostname);
		return false;
	}

	if(!c->outgoing || proxytype != PROXY_NONE || !c->node) {
		logger(DEBUG_PROTOCOL, LOG_WARNING, "Ignoring TCP_ADDR_INFO ANS on non-direct or proxied connection with %s (%s)", c->name, c->hostname);
		return true;
	}

	char address[MAX_STRING_SIZE];
	char port[MAX_STRING_SIZE];

	if(sscanf(request, "%*d %*s " MAX_STRING " " MAX_STRING, address, port) != 2) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Got bad %s from %s (%s): invalid ANS", "TCP_ADDR_INFO", c->name, c->hostname);
		return true;
	}

	sockaddr_t observed = str2sockaddr(address, port);
	sockaddr_t local;
	socklen_t local_len = sizeof(local);

	if(getsockname(c->socket, &local.sa, &local_len) < 0) {
		logger(DEBUG_PROTOCOL, LOG_WARNING, "Could not get local TCP address for connection with %s (%s): %s", c->name, c->hostname, sockstrerror(sockerrno));
		return true;
	}

	int observed_family = 0;
	int local_family = 0;
	uint8_t observed_ip[16];
	uint8_t local_ip[16];

	if(!sockaddr_ip_bytes(&observed, &observed_family, observed_ip) || !sockaddr_ip_bytes(&local, &local_family, local_ip) || observed_family != local_family) {
		logger(DEBUG_PROTOCOL, LOG_WARNING, "Ignoring TCP_ADDR_INFO ANS with mismatched or unknown address family from %s (%s)", c->name, c->hostname);
		return true;
	}

	uint16_t observed_port = 0;

	if(observed.sa.sa_family == AF_INET) {
		observed_port = ntohs(observed.in.sin_port);
	} else {
		observed_port = ntohs(observed.in6.sin6_port);
	}

	if(tcppunch_mapping_update(observed_family, local_ip, c->node, observed_ip, observed_port, now.tv_sec)) {
		logger(DEBUG_PROTOCOL, LOG_DEBUG, "TCP mapping from %s (%s): local %s observed %s:%u", c->name, c->hostname, address, address, observed_port);
	}

	return true;
}


static void timeval_add_ms(struct timeval *tv, int ms) {
	tv->tv_usec += (ms % 1000) * 1000;
	tv->tv_sec += ms / 1000;

	while(tv->tv_usec >= 1000000) {
		tv->tv_sec++;
		tv->tv_usec -= 1000000;
	}
}

static bool timeval_expired(const struct timeval *deadline) {
	return now.tv_sec > deadline->tv_sec || (now.tv_sec == deadline->tv_sec && now.tv_usec >= deadline->tv_usec);
}

static int punch_retry_delay_ms(void) {
	int jitter = punch_retry_ms / 2;
	return punch_retry_ms + (jitter > 0 ? (int)prng((uint32_t)jitter) : 0);
}

static void timeval_add_seconds(struct timeval *tv, int seconds) {
	tv->tv_sec += seconds;
}

int tcppunch_session_order_wins(const char *init_a, uint64_t sid_a, const char *init_b, uint64_t sid_b) {
	int cmp = strcmp(init_a, init_b);

	if(cmp) {
		return cmp < 0;
	}

	return sid_a < sid_b;
}

static punch_session_t *find_session(node_t *peer, unsigned int stream_idx) {
	if(!punch_session_list) {
		return NULL;
	}

	for list_each(punch_session_t, session, punch_session_list) {
		if(session->peer == peer && session->stream_idx == stream_idx) {
			return session;
		}
	}

	return NULL;
}

static unsigned int active_session_count(void) {
	unsigned int count = 0;

	if(!punch_session_list) {
		return 0;
	}

	for list_each(punch_session_t, session, punch_session_list) {
		if(session->state == PUNCH_REQ_SENT || session->state == PUNCH_CONNECTING || session->state == PUNCH_HANDSHAKING || session->state == PUNCH_ACTIVE) {
			count++;
		}
	}

	return count;
}

static punch_session_t *get_session(node_t *peer, unsigned int stream_idx, bool create) {
	punch_session_t *session = find_session(peer, stream_idx);

	if(session || !create) {
		return session;
	}

	if(active_session_count() >= (unsigned int)punch_max_concurrent) {
		return NULL;
	}

	session = xzalloc(sizeof(*session));
	session->peer = peer;
	session->stream_idx = stream_idx;
	session->state = PUNCH_IDLE;
	list_insert_tail(punch_session_list, session);
	return session;
}

static void free_punch_attempt(const void *data) {
	punch_attempt_t *attempt = (punch_attempt_t *)data;

	if(!attempt) {
		return;
	}

	io_del(&attempt->io);

	if(attempt->fd >= 0) {
		closesocket(attempt->fd);
	}

	free(attempt);
}

static void stop_attempts(punch_session_t *session) {
	if(!punch_attempt_list) {
		return;
	}

	for list_each(punch_attempt_t, attempt, punch_attempt_list) {
		if(attempt->session == session) {
			list_delete_node(punch_attempt_list, node);
		}
	}
}

static bool candidate_equal(const pathctl_candidate_t *a, const pathctl_candidate_t *b) {
	return a->family == b->family && a->kind == b->kind && a->port == b->port && !memcmp(a->ip, b->ip, 16);
}

static bool add_candidate(pathctl_candidate_t *candidates, unsigned int *count, const pathctl_candidate_t *candidate) {
	if(*count >= PATHCTL_MAX_CANDIDATES) {
		return false;
	}

	for(unsigned int i = 0; i < *count; i++) {
		if(candidate_equal(&candidates[i], candidate)) {
			return true;
		}
	}

	candidates[*count] = *candidate;
	candidates[*count].priority = (uint8_t)*count;
	(*count)++;
	return true;
}

static unsigned int collect_local_candidates(node_t *peer, pathctl_candidate_t candidates[PATHCTL_MAX_CANDIDATES]) {
	unsigned int count = 0;
	uint16_t shared_port = (uint16_t)atoi(myport.tcp);

	if(!peer || !shared_port) {
		return 0;
	}

	connection_t *meta = peer->connection;

	if(peer->nexthop && peer->nexthop->connection) {
		meta = peer->nexthop->connection;
	}

	if(!meta) {
		return 0;
	}

	sockaddr_t local = {0};
	socklen_t local_len = sizeof(local);

	if(getsockname(meta->socket, &local.sa, &local_len) < 0) {
		return 0;
	}

	int family = 0;
	uint8_t local_ip[16];

	if(!sockaddr_ip_bytes(&local, &family, local_ip)) {
		return 0;
	}

	/* 优先携带观察者报告过的公网映射，再携带本地 LAN 候选。 */
	for(size_t i = 0; i < TCPPUNCH_MAX_MAPPINGS; i++) {
		if(!mappings[i].used || mappings[i].family != family || memcmp(mappings[i].local_ip, local_ip, 16)) {
			continue;
		}

		pathctl_candidate_t candidate = {
			.family = (uint8_t)family,
			.kind = PATHCTL_ADDR_PUBLIC_MAPPED,
			.port = mappings[i].observed_port,
		};
		memcpy(candidate.ip, mappings[i].observed_ip, 16);
		add_candidate(candidates, &count, &candidate);
	}

	pathctl_candidate_t local_candidate = {
		.family = (uint8_t)family,
		.kind = PATHCTL_ADDR_LOCAL_LAN,
		.port = shared_port,
	};
	memcpy(local_candidate.ip, local_ip, 16);
	add_candidate(candidates, &count, &local_candidate);
	return count;
}

static int local_nat_hint(const punch_session_t *session) {
	for(unsigned int i = 0; i < session->local_candidate_count; i++) {
		const pathctl_candidate_t *candidate = &session->local_candidates[i];

		if(candidate->kind == PATHCTL_ADDR_LOCAL_LAN) {
			return tcppunch_mapping_nat_hint(candidate->family, candidate->ip, (uint16_t)atoi(myport.tcp));
		}
	}

	return PATHCTL_NAT_UNKNOWN;
}

static bool send_punch_control(node_t *peer, uint8_t subtype, uint64_t sid, unsigned int stream_idx,
                               const pathctl_candidate_t *candidates, unsigned int candidate_count,
                               uint8_t nat_type, uint8_t nak_reason) {
	if(!peer || !peer->nexthop || !peer->nexthop->connection) {
		return false;
	}

	if(!peer->status.validkey) {
		if(!peer->status.waitingforkey) {
			send_req_key(peer);
		}

		return false;
	}

	pathctl_message_t message = {
		.subtype = subtype,
		.has_session_id = true,
		.session_id = sid,
		.has_stream_idx = true,
		.stream_idx = (uint8_t)stream_idx,
	};

	if(subtype == PATHCTL_PUNCH_REQ || subtype == PATHCTL_PUNCH_ACK) {
		message.has_nat_type = true;
		message.nat_type = nat_type;
		message.candidate_count = candidate_count;

		for(unsigned int i = 0; i < candidate_count; i++) {
			message.candidates[i] = candidates[i];
		}
	} else if(subtype == PATHCTL_PUNCH_NAK) {
		message.has_nak_reason = true;
		message.nak_reason = nak_reason;
	}

	uint8_t buf[PATHCTL_MAX_PLAINTEXT];
	int len = pathctl_format_message(&message, buf, sizeof(buf));

	if(len < 0) {
		return false;
	}

	send_ctx_t ctx = {
		.mode = SEND_MODE_FORCE_META_TCP,
	};
	return send_sptps_record_ctx(peer, PKT_CTRL, buf, (uint16_t)len, &ctx);
}

static bool send_session_req(punch_session_t *session) {
	bool sent = send_punch_control(session->peer, PATHCTL_PUNCH_REQ, session->sid, session->stream_idx,
	                               session->local_candidates, session->local_candidate_count, (uint8_t)local_nat_hint(session), 0);

	if(sent) {
		session->last_req = now;
		session->req_tx_count++;
	}

	return sent;
}

static bool send_session_ack(punch_session_t *session) {
	return send_punch_control(session->peer, PATHCTL_PUNCH_ACK, session->sid, session->stream_idx,
	                          session->local_candidates, session->local_candidate_count, (uint8_t)local_nat_hint(session), 0);
}

static void send_simple_nak(node_t *peer, uint64_t sid, unsigned int stream_idx, uint8_t reason) {
	send_punch_control(peer, PATHCTL_PUNCH_NAK, sid, stream_idx, NULL, 0, 0, reason);
}

static void candidate_to_sockaddr(const pathctl_candidate_t *candidate, sockaddr_t *sa) {
	memset(sa, 0, sizeof(*sa));

	if(candidate->family == 4) {
		sa->in.sin_family = AF_INET;
		sa->in.sin_port = htons(candidate->port);
		memcpy(&sa->in.sin_addr, candidate->ip, 4);
	} else {
		sa->in6.sin6_family = AF_INET6;
		sa->in6.sin6_port = htons(candidate->port);
		memcpy(&sa->in6.sin6_addr, candidate->ip, 16);
	}
}

static void punch_set_reuse(int fd) {
	int option = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (void *)&option, sizeof(option));
#ifdef SO_REUSEPORT
	setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, (void *)&option, sizeof(option));
#endif
}

static void punch_set_nonblocking(int fd) {
#ifndef HAVE_WINDOWS
	int flags = fcntl(fd, F_GETFL);

	if(flags >= 0) {
		fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	}
#endif
}

static void finish_attempt(punch_attempt_t *attempt, bool connected) {
	punch_session_t *session = attempt->session;
	int fd = attempt->fd;

	if(connected) {
		session->eaddr_streak = 0;
	}

	if(connected) {
		attempt->fd = -1;
	}

	list_delete(punch_attempt_list, attempt);

	if(!connected) {
		return;
	}

	if(datachannel_adopt_punched(session->peer, session->sid, session->stream_idx, fd)) {
		if(session->state == PUNCH_CONNECTING) {
			session->state = PUNCH_HANDSHAKING;
		}
	} else {
		closesocket(fd);
	}
}

static void punch_attempt_io(void *data, int flags) {
	punch_attempt_t *attempt = data;

	if(!(flags & IO_WRITE)) {
		return;
	}

	int socket_error = 0;
	socklen_t len = sizeof(socket_error);

	if(getsockopt(attempt->fd, SOL_SOCKET, SO_ERROR, (void *)&socket_error, &len) < 0) {
		socket_error = sockerrno;
	}

	if(socket_error && (socket_error == EADDRINUSE || socket_error == EADDRNOTAVAIL)) {
		punch_session_t *session = attempt->session;

		if(++session->eaddr_streak >= 3) {
			for(unsigned int i = 0; i < session->remote_candidate_count; i++) {
				sockaddr_t candidate_sa;
				candidate_to_sockaddr(&session->remote_candidates[i], &candidate_sa);

				if(!sockaddrcmp(&candidate_sa, &attempt->target)) {
					session->remote_candidate_blocked_until[i] = now.tv_sec + 65;
					break;
				}
			}
		}
	}

	if(socket_error) {
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "TCP punch attempt for %s failed: %s", attempt->session->peer->name, sockstrerror(socket_error));
	}

	finish_attempt(attempt, socket_error == 0);
}

static bool target_attempt_exists(punch_session_t *session, const sockaddr_t *target) {
	for list_each(punch_attempt_t, attempt, punch_attempt_list) {
		if(attempt->session == session && !sockaddrcmp(&attempt->target, target)) {
			return true;
		}
	}

	return false;
}

static bool target_conflicts_with_direct_meta(const punch_session_t *session, const sockaddr_t *target) {
	/* 直连 meta 已占用同一对共享端口时，反向 TCP 四元组在传输层不可区分。
	   此时固定端口打洞必然 EADDRNOTAVAIL；该场景本来已经具备直连 TCP 可达性，
	   按直连数据通道规则退用临时端口。间接 NAT 对端不使用此例外。 */
	return session && session->peer && session->peer->connection &&
	       !sockaddrcmp(target, &session->peer->connection->address);
}

static void launch_attempts(punch_session_t *session) {
	if(session->state != PUNCH_CONNECTING) {
		return;
	}

	for(unsigned int i = 0; i < session->remote_candidate_count; i++) {
		const pathctl_candidate_t *remote = &session->remote_candidates[i];
		const pathctl_candidate_t *local = NULL;

		if(session->remote_candidate_blocked_until[i] && now.tv_sec < session->remote_candidate_blocked_until[i]) {
			continue;
		}

		for(unsigned int j = 0; j < session->local_candidate_count; j++) {
			if(session->local_candidates[j].family == remote->family && session->local_candidates[j].kind == PATHCTL_ADDR_LOCAL_LAN) {
				local = &session->local_candidates[j];
				break;
			}
		}

		if(!local) {
			continue;
		}

		sockaddr_t target;
		candidate_to_sockaddr(remote, &target);

		if(target_attempt_exists(session, &target)) {
			continue;
		}

		int fd = socket(target.sa.sa_family, SOCK_STREAM, IPPROTO_TCP);

		if(fd < 0) {
			continue;
		}

		punch_set_nonblocking(fd);
		punch_set_reuse(fd);

		sockaddr_t bindaddr;
		pathctl_candidate_t bind_candidate = *local;
		bind_candidate.port = target_conflicts_with_direct_meta(session, &target) ? 0 : (uint16_t)atoi(myport.tcp);
		candidate_to_sockaddr(&bind_candidate, &bindaddr);

		if(bind(fd, &bindaddr.sa, (socklen_t)SALEN(bindaddr.sa)) < 0) {
			logger(DEBUG_CONNECTIONS, LOG_DEBUG, "TCP punch bind for %s failed: %s", session->peer->name, sockstrerror(sockerrno));
			closesocket(fd);
			continue;
		}

		int rc = connect(fd, &target.sa, (socklen_t)SALEN(target.sa));

		if(rc == 0) {
			session->eaddr_streak = 0;
			logger(DEBUG_CONNECTIONS, LOG_DEBUG, "TCP punch immediate connect for %s completed", session->peer->name);

			if(datachannel_adopt_punched(session->peer, session->sid, session->stream_idx, fd)) {
				session->state = PUNCH_HANDSHAKING;
			} else {
				closesocket(fd);
			}

			continue;
		}

		if(!sockinprogress(sockerrno)) {
			int error = sockerrno;
			closesocket(fd);

			logger(DEBUG_CONNECTIONS, LOG_DEBUG, "TCP punch connect for %s failed: %s", session->peer->name, sockstrerror(error));

			if(error == EADDRINUSE || error == EADDRNOTAVAIL) {
				if(datachannel_punch_status(session->peer, session->sid, session->stream_idx) != 0) {
					session->state = PUNCH_HANDSHAKING;
					return;
				}

				if(++session->eaddr_streak >= 3) {
					session->remote_candidate_blocked_until[i] = now.tv_sec + 65;
					logger(DEBUG_PROTOCOL, LOG_INFO, "Marking TCP punch candidate for %s as TIME_WAIT for 65 seconds", session->peer->name);
				}
			}

			continue;
		}

		session->eaddr_streak = 0;
		punch_attempt_t *attempt = xzalloc(sizeof(*attempt));
		attempt->fd = fd;
		attempt->session = session;
		attempt->target = target;
		attempt->deadline = now;
		timeval_add_seconds(&attempt->deadline, punch_connect_timeout);
		list_insert_tail(punch_attempt_list, attempt);
		io_add(&attempt->io, punch_attempt_io, attempt, fd, IO_WRITE);
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "TCP punch connect for %s in progress", session->peer->name);
	}
}

static void reset_session_common(punch_session_t *session, node_t *initiator, uint64_t sid) {
	stop_attempts(session);
	session->initiator = initiator;
	session->sid = sid;
	session->remote_candidate_count = 0;
	memset(session->remote_candidate_blocked_until, 0, sizeof(session->remote_candidate_blocked_until));
	session->eaddr_streak = 0;
	session->req_tx_count = 0;
	session->deadline = now;
	timeval_add_seconds(&session->deadline, punch_timeout);
	session->next_attempt = now;
	session->tarpit_window_start = 0;
	session->tarpit_count = 0;
}

static bool prepare_local_candidates(punch_session_t *session) {
	session->local_candidate_count = collect_local_candidates(session->peer, session->local_candidates);
	return session->local_candidate_count > 0;
}

static void fail_session(punch_session_t *session) {
	stop_attempts(session);
	datachannel_abort_punch_incomplete(session->peer, session->sid, session->stream_idx);
	session->state = PUNCH_FAILED;
	session->failures++;
	static const int backoff[] = {30, 60, 120, 300, 600};
	unsigned int index = session->failures - 1;

	if(index >= sizeof(backoff) / sizeof(backoff[0])) {
		index = sizeof(backoff) / sizeof(backoff[0]) - 1;
	}

	session->backoff_until = now.tv_sec + backoff[index];
	logger(DEBUG_PROTOCOL, LOG_INFO, "TCP punch session with %s failed, backing off for %d seconds", session->peer->name, backoff[index]);
}

static void remember_recent_local_sid(punch_session_t *session, uint64_t sid) {
	for(unsigned int i = 3; i > 0; i--) {
		session->recent_local_sids[i] = session->recent_local_sids[i - 1];
		session->recent_local_until[i] = session->recent_local_until[i - 1];
	}

	session->recent_local_sids[0] = sid;
	session->recent_local_until[0] = now;
	timeval_add_seconds(&session->recent_local_until[0], punch_timeout + 5);
}

static bool consume_recent_local_sid(punch_session_t *session, uint64_t sid, bool consume) {
	for(unsigned int i = 0; i < 4; i++) {
		if(session->recent_local_sids[i] == sid && !timeval_expired(&session->recent_local_until[i])) {
			if(consume) {
				session->recent_local_sids[i] = 0;
			}

			return true;
		}
	}

	return false;
}

void tcppunch_try_peer(node_t *peer) {
	if(!tcppunch_enabled() || !peer || peer == myself || !peer->status.reachable || datachannel_has_active_direct(peer)) {
		return;
	}

	if(!peer->connection && (!peer->nexthop || !peer->nexthop->connection)) {
		return;
	}

	/* 非 meta 直连节点的能力位无法经现有 edge options 可靠传播；TCPHolePunch=always
	    是显式管理员 opt-in，因此对这类对端乐观发起。 direct 邻居仍以 ACK/控制面确认能力为准。 */
	if(!((peer->options | peer->cap_confirmed_mask) & OPTION_TCPPUNCH) && !(tcppunch_always() && !peer->connection)) {
		return;
	}

	logger(DEBUG_CONNECTIONS, LOG_DEBUG, "TCP punch peer evaluation for %s: reachable %d direct %d caps %x always %d", peer->name, peer->status.reachable, peer->connection != NULL, peer->cap_confirmed_mask, tcppunch_always());

	punch_session_t *session = get_session(peer, 0, true);

	if(!session) {
		return;
	}

	if(session->state == PUNCH_ACTIVE || session->state == PUNCH_REQ_SENT || session->state == PUNCH_CONNECTING || session->state == PUNCH_HANDSHAKING) {
		return;
	}

	if(session->state == PUNCH_FAILED && now.tv_sec < session->backoff_until) {
		return;
	}

	reset_session_common(session, myself, 0);

	if(!prepare_local_candidates(session)) {
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "TCP punch peer %s has no usable local candidates", peer->name);
		session->state = PUNCH_IDLE;
		return;
	}

	if(local_nat_hint(session) == PATHCTL_NAT_SYMMETRIC_LIKELY) {
		session->state = PUNCH_IDLE;
		return;
	}

	do {
		randomize(&session->sid, sizeof(session->sid));
	} while(!session->sid);

	session->state = PUNCH_REQ_SENT;

	if(!send_session_req(session)) {
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "TCP punch request for %s delayed until keys/control path are ready", peer->name);
	}
}

static void copy_remote_candidates(punch_session_t *session, const pathctl_message_t *message) {
	session->remote_candidate_count = message->candidate_count;

	for(unsigned int i = 0; i < message->candidate_count && i < PATHCTL_MAX_CANDIDATES; i++) {
		session->remote_candidates[i] = message->candidates[i];
	}
}

static void accept_peer_session(punch_session_t *session, const pathctl_message_t *message) {
	reset_session_common(session, session->peer, message->session_id);
	session->local_candidate_count = collect_local_candidates(session->peer, session->local_candidates);
	copy_remote_candidates(session, message);
	session->state = PUNCH_CONNECTING;
	send_session_ack(session);
	launch_attempts(session);
	session->next_attempt = now;
	timeval_add_ms(&session->next_attempt, punch_retry_delay_ms());
}

static void replace_with_peer_session(punch_session_t *session, const pathctl_message_t *message) {
	if(session->initiator == myself && session->sid) {
		remember_recent_local_sid(session, session->sid);
		send_punch_control(session->peer, PATHCTL_PUNCH_CANCEL, session->sid, session->stream_idx, NULL, 0, 0, 0);
	}

	datachannel_abort_punch_incomplete(session->peer, session->sid, session->stream_idx);
	accept_peer_session(session, message);
}

static bool handle_punch_req(node_t *peer, const pathctl_message_t *message) {
	peer->cap_confirmed_mask |= OPTION_TCPPUNCH;

	if(!tcppunch_enabled()) {
		send_simple_nak(peer, message->session_id, message->stream_idx, PATHCTL_NAK_DISABLED);
		return true;
	}

	if(message->stream_idx != 0) {
		send_simple_nak(peer, message->session_id, message->stream_idx, PATHCTL_NAK_INVALID_PARAM);
		return true;
	}

	if(datachannel_has_active_direct(peer)) {
		send_simple_nak(peer, message->session_id, message->stream_idx, PATHCTL_NAK_ALREADY_CONNECTED);
		return true;
	}

	punch_session_t *session = find_session(peer, message->stream_idx);

	if(session && session->state == PUNCH_ACTIVE) {
		send_simple_nak(peer, message->session_id, message->stream_idx, PATHCTL_NAK_ALREADY_CONNECTED);
		return true;
	}

	if(session && (session->state == PUNCH_REQ_SENT || session->state == PUNCH_CONNECTING || session->state == PUNCH_HANDSHAKING)) {
		if(session->sid == message->session_id && session->initiator == peer) {
			send_session_ack(session);
			return true;
		}

		const char *current_initiator = session->initiator ? session->initiator->name : "";
		bool current_wins = tcppunch_session_order_wins(current_initiator, session->sid, peer->name, message->session_id);

		if(current_wins) {
			send_simple_nak(peer, message->session_id, message->stream_idx, PATHCTL_NAK_CONFLICT_LOST);
			return true;
		}

		replace_with_peer_session(session, message);
		return true;
	}

	if(active_session_count() >= (unsigned int)punch_max_concurrent) {
		send_simple_nak(peer, message->session_id, message->stream_idx, PATHCTL_NAK_MAX_CONCURRENT);
		return true;
	}

	session = get_session(peer, message->stream_idx, true);

	if(!session) {
		send_simple_nak(peer, message->session_id, message->stream_idx, PATHCTL_NAK_MAX_CONCURRENT);
		return true;
	}

	punch_session_t probe = {
		.peer = peer,
	};
	probe.local_candidate_count = collect_local_candidates(peer, probe.local_candidates);
	int local_hint = local_nat_hint(&probe);

	if(local_hint == PATHCTL_NAT_SYMMETRIC_LIKELY && message->nat_type == PATHCTL_NAT_SYMMETRIC_LIKELY) {
		send_simple_nak(peer, message->session_id, message->stream_idx, PATHCTL_NAK_BOTH_SYMMETRIC);
		return true;
	}

	accept_peer_session(session, message);
	return true;
}

static bool handle_punch_ack(node_t *peer, const pathctl_message_t *message) {
	peer->cap_confirmed_mask |= OPTION_TCPPUNCH;
	punch_session_t *session = find_session(peer, message->stream_idx);

	if(!session) {
		return true;
	}

	if(session->state == PUNCH_ACTIVE) {
		if(consume_recent_local_sid(session, message->session_id, true)) {
			send_punch_control(peer, PATHCTL_PUNCH_CANCEL, message->session_id, message->stream_idx, NULL, 0, 0, 0);
		}

		return true;
	}

	if(session->sid != message->session_id || session->initiator != myself) {
		return true;
	}

	if(session->state != PUNCH_REQ_SENT && session->state != PUNCH_CONNECTING) {
		return true;
	}

	copy_remote_candidates(session, message);
	session->state = PUNCH_CONNECTING;
	launch_attempts(session);
	session->next_attempt = now;
	timeval_add_ms(&session->next_attempt, punch_retry_delay_ms());
	return true;
}

static bool handle_punch_nak(node_t *peer, const pathctl_message_t *message) {
	punch_session_t *session = find_session(peer, message->stream_idx);

	if(!session || session->sid != message->session_id) {
		return true;
	}

	stop_attempts(session);

	if(message->nak_reason == PATHCTL_NAK_ALREADY_CONNECTED) {
		session->state = PUNCH_IDLE;
	} else if(message->nak_reason == PATHCTL_NAK_CONFLICT_LOST) {
		/* 冲突败退不是打洞失败：胜方会话会继续推进，不能计入失败退避。 */
		if(session->initiator == myself && session->sid) {
			remember_recent_local_sid(session, session->sid);
		}

		datachannel_abort_punch_incomplete(session->peer, session->sid, session->stream_idx);
		session->state = PUNCH_IDLE;
	} else {
		fail_session(session);
	}

	return true;
}

static bool handle_punch_cancel(node_t *peer, const pathctl_message_t *message) {
	punch_session_t *session = find_session(peer, message->stream_idx);

	if(!session || session->sid != message->session_id || session->state == PUNCH_ACTIVE) {
		return true;
	}

	stop_attempts(session);
	datachannel_abort_punch_incomplete(session->peer, session->sid, session->stream_idx);
	session->state = PUNCH_IDLE;
	return true;
}

bool tcppunch_handle_control(node_t *peer, const pathctl_message_t *message) {
	if(!peer || !message) {
		return false;
	}

	switch(message->subtype) {
	case PATHCTL_PUNCH_REQ:
		return handle_punch_req(peer, message);

	case PATHCTL_PUNCH_ACK:
		return handle_punch_ack(peer, message);

	case PATHCTL_PUNCH_NAK:
		return handle_punch_nak(peer, message);

	case PATHCTL_PUNCH_CANCEL:
		return handle_punch_cancel(peer, message);

	default:
		return false;
	}
}

bool tcppunch_validate_punch_session(node_t *peer, uint64_t session_id, unsigned int stream_idx) {
	punch_session_t *session = find_session(peer, stream_idx);
	return session && session->sid == session_id
	       && (session->state == PUNCH_REQ_SENT || session->state == PUNCH_CONNECTING || session->state == PUNCH_HANDSHAKING || session->state == PUNCH_ACTIVE);
}

bool tcppunch_session_initiator_is_myself(node_t *peer, uint64_t session_id, unsigned int stream_idx, bool *is_myself) {
	punch_session_t *session = find_session(peer, stream_idx);

	if(!session || session->sid != session_id || !session->initiator || !is_myself) {
		return false;
	}

	*is_myself = session->initiator == myself;
	return true;
}

void tcppunch_channel_active(node_t *peer, uint64_t session_id, unsigned int stream_idx) {
	punch_session_t *session = find_session(peer, stream_idx);

	if(!session || session->sid != session_id) {
		return;
	}

	stop_attempts(session);
	session->state = PUNCH_ACTIVE;
	session->failures = 0;
	session->backoff_until = 0;
}

bool tcppunch_session_wins_for_peer(node_t *peer, uint64_t sid_a, uint64_t sid_b) {
	const char *init_a = NULL;
	const char *init_b = NULL;

	if(punch_session_list) {
		for list_each(punch_session_t, session, punch_session_list) {
			if(session->peer != peer) {
				continue;
			}

			if(session->sid == sid_a) {
				init_a = session->initiator ? session->initiator->name : NULL;
			}

			if(session->sid == sid_b) {
				init_b = session->initiator ? session->initiator->name : NULL;
			}
		}
	}

	if(init_a && init_b) {
		return tcppunch_session_order_wins(init_a, sid_a, init_b, sid_b);
	}

	return sid_a < sid_b;
}

static bool candidate_ip_matches_sa(const pathctl_candidate_t *candidate, const sockaddr_t *sa) {
	int family = 0;
	uint8_t ip[16];

	return sockaddr_ip_bytes(sa, &family, ip) && family == candidate->family && !memcmp(ip, candidate->ip, 16);
}

bool tcppunch_tarpit_allow(const sockaddr_t *sa) {
	if(!punch_session_list) {
		return false;
	}

	for list_each(punch_session_t, session, punch_session_list) {
		if(session->state != PUNCH_CONNECTING && session->state != PUNCH_HANDSHAKING) {
			continue;
		}

		bool matches = false;

		for(unsigned int i = 0; i < session->remote_candidate_count; i++) {
			if(candidate_ip_matches_sa(&session->remote_candidates[i], sa)) {
				matches = true;
				break;
			}
		}

		if(!matches) {
			continue;
		}

		if(now.tv_sec - session->tarpit_window_start >= 10) {
			session->tarpit_window_start = now.tv_sec;
			session->tarpit_count = 0;
		}

		if(session->tarpit_count < 16) {
			session->tarpit_count++;
			return true;
		}
	}

	return false;
}

void tcppunch_periodic(void) {
	if(!punch_session_list) {
		return;
	}

	static time_t last_scan = 0;

	if(tcppunch_always() && now.tv_sec != last_scan) {
		last_scan = now.tv_sec;

		for splay_each(node_t, peer, &node_tree) {
			tcppunch_try_peer(peer);
		}
	}

	for list_each(punch_attempt_t, attempt, punch_attempt_list) {
		if(timeval_expired(&attempt->deadline)) {
			list_delete_node(punch_attempt_list, node);
		}
	}

	for list_each(punch_session_t, session, punch_session_list) {
		if(session->state == PUNCH_REQ_SENT) {
			if(timeval_expired(&session->deadline)) {
				fail_session(session);
				continue;
			}

			struct timeval next_req = session->last_req;
			timeval_add_seconds(&next_req, 1);

			if(session->req_tx_count < 4 && timeval_expired(&next_req)) {
				send_session_req(session);
			}
		}

		if(session->state == PUNCH_CONNECTING) {
			if(timeval_expired(&session->deadline)) {
				fail_session(session);
				continue;
			}

			if(timeval_expired(&session->next_attempt)) {
				launch_attempts(session);
				session->next_attempt = now;
				timeval_add_ms(&session->next_attempt, punch_retry_delay_ms());
			}
		}

		if(session->state == PUNCH_HANDSHAKING) {
			int status = datachannel_punch_status(session->peer, session->sid, session->stream_idx);

			if(status == 2) {
				tcppunch_channel_active(session->peer, session->sid, session->stream_idx);
			} else if(timeval_expired(&session->deadline)) {
				/* 同时连接裁决期间通道可能短暂缺席，只有超时才判失败。 */
				fail_session(session);
			}
		}

		if(session->state == PUNCH_ACTIVE && datachannel_punch_status(session->peer, session->sid, session->stream_idx) != 2) {
			session->state = PUNCH_IDLE;
		}
	}
}

static void tcppunch_timer_callback(void *data) {
	(void)data;
	tcppunch_periodic();
	struct timeval tv = {0, 100000};
	timeout_set(&punch_timer, &tv);
}

static const char *punch_state_name(punch_state_t state) {
	switch(state) {
	case PUNCH_IDLE: return "idle";
	case PUNCH_REQ_SENT: return "req_sent";
	case PUNCH_CONNECTING: return "connecting";
	case PUNCH_HANDSHAKING: return "handshaking";
	case PUNCH_ACTIVE: return "active";
	case PUNCH_FAILED: return "failed";
	}

	return "unknown";
}

static void format_ip(int family, const uint8_t ip[16], char *buf, size_t len) {
	if(family == 4) {
		snprintf(buf, len, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
		return;
	}

	struct in6_addr a6;
	memcpy(&a6, ip, 16);

	if(!inet_ntop(AF_INET6, &a6, buf, (socklen_t)len)) {
		snprintf(buf, len, "?");
	}
}

bool dump_punch_status(connection_t *c) {
	if(punch_session_list) {
		for list_each(punch_session_t, session, punch_session_list) {
			if(!session->peer) {
				continue;
			}

			const char *initiator = session->initiator ? session->initiator->name : "-";
			send_request(c, "%d %d SESSION %s %s %llx %u %s %ld",
			             CONTROL, REQ_DUMP_PUNCH,
			             session->peer->name, punch_state_name(session->state),
			             (unsigned long long)session->sid, session->failures, initiator, (long)session->backoff_until);
		}
	}

	for(size_t i = 0; i < TCPPUNCH_MAX_MAPPINGS; i++) {
		if(!mappings[i].used) {
			continue;
		}

		const node_t *observer = mappings[i].observer;
		char ip[64];
		format_ip(mappings[i].family, mappings[i].observed_ip, ip, sizeof(ip));
		int hint = tcppunch_mapping_nat_hint(mappings[i].family, mappings[i].local_ip, (uint16_t)atoi(myport.tcp));
		send_request(c, "%d %d MAPPING %s %d %s %u %d",
		             CONTROL, REQ_DUMP_PUNCH,
		             observer && observer->name ? observer->name : "-",
		             mappings[i].family, ip, mappings[i].observed_port, hint);
	}

	return send_request(c, "%d %d", CONTROL, REQ_DUMP_PUNCH);
}

void tcppunch_init(void) {
	if(!punch_session_list) {
		punch_session_list = list_alloc(NULL);
	}

	if(!punch_attempt_list) {
		punch_attempt_list = list_alloc(free_punch_attempt);
	}

	if(!punch_timer.cb) {
		timeout_add(&punch_timer, tcppunch_timer_callback, NULL, &(struct timeval) {0, 100000});
	}
}

void tcppunch_exit(void) {
	timeout_del(&punch_timer);

	if(punch_attempt_list) {
		list_empty_list(punch_attempt_list);
	}

	if(punch_session_list) {
		for list_each(punch_session_t, session, punch_session_list) {
			free(session);
		}

		list_empty_list(punch_session_list);
	}

	tcppunch_mapping_reset();
}

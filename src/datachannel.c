/*
    datachannel.c -- TDC1 data channel protocol helpers
    Copyright (C) 2026 Guus Sliepen <guus@tinc-vpn.org>

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along
    with this program; if not, write to the Free Software Foundation, Inc.,
    51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
*/

#include "system.h"
#include "tls.h"
#include "transport.h"
#include "transport_proxy.h"
#include "websocket.h"

#include <inttypes.h>

#if defined(__linux__)
#include <sys/ioctl.h>
#include <linux/sockios.h>
#endif

#include "datachannel.h"
#include "multipath.h"
#include "endpoint.h"
#include "netutl.h"
#include "tcppunch.h"
#include "conf.h"
#include "control_common.h"
#include "logger.h"
#include "protocol.h"
#include "utils.h"
#include "xalloc.h"

static bool parse_hex64(const char *token, uint64_t *value) {
	if(strlen(token) != 16) {
		return false;
	}

	uint64_t result = 0;

	for(size_t i = 0; i < 16; i++) {
		char c = token[i];
		unsigned int digit;

		if(c >= '0' && c <= '9') {
			digit = (unsigned int)(c - '0');
		} else if(c >= 'a' && c <= 'f') {
			digit = (unsigned int)(c - 'a' + 10);
		} else {
			return false;
		}

		result = (result << 4) | digit;
	}

	*value = result;
	return true;
}

static bool split_preamble(char *line, char *token[6]) {
	char *p = line;

	for(size_t i = 0; i < 5; i++) {
		char *space = strchr(p, ' ');

		if(!space || space == p) {
			return false;
		}

		*space = 0;
		token[i] = p;
		p = space + 1;
	}

	if(!*p || strchr(p, ' ')) {
		return false;
	}

	token[5] = p;
	return true;
}

bool tdc1_parse_preamble(const char *line, size_t len, tdc1_preamble_t *out) {
	if(!line || !len || len > TDC1_PREAMBLE_MAX || line[len - 1] != '\n') {
		return false;
	}

	char buf[TDC1_PREAMBLE_MAX + 1];
	memcpy(buf, line, len);
	buf[len] = 0;
	buf[len - 1] = 0;

	char *token[6];

	if(!split_preamble(buf, token) || strcmp(token[0], "TDC1")) {
		return false;
	}

	tdc1_preamble_t parsed = {0};

	if(!strcmp(token[1], "direct")) {
		parsed.mode = TDC1_MODE_DIRECT;
	} else if(!strcmp(token[1], "trunk")) {
		parsed.mode = TDC1_MODE_TRUNK;
	} else {
		return false;
	}

	if(!parse_hex64(token[2], &parsed.session_id)) {
		return false;
	}

	if(strlen(token[3]) >= TDC1_NAME_MAX || strlen(token[4]) >= TDC1_NAME_MAX ||
	                !check_id(token[3]) || !check_id(token[4])) {
		return false;
	}

	if(!is_decimal(token[5])) {
		return false;
	}

	char *end = NULL;
	unsigned long stream_idx = strtoul(token[5], &end, 10);

	if(!end || *end || stream_idx > 7) {
		return false;
	}

	parsed.stream_idx = (unsigned int)stream_idx;
	strcpy(parsed.from_name, token[3]);
	strcpy(parsed.to_name, token[4]);

	if(out) {
		*out = parsed;
	}

	return true;
}

int tdc1_format_preamble(char *out, size_t outlen, const tdc1_preamble_t *preamble) {
	if(!out || !preamble || !check_id(preamble->from_name) || !check_id(preamble->to_name) || preamble->stream_idx > 7) {
		return -1;
	}

	const char *mode;

	switch(preamble->mode) {
	case TDC1_MODE_DIRECT:
		mode = "direct";
		break;

	case TDC1_MODE_TRUNK:
		mode = "trunk";
		break;

	default:
		return -1;
	}

	int len = snprintf(out, outlen, "TDC1 %s %016" PRIx64 " %s %s %u\n",
	                   mode, preamble->session_id, preamble->from_name, preamble->to_name, preamble->stream_idx);

	if(len < 0 || (size_t)len >= outlen || len > TDC1_PREAMBLE_MAX) {
		return -1;
	}

	return len;
}

bool tdc1_valid_frame_header(uint16_t len, uint8_t kind) {
	switch(kind) {
	case 0:
		return len >= sizeof(node_id_t) * 2 + SPTPS_DATAGRAM_OVERHEAD && len <= TDC1_MAX_PAYLOAD;

	case 1:
		return len == 13;

	default:
		return false;
	}
}

int tdc1_parse_frame(const uint8_t *data, size_t avail, uint16_t *payload_len, uint8_t *kind) {
	if(!data || avail < 3) {
		return 0;
	}

	uint16_t len = ((uint16_t)data[0] << 8) | data[1];
	uint8_t frame_kind = data[2];

	if(!tdc1_valid_frame_header(len, frame_kind)) {
		return -1;
	}

	if(avail < 3U + len) {
		return 0;
	}

	if(payload_len) {
		*payload_len = len;
	}

	if(kind) {
		*kind = frame_kind;
	}

	return 3 + len;
}

bool tdc1_queue_data_frame(size_t queued, size_t payload_len, size_t limit) {
	if(!tdc1_valid_frame_header((uint16_t)payload_len, TDC1_FRAME_DATA) || payload_len > UINT16_MAX) {
		return false;
	}

	size_t frame_len = payload_len + 3;

	if(frame_len > limit || queued > limit - frame_len) {
		return false;
	}

	return true;
}

static bool same_node_id(const node_id_t *a, const node_id_t *b) {
	return a && b && !memcmp(a, b, sizeof(node_id_t));
}

bool tdc1_punch_sptps_initiator(const char *self_name, const char *peer_name) {
	return self_name && peer_name && strcmp(self_name, peer_name) < 0;
}

bool tdc1_frame_direction_valid(datachannel_role_t role, const node_id_t *peer_id, const node_id_t *self_id, const node_id_t *to_id, const node_id_t *from_id, bool from_known, bool from_reachable, bool allow_transit) {
	switch(role) {
	case DC_ROLE_DIRECT:
		return same_node_id(from_id, peer_id) && same_node_id(to_id, self_id);

	case DC_ROLE_TRUNK_SERVER:
		if(allow_transit) {
			return from_known && from_reachable;
		}

		return same_node_id(from_id, peer_id);

	case DC_ROLE_TRUNK_CLIENT:
		return same_node_id(to_id, self_id) && from_known && from_reachable;

	default:
		return false;
	}
}


/* 本文件前半部分保持纯解析函数可独立单测；后半部分是事件驱动的数据通道实现。 */

typedef enum dc_state_t {
	DC_CONNECTING = 0,
	DC_WAIT_PEER_PREAMBLE,
	DC_WAIT_RESPONSE,
	DC_AUTHENTICATING,
	DC_ACTIVE,
} dc_state_t;

typedef struct datachannel_t {
	io_t io;
	int socket;
	transport_t *transport;         /* 非 NULL 时经传输链收发（TDC1 over WebSocket） */
	bool outgoing;
	datachannel_role_t role;
	dc_state_t state;
	unsigned int stream_idx;
	uint64_t session_id;
	uint64_t preamble_order;
	bool punch_initiator_known;
	bool punch_initiator_myself;
	node_id_t peer_id;
	char peer_name[TDC1_NAME_MAX];
	node_t *peer;
	ecdsa_t *peer_key;
	sptps_t sptps;
	bool sptps_started;
	buffer_t inbuf;
	buffer_t outbuf;
	time_t deadline;
	timeout_t timeout;
	bool write_error;
	bool close_pending;
	const char *close_reason;
	time_t last_rx;
	time_t last_keepalive;
	uint32_t keepalive_seq;
	uint64_t tx_drops;
	uint64_t rx_drops;
	uint64_t rx_bytes;
	uint64_t tx_bytes;
	time_t established;
	double tx_rate;                 /* §6.3 发送速率 EWMA B/s（1s 采样），队列控制输入 */
	uint64_t rate_last_bytes;       /* 上一采样 tx_bytes 基线 */
} datachannel_t;

static list_t *datachannel_list;
static uint64_t datachannel_preamble_sequence;
static bool datachannel_initialized;
static bool datachannel_shutdown;
static int datachannel_mode_global = 2; /* 0=no, 1=yes, 2=auto */
static int datachannel_streams_global = 1; /* P4 DataChannelStreams 全局值，1-8 */
static size_t datachannel_queue_bytes = 256 * 1024;
static int datachannel_target_delay_ms = 50;   /* §6.3 TargetQueueDelay 软阈值 ms */
static uint64_t datachannel_probe_floor = 128 * 1024; /* TCPProbeFloor B/s：速率未知时的下限 */
static size_t datachannel_relay_queue_bytes = 256 * 1024;
static bool datachannel_relay_enabled = true;
static bool datachannel_allow_transit = false;
static bool datachannel_tcp_keepalive = true;
static char *datachannel_tcp_congestion;
static bool dc_in_timeout_callback;
static unsigned int dc_io_depth;
static bool dc_suppress_trunk_retry;
static timeout_t datachannel_reaper_timeout;

static void dc_close(datachannel_t *dc, const char *reason);
static void datachannel_reaper_callback(void *data);
static void dc_schedule_reaper(void);
static void dc_schedule_trunk_retry(node_t *peer);
static bool dc_flush(datachannel_t *dc);
static void dc_timeout(void *data);
static bool dc_validate_accepted_peer(datachannel_t *dc, const char *name);
static void dc_retry_callback(void *data);
static void dc_start_peer(node_t *peer, datachannel_role_t role, unsigned int stream_idx);
static unsigned int dc_stream_count(node_t *peer);

static size_t sockaddr_len(const sockaddr_t *sa) {
	if(sa->sa.sa_family == AF_INET) {
		return sizeof(sa->in);
	}

	if(sa->sa.sa_family == AF_INET6) {
		return sizeof(sa->in6);
	}

	return sizeof(*sa);
}

static bool parse_size(const char *value, size_t *result) {
	if(!value || !*value) {
		return false;
	}

	char *end = NULL;
	unsigned long long number = strtoull(value, &end, 10);

	if(end == value) {
		return false;
	}

	unsigned long long multiplier = 1;

	if(*end) {
		if(end[1]) {
			return false;
		}

		switch(*end) {
		case 'k': case 'K': multiplier = 1024ULL; break;
		case 'm': case 'M': multiplier = 1024ULL * 1024ULL; break;
		case 'g': case 'G': multiplier = 1024ULL * 1024ULL * 1024ULL; break;
		default: return false;
		}
	}

	if(number > SIZE_MAX / multiplier) {
		return false;
	}

	*result = (size_t)(number * multiplier);
	return true;
}

size_t datachannel_queue_limit(void) {
	return datachannel_queue_bytes;
}

/* §6.3 内核未发送字节观测（Linux SIOCOUTQNSD 仅 notsent 口径）。
   不可用时返回 false：按设计要求降级为仅应用层限额并视为 estimate incomplete。 */
static bool dc_kernel_notsent(datachannel_t *dc, size_t *notsent) {
#if defined(__linux__) && defined(SIOCOUTQNSD)
	int v = 0;

	if(ioctl(dc->io.fd, SIOCOUTQNSD, &v) == 0 && v >= 0) {
		*notsent = (size_t)v;
		return true;
	}
#endif
	(void)dc;
	(void)notsent;
	return false;
}

/* §6.3 TCP 队列控制准入：delay 软上限（目标排队时延）与硬预算同时满足才接受。
   delay_queue_limit = min(QueueLimit, clamp(max(rate, ProbeFloor) * TargetDelay,
   4*TDC1_MAX_PAYLOAD, 1MB))。 */
static bool dc_delay_admit(datachannel_t *dc, size_t queued, size_t frame_bytes) {
	double rate = dc->tx_rate > (double)datachannel_probe_floor ? dc->tx_rate : (double)datachannel_probe_floor;
	size_t delay_limit = (size_t)(rate * datachannel_target_delay_ms / 1000.0);
	size_t floor4 = 4 * TDC1_MAX_PAYLOAD;

	if(delay_limit < floor4) {
		delay_limit = floor4;
	}

	if(delay_limit > 1024 * 1024) {
		delay_limit = 1024 * 1024;
	}

	if(delay_limit > datachannel_queue_bytes) {
		delay_limit = datachannel_queue_bytes;
	}

	size_t notsent = 0;
	bool have_notsent = dc_kernel_notsent(dc, &notsent);

	if(have_notsent && queued + notsent + frame_bytes > delay_limit) {
		return false;
	}

	return queued + frame_bytes <= datachannel_queue_bytes;
}

static const char *dc_mode_name(datachannel_role_t role);
static const char *dc_state_name(dc_state_t state);

bool dump_datachannels(connection_t *c) {
	if(datachannel_initialized) {
		for list_each(datachannel_t, dc, datachannel_list) {
			size_t queued = dc->outbuf.len - dc->outbuf.offset;
			send_request(c, "%d %d %s %s %s %u %zu %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %ld",
			             CONTROL, REQ_DUMP_DATACHANNELS,
			             dc->peer_name[0] ? dc->peer_name : "-", dc_mode_name(dc->role), dc_state_name(dc->state),
			             dc->stream_idx, queued, dc->rx_bytes, dc->tx_bytes, dc->rx_drops, dc->tx_drops, (long)dc->established);
		}
	}

	return send_request(c, "%d %d", CONTROL, REQ_DUMP_DATACHANNELS);
}

static void dc_copy_name(char *dst, size_t len, const char *src) {
	if(len) {
		snprintf(dst, len, "%s", src ? src : "");
	}
}

static void store_u32be(uint8_t *out, uint32_t value) {
	out[0] = (uint8_t)(value >> 24);
	out[1] = (uint8_t)(value >> 16);
	out[2] = (uint8_t)(value >> 8);
	out[3] = (uint8_t)value;
}

static void store_u64be(uint8_t *out, uint64_t value) {
	for(size_t i = 0; i < 8; i++) {
		out[i] = (uint8_t)(value >> (56 - i * 8));
	}
}

static uint32_t load_u32be(const uint8_t *in) {
	return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) | ((uint32_t)in[2] << 8) | in[3];
}

static uint64_t load_u64be(const uint8_t *in) {
	uint64_t value = 0;

	for(size_t i = 0; i < 8; i++) {
		value = (value << 8) | in[i];
	}

	return value;
}

static const char *dc_mode_name(datachannel_role_t role) {
	switch(role) {
	case DC_ROLE_DIRECT: return "direct";
	case DC_ROLE_TRUNK_SERVER: return "trunk-server";
	case DC_ROLE_TRUNK_CLIENT: return "trunk-client";
	default: return "unknown";
	}
}

static const char *dc_state_name(dc_state_t state) {
	switch(state) {
	case DC_CONNECTING: return "connecting";
	case DC_WAIT_PEER_PREAMBLE: return "wait-peer-preamble";
	case DC_WAIT_RESPONSE: return "wait-response";
	case DC_AUTHENTICATING: return "authenticating";
	case DC_ACTIVE: return "active";
	default: return "unknown";
	}
}

static bool datachannel_configured(void) {
	return datachannel_mode_global != 0;
}

bool datachannel_node_enabled(node_t *node) {
	int mode = node && node->datachannel_mode >= 0 ? node->datachannel_mode : datachannel_mode_global;
	return mode != 0;
}

static void dc_update_io(datachannel_t *dc) {
	int flags = IO_READ;

	if(dc->outbuf.len > dc->outbuf.offset || dc->state == DC_CONNECTING) {
		flags |= IO_WRITE;
	}

	if(dc->transport && (transport_want_events(dc->transport) & IO_WRITE)) {
		flags |= IO_WRITE;
	}

	io_set(&dc->io, flags);
}

static void free_datachannel(const void *data) {
	datachannel_t *dc = (datachannel_t *)data;

	if(!dc) {
		return;
	}

	io_del(&dc->io);
	timeout_del(&dc->timeout);

	if(dc->transport) {
		transport_free_chain(dc->transport);
		dc->transport = NULL;
		dc->socket = -1;
	} else if(dc->socket >= 0) {
		closesocket(dc->socket);
	}

	if(dc->sptps_started) {
		sptps_stop(&dc->sptps);
	}

	buffer_clear(&dc->inbuf);
	buffer_clear(&dc->outbuf);
	free(dc);
}

static void datachannel_reaper_callback(void *data) {
	(void)data;
	datachannel_periodic();
}

static void dc_schedule_reaper(void) {
	if(datachannel_initialized && !datachannel_reaper_timeout.cb) {
		timeout_add(&datachannel_reaper_timeout, datachannel_reaper_callback, NULL, &(struct timeval) {
			0, 0
		});
	}
}

static void dc_schedule_trunk_retry(node_t *peer) {
	if(!peer || peer->datachannel_retry.cb) {
		return;
	}

	static const int delays[] = {1, 2, 5, 15, 30, 30};
	unsigned int index = peer->datachannel_retry_delay >= 30 ? 5 : peer->datachannel_retry_delay >= 15 ? 4 : peer->datachannel_retry_delay >= 5 ? 3 : peer->datachannel_retry_delay >= 2 ? 2 : peer->datachannel_retry_delay >= 1 ? 1 : 0;
	peer->datachannel_retry_delay = delays[index];
	peer->datachannel_retry_role = DC_ROLE_TRUNK_CLIENT;
	struct timeval tv = {peer->datachannel_retry_delay, (suseconds_t)(jitter() % 250000)};
	timeout_add(&peer->datachannel_retry, dc_retry_callback, peer, &tv);
}

static bool dc_abnormal_close_needs_rst(const datachannel_t *dc, const char *reason) {
	if(!dc || dc->role != DC_ROLE_DIRECT || !dc->session_id || !reason) {
		return false;
	}

	/* 打洞固定四元组异常关闭时用 RST 立即释放，避免 60 秒 TIME_WAIT。
	   正常退流、冲突裁决与对端 FIN 不属于该例外。 */
	return strstr(reason, "timeout") || strstr(reason, "authentication failed") || strstr(reason, "write error");
}

static void dc_close_socket(datachannel_t *dc, bool reset) {
	if(dc->transport) {
		/* ws 链底层 raw 拥有 fd；RST 仅适用于裸 TCP 打洞通道，ws 直接正常关闭。 */
		(void)reset;
		transport_free_chain(dc->transport);
		dc->transport = NULL;
		dc->socket = -1;
		return;
	}

	if(dc->socket < 0) {
		return;
	}

#ifdef SO_LINGER
	if(reset) {
		struct linger linger = {
			.l_onoff = 1,
			.l_linger = 0,
		};
		setsockopt(dc->socket, SOL_SOCKET, SO_LINGER, (void *)&linger, sizeof(linger));
	}
#else
	(void)reset;
#endif

	closesocket(dc->socket);
	dc->socket = -1;
}

static void dc_close(datachannel_t *dc, const char *reason) {
	if(!dc) {
		return;
	}

	/* tinc 的 timeout_execute() 会在回调返回后继续访问当前 timeout_t。
	   因此 timeout 回调不能直接释放包含该 timeout_t 的 datachannel_t；
	   先关闭 fd/摘除 IO 并标记，随后由 periodic 回收。 */
	if(dc_in_timeout_callback || dc_io_depth) {
		dc->close_pending = true;
		dc->close_reason = reason;
		io_del(&dc->io);

		dc_close_socket(dc, dc_abnormal_close_needs_rst(dc, reason));
		dc_schedule_reaper();
		return;
	}

	if(reason) {
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Closing %s data channel to %s: %s", dc_mode_name(dc->role), dc->peer_name, reason);
	}

	node_t *peer = dc->peer;
	bool retry = dc->outgoing && dc->role == DC_ROLE_TRUNK_CLIENT && !datachannel_shutdown && !dc_suppress_trunk_retry;

	if(dc_abnormal_close_needs_rst(dc, reason)) {
		dc_close_socket(dc, true);
	}

	list_delete(datachannel_list, dc);

	if(retry && peer && peer->connection && datachannel_node_enabled(peer)) {
		dc_schedule_trunk_retry(peer);
	}
}

static void dc_send_keepalive(datachannel_t *dc, uint32_t seq, uint64_t tx_time_us, uint8_t is_reply) {
	uint8_t frame[16] = {0, 13, TDC1_FRAME_KEEPALIVE};
	store_u32be(frame + 3, seq);
	store_u64be(frame + 7, tx_time_us);
	frame[15] = is_reply;

	/* 保活帧享有 64B 独立预留：数据队列已满时仍可发送，
	   但连接异常积压时保活帧本身也不得无限增长。 */
	size_t limit = dc->role == DC_ROLE_TRUNK_SERVER ? datachannel_relay_queue_bytes : datachannel_queue_bytes;
	size_t queued = dc->outbuf.len - dc->outbuf.offset;

	if(queued <= limit + 64 - sizeof(frame)) {
		buffer_add(&dc->outbuf, (const char *)frame, sizeof(frame));
		dc_update_io(dc);
		dc_flush(dc);
	} else {
		dc->tx_drops++;
	}

	dc->last_keepalive = now.tv_sec;
}

static void dc_timeout(void *data) {
	datachannel_t *dc = data;
	dc_in_timeout_callback = true;

	if(dc->close_pending || dc->write_error) {
		dc_close(dc, dc->close_reason ? dc->close_reason : "socket write error");
		dc_in_timeout_callback = false;
		return;
	}

	if(dc->state == DC_ACTIVE) {
		if(!dc->last_rx) {
			dc->last_rx = now.tv_sec;
		}

		if(now.tv_sec - dc->last_rx > 45) {
			dc_close(dc, "data channel keepalive timeout");
			dc_in_timeout_callback = false;
			return;
		}

		if(now.tv_sec - dc->last_rx >= 15 && now.tv_sec - dc->last_keepalive >= 1) {
			uint64_t tx_time_us = (uint64_t)now.tv_sec * 1000000 + (uint64_t)now.tv_usec;
			dc_send_keepalive(dc, ++dc->keepalive_seq, tx_time_us, 0);
		}

		/* §6.3 发送速率 EWMA（alpha=0.25，周期 1s）：TCP 队列控制的 delivered_rate 输入。 */
		uint64_t inst = dc->tx_bytes - dc->rate_last_bytes;
		dc->rate_last_bytes = dc->tx_bytes;
		dc->tx_rate = dc->tx_rate > 0 ? dc->tx_rate * 0.75 + (double)inst * 0.25 : (double)inst;

		struct timeval tv = {1, 0};
		timeout_set(&dc->timeout, &tv);
		dc_in_timeout_callback = false;
		return;
	}

	if(dc->deadline && now.tv_sec >= dc->deadline) {
		dc_close(dc, dc->state == DC_AUTHENTICATING ? "SPTPS authentication timeout" : "TDC1 preamble timeout");
		dc_in_timeout_callback = false;
		return;
	}

	if(dc->deadline) {
		struct timeval tv = {dc->deadline - now.tv_sec, 0};
		timeout_set(&dc->timeout, &tv);
	}

	dc_in_timeout_callback = false;
}

static void dc_defer_close(datachannel_t *dc, const char *reason) {
	if(!dc || dc->close_pending) {
		return;
	}

	dc->close_pending = true;
	dc->close_reason = reason;
	struct timeval tv = {0, 0};
	timeout_set(&dc->timeout, &tv);
}

static void dc_retry_callback(void *data) {
	node_t *peer = data;
	timeout_del(&peer->datachannel_retry);
	int role = peer->datachannel_retry_role;
	peer->datachannel_retry_role = -1;

	if(role >= 0 && !datachannel_shutdown) {
		for(unsigned int i = 0; i < dc_stream_count(peer); i++) {
			dc_start_peer(peer, (datachannel_role_t)role, i);
		}
	}
}

static bool dc_flush(datachannel_t *dc) {
	if(dc->transport) {
		transport_flush(dc->transport);
	}

	while(dc->outbuf.len > dc->outbuf.offset) {
		ssize_t outlen;

		if(dc->transport) {
			size_t nwritten = 0;
			tr_result_t tr = transport_write(dc->transport, dc->outbuf.data + dc->outbuf.offset, dc->outbuf.len - dc->outbuf.offset, &nwritten);

			if(tr != TR_OK || !nwritten) {
				/* TR_WANT_READ 与 WANT_WRITE 同为暂时性背压（见 meta 写路径注释）。 */
				if(tr == TR_WANT_WRITE || tr == TR_WANT_READ || (tr == TR_OK && !nwritten)) {
					break;
				}

				dc->write_error = true;
				dc_defer_close(dc, "transport write error");
				return false;
			}

			outlen = (ssize_t)nwritten;
		} else {
			outlen = send(dc->socket, dc->outbuf.data + dc->outbuf.offset, dc->outbuf.len - dc->outbuf.offset, 0);

			if(outlen <= 0) {
				if(outlen < 0 && sockwouldblock(sockerrno)) {
					break;
				}

				dc->write_error = true;
				dc_defer_close(dc, outlen == 0 ? "socket closed while writing" : "socket write error");
				return false;
			}
		}

		dc->tx_bytes += (uint64_t)outlen;
		buffer_read(&dc->outbuf, (uint32_t)outlen);
	}

	dc_update_io(dc);
	return true;
}

static bool dc_queue_bytes(datachannel_t *dc, const void *data, size_t len) {
	buffer_add(&dc->outbuf, data, (uint32_t)len);
	dc_update_io(dc);
	return dc_flush(dc);
}

static void dc_set_nonblocking(int fd) {
#ifdef O_NONBLOCK
	int flags = fcntl(fd, F_GETFL);

	if(flags >= 0) {
		fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	}

#else
#ifdef HAVE_WINDOWS
	unsigned long arg = 1;
	ioctlsocket(fd, FIONBIO, &arg);
#endif
#endif
}

static void dc_configure_socket(int fd) {
	dc_set_nonblocking(fd);

	int one = 1;
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (void *)&one, sizeof(one));

	if(datachannel_tcp_keepalive) {
		setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, (void *)&one, sizeof(one));
#ifdef TCP_KEEPIDLE
		int idle = 30;
		setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, (void *)&idle, sizeof(idle));
#endif
#ifdef TCP_KEEPINTVL
		int interval = 10;
		setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, (void *)&interval, sizeof(interval));
#endif
	}

#ifdef TCP_NOTSENT_LOWAT
	int lowat = 16384;
	setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, (void *)&lowat, sizeof(lowat));
#else
	int sndbuf = 256 * 1024;
	setsockopt(fd, SOL_SOCKET, SO_SNDBUF, (void *)&sndbuf, sizeof(sndbuf));
#endif

#ifdef TCP_CONGESTION

	if(datachannel_tcp_congestion) {
		setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, datachannel_tcp_congestion, strlen(datachannel_tcp_congestion));
	}

#endif
}

static datachannel_t *dc_alloc(void) {
	datachannel_t *dc = xzalloc(sizeof(*dc));
	dc->socket = -1;
	list_insert_tail(datachannel_list, dc);
	struct timeval tv = {5, 0};
	timeout_add(&dc->timeout, dc_timeout, dc, &tv);
	return dc;
}

static bool dc_send_preamble(datachannel_t *dc) {
	tdc1_preamble_t preamble = {
		.mode = dc->role == DC_ROLE_DIRECT ? TDC1_MODE_DIRECT : TDC1_MODE_TRUNK,
		.session_id = dc->session_id,
		.stream_idx = dc->stream_idx,
	};
	/* 双方均声明自己的身份和期望对端身份。 */
	const char *from = myself->name;
	const char *to = dc->peer_name;

	dc_copy_name(preamble.from_name, sizeof(preamble.from_name), from);
	dc_copy_name(preamble.to_name, sizeof(preamble.to_name), to);

	char line[TDC1_PREAMBLE_MAX + 1];
	int len = tdc1_format_preamble(line, sizeof(line), &preamble);

	if(len < 0) {
		dc_close(dc, "could not format preamble");
		return false;
	}

	return dc_queue_bytes(dc, line, (size_t)len);
}

static bool dc_sptps_send(void *handle, uint8_t type, const void *data, size_t len) {
	(void)type;
	return dc_queue_bytes(handle, data, len);
}

static bool dc_receive_record(void *handle, uint8_t type, const void *data, uint16_t len) {
	datachannel_t *dc = handle;

	if(type == SPTPS_HANDSHAKE && !data && !len) {
		bool keep_new_channel = true;

		for list_each(datachannel_t, other, datachannel_list) {
			if(other == dc || other->close_pending || other->write_error || other->state != DC_ACTIVE || other->peer != dc->peer || other->role != dc->role || other->stream_idx != dc->stream_idx) {
				continue;
			}

			if(dc->role == DC_ROLE_DIRECT && dc->session_id && other->session_id) {
				if(dc->session_id != other->session_id) {
					bool new_wins;

					if(dc->punch_initiator_known && other->punch_initiator_known) {
						const char *new_initiator = dc->punch_initiator_myself ? myself->name : dc->peer_name;
						const char *old_initiator = other->punch_initiator_myself ? myself->name : dc->peer_name;
						new_wins = tcppunch_session_order_wins(new_initiator, dc->session_id, old_initiator, other->session_id);
					} else {
						new_wins = tcppunch_session_wins_for_peer(dc->peer, dc->session_id, other->session_id);
					}

					if(new_wins) {
						dc_defer_close(other, "punch session lost deterministic conflict");
						continue;
					}
				} else if(tdc1_punch_sptps_initiator(myself->name, dc->peer_name)) {
					/* 同一打洞会话的重复 TCP 连接由名字较小方单边裁决：
					   保留最先完成 TDC1 交换的连接。 */
					if(dc->preamble_order && other->preamble_order && dc->preamble_order < other->preamble_order) {
						dc_defer_close(other, "later duplicate punch connection lost tie-break");
						continue;
					}
				} else {
					/* 名字较大方不主动关闭同会话重复连接；等待名字较小方选择。 */
					continue;
				}
			}

			keep_new_channel = false;
			break;
		}

		dc->state = DC_ACTIVE;

		if(!keep_new_channel) {
			dc_defer_close(dc, "duplicate active data channel");
			return true;
		}

		dc->established = now.tv_sec;
		dc->last_rx = now.tv_sec;
		dc->deadline = 0;

		/* §6.2：通道（重）建立，到达测量通道更换 epoch 重新计数。 */
		if(dc->role == DC_ROLE_DIRECT && dc->peer) {
			mp_rx_channel_reset(dc->peer, MP_PATH_TDC1_BASE + (uint8_t)dc->stream_idx);
		}

		struct timeval tv = {1, 0};
		timeout_set(&dc->timeout, &tv);

		if(dc->peer) {
			dc->peer->datachannel_retry_delay = 0;
		}

		logger(DEBUG_CONNECTIONS, LOG_INFO, "Established %s data channel with %s", dc_mode_name(dc->role), dc->peer_name);

		if(dc->role == DC_ROLE_DIRECT && dc->session_id && dc->peer) {
			tcppunch_channel_active(dc->peer, dc->session_id, dc->stream_idx);
		}

		return true;
	}

	logger(DEBUG_PROTOCOL, LOG_WARNING, "Unexpected SPTPS application record on data channel to %s", dc->peer_name);
	return false;
}

static bool dc_validate_peer_preamble(datachannel_t *dc, const tdc1_preamble_t *p) {
	if(!dc->outgoing) {
		dc->role = p->mode == TDC1_MODE_TRUNK ? DC_ROLE_TRUNK_SERVER : DC_ROLE_DIRECT;
	}

	if(!dc->peer && !dc_validate_accepted_peer(dc, p->from_name)) {
		return false;
	}

	tdc1_mode_t expected_mode = dc->role == DC_ROLE_DIRECT ? TDC1_MODE_DIRECT : TDC1_MODE_TRUNK;

	if(p->mode != expected_mode) {
		return false;
	}

	/* P4：入站通道采用对端前导行的流编号（0-7），出站通道必须与拨号流一致。
	   打洞会话的非零 stream 仍由 tcppunch_validate_punch_session 约束。 */
	if(!dc->outgoing) {
		dc->stream_idx = p->stream_idx;
	} else if(p->stream_idx != dc->stream_idx) {
		return false;
	}

	/* 非零 session 只允许属于当前打洞会话；被动侧在验证通过后采用对端 session。 */
	if(p->session_id) {
		if(!dc->peer || !tcppunch_validate_punch_session(dc->peer, p->session_id, p->stream_idx)) {
			return false;
		}

		if(!dc->outgoing && dc->session_id == 0) {
			dc->session_id = p->session_id;
		}
	}

	if(p->session_id != dc->session_id) {
		return false;
	}

	if(p->session_id) {
		dc->punch_initiator_known = tcppunch_session_initiator_is_myself(dc->peer, p->session_id, p->stream_idx, &dc->punch_initiator_myself);
	}

	if(strcmp(p->to_name, myself->name) || strcmp(p->from_name, dc->peer_name)) {
		return false;
	}

	if(dc->role == DC_ROLE_TRUNK_SERVER && (tunnelserver || !datachannel_relay_enabled || !dc->peer)) {
		return false;
	}

	return true;
}

static void dc_make_label(datachannel_t *dc, bool initiator, char *label, size_t len) {
	const char *mode = dc->role == DC_ROLE_DIRECT ? "direct" : "trunk";
	const char *initiator_name = initiator ? myself->name : dc->peer_name;
	const char *responder_name = initiator ? dc->peer_name : myself->name;
	snprintf(label, len, "tinc data channel %s %s %s %u", mode, initiator_name, responder_name, dc->stream_idx);
}

static bool dc_start_sptps(datachannel_t *dc) {
	if(!dc->peer_key || !myself->connection || !myself->connection->ecdsa) {
		dc_close(dc, "missing Ed25519 key");
		return false;
	}

	bool initiator = dc->session_id ? tdc1_punch_sptps_initiator(myself->name, dc->peer_name) : dc->outgoing;
	char label[512];
	dc_make_label(dc, initiator, label, sizeof(label));

	if(!sptps_start(&dc->sptps, dc, initiator, false, myself->connection->ecdsa, dc->peer_key,
	                 label, strlen(label), dc_sptps_send, dc_receive_record)) {
		dc_close(dc, "could not start SPTPS");
		return false;
	}

	dc->sptps_started = true;
	dc->state = DC_AUTHENTICATING;
	dc->deadline = now.tv_sec + 10;
	struct timeval tv = {10, 0};
	timeout_set(&dc->timeout, &tv);
	return true;
}

static bool dc_process_preamble_bytes(datachannel_t *dc) {
	char *base = dc->inbuf.data + dc->inbuf.offset;
	size_t avail = dc->inbuf.len - dc->inbuf.offset;
	char *newline = memchr(base, '\n', avail);

	if(!newline) {
		if(avail > TDC1_PREAMBLE_MAX) {
			dc_close(dc, "overlong TDC1 preamble");
			return false;
		}

		return true;
	}

	size_t line_len = (size_t)(newline - base) + 1;

	if(line_len > TDC1_PREAMBLE_MAX) {
		dc_close(dc, "overlong TDC1 preamble");
		return false;
	}

	tdc1_preamble_t preamble;

	if(!tdc1_parse_preamble(base, line_len, &preamble)) {
		dc_close(dc, "malformed TDC1 preamble");
		return false;
	}

	if(!dc_validate_peer_preamble(dc, &preamble)) {
		logger(DEBUG_PROTOCOL, LOG_DEBUG, "Rejecting TDC1 preamble from %s mode %d session %llx stream %u localstate %d role %d", preamble.from_name, preamble.mode, (unsigned long long)preamble.session_id, preamble.stream_idx, dc->state, dc->role);
		dc_close(dc, "invalid TDC1 preamble");
		return false;
	}

	if(dc->role == DC_ROLE_DIRECT && dc->session_id) {
		dc->preamble_order = ++datachannel_preamble_sequence;

		if(tdc1_punch_sptps_initiator(myself->name, dc->peer_name)) {
			for list_each(datachannel_t, other, datachannel_list) {
				if(other == dc || other->close_pending || other->write_error || other->peer != dc->peer ||
				                other->role != DC_ROLE_DIRECT || other->stream_idx != dc->stream_idx ||
				                other->session_id != dc->session_id || !other->preamble_order) {
					continue;
				}

				logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Closing later duplicate punch connection to %s session %llx", dc->peer_name, (unsigned long long)dc->session_id);
				dc_close(dc, "duplicate punch connection lost tie-break");
				return false;
			}
		}
	}

	/* 合法 TDC1 前导行本身也是对端支持数据通道能力的独立确认。 */
	if(dc->peer) {
		dc->peer->cap_confirmed_mask |= OPTION_DATACHANNEL;
	}

	buffer_read(&dc->inbuf, (uint32_t)line_len);

	if(!dc->outgoing && !dc_send_preamble(dc)) {
		return false;
	}

	if(!dc_start_sptps(dc)) {
		return false;
	}

	/* 前导行后的 tail bytes 可能已经是 SPTPS KEX，外层循环会立即移交。 */
	return true;
}

static void dc_deliver_frame(datachannel_t *dc, const uint8_t *payload, size_t len) {
	if(len < sizeof(node_id_t) * 2 + 1) {
		dc->rx_drops++;
		return;
	}

	const node_id_t *to_id = (const node_id_t *)payload;
	const node_id_t *from_id = (const node_id_t *)(payload + sizeof(node_id_t));
	const uint8_t *datagram = payload + sizeof(node_id_t) * 2;
	size_t datagram_len = len - sizeof(node_id_t) * 2;

	node_t *from = lookup_node_id(from_id);
	bool to_self = !memcmp(to_id, &myself->id, sizeof(node_id_t));

	if(!tdc1_frame_direction_valid(dc->role, &dc->peer_id, &myself->id, to_id, from_id, from != NULL, from && from->status.reachable, datachannel_allow_transit)) {
		dc->rx_drops++;
		logger(DEBUG_PROTOCOL, LOG_WARNING, "Dropped misbound %s data channel frame from %s", dc_mode_name(dc->role), dc->peer_name);
		return;
	}

	if(!from) {
		dc->rx_drops++;
		return;
	}

	if(to_self) {
		/* §6.2 到达路径作用域：标记本帧经由的 TDC1 流，供测量/回复 adapter 定位。 */
		mp_arrival_path_id = MP_PATH_TDC1_BASE + (int)dc->stream_idx;
		receive_sptps_datagram(from, myself, datagram, datagram_len);
		mp_arrival_path_id = MP_PATH_UDP_DIRECT;
		return;
	}

	if(dc->role != DC_ROLE_TRUNK_SERVER) {
		dc->rx_drops++;
		return;
	}

	node_t *to = lookup_node_id(to_id);

	if(!to || !to->status.reachable) {
		dc->rx_drops++;
		return;
	}

	bool relayed = false;

	for list_each(datachannel_t, out, datachannel_list) {
		if(out != dc && !out->close_pending && !out->write_error && out->state == DC_ACTIVE && out->role == DC_ROLE_TRUNK_SERVER && out->peer == to) {
			uint8_t header[3] = {(uint8_t)(len >> 8), (uint8_t)len, TDC1_FRAME_DATA};
			size_t queued = out->outbuf.len - out->outbuf.offset;

			if(!tdc1_queue_data_frame(queued, len, datachannel_relay_queue_bytes)) {
				out->tx_drops++;
			} else {
				buffer_add(&out->outbuf, (const char *)header, sizeof(header));
				buffer_add(&out->outbuf, (const char *)payload, (uint32_t)len);
				dc_update_io(out);
				dc_flush(out);
				relayed = true;
			}

			break;
		}
	}

	if(!relayed && !tunnelserver && to->nexthop && to->nexthop->connection && (to->nexthop->connection->protocol_minor >= 7)) {
		relayed = send_sptps_tcppacket(to->nexthop->connection, payload, len);
	}

	if(!relayed) {
		dc->rx_drops++;
	}
}

static bool dc_process_frames(datachannel_t *dc) {
	for(;;) {
		size_t avail = dc->inbuf.len - dc->inbuf.offset;

		if(avail < 3) {
			return true;
		}

		uint8_t *base = (uint8_t *)(dc->inbuf.data + dc->inbuf.offset);
		uint16_t len = 0;
		uint8_t kind = 0;
		int frame_len = tdc1_parse_frame(base, avail, &len, &kind);

		if(frame_len < 0) {
			dc_close(dc, "invalid TDC1 frame header");
			return false;
		}

		if(!frame_len) {
			return true;
		}

		uint8_t *frame = (uint8_t *)buffer_read(&dc->inbuf, (uint32_t)frame_len);

		if(!frame) {
			return true;
		}

		dc->rx_bytes += 3U + len;
		dc->last_rx = now.tv_sec;

		if(kind == TDC1_FRAME_DATA) {
			dc_deliver_frame(dc, frame + 3, len);
		} else if(kind == TDC1_FRAME_KEEPALIVE && len == 13) {
			uint8_t *payload = frame + 3;

			if(!payload[12] && now.tv_sec - dc->last_keepalive >= 1) {
				dc_send_keepalive(dc, load_u32be(payload), load_u64be(payload + 4), 1);
			}
		}
	}

	return true;
}

static size_t dc_input_capacity(const datachannel_t *dc) {
	if(dc->state == DC_WAIT_PEER_PREAMBLE || dc->state == DC_WAIT_RESPONSE) {
		return TDC1_PREAMBLE_MAX;
	}

	if(dc->state == DC_AUTHENTICATING) {
		return 4096;
	}

	return 3 + TDC1_MAX_PAYLOAD;
}

static void dc_process_input(datachannel_t *dc) {
	for(;;) {
		size_t avail = dc->inbuf.len - dc->inbuf.offset;

		if(!avail) {
			return;
		}

		if(dc->state == DC_WAIT_PEER_PREAMBLE || dc->state == DC_WAIT_RESPONSE) {
			if(!dc_process_preamble_bytes(dc)) {
				return;
			}

			if(dc->state == DC_WAIT_PEER_PREAMBLE || dc->state == DC_WAIT_RESPONSE) {
				return;
			}

			continue;
		}

		if(dc->state == DC_AUTHENTICATING) {
			size_t consumed = sptps_receive_data(&dc->sptps, dc->inbuf.data + dc->inbuf.offset, avail);

			if(!consumed) {
				dc_close(dc, "SPTPS authentication failed");
				return;
			}

			buffer_read(&dc->inbuf, (uint32_t)consumed);

			if(dc->state == DC_ACTIVE) {
				if(dc->sptps_started) {
					sptps_stop(&dc->sptps);
					dc->sptps_started = false;
				}
			}

			/* sptps_receive_data 单次最多处理一条记录；合并到达的后续记录
			   必须继续循环消费，否则锁步握手双方互等新数据而死锁。 */
			continue;
		}

		if(dc->state == DC_ACTIVE) {
			dc_process_frames(dc);
			return;
		}

		return;
	}
}

static void dc_handle_io_inner(datachannel_t *dc, int flags) {
	if(dc->state == DC_CONNECTING) {
		if(send(dc->socket, NULL, 0, 0) != 0) {
			if(sockwouldblock(sockerrno)) {
				return;
			}

			int socket_error = 0;

			if(!socknotconn(sockerrno)) {
				socket_error = sockerrno;
			} else {
				socklen_t len = sizeof(socket_error);
				getsockopt(dc->socket, SOL_SOCKET, SO_ERROR, (void *)&socket_error, &len);
			}

			dc_close(dc, sockstrerror(socket_error ? socket_error : ECONNREFUSED));
			return;
		}

		if(dc->transport && !transport_chain_handshake_done(dc->transport)) {
			/* 与 meta 相同的多层连续推进：proxy/tls/ws 链不在层间死锁。 */
			for(int guard = 0; guard < 8 && !transport_chain_handshake_done(dc->transport); guard++) {
				transport_t *layer = transport_chain_incomplete_layer(dc->transport);
				tr_result_t tr = transport_handshake_step(layer);

				if(tr == TR_ERR || tr == TR_EOF) {
					dc_close(dc, "transport handshake failed");
					return;
				}

				if(tr == TR_WANT_READ || tr == TR_WANT_WRITE) {
					dc_update_io(dc);
					return;
				}
			}

			if(!transport_chain_handshake_done(dc->transport)) {
				dc_update_io(dc);
				return;
			}

			logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Data channel WebSocket upgrade to %s completed", dc->peer_name);
		}

		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Data channel socket to %s connected, sending TDC1 preamble", dc->peer_name);
		dc->state = DC_WAIT_RESPONSE;
		dc->deadline = now.tv_sec + 5;
		struct timeval tv = {5, 0};
		timeout_set(&dc->timeout, &tv);

		if(!dc_send_preamble(dc)) {
			return;
		}
	}

	if((flags & IO_WRITE) && dc->outbuf.len > dc->outbuf.offset) {
		if(!dc_flush(dc)) {
			return;
		}
	}

	if(flags & IO_READ) {
		char buf[16384];
		size_t avail = dc->inbuf.len - dc->inbuf.offset;
		size_t capacity = dc_input_capacity(dc);

		if(avail >= capacity) {
			dc_close(dc, "TDC1 input buffer overflow");
			return;
		}

		size_t wanted = capacity - avail;

		if(wanted > sizeof(buf)) {
			wanted = sizeof(buf);
		}

		ssize_t inlen;

		if(dc->transport) {
			size_t nread = 0;
			tr_result_t tr = transport_read(dc->transport, buf, wanted, &nread);

			if(tr == TR_WANT_READ) {
				return;
			}

			if(tr != TR_OK || !nread) {
				dc_close(dc, tr == TR_EOF ? "connection closed" : "transport read error");
				return;
			}

			inlen = (ssize_t)nread;
		} else {
			inlen = recv(dc->socket, buf, wanted, 0);

			if(inlen <= 0) {
				if(inlen < 0 && sockwouldblock(sockerrno)) {
					return;
				}

				dc_close(dc, inlen == 0 ? "connection closed" : sockstrerror(sockerrno));
				return;
			}
		}

		buffer_add(&dc->inbuf, buf, (uint32_t)inlen);
		dc_process_input(dc);
		return;
	}

	dc_update_io(dc);
}

/* tinc 的 IO 事件循环在回调返回后不再访问 io 节点，但本函数的调用链会在
   dc_close 之后继续读取 datachannel_t；因此回调期间关闭一律延迟到 reaper。 */
static void dc_handle_io(void *data, int flags) {
	datachannel_t *dc = data;
	dc_io_depth++;
	dc_handle_io_inner(dc, flags);
	dc_io_depth--;
}

static datachannel_t *dc_find(node_t *peer, datachannel_role_t role, unsigned int stream_idx, bool active_only) {
	for list_each(datachannel_t, dc, datachannel_list) {
		if(dc->close_pending || dc->write_error) {
			continue;
		}

		if(dc->peer == peer && dc->role == role && dc->stream_idx == stream_idx && (!active_only || dc->state == DC_ACTIVE)) {
			return dc;
		}
	}

	return NULL;
}

/* P4：到该邻居应维护的并行流数（host 覆盖优先，否则全局），钳制 1-8。 */
static unsigned int dc_stream_count(node_t *peer) {
	int v = peer && peer->datachannel_streams >= 0 ? peer->datachannel_streams : datachannel_streams_global;

	if(v < 1) {
		return 1;
	}

	if(v > 8) {
		return 8;
	}

	return (unsigned int)v;
}

static void dc_start_peer(node_t *peer, datachannel_role_t role, unsigned int stream_idx) {
	if(!peer || datachannel_shutdown || !datachannel_node_enabled(peer) || !peer->connection || stream_idx > 7 || dc_find(peer, role, stream_idx, false)) {
		return;
	}

	if(role == DC_ROLE_TRUNK_CLIENT && peer == myself) {
		return;
	}

	sockaddr_t target = {0};
	bool have_target = false;

	if(peer->connection->outgoing && peer->connection->address.sa.sa_family != AF_UNKNOWN) {
		/* 出站 meta 连接记录的是对端真实 TCP 端口。 */
		target = peer->connection->address;
		have_target = true;
	} else if(peer->connection->edge) {
		/* 入站 meta 的对端端口是临时端口，只能使用公告的节点端口。 */
		target = peer->connection->edge->address;
		have_target = true;
	}

	if(!have_target || (!peer->ecdsa && !node_read_ecdsa_public_key(peer))) {
		return;
	}

	/* 代理策略（与 meta 一致）：http/socks4/socks5 时连代理地址、CONNECT 最终目标；
	   exec 不派生主动 TDC1（多流无法复制 pipe 进程语义）；打洞接管的 fd 不走此路径。 */
	bool use_proxy = proxytype == PROXY_HTTP || proxytype == PROXY_SOCKS4 || proxytype == PROXY_SOCKS5;

	if(proxytype == PROXY_EXEC) {
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Not deriving active data channel to %s over exec proxy", peer->name);
		return;
	}

	sockaddr_t dial = target;
	struct addrinfo *proxyai = NULL;

	if(use_proxy) {
		if(proxytype == PROXY_SOCKS4 && target.sa.sa_family != AF_INET) {
			return;     /* SOCKS4 仅 IPv4 目标：本候选不适用 */
		}

		proxyai = str2addrinfo(proxyhost, proxyport, SOCK_STREAM);

		if(!proxyai) {
			logger(DEBUG_CONNECTIONS, LOG_ERR, "Could not resolve proxy address for data channel to %s", peer->name);

			if(role == DC_ROLE_TRUNK_CLIENT) {
				dc_schedule_trunk_retry(peer);
			}

			return;
		}

		memcpy(&dial, proxyai->ai_addr, proxyai->ai_addrlen <= sizeof(dial) ? proxyai->ai_addrlen : sizeof(dial));
	}

	int fd = socket(dial.sa.sa_family, SOCK_STREAM, IPPROTO_TCP);

	if(fd < 0) {
		if(proxyai) {
			freeaddrinfo(proxyai);
		}

		if(role == DC_ROLE_TRUNK_CLIENT) {
			dc_schedule_trunk_retry(peer);
		}

		return;
	}

	dc_configure_socket(fd);

	if(connect(fd, &dial.sa, (socklen_t)sockaddr_len(&dial)) && !sockinprogress(sockerrno)) {
		closesocket(fd);

		if(proxyai) {
			freeaddrinfo(proxyai);
		}

		if(role == DC_ROLE_TRUNK_CLIENT) {
			dc_schedule_trunk_retry(peer);
		}

		return;
	}

	if(proxyai) {
		freeaddrinfo(proxyai);
	}

	datachannel_t *dc = dc_alloc();
	dc->socket = fd;
	dc->outgoing = true;
	dc->role = role;
	dc->stream_idx = stream_idx;
	dc->state = DC_CONNECTING;
	dc->peer = peer;
	dc->peer_key = peer->ecdsa;
	dc->peer_id = peer->id;

	bool dc_want_ws = (peer->connection->ep_scheme == EP_WS || peer->connection->ep_scheme == EP_WSS) && peer->connection->ep_host;

	/* 裸 TDC1 + 代理：顶层即 proxy 层（CONNECT 最终目标后直发前导行）。 */
	if(use_proxy && !dc_want_ws) {
		transport_t *raw = transport_raw_new(fd);
		dc->transport = transport_proxy_new(raw, proxytype, proxyuser, proxypass, &target);

		if(!dc->transport) {
			logger(DEBUG_CONNECTIONS, LOG_ERR, "Could not create proxy transport for data channel to %s", peer->name);
			transport_free_chain(raw);
			dc->socket = -1;
			dc_close(dc, "proxy setup failed");
			return;
		}
	}

	/* meta 连接本身经 ws 时，数据通道同样走 ws（防火墙后 only-80/443 场景）。
	   复用 meta 连接的 host/path；ws 升级完成后才发送 TDC1 前导行。 */
	if(dc_want_ws) {
		bool wss = peer->connection->ep_scheme == EP_WSS;
		char *port = NULL;
		sockaddr2str(&target, NULL, &port);
		transport_t *raw = transport_raw_new(fd);
		transport_t *lower = raw;

		/* 链顺序 ws -> tls -> proxy -> raw：代理协商在最底层先行。 */
		if(use_proxy) {
			transport_t *px = transport_proxy_new(lower, proxytype, proxyuser, proxypass, &target);

			if(!px) {
				logger(DEBUG_CONNECTIONS, LOG_ERR, "Could not create proxy transport for data channel to %s", peer->name);
				transport_free_chain(raw);
				dc->socket = -1;
				free(port);
				dc_close(dc, "proxy setup failed");
				return;
			}

			lower = px;
		}

		if(wss) {
			/* 读取对端 host 配置中的 CA/调试开关（与 meta 出站一致）。 */
			char *ca_file = NULL;
			bool insecure = false;
			splay_tree_t *cfg_tree = create_configuration();

			if(read_host_config(cfg_tree, peer->name, false)) {
				get_config_string(lookup_config(cfg_tree, "WebSocketCAFile"), &ca_file);
				get_config_bool(lookup_config(cfg_tree, "WebSocketInsecure"), &insecure);
			}

			/* host 配置缺省时回退全局 server 配置。 */
			if(!ca_file) {
				get_config_string(lookup_config(&config_tree, "WebSocketCAFile"), &ca_file);
			}

			if(!insecure) {
				get_config_bool(lookup_config(&config_tree, "WebSocketInsecure"), &insecure);
			}

			lower = transport_tls_client_new(lower, peer->connection->ep_host, ca_file, insecure);
			free(ca_file);
			exit_configuration(cfg_tree);

			if(!lower) {
				logger(DEBUG_CONNECTIONS, LOG_ERR, "Could not create TLS transport for data channel to %s", peer->name);
				transport_free_chain(raw);
				dc->socket = -1;
				free(port);
				dc_close(dc, "TLS setup failed");
				return;
			}
		}

		dc->transport = transport_ws_client_new(lower, peer->connection->ep_host,
		                                        port ? port : (wss ? "443" : "80"),
		                                        peer->connection->ep_path ? peer->connection->ep_path : "/", NULL, NULL);
		free(port);

		if(websocket_ping_interval > 0) {
			transport_ws_set_ping_interval(dc->transport, websocket_ping_interval);
		}
	}
	dc_copy_name(dc->peer_name, sizeof(dc->peer_name), peer->name);
	dc->deadline = now.tv_sec + 5;
	io_add(&dc->io, dc_handle_io, dc, fd, IO_READ | IO_WRITE);

	logger(DEBUG_CONNECTIONS, LOG_INFO, "Trying to establish %s data channel to %s", dc_mode_name(role), peer->name);
}

bool datachannel_adopt_punched(node_t *peer, uint64_t session_id, unsigned int stream_idx, int fd) {
	if(!peer || !session_id || stream_idx != 0 || fd < 0 || datachannel_shutdown || !datachannel_node_enabled(peer)) {
		if(fd >= 0) {
			closesocket(fd);
		}

		return false;
	}

	if(!peer->ecdsa && !node_read_ecdsa_public_key(peer)) {
		closesocket(fd);
		return false;
	}

	dc_configure_socket(fd);

	datachannel_t *dc = dc_alloc();
	dc->socket = fd;
	dc->outgoing = true;
	dc->role = DC_ROLE_DIRECT;
	dc->state = DC_CONNECTING;
	dc->stream_idx = stream_idx;
	dc->session_id = session_id;
	dc->punch_initiator_known = tcppunch_session_initiator_is_myself(peer, session_id, stream_idx, &dc->punch_initiator_myself);
	dc->peer = peer;
	dc->peer_key = peer->ecdsa;
	dc->peer_id = peer->id;
	dc_copy_name(dc->peer_name, sizeof(dc->peer_name), peer->name);
	dc->deadline = now.tv_sec + 5;
	io_add(&dc->io, dc_handle_io, dc, fd, IO_READ | IO_WRITE);
	logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Adopted punched data channel socket for %s session %llx", peer->name, (unsigned long long)session_id);
	return true;
}

static bool dc_validate_accepted_peer(datachannel_t *dc, const char *name) {
	node_t *peer = lookup_node((char *)name);

	if(!peer || !datachannel_node_enabled(peer) || (!peer->ecdsa && !node_read_ecdsa_public_key(peer))) {
		return false;
	}

	dc->peer = peer;
	dc->peer_key = peer->ecdsa;
	dc->peer_id = peer->id;
	dc_copy_name(dc->peer_name, sizeof(dc->peer_name), peer->name);
	return true;
}

datachannel_sniff_result_t datachannel_sniff(connection_t *c) {
	if(!c || c->outgoing || c->status.control || c->node || c->edge || c->inbuf.len) {
		return DC_SNIFF_META;
	}

	uint8_t peekbuf[6];
	ssize_t len = recv(c->socket, peekbuf, sizeof(peekbuf), MSG_PEEK);

	if(len < 0) {
		return sockwouldblock(sockerrno) ? DC_SNIFF_NOTREADY : DC_SNIFF_META;
	}

	if(len == 0) {
		return DC_SNIFF_META;
	}

	bool newline = memchr(peekbuf, '\n', (size_t)len) != NULL;

	if(len < 6 && !newline) {
		return DC_SNIFF_NOTREADY;
	}

	if(len < 5 || memcmp(peekbuf, "TDC1 ", 5)) {
		return DC_SNIFF_META;
	}

	datachannel_t *dc = dc_alloc();
	dc->socket = c->socket;
	dc->outgoing = false;
	dc->role = DC_ROLE_DIRECT; /* 前导行验证后按 mode 修正。 */
	dc->state = DC_WAIT_PEER_PREAMBLE;
	dc->deadline = now.tv_sec + 5;

	/* fd 所有权移交 dc：传输链（handle_meta_io 握手门可能已预建 raw 层）
	   必须先摘除该 fd，否则 free_connection 的 transport_free_chain 会关闭它。 */
	if(c->transport) {
		transport_detach_fd(c->transport, c->socket);
	}

	c->socket = -1;
	connection_del(c);

	io_add(&dc->io, dc_handle_io, dc, dc->socket, IO_READ);
	logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Accepted incoming TDC1 data channel probe");
	return DC_SNIFF_CONVERTED;
}

/* ws 升级后内部递归嗅探命中 TDC1：窃取连接的 transport 链与已预读字节移交 dc。
   与裸 TCP 转换的差异仅在于字节流经 ws 解帧层，TDC1 前导/认证/帧格式不变。 */
datachannel_sniff_result_t datachannel_convert_ws(connection_t *c) {
	if(!c || !c->transport) {
		return DC_SNIFF_META;
	}

	datachannel_t *dc = dc_alloc();
	dc->socket = c->socket;
	dc->transport = c->transport;
	dc->outgoing = false;
	dc->role = DC_ROLE_DIRECT; /* 前导行验证后按 mode 修正。 */
	dc->state = DC_WAIT_PEER_PREAMBLE;
	dc->deadline = now.tv_sec + 5;

	size_t prelen = c->inbuf.len - c->inbuf.offset;

	if(prelen) {
		buffer_add(&dc->inbuf, c->inbuf.data + c->inbuf.offset, prelen);
	}

	c->socket = -1;
	c->transport = NULL;
	connection_del(c);

	io_add(&dc->io, dc_handle_io, dc, dc->socket, IO_READ);
	logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Accepted incoming TDC1 data channel over WebSocket");

	/* 前导行字节可能已随升级请求同帧到达，立即处理避免停摆。 */
	if(prelen) {
		dc_process_input(dc);
	}

	return DC_SNIFF_CONVERTED;
}

void datachannel_peer_connected(node_t *peer) {
	if(!peer || peer == myself || !datachannel_node_enabled(peer)) {
		return;
	}

	bool connectto = false;

	for list_each(outgoing_t, outgoing, &outgoing_list) {
		if(outgoing->node == peer) {
			connectto = true;
			break;
		}
	}

	logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Data channel peer evaluation for %s: via %d connectto %d mode %d global %d caps %x", peer->name, peer->datachannel_via, connectto, peer->datachannel_mode, datachannel_mode_global, peer->cap_confirmed_mask);

	int mode = peer->datachannel_mode >= 0 ? peer->datachannel_mode : datachannel_mode_global;

	if(!(peer->cap_confirmed_mask & OPTION_DATACHANNEL)) {
		return;
	}

	/* 显式 DataChannelVia 始终表示可信中继；auto 下的 ConnectTo 邻居也自动维护 Trunk。
	   用户显式设置 DataChannel=yes 时，非中继直连邻居优先建立 direct 数据通道。 */
	datachannel_role_t role;
	bool start = false;

	if(peer->datachannel_via || (connectto && mode == 2)) {
		role = DC_ROLE_TRUNK_CLIENT;
		start = true;
	} else if(mode == 1 && peer->connection->outgoing) {
		role = DC_ROLE_DIRECT;
		start = true;
	}

	if(start) {
		unsigned int streams = dc_stream_count(peer);

		for(unsigned int i = 0; i < streams; i++) {
			dc_start_peer(peer, role, i);
		}
	}
}

void datachannel_periodic(void) {
	if(!datachannel_initialized) {
		return;
	}

	for list_each(datachannel_t, dc, datachannel_list) {
		if(dc->close_pending || dc->write_error) {
			dc_close(dc, dc->close_reason ? dc->close_reason : "socket write error");
		}
	}
}

void datachannel_peer_disconnected(node_t *peer) {
	if(!peer) {
		return;
	}

	timeout_del(&peer->datachannel_retry);
	peer->datachannel_retry_role = -1;
	peer->datachannel_retry_delay = 0;
	dc_suppress_trunk_retry = true;

	for list_each(datachannel_t, dc, datachannel_list) {
		if(dc->peer == peer && dc->role == DC_ROLE_TRUNK_CLIENT) {
			dc_close(dc, "meta connection closed");
		}
	}

	dc_suppress_trunk_retry = false;
}

/* 同角色多条 ACTIVE 流间按最少排队字节选择，天然在并行流上均衡负载。 */
static datachannel_t *dc_pick_stream(node_t *peer, datachannel_role_t role) {
	datachannel_t *best = NULL;
	size_t best_queued = 0;

	for list_each(datachannel_t, dc, datachannel_list) {
		if(dc->close_pending || dc->write_error || dc->state != DC_ACTIVE || dc->role != role) {
			continue;
		}

		if(peer && dc->peer != peer) {
			continue;
		}

		size_t queued = dc->outbuf.len - dc->outbuf.offset;

		if(!best || queued < best_queued) {
			best = dc;
			best_queued = queued;
		}
	}

	return best;
}

static datachannel_t *dc_find_path(node_t *to) {
	if(!to || !datachannel_configured()) {
		return NULL;
	}

	datachannel_t *dc = dc_pick_stream(to, DC_ROLE_DIRECT);

	if(!dc) {
		dc = dc_pick_stream(to, DC_ROLE_TRUNK_SERVER);
	}

	if(!dc) {
		dc = dc_pick_stream(NULL, DC_ROLE_TRUNK_CLIENT);
	}

	return dc;
}

void datachannel_abort_punch_incomplete(node_t *peer, uint64_t session_id, unsigned int stream_idx) {
	if(!datachannel_list) {
		return;
	}

	for list_each(datachannel_t, dc, datachannel_list) {
		if(dc->close_pending || dc->write_error || dc->peer != peer || dc->role != DC_ROLE_DIRECT ||
		                dc->session_id != session_id || dc->stream_idx != stream_idx || dc->state == DC_ACTIVE) {
			continue;
		}

		dc_close(dc, "punch session aborted");
	}
}

int datachannel_punch_status(node_t *peer, uint64_t session_id, unsigned int stream_idx) {
	for list_each(datachannel_t, dc, datachannel_list) {
		if(dc->close_pending || dc->write_error || dc->peer != peer || dc->role != DC_ROLE_DIRECT || dc->session_id != session_id || dc->stream_idx != stream_idx) {
			continue;
		}

		return dc->state == DC_ACTIVE ? 2 : 1;
	}

	return 0;
}

bool datachannel_has_active_direct(node_t *peer) {
	for list_each(datachannel_t, dc, datachannel_list) {
		if(!dc->close_pending && !dc->write_error && dc->peer == peer && dc->role == DC_ROLE_DIRECT && dc->state == DC_ACTIVE) {
			return true;
		}
	}

	return false;
}

bool datachannel_has_active_path(node_t *to) {
	return dc_find_path(to) != NULL;
}

/* P3 调度：TCPProbeFloor 配置值（multipath 权重计算用）。 */
uint64_t datachannel_probe_floor_value(void) {
	return datachannel_probe_floor;
}

/* P3 调度：查询指定 direct 流的应用层排队字节；流不存在/非活跃返回 SIZE_MAX。 */
size_t datachannel_stream_queued(node_t *peer, unsigned int stream_idx) {
	if(!peer || stream_idx > 7) {
		return SIZE_MAX;
	}

	datachannel_t *dc = dc_find(peer, DC_ROLE_DIRECT, stream_idx, true);

	if(!dc || dc->close_pending || dc->write_error) {
		return SIZE_MAX;
	}

	return dc->outbuf.len - dc->outbuf.offset;
}

/* P3 测量 adapter：peer 方向活跃 direct 流位掩码（bit i = stream i）。 */
/* peer 方向是否可能存在 trunk 承载的业务（对齐 dc_find_path 兜底语义）：
   trunk-server 通道按最终 peer 匹配；trunk-client 是通向中心的通用管道，
   任何 peer 的流量在 direct 不可用时都可能经其转发。
   用于 dump paths 标注 unmeasured composite——trunk 不参与 PATH 测量（设计 §6.2 收口）。 */
bool datachannel_node_has_trunk(node_t *peer) {
	if(!peer || !datachannel_list) {
		return false;
	}

	bool any_trunk_client = false;

	for list_each(datachannel_t, dc, datachannel_list) {
		if(dc->state != DC_ACTIVE || dc->close_pending) {
			continue;
		}

		if(dc->role == DC_ROLE_TRUNK_SERVER && dc->peer == peer) {
			return true;
		}

		if(dc->role == DC_ROLE_TRUNK_CLIENT) {
			any_trunk_client = true;
		}
	}

	return any_trunk_client;
}

unsigned int datachannel_active_stream_mask(node_t *peer) {
	unsigned int mask = 0;

	if(!peer || !datachannel_list) {
		return 0;
	}

	for list_each(datachannel_t, dc, datachannel_list) {
		if(dc->peer == peer && dc->role == DC_ROLE_DIRECT && dc->state == DC_ACTIVE
		                && !dc->close_pending && !dc->write_error && dc->stream_idx < 8) {
			mask |= 1u << dc->stream_idx;
		}
	}

	return mask;
}

/* P3 测量 adapter：向指定 direct 流定路发送（PIN_PATH/REPLY_PATH 用）。
   仅测量/control 小记录使用；不存在的流返回 false。 */
bool datachannel_send_datagram_stream(node_t *to, node_t *from, const void *data, size_t len, unsigned int stream_idx) {
	if(!to || !from || !data || stream_idx > 7) {
		return false;
	}

	datachannel_t *dc = dc_find(to, DC_ROLE_DIRECT, stream_idx, true);

	if(!dc || dc->close_pending || dc->write_error) {
		return false;
	}

	size_t payload_len = sizeof(node_id_t) * 2 + len;

	if(payload_len > TDC1_MAX_PAYLOAD) {
		return false;
	}

	/* 与常规入口相同的硬准入：应用层队列上限 + 目标排队延迟（审查修复——
	   定路/调度/冗余发送不得绕过队列控制契约）。 */
	size_t queued = dc->outbuf.len - dc->outbuf.offset;

	if(!tdc1_queue_data_frame(queued, payload_len, datachannel_queue_bytes)
	                || !dc_delay_admit(dc, queued, payload_len + 3)) {
		dc->tx_drops++;
		return true;   /* 尾丢弃语义对齐常规入口：已"接受"但不再入队 */
	}

	uint8_t header[3] = {(uint8_t)(payload_len >> 8), (uint8_t)payload_len, TDC1_FRAME_DATA};
	buffer_add(&dc->outbuf, (const char *)header, sizeof(header));
	memcpy(buffer_prepare(&dc->outbuf, (uint32_t)sizeof(node_id_t)), &to->id, sizeof(node_id_t));
	memcpy(buffer_prepare(&dc->outbuf, (uint32_t)sizeof(node_id_t)), &from->id, sizeof(node_id_t));
	buffer_add(&dc->outbuf, data, (uint32_t)len);
	dc_update_io(dc);
	dc_flush(dc);
	return true;
}

bool datachannel_send_datagram(node_t *to, node_t *from, const void *data, size_t len) {
	if(!to || !from || !data || len > MTU + SPTPS_DATAGRAM_OVERHEAD) {
		return false;
	}

	datachannel_t *dc = dc_find_path(to);

	if(!dc) {
		return false;
	}

	size_t payload_len = sizeof(node_id_t) * 2 + len;

	if(payload_len > TDC1_MAX_PAYLOAD) {
		return false;
	}

	size_t queued = dc->outbuf.len - dc->outbuf.offset;

	if(!tdc1_queue_data_frame(queued, payload_len, datachannel_queue_bytes)
	                || !dc_delay_admit(dc, queued, payload_len + 3)) {
		dc->tx_drops++;
		return true;
	}

	uint8_t header[3] = {(uint8_t)(payload_len >> 8), (uint8_t)payload_len, TDC1_FRAME_DATA};
	buffer_add(&dc->outbuf, (const char *)header, sizeof(header));
	memcpy(buffer_prepare(&dc->outbuf, (uint32_t)sizeof(node_id_t)), &to->id, sizeof(node_id_t));
	memcpy(buffer_prepare(&dc->outbuf, (uint32_t)sizeof(node_id_t)), &from->id, sizeof(node_id_t));
	buffer_add(&dc->outbuf, data, (uint32_t)len);
	dc_update_io(dc);
	dc_flush(dc);
	return true;
}

void datachannel_update_node_config(node_t *node, splay_tree_t *config) {
	if(!node || !config) {
		return;
	}

	node->datachannel_mode = -1;
	node->datachannel_streams = -1;
	node->datachannel_via = false;

	char *value = NULL;

	if(get_config_string(lookup_config(config, "DataChannel"), &value)) {
		if(!strcasecmp(value, "yes")) {
			node->datachannel_mode = 1;
		} else if(!strcasecmp(value, "no")) {
			node->datachannel_mode = 0;
		} else if(!strcasecmp(value, "auto")) {
			node->datachannel_mode = 2;
		}

		free(value);
		value = NULL;
	}

	bool via = false;

	if(get_config_bool(lookup_config(config, "DataChannelVia"), &via)) {
		node->datachannel_via = via;
	}

	int streams = 0;

	if(get_config_int(lookup_config(config, "DataChannelStreams"), &streams)) {
		node->datachannel_streams = streams < 1 ? 1 : streams > 8 ? 8 : streams;
	}
}

void datachannel_reload_config(void) {
	char *value = NULL;
	datachannel_queue_bytes = 256 * 1024;
	datachannel_relay_queue_bytes = 256 * 1024;
	datachannel_relay_enabled = true;
	datachannel_allow_transit = false;
	datachannel_tcp_keepalive = true;

	int streams = 0;

	if(get_config_int(lookup_config(&config_tree, "DataChannelStreams"), &streams)) {
		datachannel_streams_global = streams < 1 ? 1 : streams > 8 ? 8 : streams;
	} else {
		datachannel_streams_global = 1;
	}

	if(get_config_string(lookup_config(&config_tree, "DataChannel"), &value)) {
		if(!strcasecmp(value, "yes")) {
			datachannel_mode_global = 1;
		} else if(!strcasecmp(value, "no")) {
			datachannel_mode_global = 0;
		} else if(!strcasecmp(value, "auto")) {
			datachannel_mode_global = 2;
		} else {
			logger(DEBUG_ALWAYS, LOG_ERR, "Invalid value %s for DataChannel, expected yes/no/auto", value);
		}

		free(value);
		value = NULL;
	} else {
		datachannel_mode_global = 2;
	}

	if(get_config_string(lookup_config(&config_tree, "DataChannelQueueLimit"), &value)) {
		if(!parse_size(value, &datachannel_queue_bytes)) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Invalid DataChannelQueueLimit %s", value);
		}

		free(value);
		value = NULL;
	}

	int tqd = 0;

	if(get_config_int(lookup_config(&config_tree, "TargetQueueDelay"), &tqd) && tqd > 0 && tqd <= 1000) {
		datachannel_target_delay_ms = tqd;
	}

	int tpf = 0;

	if(get_config_int(lookup_config(&config_tree, "TCPProbeFloor"), &tpf) && tpf > 0) {
		datachannel_probe_floor = (uint64_t)tpf;
	}

	if(get_config_string(lookup_config(&config_tree, "RelayQueueLimit"), &value)) {
		if(!parse_size(value, &datachannel_relay_queue_bytes)) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Invalid RelayQueueLimit %s", value);
		}

		free(value);
		value = NULL;
	}

	get_config_bool(lookup_config(&config_tree, "DataChannelRelay"), &datachannel_relay_enabled);
	get_config_bool(lookup_config(&config_tree, "DataChannelAllowTransit"), &datachannel_allow_transit);
	get_config_bool(lookup_config(&config_tree, "TCPKeepAlive"), &datachannel_tcp_keepalive);

	free(datachannel_tcp_congestion);
	datachannel_tcp_congestion = NULL;

	if(get_config_string(lookup_config(&config_tree, "TCPCongestion"), &value)) {
		datachannel_tcp_congestion = value;
	}
}

void datachannel_init(void) {
	if(datachannel_initialized) {
		return;
	}

	datachannel_list = list_alloc(free_datachannel);
	datachannel_initialized = true;
	datachannel_shutdown = false;
	datachannel_reload_config();
}

void datachannel_exit(void) {
	datachannel_shutdown = true;
	timeout_del(&datachannel_reaper_timeout);

	for splay_each(node_t, n, &node_tree) {
		timeout_del(&n->datachannel_retry);
		n->datachannel_retry_role = -1;
	}

	if(datachannel_initialized) {
		list_delete_list(datachannel_list);
		datachannel_list = NULL;
		datachannel_initialized = false;
	}

	free(datachannel_tcp_congestion);
	datachannel_tcp_congestion = NULL;
}

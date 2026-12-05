/*
    multipath.c -- P3 路径测量原型：单向探测、RTT、计数上报与滑窗丢包
    Copyright (C) 2026 tinc development team

    设计 doc/multipath-websocket-design.md §6。保守单路径：只测量，不并发调度。
*/

#include "system.h"

#include <time.h>

#include "conf.h"
#include "datachannel.h"
#include "logger.h"
#include <math.h>
#include <string.h>

#include "multipath.h"
#include "net.h"
#include "node.h"
#include "pathctl.h"
#include "protocol.h"
#include "splay_tree.h"
#include "xalloc.h"

extern unsigned replaywin; /* net_packet.c：重放窗口（字节数），rx_window = replaywin*8 */

static mp_node_state_t *mp_state_ensure(node_t *n);
static bool mp_udp_has_room(mp_path_state_t *p);
static uint16_t mp_next_epoch(void);

bool multipath_enabled = true;
int mp_arrival_path_id = 0;   /* 到达路径作用域：0=UDP direct，2..9=TDC1 stream（dc 重新注入期间） */

/* 出向路径状态按 path_id 查找。 */
static mp_path_state_t *mp_path_by_id(mp_node_state_t *st, uint8_t path_id) {
	if(path_id == MP_PATH_UDP_DIRECT) {
		return &st->udp;
	}

	if(path_id >= MP_PATH_TDC1_BASE && path_id < MP_PATH_TDC1_BASE + 8) {
		return &st->tdc1[path_id - MP_PATH_TDC1_BASE];
	}

	return NULL;
}

/* 到达通道按 path_id 查找。 */
static mp_rx_channel_t *mp_rx_by_id(mp_node_state_t *st, uint8_t path_id) {
	if(path_id == MP_PATH_UDP_DIRECT) {
		return &st->rx_udp;
	}

	if(path_id >= MP_PATH_TDC1_BASE && path_id < MP_PATH_TDC1_BASE + 8) {
		return &st->rx_tdc1[path_id - MP_PATH_TDC1_BASE];
	}

	return NULL;
}

/* TDC1 通道（重）建立：对应到达通道换 epoch 并清零（§6.2 重连对齐）。 */
void mp_rx_channel_reset(node_t *peer, uint8_t path_id) {
	if(!multipath_enabled || !peer) {
		return;
	}

	mp_node_state_t *st = mp_state_ensure(peer);
	mp_rx_channel_t *ch = mp_rx_by_id(st, path_id);

	if(ch) {
		ch->rx_epoch = mp_next_epoch();
		ch->rx_probe = 0;
		ch->rx_unique = 0;
		ch->rx_bytes = 0;
		ch->rx_dup = 0;
	}
}
int udp_loss_high = 5;
int udp_loss_low = 1;
int udp_min_rate = 16384;
static int multipath_mode_global = MP_MODE_SINGLE;
static bool multipath_redundant_small = false;   /* MultipathRedundant=small：关键小包冗余双发 */

uint64_t mp_now_us(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000 + (uint64_t)ts.tv_nsec / 1000;
}

/* 全局非零代际计数器：每条到达通道重建分配新值。 */
static uint16_t mp_epoch_counter;

static uint16_t mp_next_epoch(void) {
	mp_epoch_counter++;

	if(!mp_epoch_counter) {
		mp_epoch_counter = 1;
	}

	return mp_epoch_counter;
}

/* 节点测量状态存于 node->mp_state（node.h void 指针）。 */
static mp_node_state_t *mp_state(node_t *n) {
	return n ? (mp_node_state_t *)n->mp_state : NULL;
}

static mp_node_state_t *mp_state_ensure(node_t *n) {
	if(!n) {
		return NULL;
	}

	if(!n->mp_state) {
		n->mp_state = xzalloc(sizeof(mp_node_state_t));
		mp_node_state_t *st = mp_state(n);
		st->udp.path_id = MP_PATH_UDP_DIRECT;
		st->udp.srtt_us = 100000;   /* 冷启动默认 100ms（设计 §6.2） */
		st->rx_udp.rx_epoch = mp_next_epoch();
		st->report_seq = 0;

		for(int i = 0; i < 8; i++) {
			st->tdc1[i].path_id = MP_PATH_TDC1_BASE + i;
			st->tdc1[i].srtt_us = 100000;
			st->rx_tdc1[i].rx_epoch = mp_next_epoch();
		}

		st->tdc1_init = true;
	}

	return mp_state(n);
}

static void mp_reorder_reset(mp_reorder_observer_t *ob);

void multipath_node_reset(node_t *n) {
	/* SPTPS 会话重建：报告序列/基线清零，到达通道换新代际（设计 §6.2）。 */
	mp_node_state_t *st = mp_state_ensure(n);

	if(!st) {
		return;
	}

	st->rx_udp.rx_epoch = mp_next_epoch();
	st->rx_udp.rx_probe = 0;
	st->rx_udp.rx_unique = 0;
	st->rx_udp.rx_bytes = 0;
	st->rx_udp.rx_dup = 0;
	st->report_seq = 0;
	st->udp.last_report_seq = 0;
	st->udp.report_seen = false;
	st->udp.last_rx_epoch = 0;
	memset(st->udp.win, 0, sizeof(st->udp.win));
	memset(st->udp.outstanding, 0, sizeof(st->udp.outstanding));
	st->udp.loss_1s_valid = false;
	st->udp.loss_4s_valid = false;
	mp_reorder_reset(&st->reorder);   /* §6.4：会话重建重置整个重排观测器 */
}

void mp_note_data_tx(node_t *n) {
	mp_node_state_t *st = mp_state(n);

	if(st) {
		st->last_data_tx_us = mp_now_us();
	}
}

void mp_rx_count(node_t *from, bool is_probe, bool is_dup, size_t bytes) {
	if(!multipath_enabled || !from) {
		return;
	}

	mp_node_state_t *st = mp_state_ensure(from);
	mp_rx_channel_t *ch = mp_rx_by_id(st, (uint8_t)mp_arrival_path_id);

	if(!ch) {
		/* 未测量路径（meta/relay 等原型未覆盖）不得回退计入 UDP——
		   否则会污染 rx_probe/rx_unique 造成 loss 假阴性。 */
		return;
	}

	if(is_dup) {
		ch->rx_dup++;
		return;
	}

	if(is_probe) {
		ch->rx_probe++;
	} else {
		ch->rx_unique++;
		ch->rx_bytes += (uint32_t)bytes;
	}
}

/* ---- PATH_PING 发送（UDP direct 固定路径） ---- */

static bool mp_node_capable(node_t *n) {
	return n && n != myself && n->status.validkey
	       && ((n->options | n->cap_confirmed_mask) & OPTION_MULTIPATH);
}

static void mp_send_ping(node_t *n, mp_path_state_t *p) {
	pathctl_message_t msg = {
		.subtype = PATHCTL_PATH_PING,
		.has_path_ping = true,
		.ping_path_id = p->path_id,
		.ping_seq = p->next_seq,
		.ping_tx_time_us = mp_now_us(),
	};

	uint8_t wire[64];
	int len = pathctl_format_message(&msg, wire, sizeof(wire));

	if(len <= 0) {
		return;
	}

	/* 记录未完成 probe（覆盖最旧槽位；64 槽对 20/s x 数秒充足）。 */
	unsigned int slot = p->next_seq % 64;
	p->outstanding[slot].seq = p->next_seq;
	p->outstanding[slot].tx_time_us = msg.ping_tx_time_us;
	p->outstanding[slot].valid = true;

	send_ctx_t ctx = {
		.mode = SEND_MODE_PIN_PATH,
		.is_ping = true,
		.pinned_path_id = p->path_id,
	};

	if(send_sptps_record_ctx(n, PKT_CTRL, wire, (uint16_t)len, &ctx)) {
		p->tx_probe++;
		p->next_seq++;
	}
}

void mp_handle_ping(node_t *from, uint8_t path_id, uint16_t seq, uint64_t tx_time_us) {
	if(!multipath_enabled || !from) {
		return;
	}

	/* 保留/未测量 ID（meta=10、未来 composite 11..126）不回 PONG：
	   本版本不实现这些路径语义，回显等于默认承认其测量有效性。
	   mp_state_ensure 尚未调用时手工构造最小 state 用于查表——
	   无状态节点本来就不该回。 */
	mp_node_state_t *st_chk = mp_state(from);

	if(!st_chk || !mp_path_by_id(st_chk, path_id)) {
		return;
	}

	/* 已认证新 PING 计入到达通道 rx_probe（在 receive 分发处统一记账），
	   此处同步回复 PONG：echo_time 逐字节复制，hold 为收发到发送的单调差。 */
	uint64_t recv_us = mp_now_us();

	pathctl_message_t msg = {
		.subtype = PATHCTL_PATH_PONG,
		.has_path_pong = true,
		.pong_path_id = path_id,
		.pong_seq = seq,
		.pong_echo_time_us = tx_time_us,
	};

	uint8_t wire[64];
	int len = pathctl_format_message(&msg, wire, sizeof(wire));

	if(len <= 0) {
		return;
	}

	uint64_t hold = mp_now_us() - recv_us;
	msg.pong_hold_time_us = hold > UINT32_MAX ? UINT32_MAX : (uint32_t)hold;
	len = pathctl_format_message(&msg, wire, sizeof(wire));

	if(len <= 0) {
		return;
	}

	/* PONG 按到达路径反向回复（§6.2 回复 adapter 语义）；
	   该一次性回复句柄不注册测量表、不分配本地 path_id、不增 tx_probe。 */
	send_ctx_t ctx = {
		.mode = SEND_MODE_REPLY_PATH,
		.is_ping = false,
		.pinned_path_id = (uint8_t)mp_arrival_path_id,
	};
	send_sptps_record_ctx(from, PKT_CTRL, wire, (uint16_t)len, &ctx);
}

void mp_handle_pong(node_t *from, uint8_t path_id, uint16_t seq, uint64_t echo_time_us, uint32_t hold_time_us) {
	if(!multipath_enabled || !from) {
		return;
	}

	mp_node_state_t *st = mp_state(from);

	if(!st) {
		return;
	}

	mp_path_state_t *p = mp_path_by_id(st, path_id);

	if(!p) {
		return;
	}

	unsigned int slot = seq % 64;

	/* 仅 (path_id, seq) 精确匹配且 echo 一致才接受（设计 §6.2）。 */
	if(!p->outstanding[slot].valid || p->outstanding[slot].seq != seq
	   || p->outstanding[slot].tx_time_us != echo_time_us) {
		return;
	}

	p->outstanding[slot].valid = false;

	uint64_t now = mp_now_us();
	uint64_t rtt = 0;

	if(now > echo_time_us + hold_time_us) {
		rtt = now - echo_time_us - hold_time_us;
	}

	/* RFC 6298 */
	if(!p->rtt_valid) {
		p->srtt_us = rtt;
		p->rttvar_us = rtt / 2;
		p->rtt_valid = true;
	} else {
		int64_t err = (int64_t)p->srtt_us - (int64_t)rtt;
		uint64_t abserr = err < 0 ? (uint64_t)(-err) : (uint64_t)err;
		p->rttvar_us = (3 * p->rttvar_us + abserr) / 4;
		p->srtt_us = (7 * p->srtt_us + rtt) / 8;
	}
}




/* ---- §6.4 明文包分类 ---- */

/* 简易流哈希（FNV-1a 变种）。 */
static uint32_t mp_hash_bytes(uint32_t h, const uint8_t *d, size_t len) {
	for(size_t i = 0; i < len; i++) {
		h = (h ^ d[i]) * 16777619u;
	}

	return h;
}

void mp_classify_packet(const void *vdata, size_t len, uint32_t *flow_hash, bool *is_critical) {
	const uint8_t *data = vdata;
	*flow_hash = 2166136261u;
	*is_critical = false;

	if(!data || !len) {
		return;
	}

	/* 以太网封装检测（switch 模式）：ethertype 0x0800=IPv4 / 0x86DD=IPv6。 */
	size_t off = 0;

	if(len >= 14 && ((data[12] == 0x08 && data[13] == 0x00) || (data[12] == 0x86 && data[13] == 0xdd))) {
		off = 14;
	}

	if(len - off < 1) {
		*flow_hash = mp_hash_bytes(*flow_hash, data, len < 64 ? len : 64);
		return;
	}

	uint8_t version = data[off] >> 4;
	uint8_t proto = 0;
	const uint8_t *src = NULL, *dst = NULL;
	size_t addrlen = 0;
	size_t l4off = 0;

	if(version == 4 && len - off >= 20) {
		proto = data[off + 9];
		size_t ihl = (data[off] & 0x0f) * 4;

		if(ihl < 20 || len - off < ihl) {
			*flow_hash = mp_hash_bytes(*flow_hash, data, len < 64 ? len : 64);
			return;
		}

		src = data + off + 12;
		dst = data + off + 16;
		addrlen = 4;
		l4off = off + ihl;
	} else if(version == 6 && len - off >= 40) {
		proto = data[off + 6];
		src = data + off + 8;
		dst = data + off + 24;
		addrlen = 16;
		l4off = off + 40;   /* 不解析扩展头：原型近似 */
	} else {
		*flow_hash = mp_hash_bytes(*flow_hash, data, len < 64 ? len : 64);
		return;
	}

	/* 流哈希：src+dst+proto（+端口可得则并入）。 */
	uint32_t h = mp_hash_bytes(*flow_hash, src, addrlen);
	h = mp_hash_bytes(h, dst, addrlen);
	h = mp_hash_bytes(h, &proto, 1);

	uint16_t sport = 0, dport = 0;
	bool have_ports = false;

	if((proto == 6 || proto == 17) && len - l4off >= 4) {
		sport = ((uint16_t)data[l4off] << 8) | data[l4off + 1];
		dport = ((uint16_t)data[l4off + 2] << 8) | data[l4off + 3];
		have_ports = true;
		h = mp_hash_bytes(h, data + l4off, 4);
	}

	*flow_hash = h;

	/* 关键小包判定（§6.4）：明文 <=128B、ICMP(1/58)、DNS(53)、TCP 纯 ACK/SYN/FIN/RST。 */
	size_t l4len = len - l4off;

	if(len <= 128) {
		*is_critical = true;
		return;
	}

	if(proto == 1 || proto == 58) {
		*is_critical = true;
		return;
	}

	if(have_ports && (sport == 53 || dport == 53)) {
		*is_critical = true;
		return;
	}

	if(proto == 6 && l4len >= 20) {
		uint8_t flags = data[l4off + 13];
		uint8_t dataoff = data[l4off + 12] >> 4;
		size_t tcp_payload = l4len - dataoff * 4;

		if((flags & 0x07) || tcp_payload == 0) {   /* SYN/FIN/RST 或无载荷纯 ACK */
			*is_critical = true;
		}
	}
}

/* ---- §6.4 权重逐包调度 ---- */

#define MP_FLOWLET_MIN_US 20000     /* flowlet 间隔下限 20ms */
static uint64_t mp_switch_cooldown_us = 500000;   /* SwitchCooldown(ms)，UDP 切 TCP 后不溢回窗口 */

/* 路径候选快照。 */
typedef struct mp_candidate_t {
	uint8_t path_id;
	double weight;
	uint64_t srtt_us;
	bool loss_valid;
	double loss;
	bool degraded;
	bool has_room;
	uint64_t capacity;
} mp_candidate_t;

/* 收集 UDP direct 候选。rate_limit==0（未激活）视为大容量——
   无约束且低丢包的 UDP 优先，与保守单路径语义一致。 */
static void mp_collect_udp(mp_node_state_t *st, mp_candidate_t *c) {
	mp_path_state_t *p = &st->udp;
	memset(c, 0, sizeof(*c));
	c->path_id = MP_PATH_UDP_DIRECT;
	c->srtt_us = p->srtt_us;
	c->loss_valid = p->loss_4s_valid;
	c->loss = p->loss_4s;
	c->degraded = p->degraded;
	c->capacity = p->rate_limit ? p->rate_limit : (1u << 30);
	c->has_room = mp_udp_has_room(p);
}

static void mp_collect_tdc1(mp_node_state_t *st, int idx, node_t *to, mp_candidate_t *c) {
	mp_path_state_t *p = &st->tdc1[idx];
	memset(c, 0, sizeof(*c));
	c->path_id = MP_PATH_TDC1_BASE + idx;
	c->srtt_us = p->srtt_us;
	c->loss_valid = p->loss_4s_valid;
	c->loss = p->loss_4s;

	/* C = max(delivered_rate, TCPProbeFloor=128K)。tx_rate 本地不可得（在 dc 内），
	   用测量侧 delivered_rate 近似；无样本时 floor 兜底。 */
	extern uint64_t datachannel_probe_floor_value(void);
	uint64_t floor_rate = datachannel_probe_floor_value();
	c->capacity = p->delivered_rate > floor_rate ? p->delivered_rate : floor_rate;

	size_t queued = datachannel_stream_queued(to, (unsigned int)idx);
	c->has_room = queued != SIZE_MAX && queued < 256 * 1024 / 2;
}

/* §6.4 逐包调度主逻辑。 */
int mp_select_path(node_t *to, uint32_t flow_hash, bool is_critical, size_t frame_len, int *second_path) {
	(void)frame_len;

	if(second_path) {
		*second_path = -1;
	}

	if(!multipath_enabled || !to) {
		return -1;
	}

	multipath_mode_t mode = multipath_mode_effective(to);

	if(mode != MP_MODE_ADAPTIVE && mode != MP_MODE_REDUNDANT) {
		return -1;
	}

	/* §6.4 放行门槛：新鲜 OK 反馈是实验跨路径的必要条件。 */
	if(!mp_reorder_allows_experimental(to)) {
		return -1;
	}

	mp_node_state_t *st = mp_state(to);

	if(!st) {
		return -1;
	}

	/* 收集候选。 */
	mp_candidate_t cand[9];
	unsigned int ncand = 0;
	mp_collect_udp(st, &cand[ncand++]);

	unsigned int mask = datachannel_active_stream_mask(to);

	for(int i = 0; i < 8 && ncand < 9; i++) {
		if(mask & (1u << i)) {
			mp_collect_tdc1(st, i, to, &cand[ncand++]);
		}
	}

	if(ncand < 2) {
		return -1;   /* 单候选无需调度：回退现有逻辑 */
	}

	/* srtt_min 与权重：w = C(1-loss)^2 / (srtt/srtt_min)；无效 loss 路径仅在
	   全部无效时按未知参与（不伪造 0 丢包，权重按 1 计但标记）。 */
	uint64_t srtt_min = UINT64_MAX;

	for(unsigned int i = 0; i < ncand; i++) {
		if(cand[i].srtt_us < srtt_min) {
			srtt_min = cand[i].srtt_us;
		}
	}

	if(!srtt_min) {
		srtt_min = 1;
	}

	/* §6.4 未知丢包语义：不与"已测健康"路径竞争；但当已测路径全部劣化
	   （或无已测路径）时，未知路径是逃离坏路径的唯一通道——此时按边界丢包
	   （UDPLossHigh）计权重并乘 0.5 保守罚则，既不伪造 0 丢包也不饿死逃逸。 */
	bool any_valid_good = false;

	for(unsigned int i = 0; i < ncand; i++) {
		if(cand[i].loss_valid && cand[i].loss <= udp_loss_high / 100.0) {
			any_valid_good = true;
			break;
		}
	}

	for(unsigned int i = 0; i < ncand; i++) {
		double loss_eff;
		double unknown_penalty = 1.0;

		if(cand[i].loss_valid) {
			loss_eff = cand[i].loss;
		} else if(any_valid_good) {
			cand[i].weight = 0;   /* 已测健康路径存在：未知路径不参与竞争 */
			continue;
		} else {
			loss_eff = udp_loss_high / 100.0;   /* 边界丢包：不伪造 0 */
			unknown_penalty = 0.5;
		}

		double reliability = (1.0 - loss_eff) * (1.0 - loss_eff);
		double rtt_ratio = (double)cand[i].srtt_us / (double)srtt_min;

		if(rtt_ratio < 1.0) {
			rtt_ratio = 1.0;
		}

		cand[i].weight = cand[i].capacity * reliability / rtt_ratio * unknown_penalty;

		if(cand[i].degraded) {
			cand[i].weight *= 0.05;
		}
	}

	uint64_t now = mp_now_us();

	if(is_critical) {
		/* 关键小包三级回退（§6.4 意图：逃离已测坏路径是 adaptive 的核心场景）：
		   1) loss 有效且低于阈值：RTT 最低者；
		   2) loss 未知但路径存活：RTT 最低者（不假定 0 丢包，仅作逃逸通道）；
		   3) 任意有余量路径：RTT 最低者。 */
		int best = -1;

		for(int pass = 0; pass < 3 && best < 0; pass++) {
			for(unsigned int i = 0; i < ncand; i++) {
				if(!cand[i].has_room) {
					continue;
				}

				if(pass == 0 && (!cand[i].loss_valid || cand[i].loss > udp_loss_high / 100.0)) {
					continue;
				}

				if(pass == 1 && cand[i].loss_valid) {
					continue;
				}

				if(best < 0 || cand[i].srtt_us < cand[best].srtt_us) {
					best = (int)i;
				}
			}
		}

		if(best < 0) {
			return -2;
		}

		/* redundant small：最佳路径 loss 超阈值时在第二路径复制一份（密文级）。 */
		if(second_path && mode == MP_MODE_REDUNDANT && multipath_redundant_small
		                && cand[best].loss_valid && cand[best].loss > udp_loss_high / 100.0) {
			for(unsigned int i = 0; i < ncand; i++) {
				if((int)i != best && cand[i].has_room) {
					*second_path = cand[i].path_id;
					break;
				}
			}
		}

		return cand[best].path_id;
	}

	/* 普通包：flowlet 桶调度。 */
	if(!st->sched.initialized) {
		memset(&st->sched, 0, sizeof(st->sched));
		st->sched.initialized = true;
	}

	unsigned int b = flow_hash % 256;
	uint8_t cur = st->sched.path[b];
	uint64_t idle = now - st->sched.last_us[b];

	/* flowlet 间隔 = max(路径 RTT 差, 20ms)：近似用最大 srtt 差。 */
	uint64_t srtt_max = 0, srtt_min2 = UINT64_MAX;

	for(unsigned int i = 0; i < ncand; i++) {
		if(cand[i].srtt_us > srtt_max) {
			srtt_max = cand[i].srtt_us;
		}

		if(cand[i].srtt_us < srtt_min2) {
			srtt_min2 = cand[i].srtt_us;
		}
	}

	uint64_t flowlet = srtt_max > srtt_min2 ? srtt_max - srtt_min2 : 0;

	if(flowlet < MP_FLOWLET_MIN_US) {
		flowlet = MP_FLOWLET_MIN_US;
	}

	/* 当前桶路径有效性检查；空闲超过 flowlet 或路径不可用则重选。 */
	bool cur_usable = false;
	int cur_idx = -1;

	for(unsigned int i = 0; i < ncand; i++) {
		if(cand[i].path_id == cur) {
			cur_idx = (int)i;
			cur_usable = cand[i].has_room && cand[i].weight > 0;
			break;
		}
	}

	int chosen = -1;

	if(cur_usable && idle < flowlet) {
		chosen = cur_idx;
	} else {
		/* 按权重在有余量路径中重选（取最大权重）。 */
		double bestw = 0;

		for(unsigned int i = 0; i < ncand; i++) {
			if(!cand[i].has_room || cand[i].weight <= 0) {
				continue;
			}

			/* 护栏：SwitchCooldown 内不选 UDP（刚从 UDP 溢出到 TCP 的情况）。 */
			if(cand[i].path_id == MP_PATH_UDP_DIRECT && now < st->sched.udp_cooldown_until_us) {
				continue;
			}

			if(cand[i].weight > bestw) {
				bestw = cand[i].weight;
				chosen = (int)i;
			}
		}
	}

	if(chosen < 0) {
		return -2;   /* 全路径满：尾丢弃 */
	}

	/* 护栏：禁止从 TCP 溢出到 degraded UDP。 */
	if(cand[chosen].path_id == MP_PATH_UDP_DIRECT && cand[chosen].degraded && cur_idx >= 0
	                && cand[cur_idx].path_id != MP_PATH_UDP_DIRECT) {
		if(now < st->sched.udp_cooldown_until_us) {
			return -2;   /* 短暂尾丢弃，避免单大流逐包乒乓 */
		}
	}

	/* 记录 UDP->TCP 切换冷却。 */
	if(cur_idx >= 0 && cand[cur_idx].path_id == MP_PATH_UDP_DIRECT
	                && cand[chosen].path_id != MP_PATH_UDP_DIRECT && cur != cand[chosen].path_id) {
		st->sched.udp_cooldown_until_us = now + mp_switch_cooldown_us;
	}

	st->sched.path[b] = cand[chosen].path_id;
	st->sched.last_us[b] = now;
	return cand[chosen].path_id;
}

/* ---- §6.4 节点级入向重排观测 ---- */

#define MP_REORDER_WINDOW_US 4000000   /* 4s 滑窗 */
#define MP_REORDER_BUCKETS 8           /* 8 x 500ms */
#define MP_REORDER_BUCKET_US (MP_REORDER_WINDOW_US / MP_REORDER_BUCKETS)

/* 会话重建/重置时清零观测器；rx_window 固定为 replaywin*8（replaywin==0 表示管理员禁用重放保护）。 */
static void mp_reorder_reset(mp_reorder_observer_t *ob) {
	memset(ob, 0, sizeof(*ob));
	ob->rx_window_packets = replaywin * 8;
	ob->margin_packets = ob->rx_window_packets / 8;

	if(ob->margin_packets < 32) {
		ob->margin_packets = 32;
	}

	ob->just_reset = true;
}

/* 桶轮换：按当前时间推进 cur，清除过期桶。 */
static void mp_reorder_roll(mp_reorder_observer_t *ob, uint64_t now) {
	if(!ob->bucket_start_us) {
		ob->bucket_start_us = now;
		return;
	}

	while(now - ob->bucket_start_us >= MP_REORDER_BUCKET_US) {
		ob->bucket_start_us += MP_REORDER_BUCKET_US;
		ob->cur = (ob->cur + 1) % MP_REORDER_BUCKETS;
		memset(&ob->bucket[ob->cur], 0, sizeof(ob->bucket[ob->cur]));
	}
}

/* §6.4 重排观测更新。seqno 为认证通过且非重复的序号；replay_reject 表示窗口拒绝事件。 */
void mp_reorder_observe(node_t *from, uint32_t seqno, bool replay_reject) {
	if(!multipath_enabled || !from) {
		return;
	}

	mp_node_state_t *st = mp_state_ensure(from);
	mp_reorder_observer_t *ob = &st->reorder;

	if(!ob->rx_window_packets && !ob->just_reset) {
		mp_reorder_reset(ob);
	}

	uint64_t now = mp_now_us();

	if(replay_reject) {
		ob->last_reject_us = now;
		return;
	}

	mp_reorder_roll(ob, now);

	/* 首个样本初始化 highest_seq。 */
	if(!ob->highest_valid) {
		ob->highest_seq = seqno;
		ob->highest_valid = true;
		ob->last_arrival_us = now;
		ob->just_reset = false;
	} else {
		/* 模 2^32 序列比较：seqno 更新则推进 highest。 */
		uint32_t fwd = seqno - ob->highest_seq;   /* 模运算：seqno 领先量 */

		if(fwd > 0 && fwd < 0x80000000U) {
			ob->highest_seq = seqno;
			ob->last_arrival_us = now;
		} else {
			uint32_t lag = ob->highest_seq - seqno;   /* 模运算：落后量 */

			if(lag > 0 && lag < 0x80000000U) {
				/* 乱序事件：序号滞后与到达间隔（相对 highest 到达时刻，诊断口径）。 */
				if(lag > ob->bucket[ob->cur].max_lag) {
					ob->bucket[ob->cur].max_lag = lag;
				}

				uint32_t gap = (uint32_t)(now - ob->last_arrival_us);

				if(gap > ob->bucket[ob->cur].max_gap_us) {
					ob->bucket[ob->cur].max_gap_us = gap;
				}
			}
		}
	}

	ob->bucket[ob->cur].count++;
}

/* 滑窗聚合。 */
static void mp_reorder_window(mp_reorder_observer_t *ob, uint32_t *count, uint32_t *max_lag, uint32_t *max_gap) {
	uint32_t c = 0, l = 0, g = 0;

	for(unsigned int i = 0; i < MP_REORDER_BUCKETS; i++) {
		c += ob->bucket[i].count;

		if(ob->bucket[i].max_lag > l) {
			l = ob->bucket[i].max_lag;
		}

		if(ob->bucket[i].max_gap_us > g) {
			g = ob->bucket[i].max_gap_us;
		}
	}

	*count = c;
	*max_lag = l;
	*max_gap = g;
}

/* §6.4 verdict 判定优先级：
   replaywin==0 / 近 10s 窗口拒绝 / lag+margin >= window*3/4 → REQUIRE_SINGLE；
   样本不足或刚重置 → UNKNOWN；
   lag+margin <= window/2 → OK；其余 → UNKNOWN。 */
static uint8_t mp_reorder_verdict(mp_reorder_observer_t *ob, uint64_t now,
                                  uint32_t *count, uint32_t *max_lag, uint32_t *max_gap) {
	mp_reorder_roll(ob, now);
	mp_reorder_window(ob, count, max_lag, max_gap);

	uint32_t window = ob->rx_window_packets;

	if(!window) {
		return PATHCTL_REORDER_REQUIRE_SINGLE;   /* replaywin==0：禁用重放保护 */
	}

	if(ob->last_reject_us && now - ob->last_reject_us < 10000000) {
		return PATHCTL_REORDER_REQUIRE_SINGLE;
	}

	if((uint64_t)*max_lag + ob->margin_packets >= (uint64_t)window * 3 / 4) {
		return PATHCTL_REORDER_REQUIRE_SINGLE;
	}

	if(*count < 20 || ob->just_reset) {
		return PATHCTL_REORDER_UNKNOWN;
	}

	if((uint64_t)*max_lag + ob->margin_packets <= (uint64_t)window / 2) {
		return PATHCTL_REORDER_OK;
	}

	return PATHCTL_REORDER_UNKNOWN;
}

/* §6.4 实验跨路径放行门槛（发送侧）：新鲜（<=3 报告周期≈1.5s）且 verdict==OK。 */
bool mp_reorder_allows_experimental(node_t *n) {
	if(!multipath_enabled || !n) {
		return false;
	}

	mp_node_state_t *st = mp_state(n);

	if(!st || !st->peer_verdict_us) {
		return false;
	}

	if(mp_now_us() - st->peer_verdict_us > 1500000) {
		return false;
	}

	return st->peer_verdict == PATHCTL_REORDER_OK;
}

/* ---- §6.3 UDP AIMD 速率控制 ---- */

/* 每收到一次有效 PATH_REPORT 调用。严格按设计 §6.3 伪代码：
   样本不足不调整；快窗口突发丢包立即降速；稳态低丢包且桶耗尽才加性增速；
   degraded 进出仅在 loss_valid 时更新。dt_us 为距上次 AIMD 更新的间隔。 */
static void mp_aimd_update(mp_path_state_t *p, uint64_t dt_us) {
	double loss_high = udp_loss_high / 100.0;
	double loss_low = udp_loss_low / 100.0;
	double srtt_s = fmax(p->srtt_us / 1e6, 0.005);
	double dt_s = fmax(dt_us / 1e6, 0.1);

	bool fast_valid = p->loss_1s_valid;
	bool steady_valid = p->loss_4s_valid;
	bool fast_bad = fast_valid && p->loss_1s >= 0.20;
	bool loss_valid = fast_bad || steady_valid;
	double eff_loss = fast_bad ? p->loss_1s : (steady_valid ? p->loss_4s : 0.0);

	if(loss_valid) {
		if(eff_loss > loss_high) {
			/* 高丢包：乘性降速。未激活时以 delivered_rate 建立初始限额。 */
			uint64_t base = (uint64_t)(p->delivered_rate * 0.85);

			if(base < (uint64_t)udp_min_rate) {
				base = (uint64_t)udp_min_rate;
			}

			p->rate_limit = base;
		} else if(p->rate_limit && p->win_tx_4s >= 40 && steady_valid && p->loss_4s < loss_low && p->bucket_exhausted_in_period) {
			/* 低丢包且桶耗尽（存在超出限额的需求）：加性增速，单周期最多 +25%。 */
			double additive = (2.0 * MTU / srtt_s) * (dt_s / srtt_s);
			double floor5 = p->rate_limit * 0.05;
			double step = fmin(fmax(floor5, additive), p->rate_limit * 0.25);
			p->rate_limit += (uint64_t)step;
		}
	}

	/* degraded 状态机 */
	if(loss_valid && eff_loss > 0.30) {
		if(++p->bad_periods >= 3) {
			p->degraded = true;
			p->good_periods = 0;
		}
	} else if(loss_valid && p->degraded && steady_valid) {
		unsigned int required = 0;

		if(p->loss_4s < loss_low) {
			required = 3;
		} else if(p->loss_4s < loss_high) {
			required = 5;
		}

		if(required) {
			if(++p->good_periods >= required) {
				p->degraded = false;
				p->bad_periods = 0;
				uint64_t base = (uint64_t)(p->delivered_rate * 1.1);
				p->rate_limit = base > (uint64_t)udp_min_rate ? base : (uint64_t)udp_min_rate;
			}
		} else {
			p->good_periods = 0;
		}
	} else if(loss_valid && eff_loss <= 0.30) {
		p->bad_periods = 0;
	}

	p->bucket_exhausted_in_period = false;
}

/* §6.4 调度用非消耗性余量查询：只看当前令牌水平，不消耗。 */
static bool mp_udp_has_room(mp_path_state_t *p) {
	if(!p->rate_limit) {
		return true;
	}

	uint64_t now = mp_now_us();
	double tokens = p->bucket_tokens;

	if(p->bucket_last_us) {
		tokens += p->rate_limit * (now - p->bucket_last_us) / 1e6;
		double cap = p->rate_limit / 4.0 + 2.0 * MTU;

		if(tokens > cap) {
			tokens = cap;
		}
	} else {
		tokens = p->rate_limit / 4.0;
	}

	return tokens >= (double)MTU;   /* 至少容纳一个满 MTU 包才算有余量 */
}

/* §6.3 令牌桶准入。rate_limit==0（未激活）或测量关闭时总是准入。 */
bool mp_udp_admit(node_t *n, size_t len) {
	if(!multipath_enabled || !n) {
		return true;
	}

	mp_node_state_t *st = mp_state(n);

	if(!st) {
		return true;
	}

	mp_path_state_t *p = &st->udp;

	if(!p->rate_limit) {
		return true;
	}

	uint64_t now = mp_now_us();

	if(p->bucket_last_us) {
		double elapsed = (now - p->bucket_last_us) / 1e6;
		p->bucket_tokens += p->rate_limit * elapsed;
		/* 突发上限：250ms 限额 + 2 MTU，避免长时间空闲后巨量突发。 */
		double cap = p->rate_limit / 4.0 + 2.0 * MTU;

		if(p->bucket_tokens > cap) {
			p->bucket_tokens = cap;
		}
	} else {
		p->bucket_tokens = p->rate_limit / 4.0;
	}

	p->bucket_last_us = now;

	if(p->bucket_tokens >= (double)len) {
		p->bucket_tokens -= len;
		return true;
	}

	p->bucket_exhausted_in_period = true;
	return false;
}

/* ---- PATH_REPORT 生成与接收 ---- */

static void mp_send_report(node_t *n, mp_node_state_t *st) {
	pathctl_message_t msg = {
		.subtype = PATHCTL_PATH_REPORT,
		.has_path_report = true,
		.report_seq = ++st->report_seq,
		.report_count = 1,
	};
	msg.report_entries[0] = (pathctl_path_report_entry_t) {
		.path_id = MP_PATH_UDP_DIRECT,
		.rx_epoch = st->rx_udp.rx_epoch,
		.rx_probe = st->rx_udp.rx_probe,
		.rx_unique = st->rx_udp.rx_unique,
		.rx_bytes = st->rx_udp.rx_bytes,
		.rx_dup = st->rx_udp.rx_dup,
	};

	/* TDC1 流到达通道：有任何计数活动的流一并上报。 */
	for(int i = 0; i < 8 && msg.report_count < PATHCTL_MAX_REPORT_PATHS; i++) {
		mp_rx_channel_t *ch = &st->rx_tdc1[i];

		if(!ch->rx_probe && !ch->rx_unique && !ch->rx_bytes && !ch->rx_dup) {
			continue;
		}

		msg.report_entries[msg.report_count++] = (pathctl_path_report_entry_t) {
			.path_id = (uint8_t)(MP_PATH_TDC1_BASE + i),
			.rx_epoch = ch->rx_epoch,
			.rx_probe = ch->rx_probe,
			.rx_unique = ch->rx_unique,
			.rx_bytes = ch->rx_bytes,
			.rx_dup = ch->rx_dup,
		};
	}

	/* §6.4：REORDER 反馈与承载 REPORT 同 report_seq（接收方据此校验一致性）。 */
	mp_reorder_observer_t *ob = &st->reorder;
	uint64_t nowus = mp_now_us();
	uint32_t count = 0, max_lag = 0, max_gap = 0;
	uint8_t verdict = mp_reorder_verdict(ob, nowus, &count, &max_lag, &max_gap);

	msg.has_path_reorder = true;
	msg.reorder_report_seq = msg.report_seq;
	msg.rx_window_packets = ob->rx_window_packets;
	msg.sample_count = count;
	msg.max_seq_lag = max_lag;
	msg.max_arrival_gap_us = max_gap;
	msg.margin_packets = ob->margin_packets;
	msg.reorder_verdict = verdict;

	uint8_t wire[256];
	int len = pathctl_format_message(&msg, wire, sizeof(wire));

	if(len <= 0) {
		return;
	}

	send_ctx_t ctx = {
		.mode = SEND_MODE_FORCE_META_TCP,
	};
	send_sptps_record_ctx(n, PKT_CTRL, wire, (uint16_t)len, &ctx);
}

void mp_handle_report(node_t *from, const void *vmsg) {
	if(!multipath_enabled || !from) {
		return;
	}

	const pathctl_message_t *msg = vmsg;
	mp_node_state_t *st = mp_state_ensure(from);
	mp_path_state_t *upath = &st->udp;

	/* 同会话乱序报告过滤；会话重建时 last_report_seq 已清零。 */
	if(msg->report_seq <= upath->last_report_seq && upath->last_report_seq) {
		return;
	}

	upath->last_report_seq = msg->report_seq;

	for(unsigned int i = 0; i < msg->report_count; i++) {
		const pathctl_path_report_entry_t *rep = &msg->report_entries[i];
		mp_path_state_t *p = mp_path_by_id(st, rep->path_id);

		if(!p) {
			continue;
		}

		bool is_udp = rep->path_id == MP_PATH_UDP_DIRECT;
		(void)is_udp;

		/* epoch 变化：到达通道重建，重对齐基线并跳过本次样本。 */
		if(rep->rx_epoch != p->last_rx_epoch) {
			p->last_rx_epoch = rep->rx_epoch;
			p->last_rx_probe = rep->rx_probe;
			p->last_tx_probe = p->tx_probe;
			p->last_rx_bytes = rep->rx_bytes;
			p->report_seen = true;
			continue;
		}

		if(!p->report_seen) {
			p->last_rx_probe = rep->rx_probe;
			p->last_tx_probe = p->tx_probe;
			p->last_rx_bytes = rep->rx_bytes;
			p->report_seen = true;
			continue;
		}

		uint32_t d_rx_probe = rep->rx_probe - p->last_rx_probe;
		uint32_t d_tx_probe = p->tx_probe - p->last_tx_probe;
		uint32_t d_rx_bytes = rep->rx_bytes - p->last_rx_bytes;

		if(d_rx_probe > 0x7fffffffU || d_tx_probe > 0x7fffffffU || d_rx_bytes > 0x7fffffffU) {
			continue;
		}

		p->last_rx_probe = rep->rx_probe;
		p->last_tx_probe = p->tx_probe;
		p->last_rx_bytes = rep->rx_bytes;

		p->win[p->win_pos].rx_probe = d_rx_probe;
		p->win[p->win_pos].tx_probe = d_tx_probe;
		p->win[p->win_pos].rx_bytes = d_rx_bytes;
		p->win_pos = (p->win_pos + 1) % 8;

		/* 双尺度聚合：近 2 槽 1s 快窗口 / 8 槽 4s 稳态窗口。 */
		uint32_t tx1 = 0, rx1 = 0, tx4 = 0, rx4 = 0;

		for(unsigned int k = 0; k < 8; k++) {
			unsigned int idx = (p->win_pos + 8 - 1 - k) % 8;
			tx4 += p->win[idx].tx_probe;
			rx4 += p->win[idx].rx_probe;

			if(k < 2) {
				tx1 += p->win[idx].tx_probe;
				rx1 += p->win[idx].rx_probe;
			}
		}

		p->loss_1s_valid = tx1 >= 10;
		p->loss_1s = p->loss_1s_valid ? 1.0 - (double)rx1 / (double)tx1 : 0.0;

		if(p->loss_1s < 0) {
			p->loss_1s = 0;
		}

		p->win_tx_4s = tx4;
		p->loss_4s_valid = tx4 >= 20;
		p->loss_4s = p->loss_4s_valid ? 1.0 - (double)rx4 / (double)tx4 : 0.0;

		if(p->loss_4s < 0) {
			p->loss_4s = 0;
		}

		/* 吞吐率 EWMA alpha=0.25，报告周期约 0.5s。 */
		uint64_t rate = (uint64_t)(d_rx_bytes * 2);
		p->delivered_rate = p->delivered_rate ? (p->delivered_rate * 3 + rate) / 4 : rate;

		/* §6.3 AIMD 按报告周期驱动（仅 UDP 直路径做速率控制）。 */
		if(is_udp) {
			uint64_t now = mp_now_us();
			uint64_t dt = p->last_aimd_us ? now - p->last_aimd_us : 500000;
			p->last_aimd_us = now;
			mp_aimd_update(p, dt);
		}
	}

	/* §6.4 REORDER 反馈：report_seq 必须匹配承载 REPORT，否则忽略。 */
	if(msg->has_path_reorder && msg->reorder_report_seq == msg->report_seq) {
		/* 一致性校验（审查加固）：verdict 必须与同报文字段自洽——认证通道内
		   行为异常的对端不得用矛盾字段伪造放行门槛。只有 OK 会打开门控，
		   故重点校验 OK 的必要条件；不一致时按无反馈处理（fail closed）。 */
		bool consistent = true;

		if(msg->reorder_verdict == PATHCTL_REORDER_OK) {
			uint64_t rxwin = msg->rx_window_packets;

			if(!rxwin || msg->sample_count < 20
			                || (uint64_t)msg->max_seq_lag + msg->margin_packets > rxwin / 2) {
				consistent = false;
			}
		}

		if(msg->reorder_verdict > PATHCTL_REORDER_REQUIRE_SINGLE) {
			consistent = false;
		}

		if(consistent) {
			st->peer_verdict = msg->reorder_verdict;
			st->peer_verdict_us = mp_now_us();
			st->peer_rx_window = msg->rx_window_packets;
		} else {
			logger(DEBUG_PROTOCOL, LOG_WARNING,
			       "Inconsistent PATH_REORDER feedback from %s (verdict=%u samples=%u lag=%u margin=%u rxwin=%u), ignored",
			       from->name, msg->reorder_verdict, msg->sample_count,
			       msg->max_seq_lag, msg->margin_packets, msg->rx_window_packets);
		}
	}
}

/* ---- 周期驱动 ---- */

void multipath_periodic(void) {
	if(!multipath_enabled) {
		return;
	}

	uint64_t now = mp_now_us();

	for splay_each(node_t, n, &node_tree) {
		if(!mp_node_capable(n)) {
			continue;
		}

		mp_node_state_t *st = mp_state_ensure(n);
		bool active = now - st->last_data_tx_us < 2000000;

		/* ---- §6.4 canary 风险状态评估（探测与业务共享序号空间的安全约束）----
		   风险输入：本地 replay-window 拒绝（10s 内）、对端新鲜 REQUIRE_SINGLE、
		   反馈缺失/过期。任一存在则将冷却截止延长到 now+10s（至少冷却 10s）。 */
		bool risk = false;

		if(st->reorder.last_reject_us && now - st->reorder.last_reject_us < 10000000) {
			risk = true;
		}

		if(st->peer_verdict_us && now - st->peer_verdict_us <= 1500000
		                && st->peer_verdict == PATHCTL_REORDER_REQUIRE_SINGLE) {
			risk = true;
		}

		if(!st->peer_verdict_us || now - st->peer_verdict_us > 1500000) {
			risk = true;   /* 反馈缺失/过期（含冷启动）：off-path 探测保持低速 canary */
		}

		if(risk) {
			st->risk_until_us = now + 10000000;
		}

		bool throttle = now < st->risk_until_us;

		/* 主用业务路径判定：dc-first 语义下有活跃 direct 流则 TDC1 为主、UDP 为
		   off-path；MultipathMode=udp 强制时 UDP 为主；实验门控开放时皆为在用
		   业务路径（此时亦无风险输入，不产生限流）。 */
		unsigned int stream_mask = datachannel_active_stream_mask(n);
		bool udp_main = !stream_mask || multipath_mode_effective(n) == MP_MODE_UDP;

		/* off-path 未完成探测计数（全节点最多 1 个；3s 未应答视为过期不占额）。 */
		unsigned int offpath_outstanding = 0;

		if(throttle) {
			mp_path_state_t *paths[9];
			unsigned int npaths = 0;

			if(!udp_main) {
				paths[npaths++] = &st->udp;
			}

			if(udp_main) {
				for(int i = 0; i < 8; i++) {
					if(stream_mask & (1u << i)) {
						paths[npaths++] = &st->tdc1[i];
					}
				}
			}

			for(unsigned int pi = 0; pi < npaths; pi++) {
				for(int k = 0; k < 64; k++) {
					if(paths[pi]->outstanding[k].valid
					                && now - paths[pi]->outstanding[k].tx_time_us < 3000000) {
						offpath_outstanding++;
					}
				}
			}
		}

		bool udp_offpath_limited = throttle && !udp_main;
		uint64_t probe_interval;

		if(udp_offpath_limited) {
			probe_interval = 5000000;   /* off-path 风险限流：每路径最多 0.2/s */
		} else {
			probe_interval = active ? 50000 : 500000;    /* 20/s 活跃，2/s 空闲 */
		}

		if(now - st->last_probe_us >= probe_interval
		                && (!udp_offpath_limited || !offpath_outstanding)) {
			st->last_probe_us = now;
			mp_send_ping(n, &st->udp);
		}

		/* TDC1 流探测：活跃流每路 2/s（设计 §6.2：TCP 路径 2 次/秒）。
		   off-path（UDP 为主用且存在活跃流）且风险冷却中时降速 0.2/s
		   并受单未完成约束。 */
		bool tcp_offpath_limited = throttle && udp_main && stream_mask;
		uint64_t tcp_interval = tcp_offpath_limited ? 5000000 : 500000;

		if(now - st->last_probe_tcp_us >= tcp_interval
		                && (!tcp_offpath_limited || !offpath_outstanding)) {
			st->last_probe_tcp_us = now;

			for(int i = 0; i < 8; i++) {
				if(stream_mask & (1u << i)) {
					mp_send_ping(n, &st->tdc1[i]);

					if(tcp_offpath_limited) {
						break;   /* 单未完成约束：每轮至多发出一个 off-path 探测 */
					}
				}
			}
		}

		if(now - st->last_report_us >= 500000) {
			st->last_report_us = now;
			mp_send_report(n, st);
		}
	}
}

int mp_dump_path(node_t *n, char *buf, int buflen) {
	mp_node_state_t *st = mp_state(n);

	if(!st) {
		return snprintf(buf, (size_t)buflen, "no measurement state");
	}

	mp_path_state_t *p = &st->udp;
	int len = snprintf(buf, (size_t)buflen,
	                   "udp-direct path_id=%u tx_probe=%u rtt=%.1fms loss1s=%s%.1f%% loss4s=%s%.1f%% rate=%luB/s rx_epoch=%u limit=%s(%lu) degraded=%u verdict=%u rxwin=%u",
	                   p->path_id, p->tx_probe, p->srtt_us / 1000.0,
	                   p->loss_1s_valid ? "" : "n/a:", p->loss_1s * 100,
	                   p->loss_4s_valid ? "" : "n/a:", p->loss_4s * 100,
	                   (unsigned long)p->delivered_rate, st->rx_udp.rx_epoch,
	                   p->rate_limit ? "on" : "off", (unsigned long)p->rate_limit, p->degraded ? 1 : 0,
	                   st->peer_verdict_us ? st->peer_verdict : 0, st->peer_rx_window);

	/* 有探测活动的 TDC1 流路径追加一行一条。 */
	for(int i = 0; i < 8 && len < buflen - 80; i++) {
		mp_path_state_t *tp = &st->tdc1[i];

		if(!tp->tx_probe && !tp->report_seen) {
			continue;
		}

		len += snprintf(buf + len, (size_t)(buflen - len),
		                " | tdc1-s%d path_id=%u tx_probe=%u rtt=%.1fms loss4s=%s%.1f%%",
		                i, tp->path_id, tp->tx_probe, tp->srtt_us / 1000.0,
		                tp->loss_4s_valid ? "" : "n/a:", tp->loss_4s * 100);
	}

	/* 语义边界标注（设计 §6.2 收口）：trunk 复合路径与 meta 控制面均不参与
	   PATH 测量/权重竞争；有活跃 trunk 时显式提示其承载业务但未测量，
	   避免用户把"无 trunk 测量行"误读为异常。 */
	if(datachannel_node_has_trunk(n) && len < buflen - 60) {
		len += snprintf(buf + len, (size_t)(buflen - len), " | trunk: unmeasured (composite)");
	}

	if(len < buflen - 40) {
		len += snprintf(buf + len, (size_t)(buflen - len), " | meta: control-only");
	}

	return len;
}

void multipath_init(void) {
}

/* 解析 MultipathMode 文本；非法值返回 -1。 */
static int mp_parse_mode(const char *value) {
	if(!value) {
		return -1;
	}

	if(!strcasecmp(value, "single")) {
		return MP_MODE_SINGLE;
	}

	if(!strcasecmp(value, "adaptive")) {
		return MP_MODE_ADAPTIVE;
	}

	if(!strcasecmp(value, "udp")) {
		return MP_MODE_UDP;
	}

	if(!strcasecmp(value, "tcp")) {
		return MP_MODE_TCP;
	}

	if(!strcasecmp(value, "redundant")) {
		return MP_MODE_REDUNDANT;
	}

	return -1;
}

static void mp_warn_experimental(const char *where, int mode) {
	if(mode == MP_MODE_ADAPTIVE || mode == MP_MODE_REDUNDANT) {
		logger(DEBUG_ALWAYS, LOG_WARNING,
		       "MultipathMode %s (%s) is experimental: cross-path scheduling only activates while fresh reorder feedback is OK, otherwise traffic stays single-path",
		       mode == MP_MODE_ADAPTIVE ? "adaptive" : "redundant", where);
	}
}

multipath_mode_t multipath_mode_effective(const node_t *node) {
	int mode = node && node->multipath_mode >= 0 ? node->multipath_mode : multipath_mode_global;

	/* 实验 adaptive/redundant 不再整体降级：逐包调度在 mp_select_path 内按
	   §6.4 重排反馈门槛决定，反馈缺失/过期/非 OK 时自动退回单路径。 */
	return (multipath_mode_t)mode;
}

void multipath_update_node_config(node_t *node, splay_tree_t *config) {
	if(!node || !config) {
		return;
	}

	node->multipath_mode = -1;
	char *value = NULL;

	if(get_config_string(lookup_config(config, "MultipathMode"), &value)) {
		int mode = mp_parse_mode(value);

		if(mode >= 0) {
			node->multipath_mode = mode;
			mp_warn_experimental(node->name, mode);
		} else {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Invalid MultipathMode value %s for node %s, ignoring", value, node->name);
		}

		free(value);
	}

	int iv = 0;

	if(get_config_int(lookup_config(&config_tree, "UDPLossHigh"), &iv) && iv > 0 && iv <= 100) {
		udp_loss_high = iv;
	}

	if(get_config_int(lookup_config(&config_tree, "UDPLossLow"), &iv) && iv >= 0 && iv < 100) {
		udp_loss_low = iv;
	}

	if(get_config_int(lookup_config(&config_tree, "UDPMinRate"), &iv) && iv > 0) {
		udp_min_rate = iv;
	}

	char *rvalue = NULL;

	if(get_config_string(lookup_config(&config_tree, "MultipathRedundant"), &rvalue)) {
		multipath_redundant_small = !strcasecmp(rvalue, "small");
		free(rvalue);
	}

	if(get_config_int(lookup_config(&config_tree, "SwitchCooldown"), &iv) && iv >= 0) {
		mp_switch_cooldown_us = (uint64_t)iv * 1000;
	}
}

void multipath_reload_config(void) {
	bool enabled = true;

	if(get_config_bool(lookup_config(&config_tree, "Multipath"), &enabled)) {
		multipath_enabled = enabled;
	}

	char *value = NULL;
	multipath_mode_global = MP_MODE_SINGLE;

	if(get_config_string(lookup_config(&config_tree, "MultipathMode"), &value)) {
		int mode = mp_parse_mode(value);

		if(mode >= 0) {
			multipath_mode_global = mode;
			mp_warn_experimental("global", mode);
		} else {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Invalid global MultipathMode value %s, using single", value);
		}

		free(value);
	}
}

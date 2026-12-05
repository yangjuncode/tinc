#ifndef TINC_MULTIPATH_H
#define TINC_MULTIPATH_H

/* P3 测量原型（设计 §6）：单向 PATH_PING/PONG 探测、PATH_REPORT 计数上报、
   双尺度滑窗无偏丢包与 RFC6298 RTT。正式行为保持保守单路径——
   本模块只做测量与观测，不做跨路径并发调度。 */

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

struct node_t;

/* path_id 命名空间（设计 §6.2）：
   0 = UDP direct，1 = UDP relay，2..9 = TDC1 direct stream 0..7。
   10 = meta：保留/control-only——meta 到达会被标记为该值以防污染 UDP 统计，
   但它不是可调度测量路径：mp_path_by_id()/mp_rx_by_id() 对其返回 NULL，
   不发送 probe、不参与 §6.4 权重竞争。控制面 RTT 由 meta PING/PONG 保活独立维护。
   11..126 保留给未来动态分配的 composite 路径（如 Trunk A→center→B）：
   当前版本不接受、不发送、不入表。Trunk 是端到端复合路径，其 RTT/丢包
   混合两条链路与中继队列，不能与 direct 链路同层比较，故本期作为
   unmeasured fallback 承载业务，不做 PATH_PING 测量（设计 §6.2 收口决定）。 */
#define MP_PATH_UDP_DIRECT 0
#define MP_PATH_UDP_RELAY 1
#define MP_PATH_TDC1_BASE 2
#define MP_PATH_META 10

/* 单路 UDP 测量状态（发送方向）。 */
typedef struct mp_path_state_t {
	uint8_t path_id;
	uint16_t next_seq;              /* 本路径下一 probe 序号（mod 2^16 环绕） */
	uint32_t tx_probe;              /* 仅 PATH_PING 发送计数 */

	/* 未完成 probe：小环表 seq -> tx 时间，供 PONG 精确匹配。 */
	struct {
		uint16_t seq;
		uint64_t tx_time_us;
		bool valid;
	} outstanding[64];

	/* RFC 6298 */
	uint64_t srtt_us;
	uint64_t rttvar_us;
	bool rtt_valid;

	/* 报告侧滑窗（8 槽 x 500ms = 4s 稳态窗口；近 2 槽 = 1s 快窗口） */
	struct {
		uint32_t rx_probe;      /* 本周对端确认到达的 probe 增量 */
		uint32_t tx_probe;      /* 本周本端发出 probe 增量 */
		uint32_t rx_bytes;
	} win[8];
	unsigned int win_pos;           /* 下一写入槽 */
	uint32_t last_rx_probe;         /* 上一报告基线 */
	uint32_t last_tx_probe;
	uint32_t last_rx_bytes;
	uint16_t last_rx_epoch;         /* 对端到达通道代际：变化则重对齐基线 */
	uint32_t last_report_seq;       /* 同会话内乱序报告过滤；会话重建清零 */
	bool report_seen;

	/* 统计输出 */
	double loss_1s;
	double loss_4s;
	bool loss_1s_valid;
	bool loss_4s_valid;
	uint64_t delivered_rate;        /* EWMA alpha=0.25 B/s */
	uint32_t win_tx_4s;             /* 稳态窗口 tx_probe 合计（增速样本门槛用） */

	/* §6.3 UDP AIMD 速率控制。rate_limit 初始 0 表示未激活（不限制）；
	   首次高丢包事件后以 delivered_rate 为基数建立有限限额。 */
	uint64_t rate_limit;            /* B/s，0 = 未激活不限制 */
	bool degraded;                  /* 持续高丢包降级态：权重 x0.05（§6.4） */
	unsigned int bad_periods;
	unsigned int good_periods;
	uint64_t last_aimd_us;          /* 上次 AIMD 更新单调时钟 */

	/* 令牌桶（按字节）：refill 速率 = rate_limit。 */
	double bucket_tokens;
	uint64_t bucket_last_us;
	bool bucket_exhausted_in_period; /* 本报告周期内是否有准入失败（驱动增速门槛） */
} mp_path_state_t;

/* 接收方向到达通道计数（本节点被对端测量的一侧）。 */
typedef struct mp_rx_channel_t {
	uint16_t rx_epoch;              /* 非零代际号，会话重建递增 */
	uint32_t rx_probe;
	uint32_t rx_unique;
	uint32_t rx_bytes;
	uint32_t rx_dup;
} mp_rx_channel_t;

/* §6.4 节点级入向重排观测器：整个入向 SPTPS 序号空间，4s 滑窗（8x500ms 桶）。 */
typedef struct mp_reorder_observer_t {
	struct {
		uint32_t count;         /* 桶内认证非重复样本数 */
		uint32_t max_lag;       /* 桶内最大序号滞后 */
		uint32_t max_gap_us;    /* 桶内最大乱序到达间隔（诊断） */
	} bucket[8];
	unsigned int cur;               /* 当前桶 */
	uint64_t bucket_start_us;
	uint32_t highest_seq;
	bool highest_valid;
	bool just_reset;                /* 重置后首个样本前 verdict 只能 UNKNOWN */
	uint32_t rx_window_packets;     /* replaywin * 8，会话建立时固定；0=replaywin 禁用 */
	uint32_t margin_packets;
	uint64_t last_reject_us;        /* 最近 replay-window 拒绝单调时间 */
	uint32_t last_seq;              /* 上一样本序号（arrival gap 计算） */
	uint64_t last_arrival_us;
	bool last_valid;
} mp_reorder_observer_t;

typedef struct mp_node_state_t {
	mp_path_state_t udp;            /* path_id 0：UDP direct 出向测量 */
	mp_path_state_t tdc1[8];        /* path_id 2..9：TDC1 stream 0..7 出向测量 */
	bool tdc1_init;                 /* path_id 初始化标记 */
	mp_rx_channel_t rx_udp;         /* UDP direct 到达通道计数 */
	mp_rx_channel_t rx_tdc1[8];     /* TDC1 stream 0..7 到达通道计数 */
	uint32_t report_seq;            /* 本端 PATH_REPORT 序列 */
	uint64_t last_probe_us;
	uint64_t last_probe_tcp_us;
	uint64_t last_report_us;
	uint64_t last_data_tx_us;       /* 活跃判定：近 2s 有数据发送 */
	uint64_t risk_until_us;         /* §6.4 canary 风险冷却截止：off-path 探测限流 */
	mp_reorder_observer_t reorder;  /* 入向重排观测（本节点接收自该 peer 的方向） */

	/* §6.4 逐包调度状态（实验 adaptive/redundant）。 */
	struct {
		uint8_t path[256];          /* flow 桶 -> path_id */
		uint64_t last_us[256];      /* 桶最近使用时间（flowlet 间隔判定） */
		uint64_t udp_cooldown_until_us; /* UDP->TCP 切换后 500ms 内不溢回 UDP */
		bool initialized;
	} sched;

	/* §6.4 对端反馈（发送侧门控输入）：最近一次有效 REORDER verdict。 */
	uint8_t peer_verdict;           /* PATHCTL_REORDER_* */
	uint64_t peer_verdict_us;       /* 接收单调时间；超过 3 报告周期为过期 */
	uint32_t peer_rx_window;
} mp_node_state_t;

extern bool multipath_enabled;

/* MultipathMode 策略（设计 §6.3）：single 为正式默认；adaptive/redundant 为实验原型，
   在 §6.4 重排反馈实现前按 single 处理；udp 强制只走 UDP（不使用数据通道）；
   tcp 兼容 PreferTCP=yes 语义。 */
typedef enum multipath_mode_t {
	MP_MODE_SINGLE = 0,
	MP_MODE_ADAPTIVE,
	MP_MODE_UDP,
	MP_MODE_TCP,
	MP_MODE_REDUNDANT,
} multipath_mode_t;

extern void multipath_reload_config(void);
extern void multipath_update_node_config(struct node_t *node, struct splay_tree_t *config);
extern multipath_mode_t multipath_mode_effective(const struct node_t *node);

void multipath_init(void);
void multipath_node_reset(struct node_t *n);

/* 发送侧：数据发送活跃标记（任何业务数据报发出时调用）。 */
void mp_note_data_tx(struct node_t *n);

/* 接收侧计数：认证结果分类后在到达通道上记账。kind 仅 UDP direct 目前入表。 */
void mp_rx_count(struct node_t *from, bool is_probe, bool is_dup, size_t bytes);

/* PING/PONG/REPORT 处理（pathctl 分发）。 */
void mp_handle_ping(struct node_t *from, uint8_t path_id, uint16_t seq, uint64_t tx_time_us);
void mp_handle_pong(struct node_t *from, uint8_t path_id, uint16_t seq, uint64_t echo_time_us, uint32_t hold_time_us);
void mp_handle_report(struct node_t *from, const void *message /* pathctl_message_t */);

/* 周期驱动：探测调度与报告生成（50ms 粒度）。 */
void multipath_periodic(void);

/* 观测：dump 单节点测量状态到缓冲。 */
int mp_dump_path(struct node_t *n, char *buf, int buflen);

/* 到达路径范围（单线程事件循环内的短暂作用域）：datachannel 重新注入前
   设置为本通道 path_id，UDP 接收保持默认 0。 */
extern int mp_arrival_path_id;

/* TDC1 通道（重）建立时调用：对应到达通道更换 rx_epoch 并从零计数（§6.2）。 */
void mp_rx_channel_reset(struct node_t *peer, uint8_t path_id);

/* §6.4 明文包分类：flow_hash 与关键小包判定。
   支持无壳 IP 与以太网封装（switch 模式）；不可解析时按内容哈希退化为单流。 */
void mp_classify_packet(const void *data, size_t len, uint32_t *flow_hash, bool *is_critical);

/* §6.4 实验逐包调度：mode=adaptive/redundant 且放行门槛满足时返回路径 id
   （0=UDP direct，2..9=TDC1 stream）。-1=回退单路径现有逻辑；-2=全路径满尾丢弃。
   redundant 模式下关键小包需双发时 second_path 返回第二路径（无则 -1）。 */
int mp_select_path(struct node_t *to, uint32_t flow_hash, bool is_critical, size_t frame_len, int *second_path);

/* §6.4 实验跨路径放行门槛：对端反馈新鲜（<=1.5s）且 verdict==OK 才返回 true。
   反馈缺失/过期/UNKNOWN/REQUIRE_SINGLE 一律退回单路径（必要条件，非充分）。 */
bool mp_reorder_allows_experimental(struct node_t *n);

/* §6.4 重排观测：认证非重复记录到达时更新（业务与控制共用序号空间）。
   replay_reject=true 表示 sptps 因 replay-window 拒绝（10s 内影响 verdict）。 */
void mp_reorder_observe(struct node_t *from, uint32_t seqno, bool replay_reject);

/* §6.3 令牌桶准入：UDP 数据报发送前调用。限额未激活/测量关闭时总是准入。
   准入失败置 bucket_exhausted_in_period。 */
bool mp_udp_admit(struct node_t *n, size_t len);

/* 配置（multipath_reload_config 读取）：丢包阈值百分数与最低速率 B/s。 */
extern int udp_loss_high;           /* 默认 5（%） */
extern int udp_loss_low;            /* 默认 1（%） */
extern int udp_min_rate;            /* 默认 16384 B/s */

/* 时钟（CLOCK_MONOTONIC 微秒）。 */
uint64_t mp_now_us(void);

#endif

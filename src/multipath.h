#ifndef TINC_MULTIPATH_H
#define TINC_MULTIPATH_H

/* P3 测量原型（设计 §6）：单向 PATH_PING/PONG 探测、PATH_REPORT 计数上报、
   双尺度滑窗无偏丢包与 RFC6298 RTT。正式行为保持保守单路径——
   本模块只做测量与观测，不做跨路径并发调度。 */

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

struct node_t;

/* path_id 命名空间（设计 §6.2）：0=UDP direct，1=UDP relay，2..9=TDC1 stream，10=meta。 */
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

typedef struct mp_node_state_t {
	mp_path_state_t udp;            /* path_id 0：UDP direct 出向测量 */
	mp_rx_channel_t rx_udp;         /* UDP direct 到达通道计数 */
	uint32_t report_seq;            /* 本端 PATH_REPORT 序列 */
	uint64_t last_probe_us;
	uint64_t last_report_us;
	uint64_t last_data_tx_us;       /* 活跃判定：近 2s 有数据发送 */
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

# tinc 多路径传输方案：TCP 打洞 + 数据通道 + WebSocket + UDP/TCP 自适应并发

> 状态：设计稿 v4.7
> 适用代码基线：tinc 1.1（`PROT_MAJOR 17` / `PROT_MINOR 7`），分支 `tcp`
> 需求来源：多个站点 UDP 被 QoS 限速到约 100 KB/s 且丢包严重，现有 tinc 只要 UDP 通了就一直走 UDP，整体体验很差。

---

## 1. 背景与现状分析

### 1.1 现有 tinc 1.1 的发送决策

数据包在 [`send_sptps_packet()`](../src/net_packet.c#L683-L730) 中压缩并交给 SPTPS 加密，再由回调 [`send_sptps_data()`](../src/net_packet.c#L965-L1054) 选择传输方式：

```c
if(type == SPTPS_HANDSHAKE || tcponly || (!direct && !relay_supported)
   || (type != PKT_PROBE && origlen > relay->minmtu)) {
    // 通过 meta 连接（TCP）发送 SPTPS_PACKET —— 发给 nexthop，可能经中心节点多跳
} else {
    // UDP sendto()
}
```

**只要 UDP 探测成功（`udp_confirmed`）且 `minmtu` 足够，所有流量都走 UDP**；只有 `TCPOnly`、UDP 不通或单包大于 PMTU 时才走 TCP。

### 1.2 根因

| 问题 | 原因（代码位置） |
|------|------------------|
| UDP「通但很差」时不会切换 | UDP 探测（[`udp_probe_h`](../src/net_packet.c#L150-L240)、[`try_udp`](../src/net_packet.c#L1200-L1249)）只测连通性与 PMTU，确认后每 10 秒才发 1 个 64B 小包，**无法衡量丢包率和吞吐量** |
| NAT 后的两个节点之间没有 TCP 直连 | meta 连接只能连公网节点；两个 NAT 后节点的 TCP 数据必须经中心节点转发 |
| 只能二选一 | 单节点同时只有一条传输路径，没有多路径调度 |
| TCP 回退走 meta 连接，易丢包断线 | 数据与控制（PING/ADD_EDGE）共用一条 TCP；`MaxOutputBufferSize` 默认仅 `10 * MTU`（[`net_setup.c:1256`](../src/net_setup.c#L1256)），`outbuf > 50%` 即触发 [`random_early_drop`](../src/protocol_misc.c#L78-L86)；队列阻塞超过 `PingTimeout`（默认 5s）会断开整条连接 |
| 严格防火墙不可达 | meta 协议首行是明文 `0 name 17.7`，只放行 80/443 或强制 HTTP 代理的网络无法直连 |

### 1.3 可复用的现有机制

- **SPTPS 数据报自带序号与重放窗口**（[`sptps.c:455-575`](../src/sptps.c#L455-L575)）：同一节点的 UDP/TCP 包共用一个 SPTPS 会话和序号空间，且 ChaCha20-Poly1305 解密认证在序号检查之前完成。
- **`REQ_KEY` 扩展路由机制**（[`protocol_key.c:190-195,271-273,336-340`](../src/protocol_key.c#L190-L195)）：非 `SPTPS_PACKET` 的扩展 `REQ_KEY` 会被**原版与新版中间节点原样经 meta TCP 逐跳转发**，绝不进入 `send_sptps_data()` / UDP，且旧版终点遇到未知子编号会记录日志并返回 `true`（不断线、不重启 SPTPS）。
- **单线程事件循环**（`event.c` / `event_select.c`）：tinc 所有网络收发与 SPTPS 回调均在同一事件线程内同步完成，允许以零锁作用域上下文（`send_ctx_t` / `recv_ctx_t`）在不改动 `sptps_send_record()` 函数签名的前提下透传发送策略与到达通道。
- **到中心节点的 meta 连接天然保活**：自带 `PING/PONG`，可维持 NAT 上的 TCP 端口映射（相当于 natmap 的 HTTP keep-alive 连接）。
- **中心节点 `accept()` 可见公网 TCP 源地址与端口**：可替代 natmap 中的 STUN 服务器。
- **`SPTPS_PACKET` 帧载荷与中继逻辑**（[`receive_tcppacket_sptps`](../src/net_packet.c#L616-L681)）及代理框架（`Proxy = http|socks4|socks5|exec`）。

---

## 2. 目标与非目标

### 2.1 目标

1. **P1：独立数据通道（`TDC1`）+ TCP 打洞 + `PreferTCP`**：建立与 meta 分离、自带队列上限的数据通道（支持直连与可信中心 Trunk 中继）；NAT 后节点通过简单 TCP 打洞直连，打不通时走经中心节点的中继 Trunk；UDP 被限速的节点对通过 `PreferTCP = yes` 立即改走 TCP。
2. **P2：事件驱动传输层 + WebSocket/TLS**：meta 连接与数据通道均可跑在 `ws://`/`wss://` 上，支持同端口嗅探、nginx/Caddy 反代、CDN 与 HTTP 代理，用于穿透防火墙与伪装。
3. **P3：UDP + TCP 测量与自适应加权并发（分拆放行）**：P3 测量原型通过路径固定单向探测测量丢包/RTT/吞吐；正式跨路径并发调度在 replay-window 窗口契约、节点级重排反馈与安全降级机制定义完成前不启用。
4. **P4：增强优化**：多条并行流（按 NAT 类型区分）、CDN 适配、可选接收端重排缓冲与 FEC。
5. **向后兼容与跨平台**：与原版 tinc 1.1 互通；覆盖 Linux、Windows、macOS/BSD、Android、OpenWrt。

### 2.2 非目标

- 不改变 SPTPS 加密算法与 Ed25519 认证模型。
- 不做对称 NAT 端口预测、生日攻击等复杂打洞；失败时自动回落到经中心节点中继。
- 不实现 QUIC/KCP 等新 UDP 协议。

---

## 3. 总体架构与收发上下文 API

```mermaid
flowchart TD
    TUN["TUN/TAP 设备"] --> ROUTE["route.c 路由"]
    ROUTE --> CLS["明文包分类器 -> 设置 send_ctx_t"]
    CLS --> SPTPS["SPTPS 节点会话 压缩 / 加密 / 序号"]
    SPTPS --> SCHED["send_sptps_data 读取 send_ctx_t"]
    SCHED --> P1["路径: UDP 直连"]
    SCHED --> P2["路径: UDP 中继 via"]
    SCHED --> P3["路径: TDC1 直连 / 打洞"]
    SCHED --> P4["路径: TDC1 经中心中继 Trunk"]
    SCHED --> P5["路径: meta 连接 兜底"]
    CTRL["REQ_KEY SPTPS_CTRL 200 跨中继纯 meta TCP 信令"] --> P5
    PUNCH["TCP 打洞 tcppunch.c"] --> P3
    PUNCH <--> CTRL
    P3 --> TR["事件驱动传输层 transport.c"]
    P4 --> TR
    P5 --> TR
    TR --> RAW["raw TCP"]
    TR --> WS["WebSocket"]
    WS --> TLS["TLS 可选"]
    PROBE["PKT_CTRL PATH_PING/PONG 路径固定测量"] <--> SCHED
    CTRL <--> SCHED
```

### 3.1 `send_ctx_t` / `recv_ctx_t` 精确 API（不破坏 `sptps_send_record()` 签名）

现有 [`sptps_send_record(s, type, data, len)`](../src/sptps.c#L159) 在函数体内**同步**调用 `send_data` 回调；节点数据报会话注册的回调是 [`send_sptps_data_myself()`](../src/protocol_key.c#L99-L101)，随后以 `from == myself` 调用 [`send_sptps_data(to, from, type, ciphertext, clen)`](../src/net_packet.c#L965)。中继节点直接转发既有 ciphertext 时也可不经过 `sptps_send_record()` 而调用 `send_sptps_data(to, from, ...)`，因此 path Adapter 必须保留原始 `from`。 [`sptps_receive_data(s, data, len)`](../src/sptps.c#L605) 在函数体内**同步**调用 [`receive_sptps_record()`](../src/net_packet.c#L1056)。利用 tinc 单线程事件循环模型，在 `src/net_packet.{c,h}` 中定义作用域收发上下文：

```c
/* ---- 发送侧上下文 ---- */
struct reverse_path_t;          /* 同步回复句柄，定义见下文 */

typedef enum {
    SEND_MODE_NORMAL = 0,       /* 常规数据：P1 PreferTCP/DC，P3 多路径调度器 */
    SEND_MODE_FORCE_META_TCP,   /* P1b PUNCH_* / P3 PATH_REPORT：强制经 REQ_KEY SPTPS_CTRL(200) */
    SEND_MODE_PIN_PATH,         /* P3 PATH_PING：绕过调度器直写本端已测量出向 path_id */
    SEND_MODE_REPLY_PATH,       /* P3 PATH_PONG：绕过调度器使用一次性 reverse_path_t 回复句柄 */
} send_mode_t;

typedef struct send_ctx_t {
    send_mode_t mode;
    uint32_t    flow_hash;      /* 明文五元组哈希；中继包为 (from_id, to_id) 哈希 */
    bool        is_critical;    /* 小包 / TCP SYN,FIN,RST,纯ACK / DNS / ICMP */
    bool        is_ping;        /* true 仅当本次发送为 PATH_PING（用于累计 tx_probe） */
    uint8_t     pinned_path_id; /* 仅 mode == SEND_MODE_PIN_PATH 有效 */
    const struct reverse_path_t *reply_path; /* 仅 SEND_MODE_REPLY_PATH；只在同步发送作用域内有效 */
    size_t      orig_len;       /* 压缩前明文长度 */
} send_ctx_t;

/* 统一发送入口：封装 sptps_send_record()，确保作用域严格配对、无重入 */
bool send_sptps_record_ctx(node_t *to, uint8_t type, const void *data, uint16_t len,
                           const send_ctx_t *ctx);
```

执行流程：
1. `send_sptps_packet()` 在压缩与加密**之前**解析明文 IP/TCP/UDP 头填充 `send_ctx_t`，调用 `send_sptps_record_ctx(n, type, payload, plen, &ctx)`；
2. `pathctl_send()` 发送 `PUNCH_*` / `PATH_REPORT` 时传 `mode = SEND_MODE_FORCE_META_TCP`；发送 `PATH_PING` 时传 `mode = SEND_MODE_PIN_PATH, is_ping = true, pinned_path_id = p->id`。处理 PING 时先由 `recv_ctx_reverse_path()` 构造一次性 `reverse_path_t reply`，随后以 `mode = SEND_MODE_REPLY_PATH, is_ping = false, reply_path = &reply` 同步发送 PONG；该对象只在本次 `send_sptps_record_ctx()` 调用栈内有效，**不注册进测量 path table、不分配本地 path_id、不产生空闲槽位或 LRU 生命周期**。PING 载荷远端 `path_id` 仅写入 PONG 载荷，不参与本地 path 查找；不存在可回发 Adapter 时不发送 PONG（见 §6.2）；
3. `send_sptps_record_ctx()` 检查静态作用域上下文是否已占用；若已占用，记录内部编程错误并返回 `false`（不得覆盖外层上下文，也不得在发布构建中仅依赖 `assert`）。否则写入 `current_send_ctx = *ctx; has_send_ctx = true;`，同步调用 `sptps_send_record()`，并在统一清理路径恢复 `has_send_ctx = false`。该作用域只允许同步、不可重入地调用；当前事件循环及 SPTPS 回调不得在该调用栈内再次调用 `send_sptps_record_ctx()`。未通过此入口的既有调用保持 `ctx == NULL`；未来若引入可重入回调或异步发送，必须改为显式上下文传递/栈，而不能继续使用单一静态槽；
4. `send_sptps_data()` 读取 `ctx = has_send_ctx ? &current_send_ctx : NULL`：
   - `type == SPTPS_HANDSHAKE`：始终走现有握手路径（不受 `ctx` 影响）；
   - `ctx && ctx->mode == SEND_MODE_FORCE_META_TCP`：此处 `len` 是 **SPTPS 加密后**的数据报长度；校验 `len >= SPTPS_DATAGRAM_OVERHEAD` 且 `len - SPTPS_DATAGRAM_OVERHEAD <= 1200`，随后 base64 编码；在调用 `send_request()` 前用 checked formatter 校验完整 `REQ_KEY <from> <to> 200 <base64>\n\0` 长度 `< MAXBUFSIZE`，超限返回明确错误、不截断、不入队（详 §4.4.2）；
   - `ctx && ctx->mode == SEND_MODE_PIN_PATH`：调用统一 `mp_path_send(to, from, ctx->pinned_path_id, type, data, len, ctx->is_ping)`，经本地**测量路径表**对应 Adapter 发送，绝不进入权重调度；Adapter 负责 UDP direct/relay、TDC1 等封装；仅在底层成功接受发送时若 `ctx->is_ping` 才递增该本地路径 `tx_probe`；
   - `ctx && ctx->mode == SEND_MODE_REPLY_PATH`：要求 `ctx->is_ping == false` 且 `ctx->reply_path != NULL`，调用 `mp_reply_path_send(to, from, ctx->reply_path, type, data, len)`；该入口只重建反向封装并写出 PONG/回复数据报，不分配或查找测量 `path_id`，不递增任何 `tx_probe`；
   - 其他（`SEND_MODE_NORMAL` 或中继帧 `ctx == NULL`）：进入 P1 `PreferTCP`/DC 分发或 P3 `mp_send()`。

```c
/* ---- 接收侧上下文 ---- */
typedef enum {
    ARRIVAL_UDP = 0,
    ARRIVAL_DC,
    ARRIVAL_META,
} arrival_kind_t;

typedef enum {
    RX_ENVELOPE_DATAGRAM = 0, /* UDP direct：SPTPS datagram；relay-capable peer 线上仍带 nullid|from_id */
    RX_ENVELOPE_UDP_RELAY,    /* UDP relay：to_id | from_id | SPTPS datagram */
    RX_ENVELOPE_DC_FRAME,     /* TDC1 kind=0：to_id | from_id | SPTPS datagram */
    RX_ENVELOPE_META_RECORD,  /* meta SPTPS_PACKET / REQ_KEY(200) */
} rx_envelope_t;

typedef struct recv_ctx_t {
    arrival_kind_t        kind;
    rx_envelope_t         envelope;
    const sockaddr_t     *udp_sa;       /* UDP 实际源地址，仅 UDP 有效 */
    int                   udp_socket;   /* 到达的本地 socket/family，用于正确回发 */
    struct datachannel_t *dc;           /* 到达的 DC，仅 DC 有效 */
    node_t               *relay_peer;   /* 直接 UDP 中继 peer；非 relay 为 NULL */
    connection_t          *meta_connection; /* ARRIVAL_META 时对应的真实连接 */
    const node_id_t      *to_id;        /* 外层已校验/恢复的目标 ID，relay/DC 可用 */
    const node_id_t      *from_id;      /* 外层已校验/恢复的来源 ID，relay/DC 可用 */
    uint16_t              wire_bytes;   /* 交给 SPTPS 的密文长度，不含外层封装，用于 rx_bytes */
} recv_ctx_t;

typedef struct reverse_path_t {
    arrival_kind_t kind;
    rx_envelope_t envelope;             /* 发送适配器必须重建匹配的外层封装 */
    uint64_t transport_generation;      /* fd/DC 关闭重建时递增，阻止 stale handle */
    union {
        struct { int socket; sockaddr_t peer; } udp;
        struct { node_t *relay_peer; node_t *final_peer; } udp_relay;
        struct { struct datachannel_t *dc; } dc;
        struct { connection_t *meta; node_t *next_hop; } meta;
    } target;
} reverse_path_t;

/* 测量路径表只保存本端主动测量的稳定出向路径；PATH_REPORT 的
   MAX_REPORT_PATHS=16 是当前 0..10 的容量上限加少量未来余量。 */
typedef struct path_adapter_t path_adapter_t; /* UDP direct/relay、DC、meta 的不透明 Adapter */

typedef struct mp_path_entry_t {
    uint8_t path_id;                    /* 本端出向测量 ID；与对端 PING 的 ID 空间分离 */
    path_adapter_t *adapter;            /* 稳定出向路径的发送实现与私有状态 */
    uint16_t outstanding_probes;        /* 本端发出的未完成 PATH_PING 数 */
} mp_path_entry_t;

/* 从经验证的 recv_ctx 构造本地反向发送目标；不存在可回发路径时返回 false。
   对携带外层 ID 的 envelope，必须先确认 to_id == myself->id 且
   from_id == authenticated_peer->id；否则返回 false，防止外层中继头误导回复路由。
   返回对象只是同步回复句柄，不是测量路径，不进入 path table。 */
bool recv_ctx_reverse_path(const recv_ctx_t *rx, node_t *authenticated_peer,
                           reverse_path_t *out);

/* 所有 PATH_PING 和普通调度均经 mp_path_send；PATH_PONG 经 mp_reply_path_send。
   两个入口内部共用 path Adapter 封装实现，但测量身份与一次性回复句柄严格分离。
   `from` 必须与现有 send_sptps_data() 语义一致：本地发起时为 myself，中继帧为原始发送者；
   Adapter 外层 from_id 不得误写为本地节点。 */
bool mp_path_send(node_t *to, node_t *from, uint8_t path_id, int type,
                  const void *data, uint16_t len, bool is_ping);
bool mp_reply_path_send(node_t *to, node_t *from, const reverse_path_t *reply,
                        int type, const void *data, uint16_t len);

/* transport_generation 由持有 socket/DC/meta 的模块在关闭或重建时递增；
   mp_reply_path_send() 发送前重新比较 generation 与 transport 当前状态，
   不匹配则 fail closed。由于 reverse_path_t 只在同步调用栈内有效，
   不需要空闲超时、LRU、引用计数或临时 path_id。 */

/* P3 扩展的接收结果 API：保留现有 size_t sptps_receive_data() 流式消费语义，
   新增 ex 版本同时返回认证/重放状态与消费字节数。 */
typedef enum {
    SPTPS_RECV_OK = 0,
    SPTPS_RECV_DUP,
    SPTPS_RECV_ERR,
} sptps_recv_status_t;

typedef enum {
    SPTPS_RECV_REASON_NONE = 0,
    SPTPS_RECV_REASON_AUTH,          /* MAC/解密失败 */
    SPTPS_RECV_REASON_REPLAY_WINDOW, /* 过旧超窗或 far-future 拒绝；驱动 REORDER REQUIRE_SINGLE */
    SPTPS_RECV_REASON_STATE,         /* 握手/状态异常 */
    SPTPS_RECV_REASON_SHORT,         /* 长度不足 */
} sptps_recv_reason_t;

typedef struct {
    sptps_recv_status_t status;
    sptps_recv_reason_t reason;
    size_t              consumed;    /* 流模式必须继续精确返回消费字节数 */
    uint32_t            seqno;       /* 数据报序号；仅 seqno_valid 时有效 */
    bool                seqno_valid; /* 数据报已通过格式检查并可确定序号；重排观测仅在 status==OK 时使用 */
} sptps_recv_result_t;

sptps_recv_result_t sptps_receive_data_ex(sptps_t *s, const void *data, size_t len);

/* 统一数据报接收入口：由 UDP / TDC1 / meta SPTPS_PACKET / REQ_KEY(200) 四个入口统一调用 */
sptps_recv_status_t receive_sptps_datagram_ctx(node_t *from, const void *data, size_t len,
                                               const recv_ctx_t *ctx);
```

- `receive_sptps_datagram_ctx()` 若 `has_recv_ctx` 已占用，记录内部编程错误并返回 `SPTPS_RECV_ERR`，不得覆盖外层上下文或仅依赖 `assert`；否则设置作用域上下文，调用 `sptps_receive_data_ex(&from->sptps, data, len)`，在统一清理路径恢复 `has_recv_ctx = false`。只有认证成功且为新序号的 PATH_PING 才计 `rx_probe`，重复认证包只计 `rx_dup`；若该已认证 PING 无可回发路径，仍计入到达路径的 `rx_probe`（它测量单向到达），但不发 PONG，并记录 `pong_unreplyable`，不计 `tx_probe`。现有 `sptps_receive_data()` 保留为只返回 `consumed` 的兼容包装，供 meta 流模式与 §4.3.3 的 tail-byte 状态机继续使用。
- `receive_sptps_record()` 与 `pathctl_receive()` 均可直接读取 `current_recv_ctx`，准确识别数据报实际到达的 UDP 源地址或 `datachannel_t`（不轻信包内声明）。

| 模块 | 新增/修改文件 | 职责 | 阶段 |
|------|---------------|------|------|
| 数据通道 | `datachannel.{c,h}` | `TDC1` 前导行、SPTPS 握手与 tail-byte 移交、方向感知帧绑定、中心 Trunk 生命周期与中继、通道队列上限与尾丢弃、`OPTION_DATACHANNEL`、套接字调优 | **P1a** |
| TCP 打洞 | `tcppunch.{c,h}`、`pathctl.{c,h}` | 端口复用与四元组分流、`TIME_WAIT` 处理、`OPTION_TCPPUNCH`、`TCP_ADDR_INFO`、`SPTPS_CTRL(200)`、`send_ctx_t`/`recv_ctx_t`、全状态与双 `ACTIVE` 冲突裁决、同时连接 | **P1b** |
| 切换与观测 | `net_packet.c`、`info.c` | `PreferTCP`、退避恢复、`tinc info` | **P1c** |
| 传输层 + WS | `transport.{c,h}`、`endpoint.{c,h}`、`websocket.{c,h}`、`sha1.{c,h}`、`tls.{c,h}` | 事件驱动字节流、`endpoint_t` 地址模型、RFC 6455、同端口嗅探、TLS | **P2** |
| 调度与测量 | `multipath.{c,h}`、`sptps.{c,h}` | `rx_epoch` 通道计数、单向 `PATH_PING` 滑窗丢包、SPTPS 重复包区分、UDP AIMD、TCP 队列控制、flowlet、防乒乓 | **P3** |

---

## 4. P1：独立数据通道（`TDC1`）+ TCP 打洞

### 4.1 唯一主线：打洞连接直接建成 `TDC1` 数据通道

打洞建立的连接**始终是 `TDC1` 独立数据通道，绝不建成 meta 连接**：

1. **避免四元组占用冲突**：若打洞连接做成了 meta 连接，后续无法在同一本地端口上再建数据通道。
2. **避免 `AutoConnect` 误杀中心节点**：tinc 1.1 默认开启 `AutoConnect = yes`（[`autoconnect.c:171-195`](../src/autoconnect.c#L171-L195)），活跃 `c->edge` > 3 时会断开带 `c->outgoing` 的连接；不把打洞连接纳入路由图，就不会误杀 `ConnectTo = center`，也不会触发全网 `ADD_EDGE`/`DEL_EDGE` 泛洪。
3. **彻底消除 meta 队头阻塞**：数据不挤占 meta 连接的 PING/控制协议，不受默认 15KB `MaxOutputBufferSize` 和 5s `PingTimeout` 限制。
4. **原生兼容 `Compression`**：[`send_sptps_packet()` L708-L729](../src/net_packet.c#L708-L729) 若在压缩后调用 `send_tcppacket()` 会损坏压缩包；`TDC1` 直接承载 SPTPS 加密数据报（与 `SPTPS_PACKET` 一致），完全避开该问题。

---

### 4.2 端口复用、四元组分流与 `TIME_WAIT` 处理

natmap TCP 模式的核心是用 `SO_REUSEADDR` + `SO_REUSEPORT` 把监听套接字与保活出站套接字绑定到同一个本地端口 `Port`，从而在 EIM NAT 上复用同一公网映射 `pub_ip:P'`。

必须严格遵守 **TCP 四元组唯一性**（同一对 `(src_ip:src_port, dst_ip:dst_port)` 内核只允许存在一条连接；Linux 上重复 `connect()` 会返回 **`EADDRNOTAVAIL`**）：

| 连接类型 | 本地端口与源 IP 绑定规则 | 原因 |
|----------|--------------------------|------|
| 监听套接字（[`setup_listen_socket()`](../src/net_socket.c#L191)） | 绑定 `Port`，设置 `SO_REUSEADDR` + `SO_REUSEPORT` | 接受原版 meta、直连 `TDC1` 与打洞入站连接 |
| 出站 meta 连接（直连公网中心/邻居，无 Proxy） | 按同地址族绑定对应 `listen_socket` 的实际监听端口（设 `SO_REUSEADDR` + `SO_REUSEPORT`） | 维持 NAT 映射并让中心节点观察到 `pub_ip:P'` |
| 出站打洞 `TDC1` 尝试（NAT 同时连接） | 优先绑定**观察到该映射的那条 meta 连接的本地源 IP**（`getsockname()`）+ 共享 `Port`；若未指定则回退同族监听地址 + 共享 `Port` | 多网卡主机上 NAT 映射绑定内部 `(src_ip, src_port)`，复用同一源 IP 才能命中同一映射 |
| **经中心节点的 `TDC1` 中继 Trunk** | **必须使用随机临时端口（port 0）** | 本机到中心已有 `(A:Port -> center:Port)` meta 连接，且断链重连不受 `TIME_WAIT` 阻塞 |
| **对公网/NAT1 节点的直连 `TDC1`**（若目标 `ip:port` 已有 meta 连接，或为流 `1..N-1`） | **必须使用随机临时端口（port 0）** | 避免与既有 meta 连接或流 0 撞四元组，且重连无 `TIME_WAIT` 阻塞 |
| 经 `Proxy` 的任何出站连接 | **随机临时端口（port 0）** | 目标是代理服务器，与 NAT 打洞无关 |

**固定四元组 `TIME_WAIT` 处理（针对 NAT3↔NAT3 打洞通道）**：
- Linux 上若本端对固定四元组 `(local_ip:Port, peer_pub:PB)` 执行正常主动 `close()`，内核会保留约 60 秒的 `TIME_WAIT`，期间对该四元组再次 `connect()` 将持续返回 `EADDRNOTAVAIL`。
- 对策：
  1. `DC_ROLE_TRUNK_CLIENT` 与公网直连 `TDC1` 全部使用随机临时端口，天然无 `TIME_WAIT` 问题；
  2. NAT3↔NAT3 打洞通道因**保活超时/对端已死/握手失败**关闭时，在 `close()` 前对套接字设置 `SO_LINGER { l_onoff = 1, l_linger = 0 }` 发送 `RST` 立即释放四元组（仅限已死/异常关闭，正常业务退流不设），避免留下无意义的 60 秒 `TIME_WAIT`；
  3. 若因正常主动关闭或外部原因导致重打洞命中本端 `TIME_WAIT`（尝试器在无已 `accept` 连接的情况下连续收到 `EADDRNOTAVAIL`），将该候选地址标记为 `TIME_WAIT` 冷却（65 秒后自动重试），冷却期间流量经中心 `DC_ROLE_TRUNK_CLIENT` 无缝承载。

补充边界规则：
- **`Port = 0`**：不能盲取 `myport.tcp`（[`net_setup.c:1185`](../src/net_setup.c#L1185-L1192) 只回填了 `listen_socket[0]` 的端口，双栈下 IPv4/IPv6 端口可能不同）；出站绑定必须按目标 `sa_family` 从对应的 `listen_socket[i]` 取 `getsockname()` 实际端口。
- **绑定失败降级**：固定端口 `bind()` 失败时打警告并退回 port 0，不影响正常 meta 连接，仅本端无法主动打洞。
- **Windows 差异**：Windows 只有 `SO_REUSEADDR`，参考 natmap 实践，监听套接字需绑定具体内网 IP 而非 `0.0.0.0`；启用打洞且未配置 `BindToAddress` 时，按默认路由网卡 IP 绑定监听，并保留 `0.0.0.0` 作为兜底。

---

### 4.3 `TDC1` 数据通道协议（P1a）

> P1a 即可独立交付与测试：只需双方在 `ACK` 中协商 **`OPTION_DATACHANNEL`**（见 §7），即可建立公网直连或经可信中心的 Trunk 数据通道，不依赖 P1b 打洞模块。

#### 4.3.1 前导行编码与嗅探

所有数据通道统一使用前导行（ASCII，单空格分隔，`\n` 结尾）：

```
TDC1 <mode> <session_id_hex> <from_name> <to_name> <stream_idx>\n
```

| 字段 | 精确编码规范 |
|------|--------------|
| `<mode>` | 固定为 `direct` 或 `trunk`（区分端到端直连/打洞与中心节点中继 Trunk） |
| `<session_id_hex>` | **必须为固定 16 位小写十六进制字符（含前导零，`"%016" PRIx64`）**：非打洞直连/Trunk 为 `0000000000000000`；打洞为非零随机 64 位值。长度不为 16 或含非法十六进制字符一律拒绝 |
| `<from_name>` / `<to_name>` | 合法 tinc 节点名（通过 `check_id()`）；`to_name` 始终是本条 TCP 连接的直接终结节点名（例如连中心 Trunk 时 `to_name = center`） |
| `<stream_idx>` | 十进制无符号整数 `0..7`（P1a/P1b 仅接受 `0`；P4 放开至配置上限） |

安全与解析约束：
- **所有基于 `MAXBUFSIZE` 的请求/首行缓冲均按完整数组长度校验**：追加 `incoming_len` 前检查 `inbuf.len <= sizeof(inbuf)` 且 `incoming_len <= sizeof(inbuf) - inbuf.len`；若协议还需 NUL 终止符，另预留 1 字节。收到未终止行使缓冲达到上限仍无换行时立即拒绝/关闭，不得截断后继续解析；此规则同时适用于 `receive_meta()` 类固定数组解析，禁止在 `buffer_compact()` 后无界追加。
- 前导行最大长度 **`256` 字节**（含 `\n`）；超过 256 字节仍未见 `\n` 立即关闭；
- 前导行超时 **`5s`**（`accept()` 或 `connect()` 后 5 秒内未完成前导行与角色确认则关闭）；
- **半包缓冲嗅探**：`accept()` 后在初始状态先在 `inbuf` 累积字节，凑齐至少 6 字节或见到 `\n`（或 TLS 首两字节 `0x16 0x03`）再判定；首部为 `TDC1 ` 则立即移交 `datachannel_preamble_h()`，绝不进入 `receive_request()`（防止 `atoi("TDC1") == 0 == ID`）。

**不对称发送规则**：
- **主动 `connect()` 方**：TCP 连接就绪后**立即**发送 `TDC1 ...`；
- **被动 `accept()` 方**：连接可能是普通 tinc（`0 `）、控制口、邀请或 WebSocket，必须**先等待读完**对方的 `TDC1` 行并校验通过后，再回复自己的 `TDC1 <mode> <sid> <myself> <peer> <idx>\n`。

**双向前导行验证矩阵**（任一项不匹配立即干净关闭，不进入 SPTPS）：

| 本端角色 | 对端前导行必须满足 |
|----------|--------------------|
| `direct` 被动接受方 | `mode == direct`、`from_name == 对端节点`、`to_name == myself`、`stream_idx` 合法；`sid == 0` 表示普通直连，`sid != 0` 必须命中本地对应打洞会话及其 `stream_idx` |
| `direct` 主动连接方 | `mode == direct`、`from_name == 对端节点`、`to_name == myself`、`sid` 与 `stream_idx` 必须和本端发出值完全一致 |
| `trunk` 被动接受方（中心，`TRUNK_SERVER`） | `mode == trunk`、`from_name == 叶子节点`、`to_name == myself`、`sid == 0`、`stream_idx` 合法；叶子必须存在于节点图且本端允许 `DataChannelRelay` |
| `trunk` 主动连接方（叶子，`TRUNK_CLIENT`） | `mode == trunk`、`from_name == 目标中心/中继`、`to_name == myself`、`sid == 0`、`stream_idx` 相同 |

`mode`、`sid`、`stream_idx` 或方向不一致时不得“猜测修正”；双方必须以同一份五元组语义计算相同的 SPTPS label。

#### 4.3.2 角色确定、去重与 SPTPS 认证

1. **普通直连 / 中心 Trunk（`sid == 0`）**：
   - `connect()` 方为 SPTPS initiator，`accept()` 方为 responder；
   - 双方完成 `TDC1` 交换后立即启动 SPTPS 流模式握手；
   - `mode == trunk` 时：主动连出方（叶子）仅允许连向配置/路由允许的可信中继（`DataChannelVia` 或直连邻居），并设 `dc->role = DC_ROLE_TRUNK_CLIENT`；被动接受方（中心）校验本机允许中继（`!tunnelserver && datachannel_relay`），通过后设 `dc->role = DC_ROLE_TRUNK_SERVER`（否则拒绝关闭）。
2. **打洞通道（`sid != 0`，`mode` 必为 `direct`）**：
   - 双方都必须**等收到对端的 `TDC1` 行**后才启动 SPTPS；
   - 校验 `session_id` 属于进行中的打洞会话且 `from_name == session->peer->name`、`to_name == myself->name`；
   - **角色**：按字典序 `strcmp(myself->name, peer->name) < 0` 的一方为 SPTPS initiator；`dc->role = DC_ROLE_DIRECT`；
   - **单边裁决去重**：由**名字较小的一方**裁决——保留最先完成 `TDC1` 交换的那条连接并启动 SPTPS；同一 `session_id` 上后续到达的连接直接**干净关闭**（不置 `tarpit`）。名字较大的一方不主动关闭，被动等待对方的 SPTPS KEX。
3. **SPTPS 认证**：

```c
// label = "tinc data channel <mode> <initiator> <responder> <stream_idx>"
sptps_start(&dc->sptps, dc, is_initiator, false,
            myself->connection->ecdsa, peer->ecdsa,
            label, labellen, dc_send_sptps, dc_recv_sptps);
```

- 复用现有 Ed25519 公钥体系；未知节点、公钥缺失或签名校验失败立即关闭；认证超时 `10s`。
- **职责分离**：`dc->sptps` 只用于认证这条 TCP/TLS/WS 通道本身；进入 `DC_ACTIVE` 后不再用它加密业务数据。`kind = 0` 帧中的 `sptps_datagram` 仍由既有端到端节点数据报会话 `from->sptps` / `to->sptps` 产生与验证，与 UDP 共用同一序号空间；因此握手完成后停止通道认证会话不会中断业务加密，也不会为每条 TCP 通道复制一套数据序号空间。
- **双 `ACTIVE` 最终裁决**：若 `dc_activate(peer, stream_idx, new_dc)` 时同 `(peer, role, stream_idx)` 已有另一条 `ACTIVE` 通道 `old_dc`（例如双边近似同时完成认证）：
  1. 两条通道属于不同打洞会话时，双端独立按确定全序 `(initiator_name 字典序, session_id 数值)` 计算同一份胜负：**字典序较小的发起方胜出；同一发起方时 `session_id` 数值较小者胜出**。双端都在本地干净关闭败出通道（无需等待名字较小的一侧代劳），确保收敛至同一条活跃通道；
  2. 两条通道属于同一 `(initiator, session_id)` 的重复 TCP 连接时，沿用本条第 2 款的单边裁决：由名字较小的一方保留最先完成 `TDC1` 交换的连接并干净关闭其余连接；
  3. `sid == 0` 的普通直连 / Trunk 通道不参与打洞会话竞争；同一 `(peer, role, stream_idx)` 下仅允许一条 `ACTIVE`，后激活者被干净关闭。

#### 4.3.3 SPTPS 握手 → Raw 帧切换与尾部字节（Tail-Byte）移交

现有 [`sptps_receive_data()`](../src/sptps.c#L605-L708) 在流模式下每次只消费一条 SPTPS record 并返回已消费字节数 `consumed`。在真实 TCP 流中，对端完成握手后立刻发出的第一条 raw 帧可能与最后一条 `SPTPS_ACK` record 合并在同一次 `recv()` 中到达：

```text
[最后一条 SPTPS 握手 record (N bytes)][第一条 raw TDC1 frame (M bytes)]
```

`dc_receive()` 状态机：

```c
/* 1. 发送规则：本端只有在 dc_recv_sptps() 收到 type == SPTPS_HANDSHAKE 后，
      才允许将 dc->state 切换为 DC_ACTIVE 并开始向对端发送 raw 帧。 */

/* 2. 接收循环（单次 recv 读入 buf[0..inlen)）： */
size_t off = 0;
while(off < inlen) {
    if(dc->state == DC_HANDSHAKING) {
        size_t consumed = sptps_receive_data(&dc->sptps, buf + off, inlen - off);
        if(!consumed) {
            dc_close(dc, true /* abort_rst */);
            return;
        }
        off += consumed;
        if(dc->state == DC_ACTIVE) {
            sptps_stop(&dc->sptps);
            /* 关键：不丢弃剩余字节！继续循环将 buf[off..inlen) 交给 raw frame parser */
        }
    } else if(dc->state == DC_ACTIVE) {
        if(!dc_parse_raw_frames(dc, buf + off, inlen - off)) {
            dc_close(dc, true);
            return;
        }
        off = inlen;
    }
}
```

`dc_parse_raw_frames()` 解析规则：
- 维护独立线性缓冲 `dc->frame_inbuf`（容量 `3 + MAX_DC_PAYLOAD`）；
- 追加新字节后循环：
  1. `frame_inbuf.len < 3` → 退出等下一次 `recv()`；
  2. 读 3 字节帧头：`len = ntohs(u16)`、`kind = u8`；
  3. **立即校验边界**：`kind == 0` 要求 `12 + SPTPS_DATAGRAM_OVERHEAD <= len <= MAX_DC_PAYLOAD`（即标准构建最小 `33B`）；`kind == 1` 要求 `len == 13`；其余返回 `false` 关闭通道；
  4. `frame_inbuf.len < 3 + len` → 退出等下一次 `recv()`；
  5. 分发完整帧，消费 `3 + len` 字节并继续循环。

#### 4.3.4 帧格式、方向感知绑定、队列上限与 Trunk 生命周期

```
 0               1               2               3
+---------------+---------------+---------------+---------------+
|            len (uint16 BE)    |   kind (u8)   |  payload ...  |
+---------------+---------------+---------------+---------------+
```

- **长度定义**：`len` 严格等于 **`payload` 的字节数**，不包含 2 字节 `len` 和 1 字节 `kind`；整帧线上总字节数为 `3 + len`。
- **兼容 jumbograms 的上限推导**（对照 [`src/net.h:33-42`](../src/net.h#L33-L42)，严禁硬编码 `1518`）：

```c
#define MAX_DC_PAYLOAD (sizeof(node_id_t) * 2 + MTU + SPTPS_DATAGRAM_OVERHEAD)
/* 标准构建 MTU=1518 -> 1551B；ENABLE_JUMBOGRAMS MTU=9018 -> 9051B；均 <= MAXSIZE 且 <= UINT16_MAX */
```

  （注：不同构建间混合部署时，现有 [`receive_sptps_record()` L1069](../src/net_packet.c#L1069) 已按各自 `MTU` 校验，两端需开启一致的 `jumbograms` 选项。）

- **`kind = 0`（数据帧）**：`payload = to_id(6B) | from_id(6B) | sptps_datagram(len - 12)`。
- **`kind = 1`（通道保活帧）**：`payload = seq(u32 BE) | tx_time_us(u64 BE) | is_reply(u8)`（固定 `13` 字节），限速最多 1 次/秒，未认证启发式：
  - P1：空闲 `15s` 发送，配合 OS `TCP_KEEPALIVE`（30s/10s）与 `45s` 无任何帧（`kind=0/1`）超时断链；
  - P3：端到端认证的 `PATH_PING` 接管权威存活性与 RTT，`kind=1` 退化为纯 NAT 保活，不阻止认证 `PATH_PING` 超时下线。

**应用层发送队列上限与尾丢弃（从 P1a 起强制生效，防止 P1c `PreferTCP` 出现无界排队与 bufferbloat）**：
- **所有**数据通道（`DC_ROLE_DIRECT`、`DC_ROLE_TRUNK_CLIENT`、`DC_ROLE_TRUNK_SERVER`）在将 `kind = 0` 帧写入 `dc->outbuf` 前，均强制按**完整帧**检查：
  - 分开维护应用层待发队列与内核观测量，禁止混为单一 `queued`：`delay_queue_bytes = dc->outbuf.len + kernel_notsent_bytes` 用于目标排队时延；Linux 优先 `TCP_INFO.tcpi_notsent_bytes`，可用时也可用 `SIOCOUTQNSD`（仅表示未发送数据）。`socket_backlog_estimate` 是 `dc->outbuf.len + kernel_send_queue_bytes` 的保守估算，不是内核内存占用；Linux `SIOCOUTQ`/`TIOCOUTQ` 是发送队列合并口径（notsent + 未确认），不能称为单独 unacked 或真实内存占用。分别设 `TargetQueueDelay` 软阈值和应用层 `DataChannelQueueLimit` 硬预算；`SO_SNDBUF` 是内核队列配置上限，不是当前占用。无精确指标时按 `dc->outbuf.len` 控制可知队列，并将内核排队估算标为 unknown；不得虚构为零或把 socket buffer 全容量冒充当前积压。
  - P1a / P1c：按 `dc->outbuf.len + 3 + len <= DataChannelQueueLimit` 检查应用层硬上限。`DataChannelQueueLimit` 默认 `256K`，中心中继 `DC_ROLE_TRUNK_SERVER` 可由 `RelayQueueLimit` 覆盖（默认同样 `256K`）；内核 `SO_SNDBUF` 单独配置/限制，不能与应用层字节数相加后声称得到真实内存占用。若可观测内核积压超过其单独配置的保护阈值，则同样尾丢弃；无指标时报告 unknown，不能伪装成零；
  - P3：仅在有可靠 notsent 指标时使用排队时延门槛 `delay_queue_limit = min(DataChannelQueueLimit, queue_limit_from_target_delay)`；无指标时以 `dc->outbuf.len` 作为可知部分、标记估算不完整，并由应用层硬上限及 socket buffer 限额兜底；
  - 达到上限时**直接尾丢弃整个新帧**（返回 `true` 不关闭通道，累计 `dc->tx_drops` 供 `tinc info` 观测），让隧道内 TCP 自行退避；绝不能只入队半个 `kind = 0` 帧。若内核 `send()` 部分写入，已接受帧的剩余字节必须完整保留在 `dc->outbuf` 队首，后续新帧只能追加在其后；
  - `kind = 1` 保活帧享有 64B 独立预留不受数据队列阻塞。

**方向感知的帧绑定校验**：

| `dc->role` | 所属端与信任假设 | 入站 `kind = 0` 帧强制校验规则 | 交付 / 转发行为 |
|------------|------------------|--------------------------------|-----------------|
| `DC_ROLE_DIRECT` | 直连或打洞两端（`A ↔ B`） | **`from_id == dc->peer->id && to_id == myself->id`** | 仅本地交付 `receive_sptps_datagram_ctx()` |
| `DC_ROLE_TRUNK_SERVER` | 中心节点侧，接受叶子入站 Trunk（`center ← A`） | **`from_id == dc->peer->id`**（仅当显式配置 `DataChannelAllowTransit = yes` 时放宽为 `from` 可达） | 1. `to == myself` → 本地交付；<br>2. `to != myself` 且 `to->status.reachable` 且 `!tunnelserver`：查 `to` 的活跃 `DC_ROLE_TRUNK_SERVER` 转发（队列满尾丢弃；无 Trunk 且 `to->nexthop->connection` 协议 ≥ 7 时回退 `send_sptps_tcppacket()`，否则丢弃） |
| `DC_ROLE_TRUNK_CLIENT` | 叶子节点侧，连向可信中心（`B ← center`） | **`to_id == myself->id`** 且 `from = lookup_node_id(from_id)` 存在且 `from->status.reachable`（`dc->peer` 为可信中继，真实性由 `from->sptps` AEAD 保证） | 仅本地交付 `receive_sptps_datagram_ctx()`（绝不二次转发） |

**叶子节点 Trunk 主动维护生命周期（解决 `A -> center -> B` 下 B 尚未建 Trunk 的回退问题）**：
- 只要 `DataChannel != no` 且直连的中心/中继邻居（配置了 `DataChannelVia` 的目标，或在 `DataChannel = yes` / `auto` 下的 `ConnectTo` 邻居）在 `ACK` 中通告了 `OPTION_DATACHANNEL`：
  - 叶子节点在 meta 连接激活后**立即主动建立并长期维护**一条到该中心节点的 `DC_ROLE_TRUNK_CLIENT`（使用随机临时端口 `port 0`）；
  - 断开后按指数退避（`1s -> 2s -> 5s -> 15s -> 30s`）自动重连，直至对应的 meta 连接断开。
- 由此，A 和 B 在实际流量到来之前均已在 `center` 上挂好 `DC_ROLE_TRUNK_SERVER`，保证 `A -> center -> B` 端到端走 Trunk，不会因接收方未建 Trunk 而静默退回 meta 连接。

#### 4.3.5 套接字调优（仅用于数据通道）

| 选项 | 平台 | 说明 |
|------|------|------|
| `TCP_NODELAY` | 全部 | 降低小包延迟 |
| `TCP_KEEPALIVE`（30s / 10s） | 全部 | 维持 NAT 映射 |
| `TCP_NOTSENT_LOWAT`（16KB） | Linux / macOS | 保持内核未发队列很小，排队留在应用层可控 |
| `SO_SNDBUF`（256KB） | Windows / BSD | 无 `NOTSENT_LOWAT` 时限制内核队列 |
| `TCP_CONGESTION = bbr` | Linux（可配） | 高丢包链路下吞吐远好于 cubic |
| `TCP_INFO` / `SIOCOUTQNSD` / `SIOCOUTQ` | Linux | `TCP_INFO.tcpi_notsent_bytes` 或 `SIOCOUTQNSD` 用于未发送队列估计；`SIOCOUTQ` 是合并发送队列口径（notsent + 未确认），不可当作单独 unacked 或真实内存占用 |
| `SIO_IDEAL_SEND_BACKLOG_QUERY` | Windows | 估算发送积压 |

---

### 4.4 公网 TCP 映射发现与打洞信令（P1b）

#### 4.4.1 `TCP_ADDR_INFO`（客户端按需请求，杜绝出站代理污染）

复用同一个新邻居请求号 `TCP_ADDR_INFO` 实现请求/响应：
1. **客户端请求**：在 [`ack_h()`](../src/protocol_auth.c#L1019) 激活直连 meta 连接后，仅当对端通告 `OPTION_TCPPUNCH`、本端 `proxytype == PROXY_NONE` 且为直连 raw TCP 时发送 `TCP_ADDR_INFO REQ`；
2. **服务端响应**：仅当入站为直连 raw TCP（非反代/WS）时，以 `accept()` 得到的 `c->address` 回复 `TCP_ADDR_INFO ANS <observed_ip> <observed_port>`（IPv6 无方括号，与 `sockaddr2str()` 一致）；否则回 `TCP_ADDR_INFO NONE`；
3. 仅邻居间单跳收发，不转发不广播。

本地维护映射表 `tcp_mapping_t`，键为 **`(family, local_src_ip, observer)`**（地址族、实际出站本地源 IP、观察者节点身份；绝不允许把不同网卡或不同观察者的结果合并），值记录 `observed_ip/port` 与 `updated`：
- 同一 `(family, local_src_ip)` 下只有 1 个观察者 → `NAT_UNKNOWN (0)`（默认尝试打洞，失败退避回落）；
- 观察到的 `observed_ip` 等于**产生该条 meta 连接的 `local_src_ip`**，且 `observed_port` 等于该地址族实际共享监听端口（不是通配符监听地址） → `NAT_PUBLIC (1)`；
- 同一 `(family, local_src_ip)` 下 ≥ 2 个观察者报告的端口一致 → `NAT_EIM_LIKELY (2)`（启发式 EIM 迹象）；
- 同一 `(family, local_src_ip)` 下 ≥ 2 个观察者报告的端口不同 → `NAT_SYMMETRIC_LIKELY (3)`（不主动发起同时连接，仍响应对方请求）。

#### 4.4.2 跨中继纯 meta TCP 信令通道：`REQ_KEY` 扩展 `SPTPS_CTRL(200)`

经 [`src/protocol_key.c:190-195,271-273,336-340`](../src/protocol_key.c#L190-L195) 验证，所有跨中继需要纯 meta TCP 传输的端到端控制消息（`PUNCH_*` 与 P3 `PATH_REPORT`），通过 `send_ctx_t.mode = SEND_MODE_FORCE_META_TCP` 发送：

```
REQ_KEY <from_name> <to_name> 200 <base64(sptps_datagram_with_PKT_CTRL)>
```

- **明文控制载荷**上限 `1200B`；加上 `SPTPS_DATAGRAM_OVERHEAD = 21B` 后密文最长 `1221B`，base64 编码最长 `1632B`（不含字符串终止符），小于 [`MAX_STRING_SIZE = 2049`](../src/protocol.h#L83-L84) 与 `%2048s` 扫描上限；仍须校验整条 meta 请求行：`REQ_KEY`、空格、`from_name`、`to_name`、`SPTPS_CTRL`、base64、换行及 NUL 的完整长度必须 `< MAXBUFSIZE`（[`net.h`](../src/net.h#L44-L45)：`MAXBUFSIZE = max(MAXSIZE, 2048) + 128`）。发送端用 checked formatter 预计算整行长度，超限则 fail closed 并报告错误，不得截断后入队；接收端 `receive_meta()` 拼接/扫描前也须校验整行边界。
- 新旧中间节点均原样经 meta TCP 逐跳转发，绝不进入 `send_sptps_data()` / UDP；
- 误发给旧版终点时走 `req_key_ext_h()` `default:` 返回 `true`，不断线、不重启 SPTPS。

#### 4.4.3 `PKT_CTRL` 独立记录类型与完整 TLV 规范

在 [`net.h`](../src/net.h#L104-L109) 定义 `#define PKT_CTRL 8`（独立记录类型，不可与 `PKT_COMPRESSED` / `PKT_MAC` 组合），在 [`receive_sptps_record()`](../src/net_packet.c#L1056) 中精确相等分发：`if(type == PKT_CTRL) { return pathctl_receive(from, data, len); }`。

**通用线格式（全部大端序）**：`subtype(u8) | flags(u8) | reserved(u16) | [tlv_type(u8) | tlv_len(u16) | value[tlv_len]]*`。
- TLV 顺序任意；未知 `tlv_type` 按 `tlv_len` 跳过；截断/越界/单值 TLV 重复/缺少必需 TLV 均丢弃整条消息。当前版本未定义任何 `flags` 位，发送方必须将 `flags` 与 `reserved` 置零，接收方对非零 `flags` / `reserved` 一律拒绝（未来扩展必须显式分配位并更新本矩阵）。

**TLV 定义表**：

| `tlv_type` | 名称 | 可重复 | 长度 | 格式（大端序） |
|------------|------|--------|------|----------------|
| `0x01` | `TLV_SESSION_ID` | 否 | 8 | `uint64_t`（`randomize()` 生成，非 0） |
| `0x02` | `TLV_STREAM_IDX` | 否 | 1 | `uint8_t`（`0..7`） |
| `0x03` | `TLV_NAT_TYPE` | 否 | 1 | `0=UNKNOWN, 1=PUBLIC, 2=EIM_LIKELY, 3=SYMMETRIC_LIKELY` |
| `0x04` | `TLV_CANDIDATE_ADDR` | 是（≤8） | 10 / 22 | `family:u8(4/6) \| kind:u8(1=PUBLIC_MAPPED, 2=LOCAL_LAN) \| priority:u8 \| reserved:u8 \| port:u16 \| ip[4或16]`；**排除 IPv6 link-local（`fe80::/10`）**；隐式 TTL = `PunchTimeout` |
| `0x05` | `TLV_NAK_REASON` | 否 | 1 | `1=DISABLED, 2=ALREADY_CONNECTED, 3=BOTH_SYMMETRIC, 4=MAX_CONCURRENT, 5=INVALID_PARAM, 6=RATE_LIMITED, 7=CONFLICT_LOST` |
| `0x10` | `TLV_PATH_PING` | 否 | 12 | `path_id:u8 \| reserved:u8 \| seq:u16 \| tx_time_us:u64` |
| `0x11` | `TLV_PATH_PONG` | 否 | 16 | `path_id:u8 \| reserved:u8 \| seq:u16 \| echo_time_us:u64 \| hold_time_us:u32` |
| `0x12` | `TLV_PATH_REPORT` | 否 | `5 + 19*N` | `report_seq:u32 \| count:u8 (1..MAX_REPORT_PATHS=16) \| [path_id:u8 \| rx_epoch:u16 \| rx_probe:u32 \| rx_unique:u32 \| rx_bytes:u32 \| rx_dup:u32] * count`（最大 `309B`，远小于 `1200B` 上限；`count == 0` 或 `count > 16` 拒绝） |
| `0x13` | `TLV_PATH_REORDER` | 否 | 26 | `report_seq:u32 \| verdict:u8 \| reserved:u8 \| rx_window_packets:u32 \| sample_count:u32 \| max_seq_lag:u32 \| max_arrival_gap_us:u32 \| margin_packets:u32`；**节点级**重排风险反馈，因为 SPTPS 序号空间由所有路径共享。`verdict`: `0=UNKNOWN`、`1=OK`、`2=REQUIRE_SINGLE`，其他值必须拒绝；`reserved` 必须为零。该反馈是接收端对其本地 replay window 压力的评价，不表示未来网络上界；语法上可选，但实验 adaptive 缺少新鲜 `verdict=OK` 时必须按单路径处理 |

**Subtype → 必需 / 可选 TLV 与承载通道矩阵**：

| `subtype` | 名称 | 阶段 | 承载通道 | 必需 TLV | 可选 TLV |
|-----------|------|------|----------|----------|----------|
| `1` | `PUNCH_REQ` | P1b | `SPTPS_CTRL(200)` | `SESSION_ID`, `STREAM_IDX`, `NAT_TYPE`, ≥1 `CANDIDATE_ADDR` | 更多 `CANDIDATE_ADDR`（≤8） |
| `2` | `PUNCH_ACK` | P1b | `SPTPS_CTRL(200)` | `SESSION_ID`, `STREAM_IDX`, `NAT_TYPE`, ≥1 `CANDIDATE_ADDR` | 更多 `CANDIDATE_ADDR`（≤8） |
| `3` | `PUNCH_NAK` | P1b | `SPTPS_CTRL(200)` | `SESSION_ID`, `STREAM_IDX`, `NAK_REASON` | — |
| `4` | `PUNCH_CANCEL` | P1b | `SPTPS_CTRL(200)` | `SESSION_ID`, `STREAM_IDX` | — |
| `10` | `PATH_PING` | P3 | `SEND_MODE_PIN_PATH` | `PATH_PING` | — |
| `11` | `PATH_PONG` | P3 | `SEND_MODE_REPLY_PATH` | `PATH_PONG` | — |
| `12` | `PATH_REPORT` | P3 | `SPTPS_CTRL(200)` | `PATH_REPORT` | `PATH_REORDER`（节点级重排风险反馈；语法可选，但实验 adaptive 必须把缺失/过期/非 `OK` 视为单路径信号） |

#### 4.4.4 打洞状态机与全序冲突裁决

每个 `punch_session_t` 显式持久化以下字段：

```c
typedef struct punch_session_t {
    node_t     *peer;
    uint8_t     stream_idx;
    uint64_t    sid;
    node_t     *initiator;          /* 显式记录谁发起了本会话：myself 或 peer */
    punch_state_t state;            /* IDLE / REQ_SENT / CONNECTING / HANDSHAKING / ACTIVE / FAILED */
    uint64_t    recent_local_sids[4]; /* 最近 PunchTimeout+5s 内本端发起并被替换/取消的 sid */
    ...
} punch_session_t;
```

**会话确定全序 `session_wins(init_a, sid_a, init_b, sid_b)`**：
1. 若 `init_a != init_b`：`strcmp(init_a->name, init_b->name) < 0` 的一方胜出；
2. 若 `init_a == init_b` 且 `sid_a != sid_b`：`sid` 数值较小的一方胜出。该规则只为在并发会话中作出**双方一致**的确定性选择，不代表优先保留先发或后发请求；
3. `ACTIVE` 是先入为主 latch：已有一条可用通道时，不为新的打洞请求打断它；罕见的双 `ACTIVE` 交叉由 §4.3.2 的最终裁决按同一全序收敛。

**完整冲突与边界事件处理表**：

| 当前状态 | 收到事件 | 精确处理规则 |
|----------|----------|--------------|
| `ACTIVE`（同 `stream_idx`） | 任意 `PUNCH_REQ(sid)` | 回复 `PUNCH_NAK(sid, ALREADY_CONNECTED)`；不中断现通道 |
| `ACTIVE` | `PUNCH_ACK(sid)` 且 `sid` 属于 `recent_local_sids`（本端确实发起过、但已由另一会话进入 `ACTIVE`） | 发送一次 `PUNCH_CANCEL(sid)`（让对端立即停掉 10s 尝试器），并从 `recent_local_sids` 移除 |
| `ACTIVE` | `PUNCH_ACK(sid)` 且 `sid` **不在** `recent_local_sids`（未知/伪造） | **静默忽略**（杜绝反射与 CANCEL 风暴） |
| `REQ_SENT` / `CONNECTING` / `HANDSHAKING`（当前 `(cur_init, cur_sid)`） | `PUNCH_REQ(peer_sid)` 且 `peer_sid == cur_sid` | 若 `cur_init == peer`：幂等重发缓存的 `PUNCH_ACK(cur_sid)`，不重复启动尝试器；若 `cur_init == myself`：这是 64 位随机 SID 碰撞而不是同一会话，仍按 `session_wins(myself, cur_sid, peer, peer_sid)` 裁决（发起方不同必有胜负），胜方保留、败方按下一行的替换/NAK 规则处理 |
| `REQ_SENT` / `CONNECTING` / `HANDSHAKING`（当前 `(cur_init, cur_sid)`） | `PUNCH_REQ(peer_sid)` 且 `peer_sid != cur_sid` | 统一比较 `session_wins(cur_init, cur_sid, peer, peer_sid)`：<br>• 当前会话胜出 → 回复 `PUNCH_NAK(peer_sid, CONFLICT_LOST)`，继续当前状态；<br>• 新会话胜出 → 若 `cur_init == myself` 则将 `cur_sid` 记入 `recent_local_sids` 并发一次 `PUNCH_CANCEL(cur_sid)`；中止本地尝试器/未完成握手连接（不计退避），切换为 `(initiator=peer, sid=peer_sid)`，回复 `PUNCH_ACK(peer_sid)` 并进入 `CONNECTING` |
| 非 `ACTIVE` 且 `sid == cur_sid` | `PUNCH_CANCEL(sid)` | 立即中止尝试器与未完成握手连接，退回 `IDLE`（不施加指数退避） |
| 任意状态 | 未知 `sid` 的 `PUNCH_NAK` / `PUNCH_CANCEL` / 非 `ACTIVE` 的未知 `PUNCH_ACK` | 静默忽略 |

- **双边近似同时进入 `ACTIVE`**：见 §4.3.2 的 `dc_activate()` 最终裁决；不同会话按 `(initiator, sid)` 全序由双端各自关闭本地败出通道，同会话重复连接由名字较小的一方按先到先得单边裁决。
- **重传与限流**：`REQ_SENT` 每 `1s` 重传同 `sid` 最多 `3` 次；响应方缓存保留 `PunchTimeout + 5s`；并发活跃会话 ≤ `PunchMaxConcurrent`（默认 4）；失败退避 `30s -> 1m -> 2m -> 5m -> 10m`；双 `NAT_SYMMETRIC_LIKELY` 回 `PUNCH_NAK(BOTH_SYMMETRIC)`。

#### 4.4.5 同时连接尝试器与 Tarpit 有界配额

```c
punch_attempt(session, peer, addr):
    deadline = now + PunchTimeout (默认 10s)
    local_bind = mapping_for_family(addr.family).local_src_ip + shared_listen_port
    int eaddr_streak = 0
    loop:
        if session->state >= HANDSHAKING || now >= deadline:
            return
        fd = socket(addr.family, SOCK_STREAM, IPPROTO_TCP)
        set_nonblock(fd); set_reuseaddr_reuseport(fd)
        if bind(fd, local_bind) < 0:
            close(fd); sleep_jitter(PunchRetryInterval 200ms); continue

        rc = connect(fd, addr)
        if rc < 0:
            err = sockerrno
            if err == EADDRNOTAVAIL || err == EADDRINUSE:
                close(fd)
                if session 已有来自 peer 的待认证或已认证连接:
                    return          /* Linux 竞态：对端 SYN 已落入 listen accept() */
                if ++eaddr_streak >= 3:
                    mark_candidate_timewait(peer, addr, 65s) /* 疑似本端 TIME_WAIT，走 Trunk 兜底 */
                    return
                sleep_jitter(PunchRetryInterval 200ms)
                continue
            if !sockinprogress(err):
                close(fd); sleep_jitter(PunchRetryInterval 200ms); continue

        eaddr_streak = 0
        等待可写，最多 PunchConnectTimeout (默认 1s)：
            连接成功 (SO_ERROR == 0) -> 立即发 TDC1 前导行，移交 §4.3.2
            失败或超时 -> close(fd); sleep_jitter(PunchRetryInterval 200ms); continue
```

- **`check_tarpit()` 有界豁免**：当入站源 IP 匹配某个处于 `CONNECTING` 状态的打洞会话候选地址时，改走独立有界配额（每个活跃打洞 peer IP 每 10 秒最多放行 `16` 条未认证连接）。

---

### 4.5 P1c：`PreferTCP`、触发与观测

- **建立触发**（`DataChannel = auto（默认）| yes | no`，`TCPHolePunch = yes（默认）| always | no`）：
  - **中心 Trunk**：见 §4.3.4，叶子节点在连上支持 `OPTION_DATACHANNEL` 的中心节点后主动建立并长期维护 `DC_ROLE_TRUNK_CLIENT`；
  - **端到端直连 / 打洞**：`TCPHolePunch = always` 对所有支持节点主动发起；`TCPHolePunch = yes` 在 [`try_tx()`](../src/net_packet.c#L1541) 有流量且满足 `PreferTCP = yes`、UDP 不通或 P3 检测到 UDP 限速/高丢包时发起（公网直连 → 打洞 → 失败期间由已就绪的 `DC_ROLE_TRUNK_CLIENT` 立即兜底）。
- **`PreferTCP = yes | no`**（全局或按 `hosts/<node>` 覆盖；仅本地生效）：
  - [`send_sptps_packet()` L725](../src/net_packet.c#L725)：对端有活跃数据通道或 `PreferTCP = yes` / `Multipath` 启用时，**不走** `send_tcppacket(n->connection, origpkt)`，一律走 `send_sptps_record_ctx()`（`Compression` 完全正常）；
  - [`send_sptps_data()`](../src/net_packet.c#L965)：`type != SPTPS_HANDSHAKE` 且 `prefer_tcp(to)` 时优先选直连/打洞 `TDC1`，其次选 `DC_ROLE_TRUNK_CLIENT`，再回退现有路径（均受 `DataChannelQueueLimit` 尾丢弃保护）。
- **可观测性**：`tinc info <node>` 输出 `TCP mapping (v4/v6)`、`NAT hint`、`DataChannel (direct/punched/trunk_client/trunk_server, rx/tx, queue, tx_drops)` 及最近打洞结果。

---

## 5. P2：事件驱动传输层 + WebSocket / TLS

### 5.1 事件驱动 `transport_t` 接口

```c
typedef enum {
    TR_OK         =  0,
    TR_WANT_READ  = -1,
    TR_WANT_WRITE = -2,
    TR_EOF        = -3,
    TR_ERR        = -4,
} tr_result_t;

typedef struct transport_ops_t {
    const char *name;                       /* "raw" / "proxy" / "tls" / "ws" */
    int         (*want_events)(struct transport_t *t);          /* 返回 IO_READ | IO_WRITE */
    tr_result_t (*handshake_step)(struct transport_t *t);       /* 推进 Proxy -> TLS -> WS */
    tr_result_t (*read)(struct transport_t *t, void *buf, size_t len, size_t *nread);
    tr_result_t (*write)(struct transport_t *t, const void *buf, size_t len, size_t *nwritten);
    tr_result_t (*flush)(struct transport_t *t);                /* 刷出内部待写队列 */
    bool        (*handshake_done)(const struct transport_t *t);
    void        (*close)(struct transport_t *t);
} transport_ops_t;

typedef struct transport_t {
    const transport_ops_t *ops;
    struct transport_t *lower;              /* 组合链: ws -> tls -> proxy -> raw */
    int fd;
    struct buffer_t rbuf, wbuf;
    int want;
    bool ready;
    void *priv;
} transport_t;
```

事件循环每次回调结束调用 `io_set(&c->io, transport_want_events(t))`；握手未完成时读写事件均驱动 `handshake_step()`，直到 `handshake_done() == true` 才通知上层发 `ID` 或 `TDC1`。`raw` 层零额外拷贝。

### 5.2 `endpoint_t` 地址模型

现有 [`address_cache.h`](../src/address_cache.h#L28-L41) 仅持久化裸 `sockaddr_t`。新增独立模块 `src/endpoint.{c,h}`：

```c
typedef enum { EP_RAW = 0, EP_WS, EP_WSS } ep_scheme_t;

typedef struct endpoint_t {
    ep_scheme_t scheme;
    list_t *resolved_addrs; /* DNS 解析得到的全部 IP:port 候选（失败切换） */
    char *host;             /* 原始域名（Host 头与 TLS SNI） */
    char *port;
    char *path;             /* WS 路径 */
    char *ca_file;
    bool insecure;
    list_t *headers;        /* 自定义 HTTP 头 */
} endpoint_t;
```

原有磁盘缓存文件（`ADDRESS_CACHE_VERSION = 1`）保持仅缓存 `EP_RAW` 地址向下兼容；URL 端点由主机配置加载与轮询。

DNS 与 failover 规则：`endpoint_resolve()` 必须保留所有 A/AAAA 结果到 `resolved_addrs`，连接时优先复用最近成功地址，失败后按地址族交错顺序尝试其余候选；任一候选成功后才更新 `endpoint_t` 的最近成功标记。`Host` / TLS SNI 永远使用原始 `host`，不得替换为解析出的 IP。

### 5.3 WebSocket 客户端、服务端与同端口嗅探

- **客户端**：RFC 6455（mask、binary 帧 opcode `0x2`、分片、ping/pong、close）；内嵌轻量 SHA-1（`src/sha1.{c,h}`）支持 `nolegacy` 构建；`WebSocketPingInterval` 默认 25s；支持 `WebSocketHost` / `WebSocketHeader` / 叠加 `Proxy`。
- **服务端同端口递归嗅探**（复用 P1 半包缓冲嗅探，凑齐 ≥ 6 字节或 `\n` 或 TLS 头）：`0 ` → meta；`TDC1 ` → 数据通道；`GET ` → WS 校验 `WebSocketPath`（不匹配回 404 伪装页），升级后递归分发 `0 ` 或 `TDC1 `；`0x16 0x03` → TLS 握手后递归分发。
- **反代部署**：nginx/Caddy 终结 TLS 并 `proxy_pass http://127.0.0.1:655`；仅当源地址匹配 `WebSocketTrustProxy` 时采信 `X-Forwarded-For`；经反代入站收到 `TCP_ADDR_INFO REQ` 回复 `NONE`。
- **TLS**：构建选项 `-Dtls=auto|openssl|mbedtls|none`（OpenWrt 推荐 mbedTLS 或 `none` 交由 nginx）。`wss://` 默认启用证书链校验与主机名验证（CA 来自系统根证书或 `WebSocketCAFile`，hostname 必须匹配 `endpoint.host`）；`WebSocketInsecure = yes` 仅用于调试，会关闭 TLS 验证并必须在日志中显著警告。VPN 数据本体仍由 SPTPS 端到端认证保护，但 TLS 验证用于防止 WS 接入层被随意劫持/分流。close/flush 所有权遵循 `ws -> tls -> proxy -> raw` 单向向下传递，任一层失败都不得重复关闭底层 fd。

---

## 6. P3：自适应加权多路径调度

### 6.1 SPTPS 重复包与解密失败分离

改造 [`sptps_receive_data_datagram()`](../src/sptps.c#L536-L603) 的内部返回路径，使新增的 `sptps_receive_data_ex()` 能区分以下状态，并通过 `reason` 明确 `REPLAY_WINDOW` 拒绝、通过 `seqno/seqno_valid` 向重排观测器提供已认证序号；**不破坏**现有 `sptps_receive_data()` 的 `consumed` 字节数语义：

| 状态 | 含义 | 处理 |
|------|------|------|
| `SPTPS_RECV_OK` | MAC 认证通过且序号新 | 交付上层；普通数据计入到达通道 `rx_unique` + `rx_bytes`；**仅 `PATH_PING`** 计入 `rx_probe` |
| `SPTPS_RECV_DUP` | **MAC 认证已通过**，但序号在重放窗口内已收到 | 静默丢弃载荷，**不触发 `send_req_key()`**，仅计入到达通道 `rx_dup` |
| `SPTPS_RECV_ERR` | MAC/解密失败、过旧超出窗口或状态异常 | 记录日志，沿用 10s 节流触发 `send_req_key()` |

启用多路径测量时，未显式配置 `ReplayWindow` 可将本地默认值从 16 字节（128 包）提升至 **至少 128 字节（1024 包）**，但这不启用跨路径并发。正式 P3 在无双方 replay-window 窗口契约前保持单路径；该契约可以是会话建立前协商的固定窗口，也可以是未来定义并验证的安全动态迁移机制。实验原型只可依据 §6.4 的接收端重排观测反馈启用 best-effort 并发，不宣称可证明未来乱序边界。

### 6.2 `path_id` 方向映射、`rx_epoch` 与单向滑窗无偏丢包统计

**`path_id` 与 `rx_epoch` 规则**：
1. **单向发送方分配 `path_id`**：发送方 A 为自己到 B 的每条出向路径分配唯一 8 位 `path_id`（`0 = UDP direct`，`1 = UDP relay`，`2..9 = DC stream 0..7`，`10 = meta`）。

   **实现范围收口（当前版本）**：`2..9` 仅指 **TDC1 direct** stream；`10 = meta` 为保留/control-only——meta 到达标记为该值以防污染 UDP 统计，但不发 probe、不参与 §6.4 权重竞争；`11..126` 保留给未来动态 composite 路径。**Trunk（A→center→B）不测量**：它是端到端复合路径，RTT 混合两段链路+中继队列+中心转发处理，丢包点不可归因（端点应用队列、A→center、center relay queue、center→B 任一），与 direct 链路质量不可比；且 path_id 与物理 stream ID 命名空间不同，复用 2..9 会把 direct 与 trunk 统计合并污染。当前版本 Trunk 作为 unmeasured fallback 照常承载业务（dc-first 兜底），`dump paths` 显式标注 `trunk: unmeasured (composite)` / `meta: control-only`，不伪造 RTT/loss。保留 ID 的 PATH_PING 不回 PONG、不产生状态。未来若实施 composite 测量，需引入独立的动态 ID 分配、route descriptor、remote ID 绑定与 correlated bottleneck group，作为独立子能力协商。
2. **严格单向 Probe 口径（不混入 `PATH_PONG`）**：
   - A **仅在发送 `PATH_PING` 时**（通过 `send_ctx_t.mode = SEND_MODE_PIN_PATH, is_ping = true`）递增该路径的 `tx_probe`；发送 `PATH_PONG` 时 `is_ping = false`，**绝不递增 `tx_probe`**；
   - B **仅在收到 `PATH_PING` 时**（通过 `current_recv_ctx` 定位到达通道 `ch`）递增 `ch->rx_probe` 并绑定 `ch->remote_tx_path_id = ping.path_id`；收到 `PATH_PONG` **绝不递增 `rx_probe`**；
   - PING 载荷中的 `path_id` 属于发起方出向路径命名空间，不能作为本地 `pinned_path_id`。`recv_ctx_reverse_path()` 按 `kind + envelope` 构造一次性回复 Adapter，发送时走 `SEND_MODE_REPLY_PATH`，**不注册到测量 path table，也不分配本地 path_id**：UDP direct 使用现有发送规则；若最终 peer 支持 relay header，必须按现有 `send_sptps_data()` 语义封装 `nullid | myself->id | datagram`（direct flag），旧版非 relay-capable peer 才发裸 datagram；UDP relay 经 relay 转发时封装 `final_to_id | myself->id | datagram`，其中 `final_to_id` 是最终端到端接收者 ID，绝不是 `relay_peer->id`。经 relay 的回复仍须满足当前路由/MTU/relay 能力选择规则，不能只凭入站源地址把来源当作最终 peer。TDC1 使用同一活跃 `datachannel_t`，设置端到端 to/from ID 并重建 `kind=0` 帧。meta 回复 Adapter 复用现有 meta TCP 数据报封装：支持 protocol minor 7 的 nexthop 使用 `send_sptps_tcppacket()` 的 `final_to_id | from_id | datagram` 二进制形式，否则使用 `REQ_KEY ... SPTPS_PACKET` base64 形式；它不伪装成 `SPTPS_CTRL(200)`，后者只服务强制 meta 控制面。若连接无效或 generation 不匹配才标记不可回发。若不可回发，仍将已认证新 PING 计入实际到达路径 `rx_probe`（这是单向到达测量），记录 `pong_unreplyable`，不发 PONG且不增加任何路径 `tx_probe`。PONG 载荷 `path_id` 回显 PING 的远端路径 ID；本地回复句柄没有也不需要有测量 `path_id`，两者属于不同命名空间。
   - 探测频率：活跃 UDP 路径（近 2s 有数据发送）为 **`20 次/秒`（每 50ms，约 0.8 KB/s 开销）**；空闲 UDP 与 TCP 路径为 `2 次/秒`。`PATH_PING` 永不双发；若 §6.4 判定 replay-window 风险或反馈失效，off-path 探测按该节降速/暂停，优先于本频率。
   - **`PATH_PING/PONG` 时间与序号语义**：`tx_time_us` 使用发送方 `CLOCK_MONOTONIC` 微秒时间；`PATH_PONG.echo_time_us` 必须**逐字节复制**对应 PING 的 `tx_time_us`，不得转换为接收方时钟；`hold_time_us` 是接收方从认证通过该 PING 到实际发出 PONG 的单调时钟差值（`u32` 微秒，溢出饱和）。发送方计算 `rtt_us = max(0, now_mono_us - echo_time_us - hold_time_us)`。`seq` 为发送方每路径独立递增的 `u16`，按模 `2^16` 环绕；仅当 `(path_id, seq)` 精确匹配一个未完成 PING 且 `echo_time_us` 一致时才接受 PONG，重复/迟到/未知 PONG 静默忽略。
3. **`rx_epoch` 防止重连计数归零后永久忽略**：
   - B 上每条到达通道 `ch` 创建或重连重建时，分配新的非零 16 位单调代际号 `ch->rx_epoch`（`rx_*` 从 0 开始累计），随 `TLV_PATH_REPORT` 上报；
   - A 收到 `PATH_REPORT`（固定走 `SPTPS_CTRL(200)` 无反馈回路）后，按 `report_seq` 过滤同一 SPTPS 节点会话内的旧乱序报告；`last_report_seq` 是会话本地状态，节点 SPTPS 会话重建或 rekey 时必须清零并重新接受新序列，避免对端重启后 `report_seq` 归零导致报告被永久过滤；
   - 若 `rep.rx_epoch != p->last_rx_epoch`，识别为到达通道重连重置，**立即重新对齐基线**（更新 `last_rx_epoch` 与各 `last_*` 计数器，仅跳过该次切换瞬间样本），后续周期无缝恢复统计。

**滑动窗口无偏丢包率（解决 500ms 窗口样本量不足）**：
- A 为每条路径维护长度为 `8` 个报告周期（`4s` 滑动窗口）的环形槽 `win[8]`，每收到一次有效 `PATH_REPORT`（约 500ms），用无符号模运算算出本周期增量并写入当前槽：

```c
uint32_t d_rx_probe = (uint32_t)(rep.rx_probe - p->last_rx_probe);
uint32_t d_tx_probe = (uint32_t)(p->tx_probe  - p->last_tx_probe);
uint32_t d_rx_bytes = (uint32_t)(rep.rx_bytes - p->last_rx_bytes);
if(d_rx_probe > 0x7fffffffU || d_tx_probe > 0x7fffffffU || d_rx_bytes > 0x7fffffffU)
    return; /* 仅当同 epoch 内出现非法跳变时忽略本周期 */
```

- **双尺度评估与冷启动有效性**：
  - **快响应窗口**（近 `1s` = 2 槽，活跃 UDP 约 20 样本）：仅当 `win_tx_1s >= 10` 时，`loss_1s = clamp(1 - win_rx_1s / win_tx_1s, 0, 1)` 才有效；若 `loss_1s >= 0.20` 立即触发降速（1 秒内响应突发限速）；
  - **稳态窗口**（近 `4s` = 8 槽，活跃 UDP 约 80 样本，分辨率 ~1.25%）：仅当 `win_tx_4s >= 20` 时，`loss_4s = clamp(1 - win_rx_4s / win_tx_4s, 0, 1)` 才有效，驱动 `5%` / `1%` AIMD 阈值；未达门槛时 `loss_4s` 标记为无效，不得读取未初始化值或沿用已过期窗口值；
- 吞吐率 `delivered_rate_i = d_rx_bytes / dt_s`（EWMA $\alpha = 0.25$）；RTT 用 RFC 6298 `srtt/rttvar`，冷启动默认 `100ms`（UDP 若已有 `udp_ping_rtt` 则继承）。

### 6.3 UDP 速率控制与 TCP 队列控制

**UDP AIMD（每收到有效 `PATH_REPORT`，周期 $\Delta t \approx 0.5\text{s}$）**：

```c
double srtt_s = fmax(p->srtt_us / 1e6, 0.005);
double dt_s   = fmax(dt_us / 1e6, 0.1);
bool fast_valid = win_tx_1s >= 10;
bool steady_valid = win_tx_4s >= 20;
bool fast_bad = fast_valid && loss_1s >= 0.20;
bool loss_valid = fast_bad || steady_valid;
double eff_loss = fast_bad ? loss_1s : (steady_valid ? loss_4s : 0.0);

/* 样本不足时不按丢包率降速/增速，也不改变 degraded 状态计数。 */
if(loss_valid) {
  if(fast_bad || steady_valid) {
    if(eff_loss > udp_loss_high) {               /* 默认 5% */
        p->rate_limit = fmax(udp_min_rate, p->delivered_rate * 0.85);
    } else if(win_tx_4s >= 40 && loss_4s < udp_loss_low && p->bucket_exhausted_in_period) {
        double additive = (2.0 * MTU / srtt_s) * (dt_s / srtt_s);
        double step = fmin(fmax(p->rate_limit * 0.05, additive), p->rate_limit * 0.25);
        p->rate_limit += step;
    }
  }
}

/* degraded 进入与退出：仅 loss_valid 时更新；good_periods 每个报告周期最多递增一次 */
if(loss_valid && eff_loss > 0.30) {
    if(++p->bad_periods >= 3) { p->degraded = true; p->good_periods = 0; }
} else if(loss_valid && p->degraded && steady_valid) {
    unsigned required = 0;
    if(loss_4s < udp_loss_low) {
        required = 3;                 /* 低丢包快速恢复 */
    } else if(loss_4s < udp_loss_high) {
        required = 5;                 /* 中等丢包慢速恢复 */
    }
    if(required) {
        if(++p->good_periods >= required) {
            p->degraded = false; p->bad_periods = 0;
            p->rate_limit = fmax(udp_min_rate, p->delivered_rate * 1.1);
        }
    } else {
        p->good_periods = 0;
    }
} else if(loss_valid && eff_loss <= 0.30) {
    p->bad_periods = 0;
}
```

**TCP 数据通道队列控制**：

```c
size_t delay_queue_limit = min(DataChannelQueueLimit,
    clamp(max(delivered_rate, TCPProbeFloor) * TargetQueueDelay,
          4 * MAX_DC_PAYLOAD, 1MB));
size_t app_queue_after = dc->outbuf.len + frame_bytes;
/* Linux notsent: TCP_INFO.tcpi_notsent_bytes 或 SIOCOUTQNSD；
   unacked: SIOCOUTQ/TIOCOUTQ。后二者只是 backlog estimate，不能
   视为真实内存占用，亦不得与 notsent 混称。 */
bool delay_ok = !notsent_metric_available ||
    dc->outbuf.len + kernel_notsent_bytes + frame_bytes <= delay_queue_limit;
bool app_queue_ok = app_queue_after <= DataChannelQueueLimit;
/* 两者均满足才接受。未知 notsent 时以应用层队列限额与 SO_SNDBUF
   内核配置上限兜底，并标记 delay estimate incomplete。 */
```

### 6.4 权重与逐包调度

令 `loss_valid_i` 按 §6.2 的样本门槛判断。仅对 `loss_valid_i = true` 的路径使用实测丢包率；无有效样本的路径不得代入默认的零丢包：

$$
w_i = \frac{C_i \cdot (1 - \text{loss\_effective}_i)^2}{\text{srtt}_i / \text{srtt}_{\min}}
$$

- UDP 路径：有效样本时 `loss_effective_i = loss_i`；无效时路径暂不参与 adaptive 权重比较，除非当前没有任何有效路径，此时按 `UDPMinRate` 限速探测并标记 `loss_unknown`，不得与已测路径竞争；`degraded` 路径权重仍乘以 `0.05`；
- TCP 数据通道：有足够 PATH_PING 样本时使用对应方向的实测 loss；样本不足时按 `loss_unknown` 处理，不伪造 0% 丢包。若所有候选路径均 unknown，仅用 RTT/队列可用性作临时选择并限制为 `TCPProbeFloor`，取得有效样本后再纳入权重；
- $C_i = \text{rate\_limit}_i$（UDP）或 $C_i = \max(\text{delivered\_rate}_i,\ \text{TCPProbeFloor})$（TCP，`TCPProbeFloor` 默认 `128 KB/s`）。

**跨路径重排安全边界（P3 放行门槛）**：SPTPS replay window 是接收端本地策略，且节点 SPTPS 序号空间由所有出向路径共享。正式 P3 在双方 replay-window 窗口契约（固定预协商窗口，或未来实现的安全动态迁移）完成前默认禁用跨路径并发。`receive_sptps_datagram_ctx()` 在 `sptps_receive_data_ex()` 返回后用 `result.seqno` 更新节点级观测器，并在 `reason == SPTPS_RECV_REASON_REPLAY_WINDOW` 时记录 replay-window 拒绝。接收端在**整个入向节点序号空间**维护 4s 滑动重排观测，而不是按 `remote_tx_path_id` 独立解释序号：
   - `sample_count`：窗口内认证通过且非重复的 SPTPS datagram record 数（握手完成后的业务与控制记录都计入，因为它们共享同一序号空间）；`SPTPS_RECV_DUP/ERR` 不计入；
   - `highest_seq`：按 `uint32` 模 `2^32` 序列号比较维护的当前最高已见序号；观测器重置后先置为 invalid，第一个认证通过的新包将其初始化。序列号回绕必须使用模运算；只有 `0 < (highest_seq - seq) mod 2^32 < 2^31` 才构成有效 lag；
   - `max_seq_lag`：当认证通过的新包 `seq` 落后于 `highest_seq` 时，记录的最大序号位移；它不是单向时延差估计；
   - `max_arrival_gap_us`：较小序号包晚于已到达较大序号包时，两者本地单调接收时间戳之差的最大值，只作诊断；
   - `rx_window_packets = replaywin * 8`，在 `sptps_start()` 时固定；`replaywin == 0` 表示重放保护被管理员显式禁用，多路径测量/实验 adaptive 必须按 `REQUIRE_SINGLE` 处理，不得把零窗口解释成无乱序风险；SPTPS 会话重建/rekey 时重置整个重排观测器；
   - `margin_packets = max(32, rx_window_packets / 8)`，作为实现与突发裕量随反馈通告。滑动窗口内的 `sample_count` 与乱序事件必须用带时间戳的环形队列/等价结构过期，`max_seq_lag` 与 `max_arrival_gap_us` 只统计未过期事件，不得取会话生命周期累计最大值。

   接收端每个 `PATH_REPORT` 周期计算节点级 `verdict` 并放入 `TLV_PATH_REORDER`。判定优先级为：`replaywin == 0`、最近 10s 发生 replay-window 拒绝，或 `max_seq_lag + margin_packets >= rx_window_packets * 3/4` 时先判 `REQUIRE_SINGLE`；否则 `sample_count < 20` 或观测器刚重置时为 `UNKNOWN`；只有在样本充足、无近期 replay-window 拒绝且 `max_seq_lag + margin_packets <= rx_window_packets / 2` 时才为 `OK`；其余不确定状态一律为 `UNKNOWN`。`TLV_PATH_REORDER.report_seq` 必须与承载它的 `TLV_PATH_REPORT.report_seq` 相同，否则接收方忽略该 REORDER TLV。

   发送端只把新鲜（不超过 3 个报告周期）、会话基线一致且 `verdict == OK` 的反馈当作实验 adaptive/redundant 跨路径业务发送的必要条件；反馈缺失、过期、`UNKNOWN`、`REQUIRE_SINGLE`、epoch/会话基线重置或本地发生发送侧异常时都必须退回单路径。即使为 `OK`，也只在管理员显式选择实验 `MultipathMode = adaptive` 或 `redundant` 时启用对应 best-effort 跨路径行为；正式自适应加权并发仍保持关闭。该观测不是对未来网络时延的数学上界，PATH_PING/PONG RTT 不能替代重排观测，实验模式不得承诺无损。`ReplayWindow` 只在 `sptps_start()` 时确定；不得假设运行中可扩容。未来若选择动态扩容而非固定预协商窗口，须实现 bitmap 序号基准迁移、旧窗口保留/清理、并发接收同步，并完成双方能力协商/重协商后再启用。

   注意：`PATH_PING/PONG` 与业务数据共享同一 SPTPS 序号空间，因此“单路径”只表示**业务数据不并发调度**，并不表示跨路径控制探测不存在重排影响。低速率跨路径探测可作为有界 canary 继续运行，但必须计入上述重排观测；一旦出现 replay-window 拒绝、`REQUIRE_SINGLE` 或反馈缺失/过期，除当前主用业务路径外的探测须暂停，或降到每路径最多 `0.2次/秒` 且同一时刻最多一个 off-path 未完成探测，至少冷却 10s；不得声称仅因业务单路径就消除 replay-window 风险。

逐包分配（使用 `send_ctx_t` 中的 `{flow_hash, is_critical}`）：
1. **关键小包**（TCP 纯 ACK、SYN/FIN/RST、DNS(53)、ICMP、明文长度 ≤ 128B）→ 优先走「RTT 最低且 loss 有效并低于 `UDPLossHigh`」的路径；有效 loss 超阈值的路径不作为单发首选。若无路径 loss 有效，按已知 RTT/队列选择并受 `UDPMinRate`/`TCPProbeFloor` 探测限速，不假定 loss 为零。若 `MultipathMode = redundant`、`MultipathRedundant = small`、§6.4 反馈为新鲜 `OK` 且最佳已测路径 loss 超阈值，在第二条可用路径再发一份。冗余复制必须发生在 `send_sptps_data()` 收到 **SPTPS 加密后 ciphertext** 的 Adapter 层：两条路径发送bit-for-bit相同、含同一序号的 datagram，严禁调用 `sptps_send_record()` 二次加密产生新序号；这样第二份才能被 §6.1 `SPTPS_RECV_DUP` 正确判重，且单向 `PATH_PING` 统计不受重复业务包偏置。
2. **普通包**：按 `flow_hash % 256` 映射桶 `b`，路径 `p = bucket_path[b]`：
   - 桶空闲超过 **flowlet 间隔**（`max(路径 RTT 差, 20ms)`）→ 按权重在有余量路径中重选；
   - `p` 有余量 → 发送；
   - `p` 满 → 溢出到下一条有余量路径 `p'`，遵守两条护栏：禁止从 TCP 溢出到 `degraded` 的 UDP；刚从 UDP 切到 TCP 的 `SwitchCooldown = 500ms` 内不溢回 UDP（短暂尾丢弃），避免单大流逐包乒乓乱序；
   - 所有路径均满 → 尾丢弃。

策略模式 `MultipathMode`：`single`（正式默认）| `adaptive`（仅实验原型显式启用）| `udp` | `tcp`（兼容 P1 `PreferTCP = yes`）| `redundant`（实验原型）。`MultipathRedundant` 只定义冗余范围：`off`（默认，不双发）或 `small`（仅关键小包）；它仅在 `MultipathMode = redundant` 且满足 §6.4 重排门槛时生效。

---

## 7. 兼容性与按能力位协商

| 能力位 | 值 | 阶段 | 含义 |
|--------|----|------|------|
| `OPTION_DATACHANNEL` | `0x00200000` | **P1a** | 支持 `TDC1` 数据通道（直连与中心 Trunk） |
| `OPTION_TCPPUNCH` | `0x00400000` | **P1b** | 支持 `TCP_ADDR_INFO` 与 `SPTPS_CTRL(200)` 打洞信令 |
| `OPTION_MULTIPATH` | `0x00800000` | **P3** | 支持 `PATH_PING`/`PONG`/`REPORT`/`REORDER`；正式 P3 先单路径测量，跨路径并发另需固定预协商窗口或安全动态迁移契约 |

防污染与容错规则：
1. **只在 `send_ack()` 报文中临时携带**：效仿 [`protocol_auth.c:867`](../src/protocol_auth.c#L867) 的 `PROT_MINOR << 24`，**绝不在 `send_ack()` 前将这三个位写入 `c->options`**，避免 [`ack_h()` L1001](../src/protocol_auth.c#L1001) 的 `c->options |= options` 污染指向旧节点的边。
2. **按能力位独立缓存 `uint32_t cap_confirmed_mask`**（而非单个布尔）：
   - 收到直连邻居 `ACK` 时，将对方实际携带的 `(options & CAP_ALL_MASK)` 并入 `n->cap_confirmed_mask`；
   - 收到对端合法 `TDC1` → 置 `OPTION_DATACHANNEL`；收到合法 `PUNCH_*` → 置 `OPTION_TCPPUNCH`；收到合法 `PATH_PONG`/`PATH_REPORT` → 置 `OPTION_MULTIPATH`；
   - 任一能力的判断使用 `(n->options | n->cap_confirmed_mask) & OPTION_XXX`，不会因 `graph.c` 图重算抖动或某项能力确认误推导出另一项能力。
3. **跨中继控制安全**：`PUNCH_*`、`PATH_REPORT` 与 `PATH_REORDER` 走 `REQ_KEY ... SPTPS_CTRL(200)`，原版中继原样转发，原版终点静默忽略并返回 `true`；仅 `PATH_PING/PONG` 走数据报 `PKT_CTRL = 8`，且只发给具备 `OPTION_MULTIPATH` 的节点，若发送后 2 秒内触发异常 `REQ_KEY` 则自动抑制该节点的 `OPTION_MULTIPATH` 5 分钟。
4. 新增 meta 请求仅 `TCP_ADDR_INFO` 一条，追加在 `MTU_INFO` 之后，仅在直接邻居且双方支持 `OPTION_TCPPUNCH` 时按需单跳收发。不修改 `PROT_MAJOR` / `PROT_MINOR`。

---

## 8. P4：增强优化（并行多流 / CDN / 重排 / FEC）

- **并行多流（`DataChannelStreams = 1..8`）**：
  - 对公网 / NAT1 节点或经中心节点 Trunk：流 `0..N-1` 使用随机本地临时端口，四元组互不冲突；
  - 对 NAT3 ↔ NAT3 同时连接：单共享 `Port` 仅支持 1 条直连流（默认上限 1）；额外流走中心 Trunk 或后续扩展每流独立本地端口。
- **接收端重排缓冲（可选，默认关闭）**：按 SPTPS 序号小窗口重排（最大等待 `ReorderTimeout = 30ms`）。
- **UDP FEC（可选）**：对不限速但随机丢包高的链路，在 UDP 外层加轻度 XOR/RS 冗余。

---

## 9. 配置项

### 9.1 `tinc.conf`

| 选项 | 默认 | 阶段 | 说明 |
|------|------|------|------|
| `DataChannel` | `auto` | P1a | `yes` / `no` / `auto` |
| `DataChannelRelay` | `yes` | P1a | 本节点是否接受叶子 `mode=trunk` 入站中继（`TunnelServer = yes` 时禁用） |
| `DataChannelAllowTransit` | `no` | P1a | 是否允许三级及以上的二级 Trunk 转发 |
| `DataChannelQueueLimit` | `256K` | P1a | 每条数据通道应用层发送队列上限（超出尾丢弃） |
| `RelayQueueLimit` | `256K` | P1a | 中心节点每条 `DC_ROLE_TRUNK_SERVER` 转发队列上限 |
| `TCPKeepAlive` | `yes` | P1a | 系统 TCP keepalive（30s/10s） |
| `TCPCongestion` | 系统默认 | P1a | 如 `bbr`（仅 Linux） |
| `TCPHolePunch` | `yes` | P1b | `no` / `yes`（按需）/ `always` |
| `PunchTimeout` | `10` | P1b | 秒，单次打洞总时长 |
| `PunchConnectTimeout` | `1` | P1b | 秒，单次 `connect()` 等待上限 |
| `PunchRetryInterval` | `200` | P1b | 毫秒，重试间隔（±50ms 抖动） |
| `PunchMaxConcurrent` | `4` | P1b | 最大并发打洞会话数 |
| `PreferTCP` | `no` | P1c | `yes` / `no`（有数据通道时优先走 TCP） |
| `WebSocket` | `yes` | P2 | 是否在监听端口接受 WebSocket |
| `WebSocketInsecure` | `no` | P2 | 仅调试：关闭 `wss://` 证书链与主机名验证并输出显著警告 |
| `WebSocketPort` / `WebSocketPath` / `WebSocketTrustProxy` / `WebSocketPingInterval` | — / `/` / — / `25` | P2 | |
| `TLSCertFile` / `TLSKeyFile` | — | P2 | tinc 直接提供 wss 时使用 |
| `Multipath` / `MultipathMode` / `MultipathRedundant` | `yes` / `single` / `off` | P3 测量原型 | `adaptive`/`redundant` 跨路径行为须显式实验开关；正式 P3 默认 `single`，未满足 §6.4 放行门槛时强制 single-path |
| `UDPLossHigh` / `UDPLossLow` / `UDPMinRate` | `5` / `1` / `16K` | P3 | |
| `TargetQueueDelay` / `TCPProbeFloor` / `SwitchCooldown` | `50` / `128K` / `500` | P3 | ms / B/s / ms |
| `DataChannelStreams` | `1` | P4 | 1~8（NAT3↔NAT3 默认 1） |

### 9.2 `hosts/<node>`

| 选项 | 说明 |
|------|------|
| `DataChannel` / `DataChannelVia` / `TCPHolePunch` / `PreferTCP` | 按节点覆盖（P1） |
| `Address = ws://...` / `wss://...`、`WebSocketHost`、`WebSocketHeader`、`WebSocketCAFile` | P2 |
| `MultipathMode` / `DataChannelStreams` | P3 / P4 |

### 9.3 P1 典型配置

中心节点（公网）：

```ini
# /etc/tinc/vpn/tinc.conf
Name = center
Port = 655
DataChannel = yes
DataChannelRelay = yes
TCPHolePunch = yes
TCPCongestion = bbr
```

NAT 后分支节点（`office1`、`office2` 相同）：

```ini
# /etc/tinc/vpn/tinc.conf
Name = office1
Port = 655
ConnectTo = center
DataChannel = yes
TCPHolePunch = yes
TCPCongestion = bbr
PingInterval = 30

# /etc/tinc/vpn/hosts/office2
PreferTCP = yes
```

---

## 10. 跨平台要点

| 平台 | 注意事项 |
|------|----------|
| Linux | `SO_REUSEPORT`、`TCP_NOTSENT_LOWAT`、`TCP_INFO`、可用时 `SIOCOUTQNSD`、`SIOCOUTQ`、`TCP_CONGESTION`；`SIOCOUTQ` 按合并发送队列口径解释（notsent + 未确认），不可拆称纯 unacked；重复四元组或 `TIME_WAIT` `connect()` 返回 `EADDRNOTAVAIL` |
| Windows | 仅 `SO_REUSEADDR`，打洞时监听绑定具体内网 IP（§4.2）；`WSAEventSelect` 事件循环；无 `NOTSENT_LOWAT`，用 `SO_SNDBUF` + `SIO_IDEAL_SEND_BACKLOG_QUERY` |
| macOS / BSD | 有 `SO_REUSEPORT`；macOS 有 `TCP_NOTSENT_LOWAT`；`TCP_INFO` 字段按平台适配 |
| Android | Wi-Fi ↔ 移动网切换后 meta 重连重新请求 `TCP_ADDR_INFO` 并触发重建 |
| OpenWrt | 推荐 `-Dtls=mbedtls` 或由 nginx 终结 TLS；内存受限时 `DataChannelStreams = 1` |

---

## 11. 代码改动清单

| 文件 | 改动 | 阶段 |
|------|------|------|
| `src/datachannel.{c,h}`（新） | `TDC1` 前导行/去重/SPTPS 认证与 tail-byte 移交、双 `ACTIVE` 裁决、方向感知帧绑定、队列上限与尾丢弃、叶子主动维护 Trunk、中心 Trunk 中继、保活与调优 | P1a |
| `src/tcppunch.{c,h}`（新） | 分族映射表（含 `local_src_ip`）、NAT 启发式、记录 `initiator` 与 `recent_local_sids` 的全序冲突状态机、尝试器（`EADDRNOTAVAIL`/`TIME_WAIT` 冷却）、退避 | P1b |
| `src/pathctl.{c,h}`（新） | `PKT_CTRL` TLV 编解码与必选/可选矩阵校验（P1b：`PUNCH_*`；P3：`PATH_*`） | P1b / P3 |
| `src/net_socket.c` | 监听 `SO_REUSEPORT`；按 §4.2 分流本地端口与源 IP 绑定；`check_tarpit` 有界打洞配额；`TCP_KEEPALIVE` | P1a / P1b |
| `src/meta.c` | 半包缓冲与首行嗅探（转交 `TDC1 `，P2 扩展 `GET `/TLS） | P1a / P2 |
| `src/connection.h`、`src/node.h` | `OPTION_DATACHANNEL` / `OPTION_TCPPUNCH` / `OPTION_MULTIPATH`；节点数据通道表、`uint32_t cap_confirmed_mask` 与 `mp_state_t *` | P1a / P1b / P3 |
| `src/protocol.h`、`src/protocol.c`、`src/protocol_misc.c` | 新邻居请求 `TCP_ADDR_INFO`（`REQ` / `ANS` / `NONE`） | P1b |
| `src/protocol_auth.c` | `send_ack()` 临时携带能力位；`ack_h()` 后按条件发 `TCP_ADDR_INFO REQ` 并启动叶子 Trunk | P1a / P1b |
| `src/protocol_key.c` | `req_key_ext_h()` 新增 `case SPTPS_CTRL (200):` 解码并走 `receive_sptps_datagram_ctx()` | P1b |
| `src/net.h` | `PKT_CTRL = 8` | P1b |
| `src/net_packet.{c,h}` | `send_ctx_t` / `send_sptps_record_ctx()`、`recv_ctx_t` / `receive_sptps_datagram_ctx()`；`receive_sptps_record` 精确匹配 `PKT_CTRL`；`try_tx` 触发；`PreferTCP` 与调度器接入 | P1a / P1b / P1c / P3 |
| `src/net_setup.c`、`src/tincctl.c`、`src/info.c`、`src/node.c` | 新配置项、`ReplayWindow` 自动提升、`tinc info` / `tinc dump paths` | P1 起 |
| `src/transport.{c,h}`、`src/endpoint.{c,h}`、`src/websocket.{c,h}`、`src/sha1.{c,h}`、`src/tls.{c,h}`（新） | 事件驱动传输层、`endpoint_t` 模型、RFC 6455、同端口嗅探、TLS | P2 |
| `src/sptps.{c,h}` | `sptps_receive_data` 区分 `SPTPS_RECV_OK` / `SPTPS_RECV_DUP` / `SPTPS_RECV_ERR` | P3 |
| `src/multipath.{c,h}`（新） | 发送方 `path_id` + `rx_epoch` 绑定、单向 `PATH_PING` 双尺度滑窗丢包、UDP AIMD、TCP 队列控制、flowlet、防乒乓、小包双发 | P3 |
| `meson.build`、`meson_options.txt`、`doc/` | 构建、`-Dtls` 选项与手册 | 各阶段 |
| `test/unit/test_tdc1_parser.c`、`test_pathctl_tlv.c`（新） | 解析器单元测试与 fuzz 语料 | P1a / P1b |
| `test/integration/datachannel.py`、`tcp_punch.py`、`websocket.py`、`multipath.py`（新） | netns 集成测试 | 各阶段 |

---

## 12. 测试方案

### 12.1 解析器与状态机单元测试（P1a / P1b / P3）

新增 `test/unit/test_tdc1_parser.c` 与 `test/unit/test_pathctl_tlv.c`，覆盖：
- 超长 `TDC1` 前导行（>256B）、非法 `session_id_hex`、非法 `mode`；
- 逐字节（1 byte）半包嗅探与半帧接收；
- **SPTPS 最后一条握手 record 与第一条 raw 帧合并在同一次 `read()` 的 tail-byte 移交**；
- `kind=0` `len < 12 + SPTPS_DATAGRAM_OVERHEAD` / `len > MAX_DC_PAYLOAD`（含普通与 `ENABLE_JUMBOGRAMS` 两种构建）、`kind=1` `len != 13`、未知 `kind`；
- 三种角色（`DIRECT` / `TRUNK_SERVER` / `TRUNK_CLIENT`）的合法与伪造 `from_id`/`to_id` 矩阵；
- `PKT_CTRL` 必选 TLV 缺失拒绝、单值 TLV 重复拒绝、未知 TLV 跳过、非零 `flags/reserved` 拒绝、>8 候选地址拒绝、IPv6 `fe80::/10` 过滤、`PATH_REPORT count == 0 || count > 16` 拒绝；`TLV_PATH_REORDER` 长度必须恰好 26B、`verdict > 2` 或 `reserved != 0` 拒绝、`report_seq` 与承载 `PATH_REPORT` 不一致时忽略，含最大 `PATH_REPORT` 与 REORDER 的组合仍须低于 1200B 控制明文上限；
- 打洞全序冲突状态机（含 `cur_init == peer`、双 `ACTIVE` 收敛、未知 `ACK` 静默忽略 vs `recent_local_sids` 发 `CANCEL`）；
- `uint32_t` 计数器环绕与 `rx_epoch` 变更重对齐测试；
- `PATH_PONG` 逐字节回显 `tx_time_us`、扣除 `hold_time_us`、`u16 seq` 环绕精确匹配及迟到/重复 PONG 忽略测试；验证 UDP direct relay-capable peer 的线上封装 `nullid|from_id|datagram`（接收端剥离 nullid 后仍识别 direct）、UDP relay 的 `final_to_id|from_id|datagram`（`final_to_id` 为认证的端到端 peer 且不等于 `relay_peer->id`）、TDC1 `kind=0` 封装均由统一 path Adapter 生成；验证不可回发的已认证 PING 计入 `rx_probe`/`pong_unreplyable` 而不计 `tx_probe`，且不把远端 `path_id` 当成本地路径 ID。
- `send_ctx`/`recv_ctx` 重入测试：作用域已占用时入口返回错误、不覆盖外层上下文，退出路径恢复槽位；覆盖正常返回及 SPTPS 回调失败。
- 首行/请求解析长度测试：每次追加前验证 `inbuf.len + incoming_len <= sizeof(inbuf)`；达到 `MAXBUFSIZE` 仍无完整行时立即拒绝/关闭，不截断后继续解析；恰好边界、超界与分片超界均覆盖，并把终止符/NUL 预留计入预算。
- `SPTPS_CTRL(200)` 完整 meta 行测试：以最大允许节点名及 1200B 控制载荷计算 `REQ_KEY`、分隔符、from/to、子类型、base64、换行/NUL 的整行长度；长度超 `MAXBUFSIZE` 前发送端拒绝，接收端不截断处理。
- P3 重排保护测试：正式 P3 在无固定预协商窗口或安全动态迁移契约时确认强制单路径；验证 `sptps_receive_data_ex()` 对 `OK/DUP/ERR` 返回有效 `seqno` 与 `reason`，过旧超窗和 far-future 拒绝归类为 `SPTPS_RECV_REASON_REPLAY_WINDOW`；验证接收端在节点级 SPTPS 序号空间生成固定 26B `TLV_PATH_REORDER`，`report_seq` 与承载 `PATH_REPORT` 一致，`uint32` 序号回绕使用模运算；`sample_count < 20` 为 `UNKNOWN`，`replaywin == 0`、replay-window 拒绝或 lag 超阈为 `REQUIRE_SINGLE`，只有样本充足且满足窗口二分之一余量时为 `OK`；发送端对缺失/过期/非 `OK` 反馈全部 fail closed 退回业务单路径，并验证 off-path 探测暂停或降至每路径 ≤0.2次/秒、同一时刻最多一个未完成 off-path 探测；禁止以 RTT 推导到达时差或假设运行时可扩容 bitmap；实验并发标记 best-effort，不宣称未来上界保证。
- 反向路径生命周期测试：验证 `reverse_path_t` 只在同步 `SEND_MODE_REPLY_PATH` 作用域使用、不进入测量 path table、不分配 `path_id`；peer/DC/meta 重连导致 generation 不匹配时 fail closed；同步发送完成后不保存悬空指针；`PATH_PONG` 不递增 `tx_probe`，且测量路径表的 `outstanding_probes` 只跟踪本端主动 `PATH_PING`。
- 滑窗冷启动与样本不足测试：`win_tx_1s < 10` 且 `win_tx_4s < 20` 时丢包率无效、不触发 AIMD 或 `degraded` 计数；仅快窗口有效时可触发突发降速但不得读取无效 `loss_4s`；窗口重置/epoch 变更后旧丢包率不得沿用；无效 loss 路径不得以零丢包参与权重或关键包首选。

### 12.2 netns 集成测试

基于 `test/integration/testlib` 搭建 NAT 拓扑：

```
office1 ns ──[NAT1 ns: iptables MASQUERADE]──┐
                                              ├── "internet" bridge ── center ns
office2 ns ──[NAT2 ns: iptables MASQUERADE]──┘
```

- 默认 `MASQUERADE` 模拟端口保留型受限 NAT；
- `MASQUERADE --random-fully` 近似模拟源端口随机化（仅作端口随机化回落测试，不能代表所有真实对称 NAT/过滤行为）；
- `tc` 模拟 UDP 限速 100 KB/s + 10% 丢包（`tbf` 在上、`netem` 在下，已在 netns 实测通过）：

```bash
tc qdisc add dev veth0 root handle 1: prio
tc filter add dev veth0 parent 1: protocol ip u32 match ip protocol 17 0xff flowid 1:3
tc qdisc add dev veth0 parent 1:3 handle 30: tbf rate 800kbit burst 16k latency 50ms
tc qdisc add dev veth0 parent 30: handle 40: netem loss 10% delay 30ms
```

| 用例 | 验收标准 |
|------|----------|
| P1a：公网直连 `TDC1` + 叶子主动维护 Trunk 实现 `A -> center -> B` | 同主机已有 meta 连接无 `EADDRNOTAVAIL`；开启 `Compression = 10` 双向收发正常；B 无需先发流量即已建立 Trunk，`A -> center -> B` 不回退 meta；A 伪造 `from_id = X` 被中心丢弃；拥塞时按 `DataChannelQueueLimit` 尾丢弃且 `tx_drops` 可观测 |
| P1b：NAT ↔ NAT 同时连接（含 UDP 10% 丢包干扰） | **重复 20 次至少 19 次在 10 秒内打通**；抓包确认 `PUNCH_*` 经 `SPTPS_CTRL(200)` 全程走 meta TCP，打通后数据不经 center；双边同时发起交叉到 `CONNECTING` / 近似同时 `ACTIVE` 时正确收敛为单通道 |
| P1b：打洞通道断链重连与 `TIME_WAIT` | 异常超时关闭用 `SO_LINGER(1,0)` 立即释放可快速重连；正常关闭触发 `EADDRNOTAVAIL` 时正确退避并由 Trunk 无缝承载 |
| P1b：出站 `Proxy = http` 连 center & 新旧混合网络 | 不发送 `TCP_ADDR_INFO REQ`；新连旧不污染能力位；旧版 center 原样转发 `REQ_KEY ... 200` 令新↔新成功打洞；误发 `200` 给旧版终点不断线 |
| P1b：端口随机化 NAT 回落 & 4+ 节点 `AutoConnect = yes` | 回落到 `DC_ROLE_TRUNK_CLIENT` 不断流；`ConnectTo = center` 不被 AutoConnect 断开 |
| P1c：UDP 限速 100 KB/s + `PreferTCP = yes` | `iperf3` 吞吐接近 TCP 链路能力，无 PING 超时与 bufferbloat |
| P2：只放行 80/443 / 经 nginx 反代 | `ws://`/`wss://` 正常建 meta 与 `TDC1`，反代收到 `TCP_ADDR_INFO REQ` 回 `NONE` |
| P3：UDP 限速 + 10% 丢包 + 数据通道中途重连 | `PATH_PING` 固定走目标路径且不混入 `PATH_PONG`；重连后 `rx_epoch` 变更自动重对齐不断流；80 样本滑窗稳定收敛 UDP 至 ~85 KB/s；正式默认 `single` 模式不得跨路径并发溢出，仅允许切换主路径；显式实验 adaptive 且反馈新鲜 `OK` 时才允许其余溢出到 TCP；冗余双发必须在两条路径携带bit-for-bit相同 SPTPS ciphertext/序号，第二份被计为 `SPTPS_RECV_DUP`，不触发重协商且不偏置丢包率；QoS 解除后按 `degraded` 退出条件恢复；接收端生成节点级 `TLV_PATH_REORDER`，反馈缺失/过期/非 `OK`、样本不足、实测 `max_seq_lag` 超预算或 replay-window 拒绝时自动退化单路径 |

---

## 13. 分阶段实施计划

```mermaid
flowchart LR
    P1a["P1a TDC1 基础 + Trunk"] --> P1b["P1b TCP 打洞"]
    P1b --> P1c["P1c PreferTCP + 恢复"]
    P1c --> P2["P2 传输层 + WS/TLS"]
    P2 --> P3["P3 测量原型 + 自适应多路径"]
    P3 --> P4["P4 多流 / CDN / 重排 / FEC"]
```

| 阶段 | 内容 | 验收标准 |
|------|------|----------|
| **P1a** | `OPTION_DATACHANNEL`、`send_ctx_t`/`recv_ctx_t` 框架、`TDC1` 前导行/半包嗅探、SPTPS 认证与 tail-byte 移交、三角色方向感知帧绑定、双 `ACTIVE` 裁决、`DataChannelQueueLimit` 尾丢弃、叶子主动维护 Trunk、公网直连与中心 Trunk、临时端口防冲突、保活与调优（受控原型范围） | `test_tdc1_parser` + `datachannel.py` 全通过 |
| **P1b** | `OPTION_TCPPUNCH`、端口复用与源 IP 绑定、`TIME_WAIT` 处理、`TCP_ADDR_INFO REQ/ANS/NONE`、`REQ_KEY SPTPS_CTRL(200)`、`PKT_CTRL` TLV 与全序冲突状态机、同时连接（`EADDRNOTAVAIL` + tarpit 有界配额；谨慎推进设计） | `test_pathctl_tlv` + `tcp_punch.py` 全通过（20 次至少 19 次 ≤ 10s 打通） |
| **P1c** | `PreferTCP = yes/no`、指数退避与映射变更重建、`tinc info`、Windows/macOS/Android 适配与文档 | UDP 限速 100 KB/s 场景吞吐达标 |
| **P2** | 事件驱动 `transport_t`、`endpoint_t` 模型、RFC 6455、同端口递归嗅探、nginx 反代、TLS | `websocket.py` 通过 |
| **P3** | 仅做测量/单路径原型（`path_id` + `rx_epoch` + 单向 `PATH_PING` 双尺度滑窗 + `sptps` 重复包区分 + UDP AIMD）；正式自适应加权跨路径并发阻断，直到固定预协商窗口或 bitmap 安全迁移契约、节点级重排反馈与安全降级完成并验证 | `multipath.py` 测量/单路径测试通过；并发不得作为本阶段验收项 |
| **P4** | `DataChannelStreams`（按 NAT 区分）、CDN 适配、可选重排与 FEC | 按需交付 |

---

## 14. 风险与对策

| 风险 | 对策 |
|------|------|
| 对称 NAT / CGNAT 打不通 | 叶子长期维护的中心 `DC_ROLE_TRUNK_CLIENT` 立即兜底；P2 WebSocket 保证严格防火墙下可达 |
| 四元组冲突与 `TIME_WAIT` | Trunk 与公网直连用临时端口无 `TIME_WAIT`；NAT 打洞死链用 `SO_LINGER(1,0)` 释放；命中 `TIME_WAIT` 时冷却 65s 并走 Trunk |
| 跨中继信令误走丢包 UDP | 通过 `send_ctx_t` 走 `REQ_KEY ... SPTPS_CTRL(200)`，原版/新版中继均原样经 meta TCP 逐跳转发，叠加幂等重传 |
| 握手与首条 raw 帧粘连 | `dc_receive()` 在 `DC_HANDSHAKING -> DC_ACTIVE` 切换后立即将剩余 tail bytes 喂给 `dc_parse_raw_frames()` |
| P1c 大流量导致数据通道 bufferbloat | P1a 起对全部数据通道强制执行 `DataChannelQueueLimit` 尾丢弃 |
| 通道重连计数归零导致 P3 永久忽略报告 | 每条到达通道携带 `rx_epoch`，变更时自动重对齐基线 |
| 出站代理污染 NAT 映射 | `TCP_ADDR_INFO` 改为客户端主动请求（`proxytype == PROXY_NONE` 才发） |
| 混合拓扑图重算引起能力位抖动 | 仅 `send_ack()` 临时携带 + 按能力位独立缓存 `cap_confirmed_mask` + `SPTPS_CTRL(200)` 误发安全 |
| 跨路径乱序与单流乒乓 | 正式 P3 默认单路径；flowlet/冷却只降低实验模式乒乓，不作为 replay-window 安全证明；实验 adaptive 必须依赖节点级 `TLV_PATH_REORDER` 的新鲜 `OK`，缺失或非 `OK` 即退化单路径 |
| Windows 端口复用与事件循环差异 | 监听绑定具体内网 IP；P1c 单独在 Windows 验证 |

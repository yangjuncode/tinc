# tinc 多路径传输方案：UDP + TCP/WebSocket 自适应并发

> 状态：设计稿 v1（待评审）
> 适用代码基线：tinc 1.1（`PROT_MAJOR 17` / `PROT_MINOR 7`），分支 `tcp`
> 需求来源：多个站点 UDP 被 QoS 限速到约 100 KB/s 且丢包严重，现有 tinc 一直在用 UDP，体验很差。

---

## 1. 背景与现状分析

### 1.1 现有 tinc 1.1 的发送决策

数据包最终在 [`send_sptps_data()`](../src/net_packet.c#L965-L1054) 里选择传输方式：

```c
if(type == SPTPS_HANDSHAKE || tcponly || (!direct && !relay_supported)
   || (type != PKT_PROBE && origlen > relay->minmtu)) {
    // 通过 meta 连接（TCP）发送 SPTPS_PACKET
} else {
    // UDP sendto()
}
```

也就是说，**只要 UDP 探测成功（`udp_confirmed`）且 `minmtu` 足够，所有流量都走 UDP**；只有以下情况才走 TCP：

| 条件 | 说明 |
|------|------|
| `TCPOnly = yes` | 全局或按节点强制，全部走 TCP |
| UDP 不通 | `minmtu == 0`，回退到 meta 连接 |
| 包大于 PMTU | 单包走 TCP |

### 1.2 根因

| 问题 | 原因（代码位置） |
|------|------------------|
| UDP「通但很差」时不会切换 | UDP 探测（[`udp_probe_h`](../src/net_packet.c#L150-L240)）只检测连通性和 PMTU，**不衡量丢包率和吞吐量** |
| 只能二选一 | 一个节点在同一时刻只有一条路径，没有多路径调度 |
| TCP 回退走 meta 连接，效果差 | 数据和控制消息（PING/ADD_EDGE…）共用一个 TCP，存在**队头阻塞**；堵塞时 PING 超时会导致整个连接被断开重连；[`random_early_drop`](../src/protocol_misc.c#L78-L86) 只是简单的随机早丢 |
| TCP 只能连到“邻居” | 两个 NAT 后节点没有直接 meta 连接，TCP 数据要经中心节点多跳转发 |
| 严格防火墙不可达 | meta 协议是明文握手 `0 name 17.7`，特征明显，只放行 80/443 或强制 HTTP 代理的网络进不来 |

### 1.3 有利的现有机制（可以复用）

- **SPTPS 数据报自带序号与重放窗口**（[`sptps.c` L455-L495](../src/sptps.c#L455-L495)）：同一个节点的数据包无论走 UDP 还是 TCP，都用同一个 SPTPS 会话加密、共用同一个序号空间。**接收端天然支持乱序和去重**，这是多路径的基础。
- **`SPTPS_PACKET` 帧格式**（`to_id(6) | from_id(6) | sptps_record`）和中继逻辑（[`receive_tcppacket_sptps`](../src/net_packet.c#L616-L681)）可以直接复用为数据通道的帧格式。
- **事件循环**（`event.c` / `event_select.c`）已经跨平台（Linux/BSD/macOS/Windows）。
- **代理支持**（`Proxy = http|socks4|socks5|exec`），可以叠加在 WebSocket 下面。

---

## 2. 目标与非目标

### 2.1 目标

1. **UDP + TCP 同时传输**：每个对端维护多条路径，按实时测得的质量**自适应加权**分配流量；UDP 被限速/丢包时，超出部分自动溢出到 TCP。
2. **独立的数据通道（Data Channel）**：与 meta 连接分离，避免队头阻塞，支持 1~N 条并行 TCP 流。
3. **WebSocket 传输**：meta 连接和数据通道都可以跑在 `ws://` / `wss://` 上，走 80/443，可经 nginx/Caddy 反代、CDN（如 Cloudflare）、HTTP CONNECT 代理，用于**穿透防火墙/伪装**。
4. **向后兼容**：与未升级的原版 tinc 1.1 节点完全互通；新功能通过能力位协商，旧节点做中继时自动退化为现有行为。
5. **跨平台**：Linux、Windows、macOS/BSD、Android、OpenWrt。

### 2.2 非目标（本期不做）

- 不改变 SPTPS 加密算法与认证模型。
- 不实现 QUIC/KCP 等新的 UDP 协议（可作为后续扩展）。
- TCP 打洞（simultaneous open）列为**可选阶段**（见 §11），不作为主路径依赖。

---

## 3. 总体架构

```mermaid
flowchart TD
    TUN["TUN/TAP 设备"] --> ROUTE["route.c 路由"]
    ROUTE --> SPTPS["SPTPS 节点会话 加密/序号"]
    SPTPS --> SCHED["多路径调度器 multipath.c"]
    SCHED --> P1["路径: UDP 直连"]
    SCHED --> P2["路径: UDP 中继 via"]
    SCHED --> P3["路径: 数据通道 TCP 直连 x N"]
    SCHED --> P4["路径: 数据通道 经中心节点"]
    SCHED --> P5["路径: meta 连接 兜底"]
    P3 --> TR["传输层 transport.c"]
    P4 --> TR
    P5 --> TR
    TR --> RAW["raw TCP"]
    TR --> WS["WebSocket"]
    WS --> TLS["TLS 可选"]
    WS --> PROXY["HTTP/SOCKS 代理 可选"]
    STATS["路径测量 PKT_CTRL 探测/回报"] <--> SCHED
```

分层说明：

| 层 | 新增/修改 | 职责 |
|----|-----------|------|
| 调度层 | 新增 `multipath.c` | 维护每个节点的路径集合、质量指标、权重，逐包选择路径 |
| 测量层 | 新增 `pathctl.c` | 端到端控制消息（新 SPTPS 记录类型 `PKT_CTRL`）：探测 RTT、统计收包、回报丢包 |
| 通道层 | 新增 `datachannel.c` | 节点间专用数据 TCP 连接的建立、认证、帧收发、中继 |
| 传输层 | 新增 `transport.c` / `websocket.c` / `tls.c` | 把 `send()/recv()` 抽象成可插拔的字节流（raw / ws / wss），meta 连接和数据通道共用 |

---

## 4. 传输层：Transport 抽象 + WebSocket

### 4.1 Transport 抽象

当前 [`receive_meta()`](../src/meta.c#L164-L322) 直接 `recv(c->socket)`，`handle_meta_write()` 直接 `send()`。改为通过一个 vtable：

```c
typedef struct transport_ops_t {
    const char *name;                       /* "raw" / "ws" / "wss" */
    ssize_t (*recv)(struct transport_t *t, void *buf, size_t len);   /* 返回解帧后的明文字节流 */
    ssize_t (*send)(struct transport_t *t, const void *buf, size_t len);
    bool    (*handshake_step)(struct transport_t *t);  /* HTTP Upgrade / TLS 握手，非阻塞推进 */
    void    (*close)(struct transport_t *t);
} transport_ops_t;

typedef struct transport_t {
    const transport_ops_t *ops;
    int fd;
    bool ready;                 /* 握手完成后才交给上层 */
    struct buffer_t rbuf, wbuf; /* 帧编解码缓冲 */
    void *priv;                 /* ws/tls 私有状态 */
} transport_t;
```

- `connection_t` 新增 `transport_t *transport;`，默认 `raw`，行为与现在完全一致。
- 上层（meta 协议、SPTPS、数据通道）**看到的始终是一条可靠字节流**，不关心底下是 raw 还是 ws。

### 4.2 WebSocket 客户端

主机配置文件中 `Address` 支持 URL 形式：

```
# hosts/center
Address = 1.2.3.4 655                          # 原有方式，保留
Address = ws://vpn.example.com/tinc            # WebSocket
Address = wss://cdn.example.com/x7f3/tinc      # WebSocket over TLS（可经 CDN）
```

连接流程（非阻塞状态机，在 `do_outgoing_connection()` 之后推进）：

```mermaid
sequenceDiagram
    participant C as 客户端 tinc
    participant P as 代理/CDN/nginx 可选
    participant S as 中心节点 tinc
    C->>P: TCP connect 可经 Proxy=http CONNECT
    C->>P: TLS ClientHello SNI=cdn.example.com 仅 wss
    C->>S: GET /x7f3/tinc HTTP/1.1 Upgrade websocket Sec-WebSocket-Key
    S-->>C: HTTP/1.1 101 Switching Protocols
    Note over C,S: 之后 WS binary 帧承载 tinc 字节流
    C->>S: "0 alice 17.7" meta 握手 或 TDC1 数据通道握手
```

实现要点：

- 严格遵循 RFC 6455：客户端→服务端帧必须加 mask（4 字节 XOR，开销很小）；只用 binary 帧（opcode 0x2），支持分片、ping/pong、close。
- 每个 WS 消息承载任意长度的字节流片段（不要求与 tinc 帧对齐），上层按字节流解析。
- `Sec-WebSocket-Accept` 需要 SHA-1 + Base64：内嵌一个小型 SHA-1 实现（类似现有 `chacha-poly1305/` 的做法），避免 `nolegacy` 构建依赖 OpenSSL。
- 保活：每 `WebSocketPingInterval`（默认 25s）发 WS ping，适配 Cloudflare 等 100s 空闲超时。
- 可附加自定义请求头（`WebSocketHeader = X-Token: xxx`），便于反代侧做访问控制。
- **可叠加现有 `Proxy`**：先 HTTP CONNECT / SOCKS5 到代理，再进行 TLS + WS 握手。

### 4.3 WebSocket 服务端

两种部署方式，都支持：

**方式 A：tinc 自己监听（同端口嗅探）**

在 [`handle_new_meta_connection()`](../src/net_socket.c#L734-L779) 接受连接后，先看前几个字节：

| 首字节 | 判定 |
|--------|------|
| `0 `（数字+空格） | 原版 meta 协议，走原逻辑 |
| `TDC1` | 原始 TCP 数据通道 |
| `GET ` | HTTP → 校验 `Upgrade: websocket` 和 `WebSocketPath`，回 101；路径不匹配时返回一个普通的 404/静态页面（伪装） |
| `0x16 0x03` | TLS ClientHello（编译了 TLS 时）→ 先做 TLS，再做上述判定 |

可额外配置 `WebSocketPort = 443` 单独再开一个监听端口。

**方式 B：放在 nginx/Caddy 后面（推荐用于 wss/CDN）**

TLS 由 nginx/Caddy 终结，tinc 只需要处理明文 ws：

```nginx
location /x7f3/tinc {
    proxy_pass http://127.0.0.1:655;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_read_timeout 3600s;
    proxy_buffering off;
}
```

- tinc 读取 `X-Forwarded-For` / `X-Real-IP`（仅当 `WebSocketTrustProxy = 127.0.0.1` 匹配时）作为对端真实地址，用于日志与 UDP 反射地址学习。

### 4.4 TLS

- 构建选项 `-Dtls=auto|openssl|mbedtls|none`：
  - 桌面/服务器默认 OpenSSL；OpenWrt 推荐 mbedTLS（体积小）；`none` 时 `wss://` 不可用，但服务端仍可用方式 B。
- 客户端校验证书（`WebSocketCAFile`，默认系统 CA），可选 `WebSocketInsecure = yes` 用于自签名测试。
- **安全性不依赖 TLS**：所有数据仍由 SPTPS（Ed25519 + ChaCha20-Poly1305）端到端加密认证，TLS 只用于伪装和穿透。

### 4.5 CDN 使用注意

- 需要 CDN 支持 WebSocket（Cloudflare、阿里云/腾讯云 CDN 的 WS 功能）。
- CDN 只能用于“客户端 → 中心节点”，节点之间的 UDP 仍然直连。
- CDN 通常对单连接带宽和总流量有限制及服务条款约束，建议仅作为备用路径，并通过调度器自动降权。

---

## 5. 数据通道（Data Channel）

### 5.1 为什么不直接用 meta 连接

| | meta 连接 | 数据通道 |
|--|-----------|----------|
| 内容 | 控制协议 + 回退数据 | 只有数据 |
| 队头阻塞 | 数据拥塞会延迟 PING → 断线 | 不影响控制面 |
| 数量 | 每对邻居 1 条 | 每个对端 1~N 条（`DataChannelStreams`） |
| 队列管理 | 简单 RED | 基于目标延迟的主动队列管理（§7.5） |
| 拥塞控制 | 系统默认 | 可指定 `TCPCongestion = bbr`（Linux），对高丢包链路效果明显 |

### 5.2 建立时机

满足以下条件时，调度器请求建立数据通道：

1. 对端广播了 `OPTION_MULTIPATH` 能力位（§9）；
2. 本端 `DataChannel = yes`（默认 `auto`：当 UDP 质量低于阈值或 UDP 不通时自动建立）；
3. 存在可用地址：
   - 对端有公网地址/`Address`/`ws://` URL → **直连数据通道**；
   - 否则 → **经中心节点的数据通道**：两端分别和中心节点建立数据通道，中心节点按 `to_id` 转发（复用现有 `receive_tcppacket_sptps` 的中继逻辑）。

### 5.3 握手

```
客户端 → 服务端： "TDC1 <from_name> <to_name> <stream_index>\n"
随后进行 SPTPS 流模式握手：
    sptps_start(..., mykey = myself ECDSA, hiskey = 对端 ECDSA,
                label = "tinc data channel <initiator> <responder> <stream_index>")
```

- 复用现有 SPTPS 流握手代码与节点 Ed25519 公钥，**不需要新的密钥体系**。
- 握手失败、对端未知、对端不是 `to_name` 本身（且本节点不愿做中继）→ 直接关闭。
- 中心节点做中继时：`to_name` 不是自己，则以 `from_name` 认证后，将该通道登记为“`from` 的中继数据通道”。

### 5.4 帧格式

握手完成后，与现有 `SPTPS_PACKET` 一致，采用**原始帧**（不再二次加密，因为载荷本身就是 SPTPS 数据报记录）：

```
+--------+--------+-------------------+------------------+---------------------+
| len:16 | kind:8 | to_id:48          | from_id:48       | sptps datagram ...  |
+--------+--------+-------------------+------------------+---------------------+
kind = 0  数据（SPTPS 数据报，含节点间端到端加密）
kind = 1  通道保活/时间戳（用于测 RTT 与通道是否活着）
kind = 2  通道级流控提示（可选，接收端积压告警）
```

> [!NOTE]
> 与现有 `SPTPS_PACKET` 一样，帧头本身不加密。篡改/注入的数据报会被 SPTPS 认证拒绝；为了防止利用注入触发频繁重协商，沿用现有 10 秒节流（`last_req_key`）。

### 5.5 多条并行流

`DataChannelStreams = 2`（默认 1，最大 8）：

- 在高丢包链路上，单条 TCP 的 cwnd 会被反复腰斩；多条并行流总吞吐明显更高，也能规避部分“按连接限速”的 QoS。
- 每条流在调度器中是一条独立路径，共享同一个路径组（便于统计）。

### 5.6 套接字调优

| 选项 | 平台 | 作用 |
|------|------|------|
| `TCP_NODELAY` | 全部 | 已有 |
| `TCP_NOTSENT_LOWAT`（如 16KB） | Linux / macOS | 内核未发送数据保持很小，排队留在应用层，便于调度器控延迟 |
| `SO_SNDBUF` 适中（如 256KB） | Windows / BSD 兜底 | 无 NOTSENT_LOWAT 时限制内核队列 |
| `TCP_CONGESTION = bbr` | Linux | 可配置；丢包链路下吞吐远好于 cubic |
| `SIOCOUTQ` / `TCP_INFO` | Linux | 读取内核队列、RTT、重传，用作质量指标 |
| `SIO_IDEAL_SEND_BACKLOG_QUERY` | Windows | 估算合适的发送积压 |
| `TCP_KEEPALIVE` | 全部 | 探测 NAT 映射失效 |

---

## 6. 路径测量

### 6.1 新的端到端控制记录 `PKT_CTRL`

在节点 SPTPS 会话中新增记录类型 `PKT_CTRL = 8`（`net.h` 中已有 `PKT_COMPRESSED=1`、`PKT_MAC=2`、`PKT_PROBE=4`）：

- 端到端加密，**中间节点（即使是原版 tinc）只转发不解析**，因此可穿过旧节点。
- 只发给声明了 `OPTION_MULTIPATH` 的节点（原版 tinc 收到未知类型会报错，见 [`receive_sptps_record`](../src/net_packet.c#L1056)）。

消息（TLV，首字节为子类型）：

| 子类型 | 方向 | 内容 | 用途 |
|--------|------|------|------|
| `PATH_PING` | A→B，在指定路径上发送 | `path_id, seq, tx_time` | 测 RTT |
| `PATH_PONG` | B→A，原路返回 | `path_id, seq, echo_time, hold_time` | 测 RTT |
| `PATH_REPORT` | B→A，周期性（默认 500ms），走当前最佳路径 | 每条路径的累计 `rx_pkts, rx_bytes`（uint32 回绕计数）、`late/dup` 计数 | 计算丢包率与送达速率 |
| `PATH_TX` | A→B，可选 | 每条路径累计 `tx_pkts, tx_bytes` | 让对端也能看到双向统计（用于 `tinc info`） |
| `DC_OFFER` | 双向 | 可用的数据通道地址列表（含 ws URL、中心节点名） | 协商数据通道 |

### 6.2 路径标识与接收端计数

- 接收端根据数据从哪里到达来识别路径：UDP 套接字 + 源地址 / 数据通道 `connection_t` / meta 连接。
- 每个 `(node, path)` 维护累计计数，`PATH_REPORT` 携带累计值；发送端对比两次报告的增量与同期发送增量：

$$
\text{loss}_i = 1 - \frac{\Delta \text{rx\_pkts}_i}{\Delta \text{tx\_pkts}_i}, \qquad
\text{delivered\_rate}_i = \frac{\Delta \text{rx\_bytes}_i}{\Delta t}
$$

- 使用累计值而非增量，`PATH_REPORT` 本身丢失也不影响正确性。
- 指标做 EWMA 平滑（α=0.25），RTT 用 srtt/rttvar（RFC 6298 风格）。

### 6.3 TCP 路径额外指标

- 应用层队列字节数（`outbuf.len`）+ 内核未发送字节（Linux `SIOCOUTQ`/`TCP_INFO.tcpi_notsent_bytes`）。
- 排队时延估算：`queue_delay = queued_bytes / delivered_rate`。
- 内核 RTT/重传（Linux `TCP_INFO`），其他平台用 `kind=1` 帧时间戳。

---

## 7. 自适应加权调度器（核心）

### 7.1 路径状态

```c
typedef enum { PATH_UDP_DIRECT, PATH_UDP_RELAY, PATH_DC_DIRECT, PATH_DC_RELAY, PATH_META } path_kind_t;

typedef struct mp_path_t {
    path_kind_t kind;
    uint8_t id;                    /* 路径编号，PATH_REPORT 中使用 */
    bool up;
    connection_t *conn;            /* TCP 类路径 */
    /* 质量 */
    uint32_t srtt_us, rttvar_us;
    float loss;                    /* EWMA */
    double delivered_rate;         /* B/s，接收端回报 */
    /* 控制 */
    double rate_limit;             /* UDP: 令牌桶速率 B/s */
    double tokens;
    size_t queue_limit;            /* TCP: 允许的最大排队字节 */
    double weight;                 /* 归一化权重 */
    /* 统计 */
    uint32_t tx_pkts, tx_bytes;
} mp_path_t;

typedef struct mp_state_t {        /* 挂在 node_t 上 */
    mp_path_t paths[MP_MAX_PATHS];
    int npaths;
    uint8_t bucket_path[256];      /* 流哈希桶 -> 路径 */
    struct timeval bucket_last[256];
    struct timeval last_rebalance;
} mp_state_t;
```

### 7.2 UDP 速率控制（识别“被限速的 UDP”）

UDP 没有拥塞控制，被限到 100KB/s 时继续猛发只会全部丢掉。对每条 UDP 路径运行一个**基于丢包与送达速率的 AIMD**：

```
每收到一次 PATH_REPORT（约 500ms）：
    if loss > LossHigh (默认 5%):
        rate_limit = max(UDPMinRate, delivered_rate * 0.85)    # 迅速收敛到实际可送达速率
    elif loss < LossLow (默认 1%) and 上个周期令牌桶曾耗尽:
        rate_limit += max(rate_limit * 0.05, 2 * MTU / srtt)   # 缓慢试探上限
    if 连续 N 个周期 loss > 30%:
        标记 UDP 为 degraded，仅承载探测和少量流量
```

效果：UDP 被限到 100KB/s、持续丢包 → `rate_limit` 很快收敛到约 85KB/s，**多出来的流量不再塞进 UDP 白白丢掉，而是溢出到 TCP**。

### 7.3 TCP 路径容量

TCP 自身有拥塞控制，调度器只需防止排队过深：

```
queue_limit = clamp(delivered_rate * TargetQueueDelay, 32KB, 1MB)   # TargetQueueDelay 默认 50ms
当前排队 = outbuf.len + 内核未发送字节
可接受新包  <=>  当前排队 < queue_limit
```

### 7.4 逐包分配算法

```
mp_send(node n, packet p):
    1. 分类
       - 小包/关键包：TCP 纯 ACK、SYN/FIN/RST、DNS(53)、ICMP、长度 <= 128 字节
         -> 走 "最低 RTT 且 loss < LossHigh" 的路径
         -> 若 MultipathRedundant = small 且最佳路径 loss > LossHigh：在第二路径再发一份
            （接收端由 SPTPS 重放窗口自动去重）
    2. 普通包：按五元组哈希到 256 个桶 b
       path = bucket_path[b]
       - 若距该桶上一个包的间隔 > Flowlet 间隔（默认 max(路径时延差, 20ms)）：
           允许重新选择路径（flowlet 切换，不会造成流内乱序）
           path = 按权重加权随机选择（只在“有余量”的路径中选）
    3. 检查容量
       - UDP：令牌桶 tokens >= len 则发送，扣减 tokens
       - TCP：排队 < queue_limit 则发送
       - 否则：按权重顺序溢出到下一条有余量的路径（并更新 bucket_path[b]）
    4. 所有路径都满：丢弃该包（尾丢弃，让隧道内 TCP 自行退避，而不是无限缓存造成延迟爆炸）
```

权重计算（每 1 秒或收到 `PATH_REPORT` 时）：

$$
w_i = \frac{C_i \cdot (1 - \text{loss}_i)^2}{\text{srtt}_i / \text{srtt}_{\min}}
$$

其中 `C_i` 对 UDP 取 `rate_limit`，对 TCP 取 `delivered_rate`（未饱和时取上界探测值）。用 `(1-loss)^2` 惩罚丢包，用 RTT 比值惩罚高时延。权重变化做迟滞（变化 < 10% 不调整桶分配），避免抖动。

### 7.5 乱序与重放窗口

- 多路径必然带来跨路径乱序。SPTPS 默认重放窗口 `ReplayWindow = 16` 字节 = 128 个包，路径时延差较大时可能把“迟到但合法”的包当作重放丢掉。
- 启用多路径时，本端自动把 `ReplayWindow` 提升到 **128 字节（1024 个包）**（仅当用户未显式配置时），接收端本地生效，无需协商。
- flowlet + 小包走低 RTT 路径 + TCP 路径控制排队时延，已经能把流内乱序降到很低；**可选**的接收端重排缓冲见 §11.2。

### 7.6 策略模式

`MultipathMode`（全局或在 `hosts/<node>` 中按节点配置）：

| 值 | 行为 |
|----|------|
| `adaptive`（默认） | 本节所述自适应加权 |
| `udp` | 仅 UDP（等同原版，UDP 不通时回退 TCP） |
| `tcp` | 仅数据通道 TCP/WS |
| `redundant` | 全部包在两条最佳路径上各发一份（流量翻倍，适合低带宽高丢包的交互场景） |

---

## 8. 与现有代码的集成点

### 8.1 发送

- 在 [`send_sptps_data()`](../src/net_packet.c#L965) 中，对 `type != SPTPS_HANDSHAKE` 且对端支持多路径的情况，调用 `mp_send(relay, buf, len, origlen)` 取代原来的 UDP/TCP 二选一。
- [`send_sptps_packet()`](../src/net_packet.c#L683-L730) 中 “有直连 meta 连接且包大于 minmtu 就发明文 `PACKET`” 的逻辑：对端支持多路径时，改为交给调度器（数据通道无 MTU 限制，可承载大包）。
- 旧节点或未协商：**完全保持原逻辑**。

### 8.2 接收

- 数据通道帧 `kind=0` → 复用 `receive_tcppacket_sptps()` 的逻辑（目标是自己则 `sptps_receive_data`，否则中继）。
- 在调用 `sptps_receive_data` 之前，设置“当前路径”上下文（替代/扩展 `status.udppacket`），以便：
  - 计数到正确路径；
  - `PKT_PROBE` 仍然只认 UDP（保持原语义）；
  - 不影响 `udp_confirmed`、`update_node_udp()` 等 UDP 地址学习逻辑。
- `receive_sptps_record()` 增加 `PKT_CTRL` 分支 → `pathctl_receive()`。

### 8.3 与 UDP 探测/PMTU 的关系

- 现有 UDP 探测、PMTU 发现、`UDP_INFO`/`MTU_INFO` 全部保留，UDP 路径的 `up` 状态即 `udp_confirmed`。
- UDP 路径 degraded 时，仍保持低频探测，以便 QoS 解除后自动恢复。

---

## 9. 兼容性与协商

| 场景 | 行为 |
|------|------|
| 新 ↔ 新 | `ACK` 中的 `options` 带 `OPTION_MULTIPATH`，经 `ADD_EDGE` 传播到全网，双方都支持才启用 |
| 新 ↔ 旧 | 不发送 `PKT_CTRL`、不建立数据通道，完全使用原逻辑 |
| 经旧节点中继 | `PKT_CTRL` 在 SPTPS 内端到端加密，旧节点按普通数据转发；数据通道中继需要中心节点是新版，否则退化到现有 meta `SPTPS_PACKET` 中继 |
| WebSocket | 纯传输层特性，只要求“被连接的一端”是新版；旧客户端仍可用 `655` 端口原协议连接新服务端（同端口嗅探） |

- 能力位：`#define OPTION_MULTIPATH 0x00800000`（选用 24 位 options 中的高位，降低与上游未来新增位冲突的概率；options 高 8 位已被协议小版本号占用）。
- 不新增 meta 请求编号（原版收到未知请求会断开连接），所有新控制都走 `PKT_CTRL` 或数据通道自身。
- 不修改 `PROT_MAJOR`/`PROT_MINOR`。

---

## 10. 配置项

### 10.1 `tinc.conf`（全局）

| 选项 | 默认 | 说明 |
|------|------|------|
| `Multipath` | `yes` | 总开关（仍需对端支持） |
| `MultipathMode` | `adaptive` | `adaptive` / `udp` / `tcp` / `redundant` |
| `MultipathRedundant` | `small` | `no` / `small`（关键小包在高丢包时双发） |
| `DataChannel` | `auto` | `yes` / `no` / `auto`（UDP 差或不通时建立） |
| `DataChannelStreams` | `1` | 每个对端的并行 TCP 流数，1~8 |
| `UDPLossHigh` / `UDPLossLow` | `5` / `1` | 百分比，UDP 速率控制阈值 |
| `UDPMinRate` | `16K` | UDP 速率下限（B/s），保证探测与少量流量 |
| `TargetQueueDelay` | `50` | ms，TCP 路径排队时延目标 |
| `TCPCongestion` | 系统默认 | 如 `bbr`（仅 Linux） |
| `WebSocket` | `yes` | 是否在监听端口上接受 WebSocket |
| `WebSocketPort` | 无 | 额外的 WS/WSS 监听端口 |
| `WebSocketPath` | `/` | 接受的路径，不匹配返回 404 |
| `WebSocketTrustProxy` | 无 | 信任其 `X-Forwarded-For` 的反代地址 |
| `WebSocketPingInterval` | `25` | 秒 |
| `TLSCertFile` / `TLSKeyFile` | 无 | tinc 直接提供 wss 时使用 |

### 10.2 `hosts/<node>`（按节点）

| 选项 | 说明 |
|------|------|
| `Address = ws://host[:port]/path` 或 `wss://...` | WebSocket 地址，可与普通 Address 并存，按顺序尝试 |
| `WebSocketHost` | 覆盖 `Host` 头/SNI（适配 CDN） |
| `WebSocketHeader` | 自定义请求头，可多行 |
| `WebSocketCAFile` / `WebSocketInsecure` | 证书校验 |
| `MultipathMode` / `DataChannel` / `DataChannelStreams` | 按节点覆盖全局值 |
| `DataChannelVia = center` | 无直连地址时，指定用哪个中心节点中继数据通道 |

### 10.3 典型配置示例

中心节点（公网，nginx 终结 TLS）：

```
# /etc/tinc/vpn/tinc.conf
Name = center
Port = 655
Multipath = yes
WebSocket = yes
WebSocketPath = /x7f3/tinc
WebSocketTrustProxy = 127.0.0.1
TCPCongestion = bbr
DataChannelStreams = 2
```

NAT 后的分支节点：

```
# /etc/tinc/vpn/tinc.conf
Name = office1
ConnectTo = center
Multipath = yes
MultipathMode = adaptive
DataChannelStreams = 2

# /etc/tinc/vpn/hosts/center
Address = 1.2.3.4 655
Address = wss://vpn.example.com/x7f3/tinc
DataChannelVia = center
```

---

## 11. 可选扩展

### 11.1 TCP 打洞（simultaneous open）

对两个都在 NAT 后、且 NAT 为端点无关映射（EIM）的节点：

1. 两端的 meta/数据通道 socket 都 `bind` 到同一个本地端口（`SO_REUSEADDR` + `SO_REUSEPORT`），通过与中心节点的连接学到各自的 TCP 反射地址；
2. 通过 `PKT_CTRL DC_OFFER` 交换反射地址和约定的开始时间；
3. 双方同时 `connect()` 对方，成功后在该连接上执行 `TDC1` 握手。

成功率取决于 NAT 类型（对称 NAT 基本失败，运营商 CGNAT 成功率低），Android/Windows 上端口复用行为也有差异，因此仅作为“直连数据通道”的额外候选，失败自动回落到经中心节点中继。

### 11.2 接收端重排缓冲

按 SPTPS 序号做小窗口重排（最多等待 `ReorderTimeout`，如 30ms），对隧道内的单条大 TCP 流吞吐有帮助；代价是增加少量延迟，默认关闭。

### 11.3 FEC

对 UDP 路径加 XOR/Reed-Solomon 前向纠错，用于“限速不严重但随机丢包高”的链路。

---

## 12. 跨平台要点

| 平台 | 注意事项 |
|------|----------|
| Linux | `TCP_NOTSENT_LOWAT`、`TCP_INFO`、`SIOCOUTQ`、`TCP_CONGESTION` 全部可用，指标最全 |
| Windows | 事件循环为 `WSAEventSelect`；无 `NOTSENT_LOWAT`，使用 `SO_SNDBUF` + `SIO_IDEAL_SEND_BACKLOG_QUERY`；TLS 用 OpenSSL（或后续加 SChannel） |
| macOS/BSD | 有 `TCP_NOTSENT_LOWAT`（macOS）；`TCP_INFO` 字段不同，按平台适配，缺失时使用应用层时间戳 |
| Android | 以 tinc 二进制方式运行（如 tincapp），注意后台保活与网络切换时重建数据通道；`SO_REUSEPORT` 行为不一致，打洞默认关闭 |
| OpenWrt | 推荐 `-Dtls=mbedtls` 或 `-Dtls=none`（服务端用 nginx 终结 TLS）；内存受限时 `DataChannelStreams = 1` |

---

## 13. 代码改动清单

| 文件 | 改动 |
|------|------|
| `src/transport.{c,h}`（新） | 传输抽象，raw 实现 |
| `src/websocket.{c,h}`（新） | RFC 6455 握手、帧编解码、ping/pong、服务端嗅探 |
| `src/sha1.{c,h}`（新） | 内嵌 SHA-1（WS 握手用） |
| `src/tls.{c,h}`（新） | OpenSSL / mbedTLS 适配，可编译期关闭 |
| `src/datachannel.{c,h}`（新） | `TDC1` 握手、帧收发、中继登记、重连 |
| `src/multipath.{c,h}`（新） | 路径集合、调度、令牌桶、权重、flowlet |
| `src/pathctl.{c,h}`（新） | `PKT_CTRL` 消息编解码与定时器 |
| `src/net.h` | `PKT_CTRL` 定义 |
| `src/connection.h` | `transport_t *`、连接类型（meta / datachannel）、`OPTION_MULTIPATH` |
| `src/node.h` | `mp_state_t *mp` |
| `src/net_packet.c` | `send_sptps_data` / `send_sptps_packet` 接入调度器；接收路径标记；`PKT_CTRL` 分支 |
| `src/meta.c`、`src/net_socket.c` | `send/recv` 走 transport；监听端嗅探；ws/wss 外连状态机；套接字调优 |
| `src/address_cache.c` | 解析 `ws://` / `wss://` 地址 |
| `src/net_setup.c` | 新配置项读取、默认值、`ReplayWindow` 自动调整 |
| `src/protocol_auth.c` | `ACK` 中通告 `OPTION_MULTIPATH` |
| `src/tincctl.c`、`src/info.c`、`src/node.c` | 新变量注册；`tinc dump paths`、`tinc info <node>` 显示每条路径的 RTT/丢包/速率/权重 |
| `meson.build`、`meson_options.txt` | 新源文件、`tls` 选项 |
| `doc/tinc.texi`、`doc/tinc.conf.5.in` | 文档 |
| `test/integration/multipath.py`、`websocket.py`（新） | 集成测试 |

---

## 14. 测试方案

使用仓库已有的 netns 集成测试框架（`test/integration/testlib`），配合 `tc` 模拟真实网络：

```bash
# 模拟 UDP 被限速到 100KB/s 且丢包 10%，TCP 不受影响
tc qdisc add dev veth0 root handle 1: prio
tc filter add dev veth0 parent 1: protocol ip u32 match ip protocol 17 0xff flowid 1:3
tc qdisc add dev veth0 parent 1:3 handle 30: netem loss 10% delay 30ms
tc qdisc add dev veth0 parent 30: tbf rate 800kbit burst 16k latency 50ms
```

| 用例 | 预期 |
|------|------|
| UDP 正常 | 绝大部分流量走 UDP，与原版吞吐一致（回归） |
| UDP 限速 100KB/s + 10% 丢包 | UDP 速率收敛到约 85KB/s，其余溢出到 TCP；总吞吐接近 TCP 链路能力 |
| UDP 完全封锁 | 自动全部切到数据通道，不断线 |
| 只放行 80/443 | 通过 `ws://`/`wss://` 建立 meta 连接与数据通道 |
| 经 nginx 反代 | 正常工作，日志中显示真实客户端地址 |
| 新旧节点混合网络 | 新↔旧使用原逻辑；旧节点做中继时功能正常 |
| QoS 解除 | UDP 权重在数秒内恢复 |
| `iperf3` 单流/多流、`ping` 时延 | 记录吞吐、时延、乱序率（`tinc dump paths` 中的 late/dup 计数） |

---

## 15. 分阶段实施计划

```mermaid
flowchart LR
    P0["P0 测量与测试环境"] --> P1["P1 传输抽象+WebSocket"]
    P1 --> P2["P2 数据通道+PKT_CTRL"]
    P2 --> P3["P3 自适应多路径调度"]
    P3 --> P4["P4 TLS/CDN/并行流/BBR"]
    P4 --> P5["P5 可选: TCP打洞/重排/FEC"]
```

| 阶段 | 内容 | 交付价值 |
|------|------|----------|
| P0 | netns + tc 测试场景；`tinc info` 显示 UDP RTT/丢包 | 能量化“现在有多慢” |
| P1 | `transport` 抽象；meta 连接支持 `ws://`；服务端同端口嗅探；nginx 反代支持 | 严格防火墙下能连上 |
| P2 | `OPTION_MULTIPATH` 协商；`PKT_CTRL`；`TDC1` 数据通道（直连+中心中继）；简单策略：UDP 丢包率 > 阈值整体切到数据通道 | **立刻解决“UDP 被限速很慢”的主要问题** |
| P3 | 完整自适应加权：UDP AIMD 速率控制、TCP 排队控制、flowlet、小包优先/双发、自动 ReplayWindow | UDP 和 TCP 带宽叠加使用 |
| P4 | 内置 TLS（wss）、CDN 适配（Host/SNI/Header/保活）、`DataChannelStreams`、`TCPCongestion` | 伪装与高丢包下进一步提速 |
| P5 | TCP 打洞、接收端重排、FEC（按需） | 锦上添花 |

> [!TIP]
> P2 完成后即可在实际环境中部署验证；P3 的调度参数建议基于 P0/P2 收集到的真实网络数据调优。

---

## 16. 风险与对策

| 风险 | 对策 |
|------|------|
| TCP-over-TCP 性能塌陷 | 数据通道队列按目标时延严格限制、满则丢弃（不无限缓存）；推荐 BBR；UDP 可用时优先 UDP |
| 跨路径乱序影响隧道内 TCP | flowlet 切换、小包走低 RTT 路径、增大重放窗口、可选重排缓冲 |
| 中心节点带宽成为瓶颈 | 优先直连数据通道；`tinc dump paths` 可观测；可部署多个中心节点 |
| WebSocket 仍可能被 DPI 识别 | wss + 合法证书 + 伪装路径/404 页面 + CDN；流量特征（包长/时序）不做混淆，属于后续工作 |
| 与上游 tinc 合并冲突 | 新功能尽量放在新文件中，对现有文件只做小的挂钩改动 |
| 注入攻击触发重协商 | 沿用 10 秒节流；数据通道握手已用 Ed25519 认证 |

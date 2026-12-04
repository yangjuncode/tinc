# tinc 多路径传输方案：TCP 打洞 + 数据通道 + WebSocket + UDP/TCP 自适应并发

> 状态：设计稿 v4（干净重建，已闭合全部高/中风险与协议缺口）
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
| TCP 回退走 meta 连接，易丢包断线 | 数据与控制（PING/ADD_EDGE）共用一条 TCP；`MaxOutputBufferSize` 默认仅 `10 * MTU`（约 15KB，[`net_setup.c:1256`](../src/net_setup.c#L1256)），`outbuf > 7.5KB` 即触发 [`random_early_drop`](../src/protocol_misc.c#L78-L86)；队列阻塞超过 `PingTimeout`（默认 5s）会断开整条连接 |
| 严格防火墙不可达 | meta 协议首行是明文 `0 name 17.7`，只放行 80/443 或强制 HTTP 代理的网络无法直连 |

### 1.3 可复用的现有机制

- **SPTPS 数据报自带序号与重放窗口**（[`sptps.c:455-575`](../src/sptps.c#L455-L575)）：同一节点的 UDP/TCP 包共用一个 SPTPS 会话和序号空间，且 ChaCha20-Poly1305 解密认证在序号检查之前完成。
- **到中心节点的 meta 连接天然保活**：自带 `PING/PONG`，可顺便维持 NAT 上的 TCP 端口映射（相当于 natmap 里的 HTTP keep-alive 连接）。
- **中心节点 `accept()` 可见公网 TCP 源地址与端口**：可替代 natmap 中的 STUN 服务器。
- **`SPTPS_PACKET` 帧载荷与中继逻辑**（[`receive_tcppacket_sptps`](../src/net_packet.c#L616-L681)）。
- **跨平台事件循环**（`event.c` / `event_select.c`）与代理框架（`Proxy = http|socks4|socks5|exec`）。

---

## 2. 目标与非目标

### 2.1 目标

1. **P1：独立数据通道（`TDC1`）+ TCP 打洞 + `PreferTCP`**：建立与 meta 分离的数据通道；NAT 后节点通过简单 TCP 打洞直连，打不通时走经中心节点的中继数据通道；UDP 被限速的节点对通过 `PreferTCP = yes` 立即改走 TCP。
2. **P2：事件驱动传输层 + WebSocket/TLS**：meta 连接与数据通道均可跑在 `ws://`/`wss://` 上，支持同端口嗅探、nginx/Caddy 反代、CDN 与 HTTP 代理，用于穿透防火墙与伪装。
3. **P3：UDP + TCP 自适应加权并发**：通过 `PKT_CTRL` 路径固定测量真实丢包/RTT/送达速率，UDP 被限速时自动将超出部分溢出到数据通道。
4. **P4：增强优化**：多条并行流（按 NAT 类型区分）、CDN 适配、可选接收端重排缓冲与 FEC。
5. **向后兼容与跨平台**：与原版 tinc 1.1 互通；覆盖 Linux、Windows、macOS/BSD、Android、OpenWrt。

### 2.2 非目标

- 不改变 SPTPS 加密算法与 Ed25519 认证模型。
- 不做对称 NAT 端口预测、生日攻击等复杂打洞；失败时自动回落到经中心节点中继。
- 不实现 QUIC/KCP 等新 UDP 协议。

---

## 3. 总体架构

```mermaid
flowchart TD
    TUN["TUN/TAP 设备"] --> ROUTE["route.c 路由"]
    ROUTE --> CLS["明文包分类器 五元组哈希 / 关键小包标记"]
    CLS --> SPTPS["SPTPS 节点会话 压缩 / 加密 / 序号"]
    SPTPS --> SCHED["多路径调度器 multipath.c / send_ctx_t"]
    SCHED --> P1["路径: UDP 直连"]
    SCHED --> P2["路径: UDP 中继 via"]
    SCHED --> P3["路径: TDC1 直连 / 打洞"]
    SCHED --> P4["路径: TDC1 经中心中继 Trunk"]
    SCHED --> P5["路径: meta 连接 兜底 / 打洞信令"]
    PUNCH["TCP 打洞 tcppunch.c"] --> P3
    P3 --> TR["事件驱动传输层 transport.c"]
    P4 --> TR
    P5 --> TR
    TR --> RAW["raw TCP"]
    TR --> WS["WebSocket"]
    WS --> TLS["TLS 可选"]
    STATS["PKT_CTRL 信令 / 路径固定测量"] <--> SCHED
    STATS <--> PUNCH
```

> [!IMPORTANT]
> **分类必须在加密之前**：[`send_sptps_data()`](../src/net_packet.c#L965) 收到的是已经加密的密文，无法解析 IP 五元组和 TCP SYN/ACK/DNS。分类器位于 [`send_sptps_packet()`](../src/net_packet.c#L683) 调用 `sptps_send_record()` 之前，通过 `send_ctx_t` 把 `{mode, flow_hash, is_critical, orig_len, pinned_path_id}` 传递给 `send_sptps_data()`；中继包（`from != myself`）看不到明文，退化为按 `(from_id, to_id)` 哈希。

| 模块 | 新增/修改文件 | 职责 | 阶段 |
|------|---------------|------|------|
| 数据通道 | `datachannel.{c,h}` | `TDC1` 前导行、SPTPS 认证、帧绑定、中心节点 Trunk 中继、套接字调优 | **P1a** |
| TCP 打洞 | `tcppunch.{c,h}`、`pathctl.{c,h}` | 端口复用、四元组分流、`TCP_ADDR_INFO` 映射发现、`PKT_CTRL` 可靠信令、同时连接 | **P1b** |
| 切换与观测 | `net_packet.c`、`info.c` | `PreferTCP`、退避恢复、`tinc info` | **P1c** |
| 传输层 + WS | `transport.{c,h}`、`endpoint.{c,h}`、`websocket.{c,h}`、`sha1.{c,h}`、`tls.{c,h}` | 事件驱动字节流、`endpoint_t` 地址模型、RFC 6455、同端口嗅探、TLS | **P2** |
| 调度与测量 | `multipath.{c,h}`、`sptps.{c,h}` | 路径固定测量、SPTPS 重复包区分、UDP AIMD、TCP 队列控制、flowlet、防乒乓 | **P3** |

---

## 4. P1：独立数据通道（`TDC1`）+ TCP 打洞

### 4.1 唯一主线：为什么打洞连接直接建成 `TDC1` 数据通道

打洞建立的连接**始终是 `TDC1` 独立数据通道，绝不建成 meta 连接**：

1. **避免四元组占用冲突**：若打洞连接做成了 meta 连接，后续无法在同一本地端口上再建数据通道。
2. **避免 `AutoConnect` 误杀中心节点**：tinc 1.1 默认开启 `AutoConnect = yes`（[`autoconnect.c:171-195`](../src/autoconnect.c#L171-L195)），活跃 `c->edge` > 3 时会断开带 `c->outgoing` 的连接；不把打洞连接纳入路由图，就不会误杀 `ConnectTo = center`，也不会触发全网 `ADD_EDGE`/`DEL_EDGE` 泛洪。
3. **彻底消除 meta 队头阻塞**：数据不挤占 meta 连接的 PING/控制协议，不受默认 15KB `MaxOutputBufferSize` 和 5s `PingTimeout` 限制。
4. **原生兼容 `Compression`**：[`send_sptps_packet()` L708-L729](../src/net_packet.c#L708-L729) 若在压缩后调用 `send_tcppacket()` 会损坏压缩包；`TDC1` 直接承载 SPTPS 加密数据报（与 `SPTPS_PACKET` 一致），完全避开该问题。

---

### 4.2 端口复用与四元组分流规则

natmap TCP 模式的核心是用 `SO_REUSEADDR` + `SO_REUSEPORT` 把监听套接字与保活出站套接字绑定到同一个本地端口 `Port`，从而在 EIM NAT 上复用同一公网映射 `pub_ip:P'`。

但必须严格遵守 **TCP 四元组唯一性**（同一对 `(src_ip:src_port, dst_ip:dst_port)` 内核只允许存在一条连接；在 Linux 上重复 `connect()` 会返回 **`EADDRNOTAVAIL`**）：

| 连接类型 | 本地端口绑定规则 | 原因 |
|----------|------------------|------|
| 监听套接字（[`setup_listen_socket()`](../src/net_socket.c#L191)） | 绑定 `Port`，设置 `SO_REUSEADDR` + `SO_REUSEPORT` | 接受原版 meta、直连 `TDC1` 与打洞入站连接 |
| 出站 meta 连接（直连公网中心/邻居，无 Proxy） | 按同地址族绑定对应 `listen_socket` 的实际监听端口（设 `SO_REUSEADDR` + `SO_REUSEPORT`） | 维持 NAT 映射并让中心节点观察到 `pub_ip:P'` |
| 出站打洞 `TDC1` 尝试（NAT 同时连接） | 按同地址族绑定对应 `listen_socket` 的实际监听端口 | 与 meta 连接共享 NAT 映射 `pub_ip:P'` |
| **经中心节点的 `TDC1` 中继 Trunk** | **必须使用随机临时端口（port 0）** | 本机到中心已有 `(A:Port -> center:Port)` meta 连接，再绑 `Port` 必报 `EADDRNOTAVAIL` |
| **对公网/NAT1 节点的直连 `TDC1`**（若目标 `ip:port` 已有 meta 连接，或为流 `1..N-1`） | **必须使用随机临时端口（port 0）** | 避免与既有 meta 连接或流 0 撞四元组 |
| 经 `Proxy` 的任何出站连接 | **随机临时端口（port 0）** | 目标是代理服务器，与 NAT 打洞无关 |

补充边界规则：
- **`Port = 0`**：不能盲取 `myport.tcp`（[`net_setup.c:1185`](../src/net_setup.c#L1185-L1192) 只回填了 `listen_socket[0]` 的端口，双栈下 IPv4/IPv6 端口可能不同）；出站绑定必须按目标 `sa_family` 从对应的 `listen_socket[i]` 取 `getsockname()` 实际端口。
- **绑定失败降级**：固定端口 `bind()` 失败时打警告并退回 port 0，不影响正常 meta 连接，仅本端无法主动打洞。
- **Windows 差异**：Windows 只有 `SO_REUSEADDR`（语义允许重复绑定），参考 natmap 实践，监听套接字需绑定具体内网 IP 而非 `0.0.0.0`；启用打洞且未配置 `BindToAddress` 时，按默认路由网卡 IP 绑定监听，并保留 `0.0.0.0` 作为兜底。

---

### 4.3 `TDC1` 数据通道协议（P1a）

#### 4.3.1 前导行与嗅探

所有数据通道（直连、打洞、中继 Trunk）统一使用前导行：

```
TDC1 <session_id_hex> <from_name> <to_name> <stream_idx>\n
```

- `session_id_hex`：16 位十六进制无符号 64 位数。`0` 表示普通直连或中继 Trunk；非 `0` 表示打洞会话。
- `from_name` / `to_name`：发送方与期望对端的节点名（`to_name` 总是这条 TCP 连接的直接终结节点名，例如连中心中继 Trunk 时 `to_name = center`）。
- `stream_idx`：`0..7`（P1 默认 `0`）。
- **安全与资源约束**：
  - 前导行最大长度 `256` 字节，超长未见 `\n` 立即关闭；
  - 前导行超时 **`5s`**（`accept()` 或 `connect()` 后 5 秒内未完成前导行与角色确认则关闭）；
  - **半包缓冲嗅探**：`accept()` 后在初始状态先在 `inbuf` 累积字节，凑齐至少 6 字节或见到 `\n`（或 TLS 首两字节 `0x16 0x03`）再判定；首部为 `TDC1 ` 则立即移交 `datachannel_preamble_h()`，绝不进入 `receive_request()`（防止 `atoi("TDC1") == 0 == ID`）。

**不对称发送规则**：
- **主动 `connect()` 方**：TCP 连接就绪后**立即**发送 `TDC1 ...`；
- **被动 `accept()` 方**：连接可能是普通 tinc（`0 `）、控制口、邀请或 WebSocket，必须**先等待读完**对方的 `TDC1` 行并校验通过后，再回复自己的 `TDC1 <sid> <myself> <peer> <idx>\n`。

#### 4.3.2 角色确定、去重与 SPTPS 认证

1. **普通直连 / 中心 Trunk（`sid == 0`）**：
   - `connect()` 方为 SPTPS initiator，`accept()` 方为 responder；
   - 双方完成 `TDC1` 交换后立即启动 SPTPS 流模式握手。
2. **打洞通道（`sid != 0`）**：
   - 双方都必须**等收到对端的 `TDC1` 行**后才启动 SPTPS；
   - 校验 `session_id` 属于进行中的打洞会话且 `from_name == session->peer->name`、`to_name == myself->name`；
   - **角色**：按字典序 `strcmp(myself->name, peer->name) < 0` 的一方为 SPTPS initiator；
   - **单边裁决去重**：由**名字较小的一方**裁决——保留最先完成 `TDC1` 交换的那条连接并启动 SPTPS；同一 `session_id` 上后续到达的连接直接**干净关闭**（不置 `tarpit`，不触发限流）。名字较大的一方不主动关闭，被动等待对方的 SPTPS KEX。
3. **SPTPS 认证**：

```c
// label = "tinc data channel <initiator> <responder> <stream_idx>"
sptps_start(&dc->sptps, dc, is_initiator, false,
            myself->connection->ecdsa, peer->ecdsa,
            label, labellen, dc_send_sptps, dc_recv_sptps);
```

- 复用现有 Ed25519 公钥体系；未知节点或签名校验失败立即关闭。
- 认证超时 `10s`，超时关闭。

#### 4.3.3 帧格式、绑定与中心节点 Trunk 中继

SPTPS 握手完成后，通道切换为原始二进制帧模式（载荷本身已是节点间端到端加密的 SPTPS 数据报，不做二次加密）：

```
 0               1               2               3
+---------------+---------------+---------------+---------------+
|            len (uint16 BE)    |   kind (u8)   |  payload ...  |
+---------------+---------------+---------------+---------------+
```

- **`kind = 0`（数据帧）**：`payload = to_id(6B) | from_id(6B) | sptps_datagram(len - 12)`，`12 <= len <= MTU + 64`。
- **`kind = 1`（保活帧）**：`payload = seq(u32 BE) | tx_time_us(u64 BE) | is_reply(u8)`（13 字节）。**显式定性为未认证的启发式保活**：仅用于 NAT/空闲保活与粗略链路存活性判断，**绝不影响路由、认证或安全状态**，并限速（最多 1 次/秒，超速丢弃）。P3 精确 RTT 测量走加密的 `PKT_CTRL PATH_PING/PATH_PONG`。
  - 保活间隔：通道空闲 `15s` 发一次 `kind=1`；连续 `45s` 未收到任何帧（`kind=0` 或 `kind=1`）则判定通道死亡并关闭，触发回退与重连。
- 不设置未认证的流控帧（`kind = 2` 移除；拥塞控制靠 TCP 自身 + 应用层队列上限 + P3 加密 `PATH_REPORT`）。

**中心节点中继模型：每节点 Trunk（而非 `O(N^2)` 节点对配对）**

每个 NAT 后节点只需与中心节点维护 **1 条（或 N 条）Trunk 数据通道**（`TDC1 0 <node> <center> <idx>`），中心节点仅维护 `O(N)` 条连接，每条通道在 SPTPS 认证后严格绑定 `dc->peer` 和 `dc->mode`：

| 通道模式 | 绑定校验规则（每帧强制检查） | 转发 / 交付行为 |
|----------|------------------------------|-----------------|
| `DC_DIRECT`（直连 / 打洞） | 必须满足 `from_id == dc->peer->id && to_id == myself->id`；不满足直接丢弃并记日志 | 直接交给 `sptps_receive_data(&dc->peer->sptps, ...)` |
| `DC_TRUNK`（节点 ↔ 中心节点） | 必须满足 `from_id == dc->peer->id`（防止认证为 A 的通道伪造 `from_id = X` 注入流量；多级中继仅当显式允许 `dc->allow_transit` 时校验 `from` 可达） | 1. 若 `to == myself`：本地交付；<br>2. 若 `to != myself` 且 `to->status.reachable` 且允许中继（`!tunnelserver`）：查找 `to` 在中心节点上的活跃 `DC_TRUNK`（优先同 `stream_idx`，否则轮询可用流）：<br>  - 存在且 `outbuf.len < RelayQueueLimit`（默认 256KB）：原帧转发；<br>  - 队列满：**尾丢弃**（背压，不无限缓存）；<br>  - `to` 无 `DC_TRUNK`：若 `to->nexthop->connection` 支持协议 ≥ 7，回退 `send_sptps_tcppacket()`，否则丢弃 |

- 当 `to` 的 `DC_TRUNK` 断开时，中心节点立刻从 `to->dc_list` 移除该通道，后续帧自动走上述回退逻辑，无需额外广播。

#### 4.3.4 套接字调优（仅用于数据通道）

| 选项 | 平台 | 说明 |
|------|------|------|
| `TCP_NODELAY` | 全部 | 降低小包延迟 |
| `TCP_KEEPALIVE`（30s / 10s） | 全部 | 辅助维持 NAT 映射 |
| `TCP_NOTSENT_LOWAT`（16KB） | Linux / macOS | 保持内核未发队列很小，排队留在应用层可控 |
| `SO_SNDBUF`（256KB） | Windows / BSD | 无 `NOTSENT_LOWAT` 时限制内核队列 |
| `TCP_CONGESTION = bbr` | Linux（可配） | 高丢包链路下吞吐远好于 cubic |
| `TCP_INFO` / `SIOCOUTQ` | Linux | 为 P3 提供 RTT、重传与内核排队字节 |
| `SIO_IDEAL_SEND_BACKLOG_QUERY` | Windows | 估算发送积压 |

---

### 4.4 公网 TCP 映射发现与打洞信令（P1b）

#### 4.4.1 `TCP_ADDR_INFO`（邻居映射发现）

在 [`ack_h()`](../src/protocol_auth.c#L1019) 激活直连 meta 连接后，若同时满足：
1. 对端在 `ACK` 中携带了 `OPTION_TCPPUNCH`（见 §7）；
2. 本连接是直连 raw TCP（非经反向代理/WebSocket 代理入站，否则看不到真实源端口）；

则向该邻居回复一条新 meta 请求（**仅邻居间单跳，不转发不广播**）：

```
TCP_ADDR_INFO <observed_ip> <observed_port>
```

本地按地址族（`AF_INET` / `AF_INET6`）分别维护映射表 `tcp_mapping_t`（记录 `observed`、`observer`、`updated`）：

| 观察结果 | 分类（`nat_type`） | 行为 |
|----------|-------------------|------|
| 仅 1 个观察者（常见单中心拓扑） | `NAT_UNKNOWN (0)` | 无法预判是否对称 NAT，默认尝试打洞，失败则退避回落 |
| 观察地址与本机监听 IP:Port 一致 | `NAT_PUBLIC (1)` | 无需打洞，对方直接连（IPv6 常见） |
| ≥ 2 个观察者且映射端口一致 | `NAT_EIM_LIKELY (2)` | **启发式 EIM 迹象**（不能证明过滤策略为全锥形），积极尝试打洞 |
| ≥ 2 个观察者且映射端口不同 | `NAT_SYMMETRIC_LIKELY (3)` | 不主动发起同时连接，仍响应对方请求（覆盖对方为公网/NAT1 的情况） |

meta 连接重连后若 `TCP_ADDR_INFO` 端口变化，更新映射表并在原通道断开时触发重新打洞。

#### 4.4.2 `PKT_CTRL` 独立记录类型与线格式

在 [`net.h`](../src/net.h#L104-L109) 中定义：

```c
#define PKT_CTRL 8   /* 独立记录类型，不可与 PKT_COMPRESSED / PKT_MAC 组合 */
```

在 [`receive_sptps_record()`](../src/net_packet.c#L1056) 中，必须像 `PKT_PROBE` 一样在 bitmask 校验之前通过**精确相等**分发：`if(type == PKT_CTRL) { return pathctl_receive(from, data, len); }`。

**通用线格式（全部大端序 / Network Byte Order）**：

```
 0               1               2               3
+---------------+---------------+---------------+---------------+
|  subtype (u8) |   flags (u8)  |        reserved (u16)         |
+---------------+---------------+---------------+---------------+
|  tlv_type(u8) |         tlv_len (u16)         |  value ...    |
+---------------+---------------+---------------+---------------+
```

- 解析器遇到未知 `tlv_type` 时按 `tlv_len` 跳过，保证向前兼容；长度越界直接丢弃整个记录。

**子类型（`subtype`）**：

| 值 | 名称 | 阶段 | 发送传输模式（`send_ctx_t.mode`） |
|----|------|------|-----------------------------------|
| `1` | `PUNCH_REQ` | P1b | **`SEND_MODE_FORCE_META_TCP`**（强制走可靠 meta TCP，不走丢包 UDP） |
| `2` | `PUNCH_ACK` | P1b | **`SEND_MODE_FORCE_META_TCP`** |
| `3` | `PUNCH_NAK` | P1b | **`SEND_MODE_FORCE_META_TCP`** |
| `4` | `PUNCH_CANCEL` | P1b | **`SEND_MODE_FORCE_META_TCP`** |
| `10` | `PATH_PING` | P3 | **`SEND_MODE_PIN_PATH`**（固定到指定 `path_id`） |
| `11` | `PATH_PONG` | P3 | **`SEND_MODE_PIN_PATH`**（原路返回） |
| `12` | `PATH_REPORT` | P3 | `SEND_MODE_FORCE_META_TCP` 或最低丢包路径 |

**TLV 定义表**：

| `tlv_type` | 名称 | 长度 | 格式（大端序） |
|------------|------|------|----------------|
| `0x01` | `TLV_SESSION_ID` | 8 | `uint64_t`（由 `randomize()` 生成，非 0） |
| `0x02` | `TLV_STREAM_IDX` | 1 | `uint8_t`（`0..7`） |
| `0x03` | `TLV_NAT_TYPE` | 1 | `0=UNKNOWN, 1=PUBLIC, 2=EIM_LIKELY, 3=SYMMETRIC_LIKELY` |
| `0x04` | `TLV_CANDIDATE_ADDR` | 10 / 22 | `family:u8(4/6) \| kind:u8(1=PUBLIC_MAPPED, 2=LOCAL_LAN) \| priority:u8 \| reserved:u8 \| port:u16 \| ip[4或16]`；单条消息最多 8 个候选；**排除 IPv6 link-local（`fe80::/10`）**以避开 scope ID 歧义；隐式 TTL = `PunchTimeout` |
| `0x05` | `TLV_NAK_REASON` | 1 | `1=DISABLED, 2=ALREADY_CONNECTED, 3=BOTH_SYMMETRIC, 4=MAX_CONCURRENT, 5=INVALID_PARAM, 6=RATE_LIMITED` |
| `0x10` | `TLV_PATH_PING` | 12 | `path_id:u8 \| reserved:u8 \| seq:u16 \| tx_time_us:u64` |
| `0x11` | `TLV_PATH_PONG` | 16 | `path_id:u8 \| reserved:u8 \| seq:u16 \| echo_time_us:u64 \| hold_time_us:u32` |
| `0x12` | `TLV_PATH_REPORT` | `5 + 17*N` | `report_seq:u32 \| count:u8 \| [path_id:u8 \| rx_unique:u32 \| rx_bytes:u32 \| rx_dup:u32 \| rx_probe:u32] * count` |

#### 4.4.3 信令可靠性、幂等与打洞状态机

尽管 `PUNCH_*` 强制走 meta TCP（`SPTPS_PACKET`），但 meta 队列的 `random_early_drop()` 或临时重连仍可能丢消息，因此协议必须**幂等 + 重传 + 超时闭合**：

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> REQ_SENT: 发起打洞 发 PUNCH_REQ
    REQ_SENT --> REQ_SENT: 1s 超时 重传同 session_id 最多3次
    REQ_SENT --> CONNECTING: 收到 PUNCH_ACK
    REQ_SENT --> FAILED: 收到 PUNCH_NAK 或 3次超时
    IDLE --> CONNECTING: 收到 PUNCH_REQ 合法 发 PUNCH_ACK
    CONNECTING --> CONNECTING: 收到同 session_id 的重复 PUNCH_REQ 重发 PUNCH_ACK
    CONNECTING --> HANDSHAKING: connect 或 accept 完成 TDC1 交换
    HANDSHAKING --> ACTIVE: SPTPS 认证完成 挂入数据通道
    CONNECTING --> FAILED: PunchTimeout 10s 超时
    HANDSHAKING --> FAILED: 认证失败或 10s 超时
    FAILED --> IDLE: 指数退避后清理 30s..10m
    ACTIVE --> IDLE: 通道关闭 清理状态
```

- **双边同时发起冲突裁决**：若节点 A 在 `REQ_SENT` 状态下收到节点 B 的 `PUNCH_REQ`，按节点名字典序裁决——**名字较小的一方的 `session_id` 胜出**；名字较大的一方放弃自己发出的 `REQ_SENT`（发 `PUNCH_CANCEL`）并转而接受对方的 `PUNCH_REQ` 回复 `PUNCH_ACK`。
- **响应方幂等缓存**：会话表按 `(peer, session_id)` 保留 `PunchTimeout + 5s`，收到重复 `PUNCH_REQ` 只重发缓存的 `PUNCH_ACK`，绝不重复启动连接尝试器。
- **并发与频率限制**：全局同时处于 `REQ_SENT/CONNECTING/HANDSHAKING` 的会话 ≤ `PunchMaxConcurrent`（默认 4）；同一 peer 失败后按 `30s -> 1m -> 2m -> 5m -> 10m` 退避；双方均为 `NAT_SYMMETRIC_LIKELY` 时直接回复 `PUNCH_NAK(BOTH_SYMMETRIC)`，直到任一方映射更新。

#### 4.4.4 同时连接与 `EADDRNOTAVAIL` / Tarpit 处理

进入 `CONNECTING` 后，按优先级对对端的每个候选地址启动非阻塞连接尝试器：

```
punch_attempt(session, peer, addr):
    deadline = now + PunchTimeout (默认 10s)
    loop:
        if session->state >= HANDSHAKING: return
        fd = socket(addr.family, SOCK_STREAM, IPPROTO_TCP)
        set_nonblock(fd); set_reuseaddr_reuseport(fd)
        bind(fd, local_addr:actual_listen_port_for_family)
        rc = connect(fd, addr)
        if rc < 0 && (errno == EADDRNOTAVAIL || errno == EADDRINUSE):
            # Linux 竞态：重试间隙对端 SYN 已落入本端 listen 套接字被 accept()
            if session 已有来自 peer 的待认证/已认证连接:
                close(fd); return
        等待可写，最多 PunchConnectTimeout (默认 1s)：
            连接成功 -> 立即发送 TDC1 前导行，进入 §4.3.2
            失败/超时 -> close(fd)，等待 PunchRetryInterval (默认 200ms ± 50ms 抖动)，重试
        超过 deadline -> 本候选地址放弃
```

- **`check_tarpit()` 有界豁免**：[`check_tarpit()`](../src/net_socket.c#L681-L728) 默认 `max_connection_burst = 10`。当入站源 IP 匹配某个处于 `CONNECTING` 状态的打洞会话候选地址时，走独立的**有界配额**（每个活跃打洞 peer IP 每 10 秒最多放行 16 条未认证连接），既不被误限流，又防止 tarpit 绕过滥用。

---

### 4.5 P1c：`PreferTCP`、触发与观测

- **建立触发**（`DataChannel = auto（默认）| yes | no`，`TCPHolePunch = yes（默认）| always | no`）：
  - `TCPHolePunch = always`：对所有可达且支持 `OPTION_TCPPUNCH` 的节点主动尝试直连/打洞数据通道。
  - `TCPHolePunch = yes`：在 [`try_tx()`](../src/net_packet.c#L1541) 有流量时，若满足以下任一条件即建立数据通道：`PreferTCP = yes`、UDP 不通、或 P3 多路径检测到 UDP 限速/高丢包。
    1. 对端为公网地址 → 直接 `TDC1`（遵守 §4.2 端口规则）；
    2. 对端在 NAT 后 → 启动打洞（§4.4）；
    3. 打洞失败且中心节点支持 → 启用经中心节点的 `DC_TRUNK`（`DataChannelVia` 可指定首选中心节点，默认用 `to->nexthop`）。
- **`PreferTCP = yes | no`**（全局或按 `hosts/<node>` 覆盖；仅本地生效）：
  - [`send_sptps_packet()` L725](../src/net_packet.c#L725)：当对端有活跃数据通道或 `PreferTCP = yes` / `Multipath` 启用时，**不走** `send_tcppacket(n->connection, origpkt)`，一律走 `sptps_send_record()`（`Compression` 完全正常）。
  - [`send_sptps_data()`](../src/net_packet.c#L965)：`type != SPTPS_HANDSHAKE` 且 `prefer_tcp(to)` 且存在可用数据通道时，直接经数据通道发送；通道未就绪时自动回退现有路径，就绪后无缝切换。
- **可观测性**：`tinc info <node>` 输出 `TCP mapping (v4/v6)`、`NAT hint`、`DataChannel (punched/direct/trunk/none, rx/tx, queue)` 及最近打洞结果。

---

## 5. P2：事件驱动传输层 + WebSocket / TLS

### 5.1 事件驱动 `transport_t` 接口

非阻塞 WebSocket 与 TLS 存在交叉读写依赖（TLS write 可能需要先 read，read 可能需要先 write；WS ping/pong/close 与数据帧交织；帧写到一半需要内部缓冲），因此 `transport_t` 设计为**分层事件驱动字节流**：

```c
typedef enum {
    TR_OK         =  0,
    TR_WANT_READ  = -1,   /* 需要事件循环关注 IO_READ */
    TR_WANT_WRITE = -2,   /* 需要事件循环关注 IO_WRITE */
    TR_EOF        = -3,
    TR_ERR        = -4,
} tr_result_t;

typedef struct transport_ops_t {
    const char *name;                       /* "raw" / "proxy" / "tls" / "ws" */
    int         (*want_events)(struct transport_t *t);          /* 返回 IO_READ | IO_WRITE 掩码 */
    tr_result_t (*handshake_step)(struct transport_t *t);       /* 推进 Proxy -> TLS -> WS 握手 */
    tr_result_t (*read)(struct transport_t *t, void *buf, size_t len, size_t *nread);
    tr_result_t (*write)(struct transport_t *t, const void *buf, size_t len, size_t *nwritten);
    tr_result_t (*flush)(struct transport_t *t);                /* 刷出内部待写队列(WS帧/TLS记录) */
    bool        (*handshake_done)(const struct transport_t *t);
    void        (*close)(struct transport_t *t);
} transport_ops_t;

typedef struct transport_t {
    const transport_ops_t *ops;
    struct transport_t *lower;              /* 组合链: ws -> tls -> proxy -> raw */
    int fd;
    struct buffer_t rbuf, wbuf;             /* 本层编解码/部分写缓冲 */
    int want;                               /* 当前需要的事件掩码 */
    bool ready;
    void *priv;
} transport_t;
```

事件循环集成规则：
- 每次 IO 回调结束时调用 `io_set(&c->io, transport_want_events(t))`（叠加各层 `want` 与上层 `outbuf.len > 0` 需求）；
- 握手未完成时，读写事件统一驱动 `handshake_step()`，直到 `handshake_done() == true` 才通知上层（发 `ID` 或 `TDC1`）；
- `raw` 实现直接包装 `send()`/`recv()`，零额外拷贝，保持原版性能。

### 5.2 `endpoint_t` 地址模型（取代裸 `sockaddr_t` 扩展）

现有 [`address_cache.h`](../src/address_cache.h#L28-L41) 仅持久化裸 `sockaddr_t`，无法表达 URL 方案、主机名、路径、SNI 与自定义请求头。新增独立模块 `src/endpoint.{c,h}`：

```c
typedef enum { EP_RAW = 0, EP_WS, EP_WSS } ep_scheme_t;

typedef struct endpoint_t {
    ep_scheme_t scheme;
    sockaddr_t addr;        /* DNS 解析后的 IP:port */
    char *host;             /* 原始域名，用于 Host 头与 TLS SNI */
    char *port;
    char *path;             /* WS 路径，如 /x7f3/tinc */
    char *ca_file;
    bool insecure;
    list_t *headers;        /* 自定义 HTTP 头列表 */
} endpoint_t;
```

- 解析 `hosts/<node>` 中的 `Address`：保留传统 `ip [port]` 语法（`EP_RAW`），同时支持 `ws://host[:port]/path` 与 `wss://host[:port]/path`；
- 原有磁盘缓存文件（`ADDRESS_CACHE_VERSION = 1`）继续仅缓存 `EP_RAW` 地址，保持向下兼容；URL 端点由主机配置按顺序加载和轮询。

### 5.3 WebSocket 客户端、服务端与同端口嗅探

- **客户端**：严格 RFC 6455（客户端帧 mask、binary 帧 opcode `0x2`、分片、ping/pong、close）；内嵌轻量 SHA-1（`src/sha1.{c,h}`）支持 `nolegacy` 构建；每 `WebSocketPingInterval`（默认 25s）发 WS ping 适配 CDN 100s 空闲超时；支持 `WebSocketHost` / `WebSocketHeader` / 叠加 `Proxy`。
- **服务端同端口嗅探**（复用 P1 的半包缓冲嗅探，凑齐 ≥ 6 字节或 `\n` 或 TLS 头）：
  - `0 ` → 原版 meta 连接；
  - `TDC1 ` → 独立数据通道；
  - `GET ` → HTTP Upgrade，校验 `WebSocketPath`（不匹配返回 404 伪装页），升级后**递归**按内层首字节分发 `0 ` 或 `TDC1 `；
  - `0x16 0x03` → TLS（编译启用 TLS 时），TLS 握手后**递归**分发。
- **反代部署（推荐用于 wss / CDN）**：nginx/Caddy 终结 TLS 并 `proxy_pass http://127.0.0.1:655`；仅当源地址匹配 `WebSocketTrustProxy` 时采信 `X-Forwarded-For`。经反代/CDN 入站的连接看不到真实源端口，**不发送 `TCP_ADDR_INFO`**。
- **TLS**：构建选项 `-Dtls=auto|openssl|mbedtls|none`（OpenWrt 推荐 mbedTLS 或 `none` 交由 nginx）；安全性始终由 SPTPS 端到端保障，TLS 仅作穿透与伪装。

---

## 6. P3：自适应加权多路径调度

### 6.1 SPTPS 重复包与解密失败分离（前置改动）

现有 [`sptps_receive_data_datagram()`](../src/sptps.c#L564-L575) 先执行 `chacha_poly1305_decrypt()`，再执行 `sptps_check_seqno()`，两者失败都返回 `false`，导致多路径双发时合法重复包触发 [`receive_tcppacket_sptps()` L671](../src/net_packet.c#L671-L674) 每 10 秒重启一次 SPTPS 会话。

改造 `sptps_receive_data()`（新增 `sptps_recv_status_t` 或 `s->last_status`）：

| 状态 | 含义 | 处理 |
|------|------|------|
| `SPTPS_RECV_OK` | MAC 认证通过且序号新 | 交付上层；普通数据计入到达路径 `rx_unique` + `rx_bytes`；`PATH_PING/PONG` 计入 `rx_probe` |
| `SPTPS_RECV_DUP` | **MAC 认证已通过**，但序号在重放窗口内已收到 | 静默丢弃载荷，**不触发 `send_req_key()`**，计入到达路径 **`rx_dup`**（**不混入 `rx_unique`**） |
| `SPTPS_RECV_ERR` | MAC/解密失败、过旧超出窗口或状态异常 | 记录日志，沿用 10s 节流触发 `send_req_key()` |

同时，启用多路径且用户未显式配置 `ReplayWindow` 时，将本端 `ReplayWindow` 自动从 16 字节（128 包）提升到 **128 字节（1024 包）**。

### 6.2 路径固定测量（Path Pinning）与无偏丢包统计

`send_ctx_t` 贯穿 `send_sptps_packet()` / `pathctl_send()` → `sptps_send_record()` → `send_sptps_data()`：

```c
typedef enum {
    SEND_MODE_NORMAL = 0,       /* 常规数据：走多路径调度器 */
    SEND_MODE_FORCE_META_TCP,   /* P1 打洞信令 / 关键控制：强制走 meta SPTPS_PACKET */
    SEND_MODE_PIN_PATH,         /* P3 PATH_PING/PONG：固定写往 pinned_path_id */
} send_mode_t;
```

- **发送侧**：`PATH_PING` 显式设置 `mode = SEND_MODE_PIN_PATH` 和 `pinned_path_id = p->id`，在 `send_sptps_data()` 中**绕过调度器**直接发往该 UDP 地址或 `datachannel_t`；绝不会错发到另一条路径。
- **接收侧**：在调用 `sptps_receive_data()` 前按**实际到达通道**（UDP 源地址或 `datachannel_t` 指针，而不是只信包内字段）锁定本地路径，分别累计三组计数器：
  - `rx_unique`（非冗余的新数据包）
  - `rx_dup`（认证通过的重复包）
  - `rx_probe`（`PATH_PING` / `PATH_PONG`）
- **无偏丢包率**：发送侧同样分开统计 `tx_unique`（仅首次发送、不含冗余副本）与 `tx_probe`。收到 `PATH_REPORT`（按 `report_seq` 过滤旧乱序报告）后：

$$
\text{loss}_i = 1 - \frac{\Delta \text{rx\_unique}_i + \Delta \text{rx\_probe}_i}{\Delta \text{tx\_unique}_i + \Delta \text{tx\_probe}_i}, \qquad
\text{delivered\_rate}_i = \frac{\Delta \text{rx\_bytes}_i}{\Delta t}
$$

- 冗余双发的小包不污染普通大包路径的丢包率；使用累计 uint32 计数，`PATH_REPORT` 偶发丢失不影响正确性；指标经 EWMA（$\alpha = 0.25$）平滑，RTT 用 RFC 6298 `srtt/rttvar`。

### 6.3 UDP 速率控制与 TCP 队列控制

**UDP AIMD（收敛到被限速的真实速率）**：

```
每收到一次有效 PATH_REPORT（约 500ms）：
    if loss > UDPLossHigh (默认 5%):
        rate_limit = max(UDPMinRate, delivered_rate * 0.85)
    elif loss < UDPLossLow (默认 1%) and 上个周期令牌桶曾耗尽:
        rate_limit += max(rate_limit * 0.05, 2 * MTU / srtt)
    if 连续 3 个周期 loss > 30%:
        标记 UDP 为 degraded（仅承载探测与少量试探流量）
```

**TCP 数据通道队列控制**：

```
queue_limit = clamp(max(delivered_rate, TCPProbeFloor) * TargetQueueDelay, 32KB, 1MB)
queued = dc->outbuf.len + kernel_notsent_bytes (Linux SIOCOUTQ / TCP_INFO)
可接受新包  <=>  queued < queue_limit
```

### 6.4 权重公式与逐包调度（防冷启动饥饿 + 防单流乒乓）

权重（每 1 秒或收到 `PATH_REPORT` 更新）：

$$
w_i = \frac{C_i \cdot (1 - \text{loss}_i)^2}{\text{srtt}_i / \text{srtt}_{\min}}
$$

有效容量 $C_i$：
- UDP 路径：$C_i = \text{rate\_limit}_i$（处于 `degraded` 时乘以 `0.05`）；
- TCP 数据通道：$C_i = \max(\text{delivered\_rate}_i,\ \text{TCPProbeFloor})$（默认 `TCPProbeFloor = 128 KB/s`，防止新建/空闲 TCP 路径权重为 0 的冷启动饥饿）。

逐包分配（基于加密前分类得到的 `{flow_hash, is_critical}`）：

1. **关键小包**（TCP 纯 ACK、SYN/FIN/RST、DNS(53)、ICMP、明文长度 ≤ 128B）：
   - 走「RTT 最低且 `loss < UDPLossHigh`」的路径；
   - 若 `MultipathRedundant = small` 且最佳路径 `loss > UDPLossHigh`，把同一份加密后的 SPTPS 数据报在第二路径再发一份（不计入第二路径 `tx_unique`，由 §6.1 `SPTPS_RECV_DUP` 去重）。
2. **普通包**：按 `flow_hash % 256` 映射流桶 `b`，当前路径 `p = bucket_path[b]`：
   - 距上次发包间隔 > **flowlet 间隔**（`max(路径 RTT 差, 20ms)`）时，允许按权重在有余量的路径中重新选择；
   - `p` 有余量 → 直接发送；
   - `p` 满 → 溢出到下一条有余量路径 `p'`，受两条护栏约束：
     1. **禁止从 TCP 溢出到 `degraded` 的 UDP**；
     2. **桶切换冷却期**（`SwitchCooldown = 500ms`）：桶刚从 UDP 切到 TCP 后 500ms 内，即使 TCP 瞬时队列满也不溢回 UDP（改为短暂尾丢弃），防止单条大 TCP 流在 UDP/TCP 间逐包乒乓乱序。
   - 所有路径都满 → 尾丢弃，让内层 TCP 自行退避。

策略模式 `MultipathMode`：`adaptive`（默认）| `udp` | `tcp`（兼容 P1 `PreferTCP = yes`）| `redundant`。

---

## 7. 兼容性与能力位协商

| 能力位 | 值 | 阶段 | 含义 |
|--------|----|------|------|
| `OPTION_TCPPUNCH` | `0x00400000` | P1b | 支持 `TCP_ADDR_INFO`、`PKT_CTRL` 打洞信令、`TDC1` |
| `OPTION_MULTIPATH` | `0x00800000` | P3 | 支持 `PKT_CTRL` 路径测量与多路径调度 |

**防污染与容错机制**：

1. **只在 `send_ack()` 报文中临时携带**：效仿 [`protocol_auth.c:867`](../src/protocol_auth.c#L867) 的 `PROT_MINOR << 24`，**绝不在 `send_ack()` 前将这两个位写入 `c->options`**。这样 [`ack_h()` L1001](../src/protocol_auth.c#L1001) 的 `c->options |= options` 不会污染指向旧节点的边。
2. **应对 `graph.c` 路径依赖的保守缓存**：因为 [`graph.c:197`](../src/graph.c#L197) 会把当前选中边的 `e->options` 复制为 `e->to->options`，图重算时可能出现短暂状态波动或混合拓扑误判。为此每个 `node_t` 额外维护：
   - `cap_confirmed`（收到过对方的合法 `PKT_CTRL` 或直连 `ACK` 后置位，不再受路径重算抖动影响）；
   - `ctrl_suppress_until`：若发送 `PKT_CTRL` 后在 2 秒内收到对端异常 `REQ_KEY`（暗示旧节点因未知记录类型触发重协商）且未收到合法回复，自动抑制向该节点发 `PKT_CTRL` 5 分钟并记录警告。
3. 新增 meta 请求仅 `TCP_ADDR_INFO` 一条，追加在 `MTU_INFO` 之后，仅在直接邻居且双方支持时单跳发送，不转发。不修改 `PROT_MAJOR` / `PROT_MINOR`。

---

## 8. P4：增强优化（并行多流 / CDN / 重排 / FEC）

- **并行多流（`DataChannelStreams = 1..8`）**：
  - 对公网 / NAT1 节点或经中心节点 Trunk：流 `0..N-1` 使用随机本地临时端口，四元组互不冲突；
  - 对 NAT3 ↔ NAT3 同时连接：单共享 `Port` 仅支持 1 条直连流（默认上限 1）；额外流可走中心 Trunk，或后续扩展每流独立本地端口。
- **接收端重排缓冲（可选，默认关闭）**：按 SPTPS 序号小窗口重排（最大等待 `ReorderTimeout = 30ms`）。
- **UDP FEC（可选）**：对不限速但随机丢包高的链路，在 UDP 外层加轻度 XOR/RS 冗余。

---

## 9. 配置项

### 9.1 `tinc.conf`

| 选项 | 默认 | 阶段 | 说明 |
|------|------|------|------|
| `DataChannel` | `auto` | P1a | `yes` / `no` / `auto` |
| `TCPKeepAlive` | `yes` | P1a | 系统 TCP keepalive（30s/10s） |
| `TCPCongestion` | 系统默认 | P1a | 如 `bbr`（仅 Linux） |
| `RelayQueueLimit` | `256K` | P1a | 中心节点每条 Trunk 通道转发队列上限 |
| `TCPHolePunch` | `yes` | P1b | `no` / `yes`（按需）/ `always` |
| `PunchTimeout` | `10` | P1b | 秒，单次打洞总时长 |
| `PunchConnectTimeout` | `1` | P1b | 秒，单次 `connect()` 等待上限 |
| `PunchRetryInterval` | `200` | P1b | 毫秒，重试间隔（±50ms 抖动） |
| `PunchMaxConcurrent` | `4` | P1b | 最大并发打洞会话数 |
| `PreferTCP` | `no` | P1c | `yes` / `no`（有数据通道时优先走 TCP） |
| `WebSocket` | `yes` | P2 | 是否在监听端口接受 WebSocket |
| `WebSocketPort` / `WebSocketPath` / `WebSocketTrustProxy` / `WebSocketPingInterval` | — / `/` / — / `25` | P2 | |
| `TLSCertFile` / `TLSKeyFile` | — | P2 | tinc 直接提供 wss 时使用 |
| `Multipath` / `MultipathMode` / `MultipathRedundant` | `yes` / `adaptive` / `small` | P3 | |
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
| Linux | `SO_REUSEPORT`、`TCP_NOTSENT_LOWAT`、`TCP_INFO`、`SIOCOUTQ`、`TCP_CONGESTION` 全支持；重复四元组 `connect()` 返回 `EADDRNOTAVAIL` |
| Windows | 仅 `SO_REUSEADDR`，打洞时监听绑定具体内网 IP（§4.2）；`WSAEventSelect` 事件循环；无 `NOTSENT_LOWAT`，用 `SO_SNDBUF` + `SIO_IDEAL_SEND_BACKLOG_QUERY` |
| macOS / BSD | 有 `SO_REUSEPORT`；macOS 有 `TCP_NOTSENT_LOWAT`；`TCP_INFO` 字段按平台适配 |
| Android | Wi-Fi ↔ 移动网切换后 meta 重连收到新 `TCP_ADDR_INFO` 自动触发重建 |
| OpenWrt | 推荐 `-Dtls=mbedtls` 或由 nginx 终结 TLS；内存受限时 `DataChannelStreams = 1` |

---

## 11. 代码改动清单

| 文件 | 改动 | 阶段 |
|------|------|------|
| `src/datachannel.{c,h}`（新） | `TDC1` 前导行/去重/SPTPS 认证、帧绑定、中心 Trunk 中继、保活与套接字调优 | P1a |
| `src/tcppunch.{c,h}`（新） | 分族映射表、NAT 启发式、打洞状态机、尝试器（处理 `EADDRNOTAVAIL`/`EADDRINUSE`）、退避 | P1b |
| `src/pathctl.{c,h}`（新） | `PKT_CTRL` TLV 编解码与状态机（P1b：`PUNCH_*`；P3：`PATH_*`） | P1b / P3 |
| `src/net_socket.c` | 监听 `SO_REUSEPORT`；按 §4.2 分流本地端口绑定；`check_tarpit` 有界打洞配额；`TCP_KEEPALIVE` | P1a / P1b |
| `src/meta.c` | 半包缓冲与首行嗅探（转交 `TDC1 `，P2 扩展 `GET `/TLS） | P1a / P2 |
| `src/connection.h`、`src/node.h` | 能力位定义；节点挂载数据通道表、能力确认缓存与 `mp_state_t *` | P1a / P1b / P3 |
| `src/protocol.h`、`src/protocol.c`、`src/protocol_misc.c` | 新邻居请求 `TCP_ADDR_INFO` | P1b |
| `src/protocol_auth.c` | `send_ack()` 临时携带能力位；`ack_h()` 后发送 `TCP_ADDR_INFO` | P1b |
| `src/net.h` | `PKT_CTRL = 8` | P1b |
| `src/net_packet.c` | `send_ctx_t`（加密前分类 / 强制 meta TCP / 路径固定）；`receive_sptps_record` 精确匹配 `PKT_CTRL`；`try_tx` 触发；`PreferTCP` 与调度器接入 | P1a / P1b / P1c / P3 |
| `src/net_setup.c`、`src/tincctl.c`、`src/info.c`、`src/node.c` | 新配置项、`ReplayWindow` 自动提升、`tinc info` / `tinc dump paths` | P1 起 |
| `src/transport.{c,h}`、`src/endpoint.{c,h}`、`src/websocket.{c,h}`、`src/sha1.{c,h}`、`src/tls.{c,h}`（新） | 事件驱动传输层、`endpoint_t` 模型、RFC 6455、同端口嗅探、TLS | P2 |
| `src/sptps.{c,h}` | `sptps_receive_data` 区分 `SPTPS_RECV_OK` / `SPTPS_RECV_DUP` / `SPTPS_RECV_ERR` | P3 |
| `src/multipath.{c,h}`（新） | 路径固定测量、无偏丢包统计、UDP AIMD、TCP 队列控制、flowlet、防乒乓冷却、小包双发 | P3 |
| `meson.build`、`meson_options.txt`、`doc/` | 构建、`-Dtls` 选项与手册 | 各阶段 |
| `test/integration/datachannel.py`、`tcp_punch.py`、`websocket.py`、`multipath.py`（新） | netns 集成测试 | 各阶段 |

---

## 12. 测试方案

基于仓库现有的 netns 测试框架（`test/integration/testlib`）搭建 NAT 拓扑：

```
office1 ns ──[NAT1 ns: iptables MASQUERADE]──┐
                                              ├── "internet" bridge ── center ns
office2 ns ──[NAT2 ns: iptables MASQUERADE]──┘
```

- 默认 `MASQUERADE` 模拟端口保留型受限 NAT（验证同时连接）；
- `MASQUERADE --random-fully` 近似模拟源端口随机化（注意：不能代表所有真实对称 NAT/过滤行为，用于验证打洞失败后的退避与 Trunk 回落）；
- `tc` 模拟 UDP 限速 100 KB/s + 10% 丢包（`tbf` 在上、`netem` 作为子 qdisc，避免 classless `netem` 当父节点报错）：

```bash
tc qdisc add dev veth0 root handle 1: prio
tc filter add dev veth0 parent 1: protocol ip u32 match ip protocol 17 0xff flowid 1:3
tc qdisc add dev veth0 parent 1:3 handle 30: tbf rate 800kbit burst 16k latency 50ms
tc qdisc add dev veth0 parent 30: handle 40: netem loss 10% delay 30ms
```

| 用例 | 预期 |
|------|------|
| P1a：公网直连 `TDC1` + 中心 Trunk 中继（同主机已有 meta 连接） | 无 `EADDRNOTAVAIL`；开启 `Compression = 10` 无包损坏；伪造 `from_id` 帧被中心丢弃 |
| P1b：NAT ↔ NAT 同时连接 | 10s 内打通 `DataChannel: punched`，抓包确认流量不经 center；`PUNCH_REQ` 丢包重传幂等 |
| P1b：端口随机化 NAT 回落 | 打洞退避，回落到中心 `DC_TRUNK`，连通不断 |
| P1b：4+ 节点开启 `AutoConnect = yes` | 打洞后不会断开 `ConnectTo = center` |
| P1b：新旧混合网络 | 新连旧不污染 `OPTION_TCPPUNCH`；旧节点中继时新↔新可打洞；误发 `PKT_CTRL` 触发抑制保护 |
| P1c：UDP 限速 100 KB/s + `PreferTCP = yes` | `iperf3` 吞吐接近 TCP 链路能力，无 PING 超时 |
| P2：只放行 80/443 / 经 nginx 反代 | `ws://`/`wss://` 正常建 meta 与 `TDC1`，日志显示真实客户端 IP |
| P3：UDP 限速 + 10% 丢包 | `PATH_PING` 严格走指定路径；UDP 收敛至 ~85 KB/s，其余溢出到 TCP；单流无乒乓；双发小包不触发 SPTPS 重协商且不偏置丢包率 |

---

## 13. 分阶段实施计划

```mermaid
flowchart LR
    P1a["P1a TDC1 基础"] --> P1b["P1b TCP 打洞"]
    P1b --> P1c["P1c PreferTCP + 恢复"]
    P1c --> P2["P2 传输层 + WS/TLS"]
    P2 --> P3["P3 测量原型 + 自适应多路径"]
    P3 --> P4["P4 多流 / CDN / 重排 / FEC"]
```

| 阶段 | 内容 | 验收标准 |
|------|------|----------|
| **P1a** | `TDC1` 协议、半包嗅探、SPTPS 认证、帧绑定、公网直连与中心 Trunk 中继、临时端口防冲突、保活与调优 | `datachannel.py` 通过（含 `Compression` 与防伪造测试） |
| **P1b** | 端口复用与分流规则、`OPTION_TCPPUNCH` + `TCP_ADDR_INFO`、`PKT_CTRL` TLV 与可靠状态机、同时连接（`EADDRNOTAVAIL` + tarpit 有界配额）、单边去重 | `tcp_punch.py` 通过（NAT 直连、随机端口回落、`AutoConnect`、新旧混合） |
| **P1c** | `PreferTCP = yes/no`、指数退避与映射变更重建、`tinc info`、Windows/macOS/Android 适配与文档 | UDP 限速 100 KB/s 场景吞吐达标 |
| **P2** | 事件驱动 `transport_t`、`endpoint_t` 模型、RFC 6455、同端口递归嗅探、nginx 反代、TLS | `websocket.py` 通过 |
| **P3** | 先做测量原型（`PATH_PING` 固定路径 + `sptps` 重复包区分 + `rx_unique/dup/probe` + UDP AIMD），验证无误后再接完整调度器 | `multipath.py` 通过 |
| **P4** | `DataChannelStreams`（按 NAT 区分）、CDN 适配、可选重排与 FEC | 按需交付 |

---

## 14. 风险与对策

| 风险 | 对策 |
|------|------|
| 对称 NAT / CGNAT 打不通 | 退避回落到中心 `DC_TRUNK`；P2 WebSocket 保证严格防火墙下可达 |
| 四元组冲突导致建连失败 | §4.2 明确区分共享 `Port` 与临时端口；尝试器处理 `EADDRNOTAVAIL`/`EADDRINUSE` |
| `PKT_CTRL` 经 UDP 丢包导致状态卡死 | 打洞信令强制走 meta TCP + 重传幂等 + 会话超时状态机 |
| 混合拓扑中图重算引起能力位抖动 | 仅在 `send_ack()` 临时携带 + 节点级确认缓存 + 异常重协商抑制 |
| TCP-over-TCP 性能塌陷 | 数据通道按目标时延限队列 + 尾丢弃 + BBR；UDP 正常时优先 UDP |
| 跨路径乱序与单流乒乓 | 加密前分类 + flowlet + 500ms 切换冷却 + 禁止向 `degraded` UDP 溢出 + 调大 `ReplayWindow` |
| Windows 端口复用与事件循环差异 | 监听绑定具体内网 IP；P1c 单独在 Windows 验证 |

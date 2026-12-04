# tinc 多路径传输方案：TCP 打洞TCP 打洞 + UDP数据通道 + TCP + UDP/TCP 自适应并发 + WebSocket

> 状态：设计稿 v3（已按代码逐行审核意见修订）
> v3 主要变更：
> 1. **P1 打洞连接直接建成独立数据通道（`TDC1`）**，不再建成 meta 连接——彻底消除单端口四元组冲突、`AutoConnect` 误杀中心节点、meta 队头阻塞、`MaxOutputBufferSize` 15KB 瓶颈与 `ADD_EDGE` 泛洪，且与 `Compression` 原生兼容。
> 2. 修正能力位协商（效仿 `PROT_MINOR << 24`，只在 `send_ack()` 报文中携带，不污染旧节点）。
> 3. 修正 `TDC1` 前导行 `connect()`/`accept()` 不对称握手、`check_tarpit()` 豁免、Linux `SYN_SENT`/`accept` 竞态、端口绑定双栈/Proxy/`Port=0` 边界。
> 4. 修正多路径架构顺序（加密前分类）、SPTPS 重复包与解密失败分离、调度器冷启动饥饿与单流乒乓问题。
>
> 适用代码基线：tinc 1.1（`PROT_MAJOR 17` / `PROT_MINOR 7`），分支 `tcp`
> 需求来源：多个站点 UDP 被 QoS 限速到约 100 KB/s 且丢包严重，现有 tinc 一直在用 UDP，体验很差。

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

**只要 UDP 探测成功（`udp_confirmed`）且 `minmtu` 足够，所有流量都走 UDP**；只有只有 `TCPOnly`、、UDP 不通、、包大于 PMTU 时才走时才走 TCP。。

### 1.2 根因

| 问题 | 原因（代码位置） |
|------|------------------|
| UDP「通但很差」时不会切换 | UDP 探测（[`udp_probe_h`](../src/net_packet.c#L150-L240)、[`try_udp`](../src/net_packet.c#L1200-L1249)）只检测连通性和 PMTU，确认后每 10 秒才发 1 个 64 字节包，**无法衡量丢包率和吞吐量** |
| NAT 后的两个节点之间没有 TCP 直连 | meta 连接只能主动连有公网地址的节点；两个 NAT 后节点的 TCP 流量必须经中心节点转发 |
| 只能二选一 | 一个节点同一时刻只有一条路径，没有多路径调度 |
| TCP 回退走 meta 连接，性能差且易断线 | 数据与控制（PING/ADD_EDGE）共用一条 TCP，存在队头阻塞；`MaxOutputBufferSize` 默认仅 `10*MTU`（约 15KB，[`net_setup.c:1256`](../src/net_setup.c#L1256)），`outbuf > 7.5KB` 即触发 [`random_early_drop`](../src/protocol_misc.c#L78-L86)；队列塞满超过 `PingTimeout`（默认 5s）会导致整条连接断开 |
| 严格防火墙不可达 | meta 协议明文握手 `0 name 17.7`，只放行 80/443 或强制 HTTP 代理的网络进不来 |

### 1.3 可以复用的现有机制可以复用的现有机制

- **SPTPS 数据报自带序号与重放窗口**（[`sptps.c` L455-L495](../src/sptps.c#L455-L495)）：同一节点的数据包无论走 UDP 还是 TCP，都共用一个 SPTPS 会话和序号空间，**接收端天然支持乱序和去重**。
- **meta 连接本身就是长连接**：自带 `PING/PONG` 保活，可以直接用来维持 NAT 的 TCP 映射（相当于 natmap 里的 HTTP keep-alive 连接）。
- **中心节点能看到客户端的公网 TCP 源地址**（`accept()` 返回的地址），可以替代 natmap 中的 STUN 服务器。
- `SPTPS_PACKET` 帧格式和中继逻辑（[`receive_tcppacket_sptps`](../src/net_packet.c#L616-L681)）。
- 跨平台事件循环（`event.c` / `event_select.c`）和代理支持（`Proxy = http|socks4|socks5|exec`）。
- **SPTPS 数据报自带序号与重放窗口**（[`sptps.c` L455-L575](../src/sptps.c#L455-L575)）：同一节点的数据包无论走 UDP 还是 TCP，都共用一个 SPTPS 会话和序号空间，且 ChaCha20-Poly1305 解密认证在序号检查之前执行。
- **meta 连接本身就是长连接**：自带 `PING/PONG` 保活，可以直接维持 NAT 的 TCP 映射（相当于 natmap 里的 HTTP keep-alive 连接）。
- **中心节点能看到客户端的公网 TCP 源地址**（`accept()` 返回的 `c->address`），可以替代 natmap 中的 STUN 服务器。
- **`SPTPS_PACKET` 帧格式**（`to_id(6) | from_id(6) | sptps_datagram`）与中继逻辑（[`receive_tcppacket_sptps`](../src/net_packet.c#L616-L681)）。
- 跨平台事件循环（`event.c` / `event_select.c`）和代理支持（`Proxy = http|socks4|socks5|exec`）。

---

## 2. 目标与非目标

### 2.1 目标

1. **P1：TCP 打洞**：NAT 后的节点之间建立**直接的 TCP 连接**，不再经中心节点转发；UDP 被限速的节点对可以直接改走 TCP 直连。
2. **UDP + TCP 同时传输**：每个对端维护多条路径，按实时测得的质量**自适应加权**分配流量；UDP 被限速/丢包时，超出部分自动溢出到 TCP。
3. **独立的数据通道**：与 meta 连接分离，避免队头阻塞，支持 1~N 条并行 TCP 流（可复用打洞得到的连接）。
4. **WebSocket 传输**：meta 连接和数据通道都可以跑在 `ws://`/`wss://` 上，走 80/443，可经 nginx/Caddy、CDN、HTTP 代理，用于**穿透防火墙/伪装**。
5. **向后兼容**：与原版 tinc 1.1 互通；新功能通过能力位协商，旧节点做中继时自动退化为现有行为。
6. **跨平台**：Linux、Windows、macOS/BSD、Android、OpenWrt。
1. **P1：TCP 打洞 + 独立数据通道**：NAT 后的节点之间通过简单 TCP 打洞建立**直连数据通道**（打不通时可走经中心节点的数据通道中继），与 meta 控制面分离；UDP 被限速的节点对通过 `PreferTCP = yes` 立刻改走直连 TCP。
2. **P2：WebSocket 传输**：meta 连接和数据通道都支持跑在 `ws://`/`wss://` 上，走 80/443，可经 nginx/Caddy、CDN、HTTP 代理，用于**穿透防火墙/伪装**。
3. **P3：UDP + TCP 自适应加权并发**：每个对端维护多条路径，按实时测得的丢包/RTT/送达速率自适应分配流量；UDP 被限速时自动把超出部分溢出到 TCP。
4. **向后兼容**：与原版 tinc 1.1 完全互通；新功能按能力位协商，不污染旧节点，旧节点做中继时自动退化。

### 2.2 非目标

- 不改变 SPTPS 加密算法与 Ed25519 认证模型。
- 不做对称 NAT 的端口预测、生日攻击等复杂打洞；失败时回落到中心节点中继。
- 不做对称 NAT 的端口预测、生日攻击等复杂打洞；失败时回落到中心节点中继。
- 不实现 QUIC/KCP 等新等新 UDP 协议。

---

## 3. 总体架构

```mermaid
flowchart TD
    TUN["TUN/TAP 设备"] --> ROUTE["route.c 路由"]
    ROUTE --> CLS["明文包分类器 五元组哈希 / 关键小包标记"]
    CLS --> SPTPS["SPTPS 节点会话 压缩 / 加密 / 序号"]
    SPTPS --> SCHED["多路径调度器 multipath.c"]
    SCHED --> P1["UDP 直连"]
    SCHED --> P2["UDP 中继 via"]
    SCHED --> P3["直连 打洞或公网 / 打洞"]
    SCHED --> P4["TCP 经中心中继"]
    PUNCH["TCP 打洞 tcppunch.c"] --> P3
    PUNCH["TCP 打洞 tcppunch.c"] --> P3
    P3 --> TR["传输层 transport.c"]
    P4 --> TR
    TR --> RAW["raw TCP"]
    TR --> WS["WebSocket"]
    WS --> TLS["TLS 可选"]
    STATS["PKT_CTRL 信令信令/测量路径测量"] <--> SCHED
    STATS <--> PUNCH
```

| 层 | 新增/修改 | 职责 | 阶段 |
|----|-----------|------|------|
| 打洞 | 新增 `tcppunch.c` | 端口复用、公网映射发现、同时连接、打洞连接生命周期 | **P1** |
| 端到端信令 | 新增 `pathctl.c` | 新 SPTPS 记录类型 `PKT_CTRL`：打洞信令（P1）、路径测量（P4） | P1 起 |
| 传输层 | 新增 `transport.c` / `websocket.c` / `tls.c` | 可插拔字节流（raw / ws / wss） | P2 |
| 通道层 | 新增 `datachannel.c` | 专用数据 TCP 连接 | P3 |
| 调度层 | 新增 `multipath.c` | 路径质量、权重、逐包选路 | P4 |
> [!IMPORTANT]
> **分类必须在加密之前**[`send_sptps_data()`](../src/net_packet.c#L965) 收到的是已经加密的密文，无法解析 IP 五元组和 TCP SYN/ACK/DNS。分类器放在 [`send_sptps_packet()`](../src/net_packet.c#L683) 调用 `sptps_send_record()` 之前，通过上下文把 `{flow_hash, is_critical, orig_len}` 传递给调度器；中继包（`from != myself`）看不到明文，退化为按 `(from_id, to_id)` 哈希。| 层 | 新增/修改 | 职责 | 阶段 |
|----|-----------|------|------|
| 打洞 + 数据通道 | `tcppunch.c`、`datachannel.c` | 端口复用、公网映射发现、同时连接、`TDC1` 独立数据通道（直连/打洞/中继） | **P1** |
| 端到端信令/测量 | `pathctl.c` | 新 SPTPS 记录类型 `PKT_CTRL`：打洞信令（P1）、路径测量（P3） | P1 / P3 |
| 传输层 | `transport.c`、`websocket.c`、`sha1.c`、`tls.c` | 可插拔字节流（raw / ws / wss）与同端口嗅探 | **P2** |
| 调度层 | `multipath.c` + `sptps.c` 重复包区分 | 路径质量、UDP 速率控制、TCP 队列控制、flowlet、小包优先/双发 | **P3** |

---

## 4. P1P1：TCPTCP 打洞（重点）打洞独立数据通道（重点）

### 4.1 原理（参考为什么打洞连接直接做“独立数据通道”而不是 natmap）meta 连接

natmap 的 TCP 模式做了三件事：

1. 用 `SO_REUSEADDR` + `SO_REUSEPORT` 绑定一个固定本地端口 P，从 P 连到一个 HTTP 服务器并定期 `HEAD /` 保活 → NAT 上 P 的映射 `公网IP:P'` 一直存在；
2. 再从**同一个本地端口 P** 连 STUN 服务器（TCP），得到映射后的公网地址 `公网IP:P'`；
3. 应用程序也监听在同一个端口 P 上。只要 NAT 是端点无关映射（EIM），所有从 P 发出的连接都映射到 P'；如果 NAT 还是全锥形（NAT1，端点无关过滤），外部任何主机连 `公网IP:P'` 都能直接到达监听的 P。

把它放到 tinc 里，几乎是一一对应的：

| natmap | tinc 中的对应物 |
|--------|-----------------|
| 固定本地端口 P | tinc 的 TCP `Port`（默认 655），监听套接字本来就在这个端口上 |
| 到 HTTP 服务器的保活连接 | 到中心节点的 **meta 连接**（自带 PING），只需要让它**从 `Port` 发出** |
| STUN 服务器 | **中心节点**：它在 `accept()` 时看到的源地址就是我们的公网映射，告诉我们即可 |
| 别人连 `公网IP:P'` | 其它 tinc 节点通过信令拿到 `公网IP:P'` 后直接连 |

在此基础上再加上**同时连接（simultaneous open）**：双方同时从 `Port` 向对方的公网映射发 SYN。这样对端口受限锥形（NAT3，Linux `MASQUERADE` 的默认行为就是这种）也能打通，而不只限于 NAT1。

### 4.2 能打通的 NAT 组合

| A 的 NAT ＼ B 的 NAT | 公网/NAT1 | NAT2/NAT3（EIM + 受限过滤） | NAT4（对称） |
|------|------|------|------|
| **公网/NAT1** | ✅ 直接连接 | ✅ B 连 A | ✅ B 连 A |
| **NAT2/NAT3** | ✅ A 连 B | ✅ 同时连接 | ❌ 回落中继 |
| **NAT4（对称）** | ✅ A 连 B | ❌ 回落中继 | ❌ 回落中继 |

> [!NOTE]
> 家用宽带和多数企业 NAT 是 EIM（NAT1~NAT3），一般都能打通。运营商 CGNAT 和部分企业防火墙是对称 NAT，打不通时自动回落到现有的“经中心节点转发”，不会比现在更差。

### 4.3 整体流程

```mermaid
sequenceDiagram
    participant A as 节点 A NAT 后
    participant C as 中心节点 C 公网
    participant B as 节点 B NAT 后
    A->>C: meta 连接 本地端口 655 映射为 A公网:PA
    B->>C: meta 连接 本地端口 655 映射为 B公网:PB
    C-->>A: TCP_ADDR_INFO 你的公网 TCP 地址是 A公网:PA
    C-->>B: TCP_ADDR_INFO 你的公网 TCP 地址是 B公网:PB
    Note over A,B: A 需要和 B 直连 有流量 或 配置要求
    A->>B: PKT_CTRL PUNCH_REQ 经 SPTPS 端到端 由 C 中继
    B-->>A: PKT_CTRL PUNCH_ACK
    par 同时连接
        A->>B: 从 655 connect B公网:PB 及 B 内网地址
    and
        B->>A: 从 655 connect A公网:PA 及 A 内网地址
    end
    A->>B: TPUNCH 前导行
    B->>A: TPUNCH 前导行
    Note over A,B: 按名字大小确定握手角色 跑标准 meta 握手 SPTPS 认证
    Note over A,B: A 与 B 成为直接邻居 数据直接走这条 TCP
```

### 4.4 步骤一：端口复用（所有 TCP 套接字共用 `Port`）

- **监听套接字**：在 [`setup_listen_socket()`](../src/net_socket.c#L191-L262) 中，除了现有的 `SO_REUSEADDR`，再设置 `SO_REUSEPORT`（Linux/BSD/macOS/Android）。
- **主动连接的套接字**：在 [`do_outgoing_connection()`](../src/net_socket.c#L564) 中，`connect()` 之前设置 `SO_REUSEADDR` + `SO_REUSEPORT`，并 `bind()` 到 `<本地地址>:Port`（目前 [`bind_to_address()`](../src/net_socket.c#L144-L177) 只在配置了 `BindToAddress` 时绑定，而且端口是 0）。
- 这样**所有出站 TCP（到中心节点的 meta 连接、打洞连接）都从同一个本地端口发出**。在 EIM NAT 上它们共享同一个公网映射 `公网IP:P'`，而且只要任意一条连接活着，映射就一直有效。
- 同一个本地端口可以同时连接多个不同的远端（四元组不同），内核允许。
- 绑定失败（端口被占用、平台不支持）时打印警告并退回原来的随机端口，**不影响正常功能**，只是不能打洞。

平台差异：

| 平台 | 处理 |
|------|------|
| Linux / Android | `SO_REUSEADDR` + `SO_REUSEPORT`，监听和出站套接字都要设置（且同一 uid） |
| macOS / FreeBSD | 同上 |
| Windows | 只有 `SO_REUSEADDR`（语义本身就允许重复绑定）。参照 natmap 的说明，监听套接字要绑定到**具体的内网 IP**而不是 `0.0.0.0`，否则入站连接可能被错误分配；打洞开启时，如果没有配置 `BindToAddress`，自动按默认路由所在网卡的 IP 绑定监听，同时保留 `0.0.0.0` 监听作为兜底 |
| OpenWrt | tinc 跑在路由器上时，路由器本身往往有公网/CGNAT 地址，同 Linux |

### 4.5 步骤二：公网 TCP 映射发现

**谁来观察**：任何**有公网地址、且是新版**的直接邻居（通常是中心节点）。中心节点在连接激活（[`ack_h`](../src/protocol_auth.c#L1019)）后，用 `c->address`（即 `accept()` 得到的对端源地址，**包含 NAT 映射后的源端口**）给对方回一条：

```
TCP_ADDR_INFO <observed_ip> <observed_port>
```

- 这是一条新的 **meta 请求**，**只在 `ACK` 中双方都带了 `OPTION_TCPPUNCH` 时才发送**（原版 tinc 收到未知请求号会断开连接，所以必须先协商）。
- 只在**邻居之间**发送，不转发，因此不存在“经过旧节点”的问题。
- 注意：现有的 edge 地址会把端口改成对方通告的 UDP 端口（`sockaddr_setport(&c->edge->address, hisport)`），所以不能直接从 `ADD_EDGE` 里拿 TCP 映射端口，必须走这条新消息。

**节点本地维护的映射表**：

```c
typedef struct tcp_mapping_t {
    sockaddr_t observed;     /* 公网 IP:端口 */
    node_t *observer;        /* 谁看到的 */
    time_t updated;
} tcp_mapping_t;
```

- 有两个以上观察者时进行一致性判断（等价于 natmap/STUN 的 NAT 类型检测）：
  - 所有观察者看到的端口相同 → EIM，可以打洞；
  - 端口不同 → 对称 NAT，标记 `tcp_nat = symmetric`，**不主动发起打洞**（仍会响应对方的打洞请求，以覆盖“对方是 NAT1”的情况）；
  - 观察到的端口 == 本地 `Port`，且 IP 是本机地址 → 本机就有公网 IP，无需打洞，对方直接连即可。
- meta 连接断开重连后映射可能变化，重新获取 `TCP_ADDR_INFO` 时更新，并通知已有打洞会话（见 §4.9）。

### 4.6 步骤三：打洞信令（`PKT_CTRL`，端到端）

A、B 之间不一定是邻居，信令需要经中心节点（甚至多跳）转发。为了**穿过旧版中间节点**，信令放在 A↔B 的**节点 SPTPS 会话**里，作为新的记录类型：

```c
#define PKT_CTRL 8     /* net.h 中已有 PKT_COMPRESSED=1, PKT_MAC=2, PKT_PROBE=4 */
```

- 中间节点只看到普通的 SPTPS 数据报，按原逻辑转发（UDP 或 meta TCP 均可），无需理解；
- 只发给声明了 `OPTION_TCPPUNCH` 的节点（原版收到未知记录类型会报错，见 [`receive_sptps_record`](../src/net_packet.c#L1056)）；
- 如果 A↔B 的 SPTPS 会话还没建立（`!validkey`），先调用现有的 `send_req_key()`，会话建立后再发。

消息格式（`PKT_CTRL` 记录载荷，首字节为子类型，后续为 TLV）：

| 子类型 | 字段 | 说明 |
|--------|------|------|
| `PUNCH_REQ` (1) | `session_id:u64`、`nat_type:u8`、`addrs[]`（公网映射 + 内网地址，均为 `ip:port`）、`delay_ms:u16` | 发起方请求打洞 |
| `PUNCH_ACK` (2) | `session_id`、`nat_type`、`addrs[]` | 响应方同意，并给出自己的地址 |
| `PUNCH_NAK` (3) | `session_id`、`reason` | 拒绝：未开启、已有直连、对称 NAT 对对称 NAT、并发超限 |
| `PUNCH_DONE` (4) | `session_id`、成功使用的地址对 | 可选，用于统计和日志 |

- **内网地址**：同一局域网内的两个节点直接用内网地址连接（类似现有 UDP 的 `LocalDiscovery`），其来源是本机网卡地址 + `Port`。
- `session_id` 是随机数，同时写入后续的 `TPUNCH` 前导行，用于把 TCP 连接和打洞会话对应起来。

### 4.7 步骤四：同时连接

收到 `PUNCH_ACK`（发起方）或发出 `PUNCH_ACK`（响应方）后，双方立即对**对方的每个候选地址**各启动一个连接尝试器：

```
punch_attempt(peer, addr):
    deadline = now + PunchTimeout (默认 10s)
    loop:
        fd = socket(); 设置 SO_REUSEADDR/SO_REUSEPORT; 非阻塞
        bind(fd, local_ip:Port)
        connect(fd, addr)                      # 发出 SYN，同时在本端 NAT 上“开洞”
        等待可写，最多 PunchRetryInterval (默认 1s)：
            成功           -> 发送 TPUNCH 前导行，进入 §4.8
            ECONNREFUSED / 对端 NAT 回了 RST / 超时
                           -> close(fd)，sleep(200ms ± 随机抖动)，重试
        超过 deadline       -> 本地址失败
```

- **为什么要重试**：A 的第一个 SYN 到达 B 的 NAT 时，B 那边可能还没发过 SYN（洞还没开），这个 SYN 会被丢弃或回 RST；B 发出 SYN 之后，后续的 SYN 就能通过。重试间隔要比两端信令到达的时间差小。
- 失败的 `connect` 不会进入 `TIME_WAIT`，可以立即用同一个本地端口重试。
- 两个方向都可能成功：
  - **真正的 simultaneous open**：双方的 SYN 在路上交错，两边的 `connect()` 都成功，得到的是**同一条** TCP 连接；
  - **一方经监听套接字 `accept()` 进来**（对端是 NAT1/公网时）：一边 `connect()` 成功，另一边在监听套接字上收到一个新连接。
- 所以监听端在 [`handle_new_meta_connection()`](../src/net_socket.c#L734-L779) 收到连接后，也要能识别出这是打洞连接（靠前导行，见下文）。
- 某个地址先成功后，取消其余候选地址的尝试器。
- 并发限制：同时进行的打洞会话数 ≤ `PunchMaxConcurrent`（默认 4）。

### 4.8 步骤五：前导行与握手角色

TCP 建立后，双方**立即**各发一行：

```
TPUNCH <session_id> <my_name>\n
```

1. **识别**：在 `receive_meta()` 中，当 `allow_request == ID` 且还没收到过任何请求时，如果行首是 `TPUNCH`，交给 `tcppunch_preamble_h()`（不能直接进 `receive_request`，因为 `atoi("TPUNCH") == 0 == ID`）。校验 `session_id` 是否属于一个进行中的会话、名字是否匹配。
2. **角色确定**：普通 meta 连接由“谁 `connect`”决定谁先发 `ID`、谁是 SPTPS 发起方；打洞连接两边都可能是 `connect` 的一方，所以改为**按名字字典序**确定：`strcmp(myself->name, peer) < 0` 的一方充当 “outgoing”（先发 `ID`，SPTPS initiator），另一方充当 “incoming”。为此在 `connection_t` 中新增 `status.punched` 和 `status.punch_initiator`，替代对 `c->outgoing != NULL` 的判断。
3. **去重**：同一个会话可能得到多条连接（例如一边 `accept`、一边 `connect` 各成功一条）。规则：**由名字较小的一方裁决**，它保留最先完成前导行交换的那条，在其余连接上直接 `close`；名字较大的一方从不主动关闭，只被动等待对方的 `ID`。这样就不会出现两边各关一条、结果全部断开的情况。
4. 之后就是**标准的 tinc meta 握手**（`ID` → SPTPS 认证 → `ACK`），身份认证完全沿用现有的 Ed25519 机制。前导行只用于匹配会话，不承担安全职责。
5. 握手完成后，A 和 B 成为**直接邻居**：
   - `n->connection` 存在，图里多出 A–B 这条边（与普通 `ConnectTo` 建立的连接完全一样）；
   - 现有逻辑中“包大于 `minmtu` 或 UDP 不通时走 `n->connection`”立即生效，**TCP 流量不再经中心节点转发**；
   - `id_h` 中现有的 “Established a second connection … closing old connection” 逻辑保持不变。由于有 §4.8 第 3 点的去重，打洞连接不会触发它；如果与 `ConnectTo` 发起的连接冲突，以后建立的为准，旧的关闭。

### 4.9 步骤六：使用与维护

**什么时候发起打洞**（`TCPHolePunch` 选项）：

| 值 | 行为 |
|----|------|
| `no` | 不发起，也不响应 |
| `yes`（默认） | 对有数据往来、但没有直接 meta 连接的节点按需发起：在 [`try_tx()`](../src/net_packet.c#L1541) 中，若 `n->nexthop != n` 且 UDP 不可用或质量差，就触发；同时响应别人的请求 |
| `always` | 对所有可达且支持打洞的节点都尝试建立直连（小规模网状网络适用） |

可以在 `hosts/<node>` 中按节点覆盖。

**P1 内的最小可用策略：`PreferTCP`**

在多路径调度器（P4）完成之前，先提供一个简单的按节点开关，让“UDP 被限速”的节点对立刻受益：

```
# hosts/office2
PreferTCP = yes
```

- 含义：只要与该节点有**直接** meta 连接（打洞得到的或 `ConnectTo` 的），数据就一律走这条 TCP，不再用 UDP。
- 实现：在 [`send_sptps_packet()`](../src/net_packet.c#L721-L729) 中把条件改为 `n->connection && (origpkt->len > n->minmtu || prefer_tcp(n))`。在 [`send_sptps_data()`](../src/net_packet.c#L974) 中，对 `to == relay && relay->connection && prefer_tcp(relay)` 也走 TCP 分支。
- 与 `TCPOnly` 的区别：`TCPOnly` 会通过 `ACK` 的选项位影响全网（并隐含 `IndirectData`）；`PreferTCP` 只在本地生效，不影响其它节点，也不需要对端支持。
- 也支持 `PreferTCP = auto`：本地统计 UDP 探测的丢包率（P1 先用已有的 UDP probe 超时/回复计数），超过 `UDPLossHigh` 时自动切到 TCP，恢复后切回。

**保活**：

- 公网映射靠“到中心节点的 meta 连接”保持；打洞连接本身也是 meta 连接，带 PING。
- 新增 `TCPKeepAlive`（默认 `yes`，空闲 30s 开始、间隔 10s）。对 NAT 的 TCP 会话超时较短（部分 CGNAT 为 2~5 分钟）的网络，建议把 `PingInterval` 降到 30。

**失败与重试**：

- 打洞失败：按节点指数退避（30s → 1min → 2min … 上限 10min）后重试；两端都是对称 NAT 时直接不再尝试，直到映射信息变化。
- 打洞连接断开：如果仍然需要（有流量或 `always`），按退避策略重新打洞；在此期间流量自动回到中心节点中继或 UDP（现有逻辑）。
- 公网映射变化（例如中心节点重连后端口变了）：重新发 `PUNCH_REQ`。

**可观测性**：

- `tinc info <node>` 增加：`TCP mapping: 1.2.3.4:61234 (EIM)`、`Direct TCP: punched / connectto / none`、上次打洞结果。
- 日志（`DEBUG_CONNECTIONS`）：每个候选地址的尝试过程和失败原因。

### 4.10 兼容性小结（P1）

| 场景 | 行为 |
|------|------|
| 新 ↔ 新 | `ACK` 带 `OPTION_TCPPUNCH`，可以打洞 |
| 新 ↔ 旧 | 不发 `TCP_ADDR_INFO` 和 `PKT_CTRL`，行为同原版。新节点出站时绑定 `Port` 对旧节点完全透明 |
| 中心节点是旧版 | 拿不到 `TCP_ADDR_INFO`，无法打洞；但如果有另一个新版公网节点，也可以由它来观察 |
| 中间转发节点是旧版 | `PKT_CTRL` 在 SPTPS 内端到端加密，旧节点照常转发 |

---

## 5. P2：传输层抽象 + WebSocket

### 5.1 Transport 抽象

当前 [`receive_meta()`](../src/meta.c#L164-L322) 直接 `recv(c->socket)`，`handle_meta_write()` 直接 `send()`。改为通过 vtable：
1. **避免四元组冲突**：一对 `(local:Port, peer_pub:PB)` 四元组上内核只允许 1 条 TCP 连接。如果打洞连接做成 meta 连接，后续就无法在同一端口上再建数据通道。
2. **避免 `AutoConnect` 误杀中心节点**：tinc 1.1 默认 `AutoConnect = yes`（[`autoconnect.c:183`](../src/autoconnect.c#L183)），当 `c->edge` 数量 > 3 时会随机断开带 `c->outgoing` 的连接——打洞连接若建了 `c->edge`，会导致 `ConnectTo = center` 被断开，进而丢失 NAT 映射维护。
3. **消除 meta 队头阻塞与 15KB 缓冲瓶颈**：数据通道不跑 PING/ADD_EDGE，不触发全网 `ADD_EDGE`/`DEL_EDGE` 泛洪，且可独立配置队列大小、BBR 与 `TCP_NOTSENT_LOWAT`。
4. **原生兼容 `Compression`**：数据通道承载的是 SPTPS 加密数据报（与 `SPTPS_PACKET` 相同），不会踩到 [`send_sptps_packet()` L708-L726](../src/net_packet.c#L708-L726) 先压缩后调 `send_tcppacket()` 的问题。

### 4.2 打洞原理（参考 natmap）

natmap TCP 模式的三个核心步骤与 tinc 的一一对应：

| natmap | tinc 中的对应物 |
|--------|-----------------|
| `SO_REUSEADDR`+`SO_REUSEPORT` 固定本地端口 P | tinc 的 TCP `Port`（默认 655），监听套接字本来就在这个端口上 |
| 到 HTTP 服务器的保活连接 | 到中心节点的 **meta 连接**（自带 PING），让它**从 `Port` 发出** |
| STUN 服务器（TCP） | **中心节点**：在 `accept()` 时看到的源地址 `c->address` 就是公网映射，回报即可 |
| 外部连 `公网IP:P'` | 其他节点通过信令拿到 `公网IP:P'` 后连过来 |

再加上**同时连接（simultaneous open）**：双方同时从 `Port` 向对方的公网映射发 SYN，这样 NAT2/NAT3（Linux `MASQUERADE` 默认行为）也能打通，不只限于 NAT1。

| A 的 NAT ＼ B 的 NAT | 公网/NAT1 | NAT2/NAT3（EIM + 受限过滤） | NAT4（对称） |
|------|------|------|------|
| **公网/NAT1** | ✅ 直接连接 | ✅ B 连 A | ✅ B 连 A |
| **NAT2/NAT3** | ✅ A 连 B | ✅ 同时连接 | ❌ 回落中继数据通道 |
| **NAT4（对称）** | ✅ A 连 B | ❌ 回落中继数据通道 | ❌ 回落中继数据通道 |

### 4.3 整体流程

```mermaid
sequenceDiagram
    participant A as 节点 A NAT 后
    participant C as 中心节点 C 公网
    participant B as 节点 B NAT 后
    A->>C: meta 连接 本地端口 655 映射为 A公网:PA
    B->>C: meta 连接 本地端口 655 映射为 B公网:PB
    C-->>A: TCP_ADDR_INFO A公网 PA
    C-->>B: TCP_ADDR_INFO B公网 PB
    Note over A,B: A 需要和 B 建直连数据通道
    A->>B: PKT_CTRL PUNCH_REQ 经 SPTPS 端到端 由 C 中继
    B-->>A: PKT_CTRL PUNCH_ACK
    par 同时连接
        A->>B: 从 655 connect B公网:PB 及 B 内网地址
    and
        B->>A: 从 655 connect A公网:PA 及 A 内网地址
    end
    Note over A,B: connect 方立即发 TDC1；accept 方读到 TDC1 后再回 TDC1
    A->>B: TDC1 sid A B 0
    B->>A: TDC1 sid B A 0
    Note over A,B: 按名字序定角色 名字小的一方去重 并启动 SPTPS 流模式认证
    Note over A,B: 认证完成 挂入节点数据通道 开始直接传输 SPTPS 数据报
```

### 4.4 步骤一：端口复用（所有直连 TCP 套接字共用 `Port`）

- **监听套接字**：在 [`setup_listen_socket()`](../src/net_socket.c#L191-L262) 中设置 `SO_REUSEADDR` + `SO_REUSEPORT`（Linux/BSD/macOS/Android）。
- **出站套接字**：在 [`do_outgoing_connection()`](../src/net_socket.c#L564)（以及打洞尝试器）中，`connect()` 之前设置 `SO_REUSEADDR` + `SO_REUSEPORT`，并按**同地址族**（`AF_INET` / `AF_INET6`）查找对应 `listen_socket[i]` 的实际监听端口进行 `bind()`。
- **边界条件**：
  - `proxytype != PROXY_NONE` 时**不绑定**固定端口（连接的是本地/公司代理，不需要也不应复用 `Port`）。
  - `Port = 0` 时：不能只读 `myport.tcp`（[`net_setup.c:1185`](../src/net_setup.c#L1185-L1192) 只回填了 `listen_socket[0]` 的端口，双栈下 IPv4 和 IPv6 端口可能不同），必须按目标 `sa_family` 取对应 `listen_socket[i]` 实际 `getsockname()` 得到的端口。
  - 绑定失败（端口冲突、平台不支持）时打警告并退回随机端口，**不影响正常 meta 连接**，仅本端无法主动打洞。

平台差异：

| 平台 | 处理 |
|------|------|
| Linux / Android / macOS / BSD | 监听与出站套接字均设 `SO_REUSEADDR` + `SO_REUSEPORT`（同一 uid） |
| Windows | 只有 `SO_REUSEADDR`（语义允许重复绑定）。参照 natmap 说明，监听套接字需绑定**具体内网 IP**而非 `0.0.0.0`，否则入站连接分配异常；启用打洞且未显式配置 `BindToAddress` 时，按默认路由网卡 IP 绑定监听，同时保留 `0.0.0.0` 作为兜底 |
| OpenWrt | 同 Linux |

### 4.5 步骤二：公网 TCP 映射发现

**谁来观察**：任何新版直接邻居（通常是公网中心节点），在 meta 连接激活（[`ack_h()`](../src/protocol_auth.c#L1019)）后，检查：
- 双方均支持 `OPTION_TCPPUNCH`（见 §8）；
- 该连接不是经反向代理/WebSocket 代理进来的（经反代看不到真实源端口）。

满足则用 `accept()` 得到的 `c->address`（包含 NAT 映射后的源端口）回复邻居请求：

```
TCP_ADDR_INFO <observed_ip> <observed_port>
```

- 该请求**只在邻居之间发送，不广播不转发**，避免任何旧节点兼容问题。
- 必须使用独立请求而不能从 `ADD_EDGE` 读取，因为 [`ack_h()` L1036](../src/protocol_auth.c#L1036) 会把 `c->edge->address` 的端口改写成对方通告的 UDP 端口。

**本地映射表（按地址族分表维护）**：

```c
typedef struct tcp_mapping_t {
    int family;              /* AF_INET 或 AF_INET6 */
    sockaddr_t observed;     /* 公网 IP:端口 */
    node_t *observer;        /* 观察者节点 */
    time_t updated;
} tcp_mapping_t;
```

- **NAT 类型判断**：
  - **仅有 1 个观察者**（常见单中心节点拓扑）：无法预判是否为对称 NAT，默认按 `NAT_UNKNOWN_TRY`（视同 EIM 尝试），失败后指数退避回落。
  - **有 2 个及以上观察者**：所有观察者看到的端口一致 → `NAT_EIM`；端口不同 → `NAT_SYMMETRIC`（不主动发起同时连接，但仍响应对方请求以覆盖对方是 NAT1/公网的情况）。
  - 观察到的 IP:端口 与本机监听地址一致 → `NAT_PUBLIC`（无需打洞，对方直接连即可）。
- IPv6 若观察地址与本机全局 IPv6 一致，直接标记为 `NAT_PUBLIC`，优先直连。
- meta 连接重连后收到新的 `TCP_ADDR_INFO` 若端口发生变化，通知活跃会话并在需要时重新打洞。

### 4.6 步骤三：打洞信令（`PKT_CTRL`，端到端）

A、B 之间通过节点 SPTPS 会话收发信令，新增记录类型：

```c
#define PKT_CTRL 8   /* net.h 中已有 PKT_COMPRESSED=1, PKT_MAC=2, PKT_PROBE=4 */
```

- 端到端加密，**中间节点（哪怕是原版 tinc）只转发不解析**；
- 只发给 `n->options & OPTION_TCPPUNCH` 为真的节点；
- 若尚未建立 SPTPS 会话（`!n->status.validkey`），先触发 `send_req_key()`，握手完成后再发。

载荷格式（首字节为子类型，后续 TLV）：

| 子类型 | 字段 | 说明 |
|--------|------|------|
| `PUNCH_REQ` (1) | `session_id:u64`、`stream_idx:u8`、`nat_type:u8`、`addrs[]`（公网映射 + 本机内网地址） | 请求建立打洞数据通道 |
| `PUNCH_ACK` (2) | `session_id`、`stream_idx`、`nat_type`、`addrs[]` | 同意并交换候选地址 |
| `PUNCH_NAK` (3) | `session_id`、`reason` | 拒绝（关闭打洞、双对称 NAT、已有活跃通道、并发超限） |

### 4.7 步骤四：同时连接

收到 `PUNCH_ACK`（发起方）或发出 `PUNCH_ACK`（响应方）后，双方对对方的每个候选地址各启动一个连接尝试器：

```
punch_attempt(session, peer, addr):
    deadline = now + PunchTimeout (默认 10s)
    loop:
        if session 已有已认证通道: return
        fd = socket(); SO_REUSEADDR / SO_REUSEPORT; 非阻塞
        bind(fd, local_addr:Port)
        rc = connect(fd, addr)
        if rc < 0 && errno == EADDRINUSE:
            # 常见竞态：重试间隙对端 SYN 已落入本端 listen 套接字被 accept()
            if session 已有来自 peer 的待认证/已认证连接:
                close(fd); return
        等待可写，最多 PunchConnectTimeout (默认 1s)：
            连接成功 -> 发送 TDC1 前导行，交由 §4.8 处理
            失败/超时 -> close(fd)，sleep(PunchRetryInterval 默认 200ms ± 随机抖动)，重试
        超过 deadline -> 本候选地址放弃
```

关键细节：

- **两个参数分离**：单次 `connect` 等待上限 `PunchConnectTimeout`（默认 `1s`），失败后重试间隔 `PunchRetryInterval`（默认 `200ms`，带 ±50ms 抖动）。
- **`check_tarpit()` 豁免**：[`check_tarpit()`](../src/net_socket.c#L681-L728) 默认 `max_connection_burst = 10`；监听端收到入站连接时，若源 IP 属于某个进行中的打洞会话（或已知对端候选地址），跳过 tarpit。
- **并发限制**：同时进行的打洞会话数 ≤ `PunchMaxConcurrent`（默认 4）。

### 4.8 步骤五：`TDC1` 前导行、角色、去重与数据通道握手

连接建立后的首行协议（兼容直连、打洞、中继三种情况）：

```
TDC1 <session_id_hex> <from_name> <to_name> <stream_idx>\n
```

- `session_id_hex = 0`：普通直连数据通道（目标有公网地址）或经中心节点中继的数据通道；
- `session_id_hex != 0`：打洞数据通道。

**不对称发送规则（修正 `accept()` 端竞态）**：

| 角色 | 行为 |
|------|------|
| **主动 `connect()` 方** | 连接成功后**立即**发 `TDC1 <sid> <my_name> <peer_name> <idx>\n` |
| **被动 `accept()` 方** | 连接上可能有普通 tinc（`0 `）、控制口、邀请或 WebSocket，**先等待读取**首行；识别为 `TDC1` 且校验通过后，回复自己的 `TDC1 <sid> <my_name> <peer_name> <idx>\n` |

**识别与嗅探**：
- 在 `receive_meta()` 初始状态（`allow_request == ID` 且尚未收到任何请求）先缓冲字节直到读到 `\n` 或满 6 字节（防止 TCP 半包）；如果以 `TDC1 ` 开头，立即将连接切换为数据通道处理函数 `datachannel_preamble_h()`（不进 `receive_request()`）。

**角色确定与去重**：

1. **普通直连/中继（`sid == 0`）**：`connect()` 方为 SPTPS initiator，`accept()` 方为 responder。
2. **打洞（`sid != 0`）**：
   - 双方都必须**等收到对端的 `TDC1` 行**后才进入下一步；
   - 按节点名字典序定角色：`strcmp(myself->name, peer) < 0` 的一方为 initiator；
   - **单边裁决去重**：由**名字较小的一方**裁决——保留最先完成 `TDC1` 交换的那条连接并启动 SPTPS 握手；同一 `session_id` 上其余到达的连接直接**干净关闭**（不置 `c->status.tarpit = true`，防止误触限流）。名字较大的一方不主动关闭，只被动等待对方的 SPTPS KEX。

**SPTPS 认证与数据帧**：

```
sptps_start(&dc->sptps, dc, is_initiator, false,
            myself->connection->ecdsa, peer_ecdsa,
            "tinc data channel <initiator> <responder> <stream_idx>", ...,
            dc_send_sptps, dc_recv_sptps);
```

- 复用现有 Ed25519 公钥，无需新密钥体系。
- 当 `to_name != myself->name`（中心节点做中继）时：使用 `from_name` 的公钥认证，认证通过后登记为 `from` 的中继数据通道，收到数据帧后按 `to_id` 转发给目标节点的数据通道（或回退到目标的 meta `SPTPS_PACKET`）。
- SPTPS 握手完成后，切为**原始帧模式**（与现有 `SPTPS_PACKET` 相同，载荷本身已是节点间端到端加密的 SPTPS 数据报，不做二次加密）：

```
+--------+--------+-------------------+------------------+---------------------+
| len:16 | kind:8 | to_id:48          | from_id:48       | sptps datagram ...  |
+--------+--------+-------------------+------------------+---------------------+
kind = 0  数据（SPTPS 数据报）
kind = 1  通道保活/时间戳（探测通道存活性与 RTT，不进 SPTPS）
kind = 2  通道级流控提示（接收端积压告警，可选）
```

> [!NOTE]
> 认证失败或非法帧直接关闭通道；对被注入伪造数据报触发的解密失败，沿用现有 10 秒节流（`last_req_key`），且不关闭数据通道本身。

### 4.9 套接字调优（数据通道专用）

| 选项 | 平台 | 作用 |
|------|------|------|
| `TCP_NODELAY` | 全部 | 降低小包延迟 |
| `TCP_KEEPALIVE`（30s 空闲 / 10s 间隔） | 全部 | 维持 NAT 映射、及时感知断链 |
| `TCP_NOTSENT_LOWAT`（16KB） | Linux / macOS | 限制内核未发送队列，排队留在应用层便于控时延 |
| `SO_SNDBUF`（256KB） | Windows / BSD | 无 `NOTSENT_LOWAT` 时限制内核积压 |
| `TCP_CONGESTION = bbr` | Linux（可配） | 高丢包链路上吞吐远好于 cubic |
| `TCP_INFO` / `SIOCOUTQ` | Linux | 给 P3 调度器提供 RTT、重传和内核排队字节 |
| `SIO_IDEAL_SEND_BACKLOG_QUERY` | Windows | 估算合适的发送积压 |

### 4.10 触发策略、中继兜底与 P1 的 `PreferTCP`

**何时建立数据通道**（`DataChannel = auto（默认）| yes | no`，`TCPHolePunch = yes（默认）| always | no`）：
- `TCPHolePunch = always`：对所有可达且带 `OPTION_TCPPUNCH` 的节点主动建直连数据通道。
- `TCPHolePunch = yes`：在 [`try_tx()`](../src/net_packet.c#L1541) 有流量时，若对端支持且无直连数据通道（且配置了 `PreferTCP = yes`、或 UDP 不通、或 P3 多路径检测到 UDP 质量差），按需发起：
  1. 对端已知公网地址 → 直接 `connect` 建 `TDC1`；
  2. 否则 → 走打洞流程；
  3. 打洞失败（或双对称 NAT）→ 若中心节点支持，走经中心节点的中继数据通道；并按指数退避（30s → 1m → 2m … 上限 10m）重试打洞。
- 通道断开后，传输立即无缝回退到 UDP 或 meta `SPTPS_PACKET`，随后按退避重建。

**P1 的发送开关：`PreferTCP`**（全局或按 `hosts/<node>`）：

```
# hosts/office2 —— 两地之间 UDP 被限速，建好数据通道后优先走 TCP
PreferTCP = yes
```

- P1 只提供 `yes` / `no`（不做依赖 10s UDP probe 的不可靠 `auto`；真正的自动测速切换与并发在 P3 由 `PATH_REPORT` 完成）。
- **实现位置**：
  1. 在 [`send_sptps_packet()` L725](../src/net_packet.c#L725)：当对端有可用数据通道（或处于 `PreferTCP`/`Multipath` 模式）时，**不走** `send_tcppacket(n->connection, origpkt)`，始终走 `sptps_send_record()`（因此 `Compression` 完全正常）。
  2. 在 [`send_sptps_data()` L974](../src/net_packet.c#L974)：当 `type != SPTPS_HANDSHAKE` 且 `prefer_tcp(to)` 且存在可用数据通道时，直接经数据通道发送，不走 UDP；数据通道尚未就绪时照旧走 UDP/meta，就绪后自动切入。
- 只在本地生效，不影响其它节点（不像 `TCPOnly` 会通过 `ACK` 改变全网选项）。

**可观测性**：
- `tinc info <node>` 显示：`TCP mapping: 1.2.3.4:61234 (EIM/unknown/symmetric)`、`DataChannel: punched / direct / relayed / none`、通道队列/收发字节、上次打洞结果。

---

## 5. P2：传输层抽象 + WebSocket

### 5.1 Transport 抽象

将 [`receive_meta()`](../src/meta.c#L164-L322)、`handle_meta_write()` 以及数据通道的 `send()/recv()` 统一抽象为字节流 vtable：

```c
typedef struct transport_ops_t {
    const char *name;                       /* "raw" / "ws" / "wss" */
    ssize_t (*recv)(struct transport_t *t, void *buf, size_t len);
    ssize_t (*send)(struct transport_t *t, const void *buf, size_t len);
    bool    (*handshake_step)(struct transport_t *t);  /* HTTP Upgrade / TLS非阻塞状态机 */
    void    (*close)(struct transport_t *t);
} transport_ops_t;
```

`connection_t` 与 `datachannel_t` 共用 `transport_t *`，默认 `raw`；上层始终看到一条可靠字节流上层只看到可靠字节流。

### 55.2 WebSocket 客户端

```
# hosts/center
Address = 1.2.3.4 655                          # 原有方式（支持打洞）
Address = ws://vpn.example.com/tinc            # WebSocket
Address = wss://cdn.example.com/x7f3/tinc      # WebSocket over TLS（可经 CDN/反代）
```

-- 遵循 RFC 6455：客户端帧必须 mask，只用 binary 帧（opcode 0x2），支持分片、ping/pong、close；帧边界与上层协议解耦。
- `Sec-WebSocket-Accept` 所需的 SHA-1 内嵌轻量实现（类似 `chacha-poly1305/`），`nolegacy` 构建不依赖 OpenSSL。
- `WebSocketPingInterval`（默认 25s），适配 Cloudflare 等 100s 空闲超时。
- 支持自定义请求头（`WebSocketHeader`）、覆盖 `Host`/SNI（`WebSocketHost`），且可叠加现有 `Proxy`（HTTP CONNECT / SOCKS5）。

### 5.3 WebSocket 服务端
### 5.3 WebSocket 服务端与同端口嗅探

- **同端口嗅探**：`accept()` 后根据首字节判断：`0 ` → 原版 meta；`TPUNCH` → 打洞连接；`TDC1` → 数据通道；`GET ` → HTTP/WS（路径不匹配返回 404 伪装页）；`0x16 0x03` → TLS。
- **放在 nginx/Caddy 后面**（推荐用于 wss/CDN）：
**统一嗅探状态机**（在 `accept()` 后、进入具体协议前运行）
- **半包缓冲**：先在 `inbuf` 累积字节，直到凑齐至少 6 字节或遇到 `\n`（或检测到 TLS 首两字节 `0x16 0x03`），避免第一次 `recv()` 只到 1~2 字节时误判。| 起始特征 | 判定 |
|----------|------|
| `0 `（数字 + 空格） | 原版 meta 协议 |
| `TDC1 ` | 独立数据通道（直连/打洞/中继） |
| `GET ` | HTTP → 校验 `Upgrade: websocket` 和 `WebSocketPath`，回 101；路径不匹配返回 404 伪装页；升级后再按内层首字节分发 `0 ` 或 `TDC1 ` |
| `0x16 0x03` | TLS ClientHello（启用 TLS 时）→ TLS 握手后再走上述判定 |
**放在 nginx/Caddy 后面（推荐用于 wss/CDN）**：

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

- `WebSocketTrustProxy`仅当连接来源匹配 匹配时才采信`WebSocketTrustProxy` 时采信 `X-Forwarded-For`。
- 经反代/CDN 的连接**看不到真实的的连接看不到真实 TCPTCP 源端口**源端口，中心节点不对这类连接发送中心节点不对这类连接发送 `TCP_ADDR_INFO`。WebSocket`TCP_ADDR_INFO`。

### 55.4 TLS

- 构建选项 `-Dtls=auto|openssl|mbedtls|none`；OpenWrt 推荐 mbedTLS 或 `none`（由 nginx 终结 TLS）。
- 安全性不依赖 TLS：数据始终由 SPTPS 端到端加密认证，TLS 只用于伪装和穿透。
- 构建选项 `-Dtls=auto|openssl|mbedtls|none`；OpenWrt 推荐 mbedTLS 或 `none`（nginx 终结 TLS）。
- 安全性不依赖 TLS：载荷始终由 SPTPS 端到端加密认证，TLS 仅用于穿透和伪装。

---

## 66. P3：P3：自适应加权多路径调度

### 66.1 目的

SPTPS重复包与解密失败分离（前置改动）：

现有 [`sptps_receive_data_datagram()`](../src/sptps.3c#L565-L573) 先做 ChaCha20-Poly1305 解密认证，再做 `sptps_check_seqno()`，但两种失败都只返回 `false`。这会导致多路径冗余双发时，后到的合法重复包触发 [`receive_tcppacket_sptps()` L667-L674](../src/net_packet.c#L667-L674) 里的 `send_req_key()`（每 10 秒重启一次 SPTPS 会话）并让第二路径的丢包率统计失真。

改造 6`sptps_receive_data()`（新增 建立方式`sptps_recv_status_t` 或 `s->last_status`）：

- 对端有公网地址 → 直接连；
- 都在 NAT 后 → **复用 P1 的打洞流程**| 返回值 | 含义 | 处理 |
|--------|------|------|
| `SPTPS_RECV_OK` | 认证通过且序号新 | 交付上层计入当前路径 `rx_pkts` / `rx_bytes` |
| `SPTPS_RECV_DUP` | **MAC 认证已通过**，但序号在重放窗口中已收到 | 静默丢弃载荷，**不触发 `send_req_key()`**，仍计入当前路径 `rx_pkts` 和 `rx_dup` |
| `SPTPS_RECV_ERR` | MAC/解密失败、过旧超出窗口或状态异常 | 记录日志，沿用 10 秒节流触发 `send_req_key()` |`PUNCH_REQ` 中带 `purpose = datachannel, stream = k`，打通后前导行之后发送 `TDC1` 而不是 `ID`；
- 打洞失败 → 经中心节点：两端各自与中心节点建数据通道，中心节点按 `to_id` 转发（复用 `receive_tcppacket_sptps` 的中继逻辑）。

同时启用多路径且用户未显式配置ReplayWindow时，将本端 `ReplayWindow` 自动从 16 字节128包提升到 **128 字节（1024 包）**，以容纳跨路径乱序### 66.2 握手与帧路径测量（`PKT_CTRL` 扩展）

| 子类型 | 内容 | 用途 |
|--------|------|------|
| `PATH_PING` (10) / `PATH_PONG` (11) | `path_id, seq, tx_time` | 每条路径的 `srtt` / `rttvar`（RFC 6298） |
| `PATH_REPORT` (12) | 每条路径累计 `rx_pkts, rx_bytes, rx_dup`（uint32 回绕），约 500ms 一次，走最佳路径 | 计算真实数据丢包率与送达速率 |

$$
\text{loss}_i = 1 - \frac{\Delta \text{rx\_pkts}_i}{\Delta \text{tx\_pkts}_i}, \qquad
\text{rate}_i = \frac{\Delta \text{rx\_bytes}_i}{\Delta t}
$$

`PATH_REPORT` 使用累计值，报告本身丢失也不影响正确性；指标做 EWMA 平滑。
使用累计计数而非单周期增量丢失不影响正确性；指标经 EWMA（$\alpha = 0.25$）平滑接收端在调用`sptps_receive_data()`前设置当前到达路径上下文扩展现有 `statusudppacket`使计数准确归属到对应UDP路径或数据通道；`PKT_PROBE`仍只认UDP，不干扰现有 PMTU 和 `udp_confirmed`### 6.3 UDP 速率控制（识别“被限速的 UDP”）
```
每次 PATH_REPORT（约 500ms）：
    if loss > UDPLossHighUDPLossHigh (5%):
        rate_limit = max(UDPMinRate, delivered_rate * 0.85)收敛到真实可送达速率
    elif loss < UDPLossLowUDPLossLow (1%) and 令牌桶曾耗尽:
        rate_limit += max(rate_limit * 0.05, 2 * MTU / srtt)缓慢上探3（仅保留探测与少量试探流量）
```

UDP 被限到 100 KB/s 时，时，`rate_limit` 迅速收敛到约 85 KB/s，**多出来的流量溢出到 TCP**，不再塞进超出部分不再灌入 UDP 白白丢弃而是溢出到数据通道；QoS 解除后几秒内自动爬升恢复。

### 6.4 TCP 数据通道队列控制```
queue_limit = clamp(max(delivered_rate, TCPProbeFloor) * TargetQueueDelay(50ms), 32KB, 1MB)
排队 = dc->outbuf + 内核未发送字节 (Linux SIOCOUTQ / TCP_INFO)可接收新包 < queue_limit 才接收新包
```

其中 `TargetQueueDelay` 逐包分配默认 `50ms`，`TCPProbeFloor` 默认 `128 KB/s`。

1. **小包/关键包**（TCP 纯 ACK、SYN/FIN/RST、DNS、ICMP、≤128 字节）→ RTT 最低且丢包可接受的路径；最佳路径丢包高时可在第二路径再发一份（接收端由 SPTPS 重放窗口去重）。
2. **普通包**：按五元组哈希到 256 个桶；桶空闲超过 flowlet 间隔（默认 max(路径时延差, 20ms)）时才允许换路径，避免流内乱序；按权重在有余量的路径中选择。
3. **容量检查**：UDP 看令牌桶、TCP 看队列；满了就溢出到下一条路径；全部满了就丢弃（让隧道内 TCP 自行退避，不无限缓存）。
### 6.5 权重与逐包调度（解决冷启动与单流乒乓）

权重权重公式时更新：

$$
w_i = \frac{C_i \cdot (1 - \text{loss}_i)^2}{\text{srtt}_i / \text{srtt}_{\min}}
$$

启用多路径时，若用户未显式配置其中有效容量 $ReplayWindow$的定义：
-路径：$C_i = \text{rate\_limit}_i$（若处于degraded`，自动提升到则乘以 `0.05`）；
- 128 字节数据通道：$C_i = \max(\text{delivered\_rate}_i,\ \text{TCPProbeFloor})$——**避免空闲/新建 TCP 路径因 个包== 0导致权重为 0 的冷启动饥饿**；若上周期未触及 `queue_limit` 且带宽有增长允许以探测速率上探。

逐包分配（基于加密前提取的 `{flow_hash, 策略模式is_critical}`）：

`MultipathMode = adaptive（默认）| udp | tcp | redundant`，可按节点配置。P4 完成后，`PreferTCP` 等价于 `MultipathMode = tcp`。
1. **小包/关键包**（TCP 纯 ACK、SYN/FIN/RST、DNS(53)、ICMP、明文长度 ≤ 128B）：
   - 走「RTT 最低且 `loss < UDPLossHigh`」的路径；
   - 若 `MultipathRedundant = small` 且最佳路径丢包 > `UDPLossHigh`，在第二路径再发一份（同一加密后的 SPTPS 数据报直接发两次，依赖 §6.1 的 `SPTPS_RECV_DUP` 去重）。
2. **普通包**：按 `flow_hash % 256` 映射到流桶 `b`，当前路径 `p = bucket_path[b]`：
   - 若距该桶上次发包超过 **flowlet 间隔**（`max(路径 RTT 差, 20ms)`）：按权重在有余量的路径中重新选择；
   - **容量检查与防乒乓溢出**：
     - 若 `p` 有余量（UDP 令牌够 / TCP 未达 `queue_limit`）→ 直接发送；
     - 若 `p` 满 → 溢出到下一条有余量的路径 `p'`，但遵守两条护栏：
       1. **禁止从 TCP 溢出到 `degraded` 的 UDP**；
       2. **桶切换冷却期**（`SwitchCooldown = 500ms`）：同一流桶刚从 UDP 溢到 TCP 后，500ms 内不再因为 TCP 瞬时队列满而溢回 UDP（改为短暂尾丢弃），避免单条大 TCP 流在 UDP/TCP 间逐包乒乓造成严重乱序。
   - 所有路径都满 → 尾丢弃，让隧道内 TCP 自行退避，而不是无限缓存导致延迟爆炸。

### 6.6 集成点

-全局或按 `send_sptps_data()` /：对端支持时交给 `mp_send()`，否则保持原逻辑。
- 接收侧在 `sptps_receive_data` 前设置“当前路径”上下文（扩展 `status.udppacket`），用于按路径计数；自适应加权（本节）`PKT_PROBE` 仍只认 UDP不影响 `udp_confirmed` 和 UDP 地址学习。（兼容 P1 的 `PreferTCP = yes`）全部包在两条最佳路径上双发

---

## 7. 兼容性与协商（总表）P4：增强优化（并行多流 / CDN / 重排 / FEC）

| 能力位7 | 值 | 引入阶段 | 含义 |
|--------|----|----------|------|
| `OPTION_TCPPUNCH` | `0x00400000` | P1 | 支持 `TCP_ADDR_INFO`、`PKT_CTRL` 打洞信令、`TPUNCH` 前导行 |
| `OPTION_MULTIPATH` | `0x00800000` | P3/P4 | 支持数据通道和路径测量 |并行多流（`DataChannelStreams = 1..8`）与四元组约束

- 选用 24 位 options 中的高位，降低与上游未来新增位冲突的概率（高 8 位已被协议小版本号占用）。
- 新 meta 请求只有 `TCP_ADDR_INFO` 一条，仅在邻居之间、双方都有 `OPTION_TCPPUNCH` 时发送。请求号追加在 `MTU_INFO` 之后（合并上游时需留意编号冲突）。
- 其余端到端控制全部走 `PKT_CTRL`，可穿过旧节点。
- 不修改 `PROT_MAJOR` / `PROT_MINOR`。
同一对local_portpeer_pub_port只能承载**1 条** 连接因此多流按NAT类型区别处理| 对端类型 | 多流建立方式 |
|----------|--------------|
| 公网 / NAT1 | 流 0 绑定 `Port`（保活/复用）；流 `1..N-1` 使用**随机本地临时端口**直连对方公网映射（四元组不同，无冲突） |
| 经中心节点中继 | 本地使用随机临时端口连中心节点，支持 `1..N` 条 |
| NAT3 ↔ NAT3（需同时连接） | 单端口仅支持 1 条直连流；若需多流，可选分配额外本地端口 `Port+1..`（各发现映射），或保持 1 条直连 + 其余走中继，默认上限为 1 |
###72接收端重排缓冲可选，默认关闭按SPTPS序号做小窗口重排（最多等待`ReorderTimeout=30ms`），改善跨路径单条大 TCP 流吞吐。###7.3前向纠错FEC（可选）

对“不限速但随机丢包高”的链路，在 UDP 路径外层加轻度 XORReedSolomon冗余
---

## 8. 配置项（总表）

### 9.1 `tinc.conf`
| 能力位 | 值 | 阶段 | 含义 |
|--------|----|------|------|
| `OPTION_TCPPUNCH` | `0x00400000` | P1 | 支持 `TCP_ADDR_INFO`、`PKT_CTRL` 打洞信令、`TDC1` 数据通道 |
| `OPTION_MULTIPATH` | `0x00800000` | P3 | 支持 `PKT_CTRL` 路径测量与多路径调度 |

| 选项 | 默认 | 阶段 | 说明 |
|------|------|------|------|
| `TCPHolePunch` | `yes` | P1 | `no` / `yes`（按需）/ `always` |
| `PunchTimeout` | `10` | P1 | 秒，单次打洞总时长 |
| `PunchRetryInterval` | `200` | P1 | 毫秒，失败后重试 `connect` 的间隔（带抖动） |
| `PunchMaxConcurrent` | `4` | P1 | 同时进行的打洞会话数 |
| `TCPKeepAlive` | `yes` | P1 | 打开系统 TCP keepalive（30s/10s） |
| `PreferTCP` | `no` | P1 | `no` / `yes` / `auto`，有直接 TCP 连接时优先用 TCP |
| `UDPLossHigh` / `UDPLossLow` | `5` / `1` | P1/P4 | 百分比 |
| `WebSocket` | `yes` | P2 | 是否在监听端口上接受 WebSocket |
| `WebSocketPort` / `WebSocketPath` / `WebSocketTrustProxy` / `WebSocketPingInterval` | — / `/` / — / `25` | P2 | |
| `TLSCertFile` / `TLSKeyFile` | — | P2 | tinc 直接提供 wss 时使用 |
| `DataChannel` / `DataChannelStreams` | `auto` / `1` | P3 | |
| `TCPCongestion` | 系统默认 | P3 | 如 `bbr`（Linux） |
| `Multipath` / `MultipathMode` / `TargetQueueDelay` / `UDPMinRate` | `yes` / `adaptive` / `50` / `16K` | P4 | |
**关键实现规则（避免污染旧节点）**：

> [!CAUTION]
> [`ack_h()`](../src/protocol_auth.c#L1001) 使用 `c->options |= options` 并直接写入 `c->edge->options` 广播给全网，[`graph.c:197`](../src/graph.c#L197) 又执行 `e->to->options = e->options`。
> **因此绝对不能在 `send_ack()` 之前把 `OPTION_TCPPUNCH` / `OPTION_MULTIPATH` 写进 `c->options`！**
> 必须效仿 [`send_ack()` L867](../src/protocol_auth.c#L867) 处理 `PROT_MINOR << 24` 的方式——只在发出 `ACK` 报文时临时按位或上本端能力位。这样 `ack_h()` 执行 `c->options |= options` 后，`c->options` 和 `c->edge->options` 中的这两位**严格表示对端的能力**：
> - `new -> old` 边上为 `0`，全网不会误把旧节点当成新节点；
> - `old -> new` 边上旧节点按位或保留了新节点发来的位，经旧节点中继时新节点之间仍能互相发现能力！

- 新增 meta 请求仅 `TCP_ADDR_INFO` 一条，追加在 `MTU_INFO` 之后，仅在直接邻居且 `c->options & OPTION_TCPPUNCH` 为真时发送，不转发。
- 其余端到端控制全走 `PKT_CTRL`，可透明穿过旧版中间节点。
- 不修改 `PROT_MAJOR` / `PROT_MINOR`。

### 9.2 `hosts/<node>`
99| 选项 | 默认 | 阶段 | 说明 |
|------|------|------|------|
| `TCPHolePunch` | `yes` | P1 | `no` / `yes`（按需）/ `always` |
| `PunchTimeout` | `10` | P1 | 秒，单次打洞总时长 |
| `PunchConnectTimeout` | `1` | P1 | 秒，单次 `connect()` 等待上限 |
| `PunchRetryInterval` | `200` | P1 | 毫秒，失败后重试间隔（带 ±50ms 抖动） |
| `PunchMaxConcurrent` | `4` | P1 | 最大并发打洞会话数 |
| `DataChannel` | `auto` | P1 | `yes` / `no` / `auto` |
| `TCPKeepAlive` | `yes` | P1 | 系统 TCP keepalive（30s/10s） |
| `TCPCongestion` | 系统默认 | P1 | 如 `bbr`（仅 Linux） |
| `PreferTCP` | `no` | P1 | `yes` / `no`，有数据通道时优先走 TCP（P3 等价于 `MultipathMode = tcp`） |
| `WebSocket` | `yes` | P2 | 是否在监听端口接受 WebSocket |
| `WebSocketPort` / `WebSocketPath` / `WebSocketTrustProxy` / `WebSocketPingInterval` | — / `/` / — / `25` | P2 | |
| `TLSCertFile` / `TLSKeyFile` | — | P2 | tinc 直接提供 wss 时使用 |
| `Multipath` / `MultipathMode` / `MultipathRedundant` | `yes` / `adaptive` / `small` | P3 | |
| `UDPLossHigh` / `UDPLossLow` / `UDPMinRate` | `5` / `1` / `16K` | P3 | |
| `TargetQueueDelay` / `TCPProbeFloor` / `SwitchCooldown` | `50` / `128K` / `500` | P3 | ms / B/s / ms |
| `DataChannelStreams` | `1` | P4 | 1~8（NAT3↔NAT3 默认 1） |
9
| 选项 | 说明 |
|------|------|
| `TCPHolePunch` / `PreferTCP` | 按节点覆盖 |
| `TCPHolePunch`  `DataChannel`、 `PreferTCP` | 按节点覆盖P1`Address、=ws://...` wss://...`、`WebSocketHost`、`WebSocketHeader`、`WebSocketCAFile| P2P2 |
| `MultipathMode` / `DataChannelVia` / `DataChannelStreams` /P3/ P4 |

### 99.3 P1 典型配置P1 典型配置

中心节点（公网）：

```
# tinc.conf
Name = center
Port = 655
TCPHolePunchTCPHolePunch = yesDataChannel```

NAT 后节点（`office1`、`office2` 相同）（`office1`、`office2` 相同）：

```
# tinc.conf
Name = office1
Port = 655
ConnectTo = center
TCPHolePunchTCPHolePunch = yes
PingIntervalDataChannel = 30yesTCPCongestionbbr
PingInterval = 30

# hosts/office2  —— 两地之间 UDP 被限速，直连后优先走 TCPoffice2  —— 两地间 UDP 被限速，打通直连数据通道后直接走 TCP
PreferTCPPreferTCP = yesyes
```

---

## 10. 跨平台要点
## 10. 跨平台要点

| 平台 | 注意事项 |
|------|----------|
| Linux | `SO_REUSEPORT`、`TCP_NOTSENT_LOWAT`、`TCP_INFO`、`TCP_CONGESTION` 全部可用 |
| Windows | 只有 `SO_REUSEADDR`；打洞时监听需绑定具体内网 IP（见 §4.4）；事件循环为 `WSAEventSelect`；没有 `NOTSENT_LOWAT` |
| macOS/BSD | 有 `SO_REUSEPORT`；`TCP_INFO` 字段不同，需按平台适配 |
| Android | 以 tinc 二进制运行（如 tincapp）；网络切换（Wi-Fi ↔ 移动网络）后映射失效，需在 meta 重连后重新获取 `TCP_ADDR_INFO` 并重新打洞 |
| OpenWrt | 路由器本身常有公网/CGNAT 地址；TLS 用 mbedTLS 或交给 nginx；内存受限时 `DataChannelStreams = 1` |
| Linux | `SO_REUSEPORT`、`TCP_NOTSENT_LOWAT`、`TCP_INFO`、`SIOCOUTQ`、`TCP_CONGESTION` 全支持 |
| Windows | 只有 `SO_REUSEADDR`，打洞时监听绑定具体内网 IP（见 §4.4）；事件循环为 `WSAEventSelect`；无 `NOTSENT_LOWAT`，用 `SO_SNDBUF` + `SIO_IDEAL_SEND_BACKLOG_QUERY` |
| macOS/BSD | 有 `SO_REUSEPORT`；macOS 有 `TCP_NOTSENT_LOWAT`；`TCP_INFO` 字段按平台适配，缺失时用 `kind=1` 帧测 RTT |
| Android | 网络切换（Wi-Fi ↔ 移动网）导致映射失效，meta 重连收到新 `TCP_ADDR_INFO` 后自动重建通道 |
| OpenWrt | TLS 推荐 `-Dtls=mbedtls` 或交给 nginx；内存受限时 `DataChannelStreams = 1` |

---

## 1111. 代码改动清单

| 文件 | 改动 | 阶段 |
|------|------|------|
| `src/tcppunch.{c,h}`（新） | 映射表、NAT 类型判断、打洞会话、连接尝试器、前导行处理、退避 | P1 |
| `src/pathctl.{c,h}`（新） | `PKT_CTRL` 编解码（P1：PUNCH_*；P4：PATH_*） | P1 |
| `src/net_socket.c` | 监听 `SO_REUSEPORT`；出站绑定 `Port`；`TCP_KEEPALIVE`；accept 后嗅探 `TPUNCH` | P1 |
| `src/meta.c` | `allow_request == ID` 时识别 `TPUNCH` 前导行 | P1 |
| `src/connection.h` | `OPTION_TCPPUNCH`；`status.punched` / `punch_initiator` | P1 |
| `src/protocol.h`、`src/protocol.c`、`src/protocol_misc.c` | 新请求 `TCP_ADDR_INFO` 的收发 | P1 |
| `src/protocol_auth.c` | `ACK` 通告能力位；激活后发送 `TCP_ADDR_INFO`；打洞连接按名字定角色 | P1 |
| `src/net.h` | `PKT_CTRL` | P1 |
| `src/net_packet.c` | `receive_sptps_record` 增加 `PKT_CTRL` 分支；`try_tx` 触发打洞；`PreferTCP` | P1 |
| `src/net_setup.c`、`src/tincctl.c` | 新配置项读取与变量注册 | P1 起 |
| `src/info.c`、`src/node.c` | `tinc info` 显示映射、直连状态 | P1 |
| `src/transport.{c,h}`、`src/websocket.{c,h}`、`src/sha1.{c,h}`、`src/tls.{c,h}`（新） | 传输抽象与 WebSocket/TLS | P2 |
| `src/address_cache.c` | 解析 `ws://` / `wss://` | P2 |
| `src/datachannel.{c,h}`（新） | 数据通道 | P3 |
| `src/multipath.{c,h}`（新） | 调度器 | P4 |
| `meson.build`、`meson_options.txt`、`doc/` | 构建与文档 | 各阶段 |
| `test/integration/tcp_punch.py`、`websocket.py`、`multipath.py`（新） | 集成测试 | 各阶段 |
| 文件 | 改动 | 阶段 |
|------|------|------|
| `src/tcppunch.{c,h}`（新） | 映射表（分 IPv4/IPv6）、NAT 判断、打洞会话、连接尝试器、退避 | P1 |
| `src/datachannel.{c,h}`（新） | `TDC1` 前导行/去重/SPTPS 认证、原始帧收发、中心节点中继、套接字调优 | P1 |
| `src/pathctl.{c,h}`（新） | `PKT_CTRL` 编解码（P1：`PUNCH_*`；P3：`PATH_*`） | P1 / P3 |
| `src/net_socket.c` | 监听 `SO_REUSEPORT`；出站按族绑定实际监听端口（跳过 Proxy）；`check_tarpit` 打洞豁免；`TCP_KEEPALIVE` | P1 |
| `src/meta.c` | 初始半包缓冲与 `TDC1 ` 嗅探转交 | P1 |
| `src/connection.h` | `OPTION_TCPPUNCH` / `OPTION_MULTIPATH` | P1 / P3 |
| `src/node.h` | 节点挂载数据通道指针（P1）及 `mp_state_t *`（P3） | P1 / P3 |
| `src/protocol.h`、`src/protocol.c`、`src/protocol_misc.c` | 新邻居请求 `TCP_ADDR_INFO` | P1 |
| `src/protocol_auth.c` | `send_ack()` 报文上临时携带能力位；`ack_h()` 后发送 `TCP_ADDR_INFO` | P1 |
| `src/net.h` | `PKT_CTRL = 8` | P1 |
| `src/net_packet.c` | `receive_sptps_record` 加 `PKT_CTRL`；`try_tx` 触发建通道/打洞；`send_sptps_packet` 加密前分类 & 避免压缩后走 `send_tcppacket`；`send_sptps_data` 接入数据通道与调度器 | P1 / P3 |
| `src/net_setup.c`、`src/tincctl.c`、`src/info.c`、`src/node.c` | 新配置项、`ReplayWindow` 自动提升、`tinc info` / `tinc dump paths` | P1 起 |
| `src/transport.{c,h}`、`src/websocket.{c,h}`、`src/sha1.{c,h}`、`src/tls.{c,h}`（新） | 传输抽象、RFC 6455、同端口嗅探、TLS | P2 |
| `src/address_cache.c` | 解析 `ws://` / `wss://` | P2 |
| `src/sptps.{c,h}` | `sptps_receive_data` 区分 `SPTPS_RECV_OK` / `SPTPS_RECV_DUP` / `SPTPS_RECV_ERR` | P3 |
| `src/multipath.{c,h}`（新） | 路径集合、UDP AIMD、TCP 队列控制、flowlet、防乒乓冷却、小包优先/双发 | P3 |
| `meson.build`、`meson_options.txt`、`doc/` | 构建、`-Dtls` 选项与手册 | 各阶段 |
| `test/integration/tcp_punch.py`、`websocket.py`、`multipath.py`（新） | netns + iptables + tc 集成测试 | 各阶段 |

---

## 1212. 测试方案

使用仓库已有的 netns 集成测试框架（`test/integration/testlib`）搭建拓扑：

```
office1 ns ──[NAT1 ns: iptables MASQUERADE]──┐
                                              ├── "internet" bridge ── center ns
office2 ns ──[NAT2 ns: iptables MASQUERADE]──┘
```

- Linux `MASQUERADE` 默认尽量保留源端口，映射端点无关、过滤与端点相关，相当于 **NAT3**，正好验证同时连接；
- `MASQUERADE --random-fully` 模拟**对称 NAT**，验证回落；
- 在 NAT 命名空间中用 `tc` 对 UDP 限速和加丢包：
基于仓库现有的 netns 测试框架（`test/integration/testlib`）搭建 NAT 拓扑：

```
office1 ns ──[NAT1 ns: iptables MASQUERADE]──┐
                                              ├── "internet" bridge ── center ns
office2 ns ──[NAT2 ns: iptables MASQUERADE]──┘
```

- 默认 `MASQUERADE` 模拟 **NAT3**（验证同时连接）；
- `MASQUERADE --random-fully` 模拟 **对称 NAT**（验证回落到中继数据通道）；
- `tc` 模拟 UDP 限速 100 KB/s + 10% 丢包：

```bash
tc qdisc add dev veth0 root handle 1: prio
tc filter add dev veth0 parent 1: protocol ip u32 match ip protocol 17 0xff flowid 1:3
tc qdisc add dev veth0 parent 1:3 handle 30: netem loss 10% delay 30ms
tc qdisc add dev veth0 parent 30: tbf rate 800kbit burst 16k latency 50ms
```

| 用例 | 预期 |
|------|------|
| P1：NAT3 ↔ NAT3 | 10 秒内打通，`tinc info` 显示 `Direct TCP: punched`，office1↔office2 流量不经 center |
| P1：NAT3 ↔ 对称 NAT | 打洞失败、退避，流量经 center 转发，连通性不受影响 |
| P1：同一局域网 | 走内网地址直连 |
| P1：UDP 限速 100KB/s + `PreferTCP = yes` | `iperf3` 吞吐接近 TCP 链路能力，而不是 100KB/s |
| P1：center 重启 | 重新获取映射，打洞连接若断开则重新打洞 |
| P1：新旧混合 | 与旧节点照常互通；旧节点作为中间节点时信令可通过 |
| P2：只放行 80/443 | 通过 `ws://`/`wss://` 连上 |
| P4：UDP 限速 + 丢包 | UDP 速率收敛，其余溢出到 TCP；QoS 解除后 UDP 权重恢复 |
| P1：NAT3 ↔ NAT3 | 10 秒内打通直连数据通道，`tinc info` 显示 `DataChannel: punched`，抓包确认流量不经 center |
| P1：NAT3 ↔ 对称 NAT | 打洞退避，回落到经 center 的中继数据通道，连通不受影响 |
| P1：NAT3 ↔ NAT3 + 开启 `Compression = 10` + `PreferTCP = yes` | 吞吐接近 TCP 链路能力，无包损坏，无 PING 超时 |
| P1：4+ 节点开启 `AutoConnect = yes` | 打洞后不会断开 `ConnectTo = center` |
| P1：新旧混合网络 | 新连旧不广播 `OPTION_TCPPUNCH`；旧节点做中间转发时新↔新仍能打洞 |
| P1：center 重启 / 映射端口变更 | 重新获取 `TCP_ADDR_INFO`，断链后重建通道 |
| P2：只放行 80/443 / 经 nginx 反代 | 通过 `ws://`/`wss://` 正常工作，日志显示真实客户端 IP |
| P3：UDP 限速 100 KB/s + 10% 丢包 | UDP 收敛至 ~85 KB/s，其余溢出到 TCP；单流无乒乓乱序；双发小包不触发 SPTPS 重协商；QoS 解除后 UDP 恢复 |

---

## 1313. 分阶段实施计划

```mermaid
flowchart LR
    P1P1["P1P1 TCP 打洞 + PreferTCPTCP 打洞 + 独立数据通道 + PreferTCP"] --> P2P2["P2P2 传输抽象 + WebSocket"]
    P2自适应加权多路径"]
    P3 --> P4["P4 自适应多路径"]
    P4 --> P5["P5 并行多流 / CDN /重排 / FEC"]
```

| 阶段 | 内容 | 交付价值 |
|------|------|----------|
| **P1** | 端口复用；`TCP_ADDR_INFO` 映射发现；`PKT_CTRL` 打洞信令；同时连接；`TPUNCH` 前导行与角色/去重；打洞连接作为直接 meta 连接；`PreferTCP`；netns NAT 测试 | **NAT 后节点之间 TCP 直连，UDP 被限速的节点对可以立刻改走 TCP 直连** |
| P2 | `transport` 抽象；`ws://`/`wss://`；同端口嗅探；nginx 反代 | 严格防火墙下能连上 |
| P3 | 数据通道（复用打洞）；与 meta 分离；BBR/NOTSENT_LOWAT | 消除队头阻塞，TCP 路径更稳 |
| P4 | 路径测量；UDP 速率控制；TCP 队列控制；flowlet；小包优先/双发 | UDP 和 TCP 带宽叠加使用 |
| P5 | 内置 TLS、CDN 适配、并行流、接收端重排、FEC | 进一步提升 |
| **P1** | 端口复用；`OPTION_TCPPUNCH` + `TCP_ADDR_INFO`；`PKT_CTRL` 信令；同时连接 + tarpit 豁免；`TDC1` 独立数据通道（直连/打洞/中继）+ 套接字调优；`PreferTCP`；netns NAT 测试 | **NAT 后节点 TCP 直连、不经中心节点、不受 meta 阻塞，UDP 被限速问题立刻缓解** |
| **P2** | `transport` 抽象；`ws://`/`wss://` 客户端与同端口嗅探服务端；nginx 反代；内置 TLS | 严格防火墙穿透与伪装 |
| **P3** | `sptps` 重复包区分；`PKT_CTRL` 路径测量；UDP AIMD；TCP 队列控制；加密前分类 + flowlet + 防乒乓 + 小包双发 | UDP 与 TCP 带宽自适应叠加 |
| **P4** | 并行多流（按 NAT 类型区分）、CDN 适配、可选重排缓冲与 FEC | 进一步提速与抗丢包 |

P1 的子任务拆分：

| # | 子任务 | 验证 |
|---|--------|------|
| 1.1 | 监听与出站套接字端口复用，出站绑定 `Port` | 抓包确认到 center 的连接源端口是 655 |
| 1.2 | `OPTION_TCPPUNCH` + `TCP_ADDR_INFO` + 映射表 + NAT 类型判断 | `tinc info` 显示公网映射 |
| 1.3 | `PKT_CTRL` 框架 + `PUNCH_REQ/ACK/NAK` | 日志可见信令往返（经 center 中继） |
| 1.4 | 连接尝试器（同时连接、重试、多候选地址） | netns NAT3↔NAT3 打通 |
| 1.5 | `TPUNCH` 前导行、角色确定、去重，接入标准 meta 握手 | 两端均显示直接连接，无重复连接抖动 |
| 1.6 | 按需触发、退避、断开重打、映射变化处理 | 断网/重启场景 |
| 1.7 | `PreferTCP = yes/auto` | UDP 限速场景吞吐对比 |
| 1.8 | Windows/macOS/Android 适配与文档 | 各平台手工验证 |
P1 子任务拆分：

| # | 子任务 | 验收标准 |
|---|--------|----------|
| 1.1 | 监听 `SO_REUSEPORT`；出站按族绑定实际监听端口（跳过 Proxy） | 抓包确认到 center 的 TCP 源端口等于 `Port` |
| 1.2 | `OPTION_TCPPUNCH`（仅 `send_ack` 携带）+ `TCP_ADDR_INFO` + 分族映射表 | `tinc info` 显示公网映射；连旧节点不污染 edge options |
| 1.3 | `PKT_CTRL` 框架 + `PUNCH_REQ/ACK/NAK` | 经 center 中继可见信令往返 |
| 1.4 | `TDC1` 独立数据通道（直连 + 中继 + SPTPS 认证 + 原始帧 + 调优） | 公网直连和中心中继数据通道可正常跑通流量（含 `Compression`） |
| 1.5 | 同时连接尝试器 + `check_tarpit` 豁免 + `EADDRINUSE` 处理 + `TDC1` 不对称前导行与单边去重 | netns NAT3↔NAT3 10 秒内打通直连，无重复连接抖动 |
| 1.6 | 按需触发、指数退避、断开回退与映射变更重建 | 断网/center 重启场景自动恢复 |
| 1.7 | `PreferTCP = yes/no` 与 `tinc info` 观测 | UDP 限速 100 KB/s 下吞吐对比达标 |
| 1.8 | Windows/macOS/Android 适配与集成测试脚本 | `test/integration/tcp_punch.py` 通过 |

---

## 1414. 风险与对策

| 风险 | 对策 |
|------|------|
| 对称 NAT/CGNAT 打不通 | NAT 类型检测后不浪费尝试；回落中心节点中继；P2 的 WebSocket 至少保证连得上 |
| 出站绑定固定端口导致冲突 | 绑定失败自动退回随机端口，只是失去打洞能力 |
| Windows 端口复用语义不同 | 按 natmap 的经验绑定具体内网 IP；单独测试 |
| NAT 的 TCP 会话超时短 | `TCPKeepAlive` + 调低 `PingInterval`；映射变化后自动重新打洞 |
| 打洞连接与 `ConnectTo` 连接冲突 | 名字序裁决 + 现有 `id_h` 去重逻辑 |
| TCP-over-TCP 性能塌陷 | P3/P4 控制队列时延、推荐 BBR；UDP 可用时优先 UDP |
| 跨路径乱序 | flowlet、小包走低 RTT 路径、增大重放窗口 |
| 与上游 tinc 合并冲突 | 新功能放在新文件；新请求号与能力位在文档中登记 |
| 对称 NAT / CGNAT 打不通 | 回落到经中心节点的中继数据通道；P2 WebSocket 保证严格防火墙下连得上 |
| 出站绑定固定端口冲突 | 绑定失败退回随机端口，仅失去主动打洞能力，不影响 meta 连接 |
| Windows 端口复用行为差异 | 按 natmap 经验绑定具体内网 IP，单独验证 |
| NAT 的 TCP 会话超时短 | `TCPKeepAlive` + `kind=1` 通道保活 + 调低 `PingInterval` |
| TCP-over-TCP 性能塌陷 | 数据通道按目标时延限队列 + 尾丢弃 + BBR；UDP 正常时优先 UDP |
| 跨路径乱序 | 加密前分类 + flowlet + 切换冷却 + 调大 `ReplayWindow` + 可选重排 |
| 与上游 tinc 合并冲突 | 新功能尽量独立文件；能力位与新请求号集中登记 |

# tinc 多路径传输方案：TCP 打洞 + UDP/TCP 自适应并发 + WebSocket

> 状态：设计稿 v2（待评审）
> v2 变更：按评审意见把 **TCP 打洞调整为 P1**，采用 natmap 式的“端口复用 + 公网映射发现 + 同时连接”的简单方案。
> 适用代码基线：tinc 1.1（`PROT_MAJOR 17` / `PROT_MINOR 7`），分支 `tcp`
> 需求来源：多个站点 UDP 被 QoS 限速到约 100 KB/s 且丢包严重，现有 tinc 一直在用 UDP，体验很差。

---

## 1. 背景与现状分析

### 1.1 现有 tinc 1.1 的发送决策

数据包最终在 [`send_sptps_data()`](../src/net_packet.c#L965-L1054) 里选择传输方式：

```c
if(type == SPTPS_HANDSHAKE || tcponly || (!direct && !relay_supported)
   || (type != PKT_PROBE && origlen > relay->minmtu)) {
    // 通过 meta 连接（TCP）发送 SPTPS_PACKET —— 发给 nexthop，可能经中心节点多跳
} else {
    // UDP sendto()
}
```

**只要 UDP 探测成功（`udp_confirmed`）且 `minmtu` 足够，所有流量都走 UDP**；只有 `TCPOnly`、UDP 不通、包大于 PMTU 时才走 TCP。

### 1.2 根因

| 问题 | 原因（代码位置） |
|------|------------------|
| UDP「通但很差」时不会切换 | UDP 探测（[`udp_probe_h`](../src/net_packet.c#L150-L240)）只检测连通性和 PMTU，**不衡量丢包率和吞吐量** |
| NAT 后的两个节点之间没有 TCP 直连 | meta 连接只能主动连有公网地址的节点；两个 NAT 后节点的 TCP 流量必须经中心节点转发，受中心节点带宽和两段链路叠加限制 |
| 只能二选一 | 一个节点同一时刻只有一条路径，没有多路径调度 |
| TCP 回退走 meta 连接 | 数据和控制消息共用一条 TCP，存在队头阻塞；[`random_early_drop`](../src/protocol_misc.c#L78-L86) 只是简单的随机早丢 |
| 严格防火墙不可达 | meta 协议明文握手 `0 name 17.7`，只放行 80/443 或强制 HTTP 代理的网络进不来 |

### 1.3 可以复用的现有机制

- **SPTPS 数据报自带序号与重放窗口**（[`sptps.c` L455-L495](../src/sptps.c#L455-L495)）：同一节点的数据包无论走 UDP 还是 TCP，都共用一个 SPTPS 会话和序号空间，**接收端天然支持乱序和去重**。
- **meta 连接本身就是长连接**：自带 `PING/PONG` 保活，可以直接用来维持 NAT 的 TCP 映射（相当于 natmap 里的 HTTP keep-alive 连接）。
- **中心节点能看到客户端的公网 TCP 源地址**（`accept()` 返回的地址），可以替代 natmap 中的 STUN 服务器。
- `SPTPS_PACKET` 帧格式和中继逻辑（[`receive_tcppacket_sptps`](../src/net_packet.c#L616-L681)）。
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

### 2.2 非目标

- 不改变 SPTPS 加密算法与认证模型。
- 不做对称 NAT 的端口预测、生日攻击等复杂打洞；失败时回落到中心节点中继。
- 不实现 QUIC/KCP 等新 UDP 协议。

---

## 3. 总体架构

```mermaid
flowchart TD
    TUN["TUN/TAP 设备"] --> ROUTE["route.c 路由"]
    ROUTE --> SPTPS["SPTPS 节点会话 加密/序号"]
    SPTPS --> SCHED["多路径调度器 multipath.c"]
    SCHED --> P1["UDP 直连"]
    SCHED --> P2["UDP 中继 via"]
    SCHED --> P3["TCP 直连 打洞或公网 x N"]
    SCHED --> P4["TCP 经中心节点"]
    PUNCH["TCP 打洞 tcppunch.c"] --> P3
    P3 --> TR["传输层 transport.c"]
    P4 --> TR
    TR --> RAW["raw TCP"]
    TR --> WS["WebSocket"]
    WS --> TLS["TLS 可选"]
    STATS["PKT_CTRL 信令/测量"] <--> SCHED
    STATS <--> PUNCH
```

| 层 | 新增/修改 | 职责 | 阶段 |
|----|-----------|------|------|
| 打洞 | 新增 `tcppunch.c` | 端口复用、公网映射发现、同时连接、打洞连接生命周期 | **P1** |
| 端到端信令 | 新增 `pathctl.c` | 新 SPTPS 记录类型 `PKT_CTRL`：打洞信令（P1）、路径测量（P4） | P1 起 |
| 传输层 | 新增 `transport.c` / `websocket.c` / `tls.c` | 可插拔字节流（raw / ws / wss） | P2 |
| 通道层 | 新增 `datachannel.c` | 专用数据 TCP 连接 | P3 |
| 调度层 | 新增 `multipath.c` | 路径质量、权重、逐包选路 | P4 |

---

## 4. P1：TCP 打洞（重点）

### 4.1 原理（参考 natmap）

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

```c
typedef struct transport_ops_t {
    const char *name;                       /* "raw" / "ws" / "wss" */
    ssize_t (*recv)(struct transport_t *t, void *buf, size_t len);
    ssize_t (*send)(struct transport_t *t, const void *buf, size_t len);
    bool    (*handshake_step)(struct transport_t *t);  /* HTTP Upgrade / TLS，非阻塞推进 */
    void    (*close)(struct transport_t *t);
} transport_ops_t;
```

`connection_t` 新增 `transport_t *transport`，默认 `raw`，行为与现在完全一致；上层始终看到一条可靠字节流。

### 5.2 WebSocket 客户端

```
# hosts/center
Address = 1.2.3.4 655                          # 原有方式
Address = ws://vpn.example.com/tinc            # WebSocket
Address = wss://cdn.example.com/x7f3/tinc      # WebSocket over TLS（可经 CDN）
```

- 遵循 RFC 6455：客户端帧加 mask，只用 binary 帧，支持 ping/pong/close；WS 消息承载任意字节流片段。
- 握手需要的 SHA-1 + Base64 用内嵌实现，`nolegacy` 构建也能用。
- `WebSocketPingInterval`（默认 25s），适配 CDN 的 100s 空闲超时。
- 可附加自定义请求头（`WebSocketHeader`），可叠加现有 `Proxy`（HTTP CONNECT / SOCKS5）。

### 5.3 WebSocket 服务端

- **同端口嗅探**：`accept()` 后根据首字节判断：`0 ` → 原版 meta；`TPUNCH` → 打洞连接；`TDC1` → 数据通道；`GET ` → HTTP/WS（路径不匹配返回 404 伪装页）；`0x16 0x03` → TLS。
- **放在 nginx/Caddy 后面**（推荐用于 wss/CDN）：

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

- `WebSocketTrustProxy` 匹配时才采信 `X-Forwarded-For`。
- 注意：经反代/CDN 的连接**看不到真实的 TCP 源端口**，中心节点不对这类连接发送 `TCP_ADDR_INFO`。WebSocket 主要解决“连得上”，打洞依赖直连的 meta 连接。

### 5.4 TLS

- 构建选项 `-Dtls=auto|openssl|mbedtls|none`；OpenWrt 推荐 mbedTLS 或 `none`（由 nginx 终结 TLS）。
- 安全性不依赖 TLS：数据始终由 SPTPS 端到端加密认证，TLS 只用于伪装和穿透。

---

## 6. P3：数据通道（Data Channel）

### 6.1 目的

meta 连接上数据和控制混在一起：拥塞时 PING 被延迟会导致整条连接断开重连。数据通道是**只承载数据**的独立 TCP 连接：

| | meta 连接 | 数据通道 |
|--|-----------|----------|
| 内容 | 控制协议 + 回退数据 | 只有数据 |
| 数量 | 每对邻居 1 条 | 每个对端 1~N 条（`DataChannelStreams`） |
| 队列管理 | 简单 RED | 按目标时延控制队列（§7.3） |
| 拥塞控制 | 系统默认 | 可指定 `TCPCongestion = bbr`（Linux） |

### 6.2 建立方式

- 对端有公网地址 → 直接连；
- 都在 NAT 后 → **复用 P1 的打洞流程**：`PUNCH_REQ` 中带 `purpose = datachannel, stream = k`，打通后前导行之后发送 `TDC1` 而不是 `ID`；
- 打洞失败 → 经中心节点：两端各自与中心节点建数据通道，中心节点按 `to_id` 转发（复用 `receive_tcppacket_sptps` 的中继逻辑）。

### 6.3 握手与帧

```
TDC1 <from_name> <to_name> <stream_index>\n
SPTPS 流模式握手，label = "tinc data channel <initiator> <responder> <stream_index>"
```

握手后采用与现有 `SPTPS_PACKET` 相同的原始帧（载荷本身已是 SPTPS 加密数据报）：

```
| len:16 | kind:8 | to_id:48 | from_id:48 | sptps datagram ... |
kind = 0 数据；1 保活/时间戳；2 流控提示
```

### 6.4 套接字调优

| 选项 | 平台 | 作用 |
|------|------|------|
| `TCP_NOTSENT_LOWAT`（16KB） | Linux / macOS | 内核未发送数据保持很小，排队留在应用层便于控延迟 |
| `SO_SNDBUF` 适中 | Windows / BSD | 限制内核队列 |
| `TCP_CONGESTION = bbr` | Linux | 丢包链路下吞吐远好于 cubic |
| `TCP_INFO` / `SIOCOUTQ` | Linux | 读取 RTT、重传、队列，作为质量指标 |
| `SIO_IDEAL_SEND_BACKLOG_QUERY` | Windows | 估算合适的发送积压 |

---

## 7. P4：自适应加权多路径调度

### 7.1 路径测量（`PKT_CTRL` 扩展）

| 子类型 | 内容 | 用途 |
|--------|------|------|
| `PATH_PING` / `PATH_PONG` | `path_id, seq, time` | 每条路径的 RTT |
| `PATH_REPORT` | 每条路径的累计 `rx_pkts, rx_bytes, late, dup` | 发送端算丢包率和送达速率 |

$$
\text{loss}_i = 1 - \frac{\Delta \text{rx\_pkts}_i}{\Delta \text{tx\_pkts}_i}, \qquad
\text{rate}_i = \frac{\Delta \text{rx\_bytes}_i}{\Delta t}
$$

`PATH_REPORT` 使用累计值，报告本身丢失也不影响正确性；指标做 EWMA 平滑。

### 7.2 UDP 速率控制（识别“被限速的 UDP”）

```
每次 PATH_REPORT（约 500ms）：
    if loss > UDPLossHigh (5%):
        rate_limit = max(UDPMinRate, delivered_rate * 0.85)
    elif loss < UDPLossLow (1%) and 令牌桶曾耗尽:
        rate_limit += max(rate_limit * 0.05, 2 * MTU / srtt)
```

UDP 被限到 100KB/s 时，`rate_limit` 很快收敛到约 85KB/s，**多出来的流量溢出到 TCP**，不再塞进 UDP 白白丢掉。

### 7.3 TCP 路径容量

```
queue_limit = clamp(delivered_rate * TargetQueueDelay(50ms), 32KB, 1MB)
排队 = 应用层 outbuf + 内核未发送字节；排队 < queue_limit 才接收新包
```

### 7.4 逐包分配

1. **小包/关键包**（TCP 纯 ACK、SYN/FIN/RST、DNS、ICMP、≤128 字节）→ RTT 最低且丢包可接受的路径；最佳路径丢包高时可在第二路径再发一份（接收端由 SPTPS 重放窗口去重）。
2. **普通包**：按五元组哈希到 256 个桶；桶空闲超过 flowlet 间隔（默认 max(路径时延差, 20ms)）时才允许换路径，避免流内乱序；按权重在有余量的路径中选择。
3. **容量检查**：UDP 看令牌桶、TCP 看队列；满了就溢出到下一条路径；全部满了就丢弃（让隧道内 TCP 自行退避，不无限缓存）。

权重：

$$
w_i = \frac{C_i \cdot (1 - \text{loss}_i)^2}{\text{srtt}_i / \text{srtt}_{\min}}
$$

启用多路径时，若用户未显式配置 `ReplayWindow`，自动提升到 128 字节（1024 个包），以容纳跨路径乱序。

### 7.5 策略模式

`MultipathMode = adaptive（默认）| udp | tcp | redundant`，可按节点配置。P4 完成后，`PreferTCP` 等价于 `MultipathMode = tcp`。

### 7.6 集成点

- `send_sptps_data()` / `send_sptps_packet()`：对端支持时交给 `mp_send()`，否则保持原逻辑。
- 接收侧在 `sptps_receive_data` 前设置“当前路径”上下文（扩展 `status.udppacket`），用于按路径计数；`PKT_PROBE` 仍只认 UDP，不影响 `udp_confirmed` 和 UDP 地址学习。

---

## 8. 兼容性与协商（总表）

| 能力位 | 值 | 引入阶段 | 含义 |
|--------|----|----------|------|
| `OPTION_TCPPUNCH` | `0x00400000` | P1 | 支持 `TCP_ADDR_INFO`、`PKT_CTRL` 打洞信令、`TPUNCH` 前导行 |
| `OPTION_MULTIPATH` | `0x00800000` | P3/P4 | 支持数据通道和路径测量 |

- 选用 24 位 options 中的高位，降低与上游未来新增位冲突的概率（高 8 位已被协议小版本号占用）。
- 新 meta 请求只有 `TCP_ADDR_INFO` 一条，仅在邻居之间、双方都有 `OPTION_TCPPUNCH` 时发送。请求号追加在 `MTU_INFO` 之后（合并上游时需留意编号冲突）。
- 其余端到端控制全部走 `PKT_CTRL`，可穿过旧节点。
- 不修改 `PROT_MAJOR` / `PROT_MINOR`。

---

## 9. 配置项

### 9.1 `tinc.conf`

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

### 9.2 `hosts/<node>`

| 选项 | 说明 |
|------|------|
| `TCPHolePunch` / `PreferTCP` | 按节点覆盖 |
| `Address = ws://...` / `wss://...`、`WebSocketHost`、`WebSocketHeader`、`WebSocketCAFile` | P2 |
| `MultipathMode` / `DataChannel` / `DataChannelStreams` / `DataChannelVia` | P3/P4 |

### 9.3 P1 典型配置

中心节点（公网）：

```
# tinc.conf
Name = center
Port = 655
TCPHolePunch = yes
```

NAT 后的分支节点（`office1`、`office2` 相同）：

```
# tinc.conf
Name = office1
Port = 655
ConnectTo = center
TCPHolePunch = yes
PingInterval = 30

# hosts/office2  —— 两地之间 UDP 被限速，直连后优先走 TCP
PreferTCP = yes
```

---

## 10. 跨平台要点

| 平台 | 注意事项 |
|------|----------|
| Linux | `SO_REUSEPORT`、`TCP_NOTSENT_LOWAT`、`TCP_INFO`、`TCP_CONGESTION` 全部可用 |
| Windows | 只有 `SO_REUSEADDR`；打洞时监听需绑定具体内网 IP（见 §4.4）；事件循环为 `WSAEventSelect`；没有 `NOTSENT_LOWAT` |
| macOS/BSD | 有 `SO_REUSEPORT`；`TCP_INFO` 字段不同，需按平台适配 |
| Android | 以 tinc 二进制运行（如 tincapp）；网络切换（Wi-Fi ↔ 移动网络）后映射失效，需在 meta 重连后重新获取 `TCP_ADDR_INFO` 并重新打洞 |
| OpenWrt | 路由器本身常有公网/CGNAT 地址；TLS 用 mbedTLS 或交给 nginx；内存受限时 `DataChannelStreams = 1` |

---

## 11. 代码改动清单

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

---

## 12. 测试方案

使用仓库已有的 netns 集成测试框架（`test/integration/testlib`）搭建拓扑：

```
office1 ns ──[NAT1 ns: iptables MASQUERADE]──┐
                                              ├── "internet" bridge ── center ns
office2 ns ──[NAT2 ns: iptables MASQUERADE]──┘
```

- Linux `MASQUERADE` 默认尽量保留源端口，映射端点无关、过滤与端点相关，相当于 **NAT3**，正好验证同时连接；
- `MASQUERADE --random-fully` 模拟**对称 NAT**，验证回落；
- 在 NAT 命名空间中用 `tc` 对 UDP 限速和加丢包：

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

---

## 13. 分阶段实施计划

```mermaid
flowchart LR
    P1["P1 TCP 打洞 + PreferTCP"] --> P2["P2 传输抽象 + WebSocket"]
    P2 --> P3["P3 数据通道"]
    P3 --> P4["P4 自适应多路径"]
    P4 --> P5["P5 TLS/CDN/并行流/BBR/重排/FEC"]
```

| 阶段 | 内容 | 交付价值 |
|------|------|----------|
| **P1** | 端口复用；`TCP_ADDR_INFO` 映射发现；`PKT_CTRL` 打洞信令；同时连接；`TPUNCH` 前导行与角色/去重；打洞连接作为直接 meta 连接；`PreferTCP`；netns NAT 测试 | **NAT 后节点之间 TCP 直连，UDP 被限速的节点对可以立刻改走 TCP 直连** |
| P2 | `transport` 抽象；`ws://`/`wss://`；同端口嗅探；nginx 反代 | 严格防火墙下能连上 |
| P3 | 数据通道（复用打洞）；与 meta 分离；BBR/NOTSENT_LOWAT | 消除队头阻塞，TCP 路径更稳 |
| P4 | 路径测量；UDP 速率控制；TCP 队列控制；flowlet；小包优先/双发 | UDP 和 TCP 带宽叠加使用 |
| P5 | 内置 TLS、CDN 适配、并行流、接收端重排、FEC | 进一步提升 |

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

---

## 14. 风险与对策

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

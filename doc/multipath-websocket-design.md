# tinc 多路径传输方案：TCP 打洞 + 数据通道 + WebSocket + UDP/TCP 自适应并发

> 状态：设计稿 v4.1（已闭合 v4 复审的全部 2 项阻断、5 项高风险与全部细节缺口，待最终放行）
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
- **`REQ_KEY` 扩展路由机制**（[`protocol_key.c:190-195,271-273,336-340`](../src/protocol_key.c#L190-L195)）：非 `SPTPS_PACKET` 的扩展 `REQ_KEY` 会被**原版与新版中间节点原样经 meta TCP 逐跳转发**，绝不进入 `send_sptps_data()` / UDP，且旧版终点遇到未知子编号会记录日志并返回 `true`（不断线、不重启 SPTPS）。
- **到中心节点的 meta 连接天然保活**：自带 `PING/PONG`，可维持 NAT 上的 TCP 端口映射（相当于 natmap 的 HTTP keep-alive 连接）。
- **中心节点 `accept()` 可见公网 TCP 源地址与端口**：可替代 natmap 中的 STUN 服务器。
- **`SPTPS_PACKET` 帧载荷与中继逻辑**（[`receive_tcppacket_sptps`](../src/net_packet.c#L616-L681)）。
- **跨平台事件循环**（`event.c` / `event_select.c`）与代理框架（`Proxy = http|socks4|socks5|exec`）。

---

## 2. 目标与非目标

### 2.1 目标

1. **P1：独立数据通道（`TDC1`）+ TCP 打洞 + `PreferTCP`**：建立与 meta 分离的数据通道（支持直连与可信中心 Trunk 中继）；NAT 后节点通过简单 TCP 打洞直连，打不通时走经中心节点的中继 Trunk；UDP 被限速的节点对通过 `PreferTCP = yes` 立即改走 TCP。
2. **P2：事件驱动传输层 + WebSocket/TLS**：meta 连接与数据通道均可跑在 `ws://`/`wss://` 上，支持同端口嗅探、nginx/Caddy 反代、CDN 与 HTTP 代理，用于穿透防火墙与伪装。
3. **P3：UDP + TCP 自适应加权并发**：通过路径固定探测测量真实丢包/RTT 与吞吐，UDP 被限速时自动将超出部分溢出到数据通道。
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

> [!IMPORTANT]
> **分类必须在加密之前**：[`send_sptps_data()`](../src/net_packet.c#L965) 收到的是已经加密的密文，无法解析 IP 五元组和 TCP SYN/ACK/DNS。分类器位于 [`send_sptps_packet()`](../src/net_packet.c#L683) 调用 `sptps_send_record()` 之前，通过 `send_ctx_t` 把 `{mode, flow_hash, is_critical, orig_len, pinned_path_id}` 传递给 `send_sptps_data()`；中继包（`from != myself`）看不到明文，退化为按 `(from_id, to_id)` 哈希。

| 模块 | 新增/修改文件 | 职责 | 阶段 |
|------|---------------|------|------|
| 数据通道 | `datachannel.{c,h}` | `TDC1` 前导行、SPTPS 握手与 tail-byte 移交、方向感知帧绑定、中心 Trunk 中继、`OPTION_DATACHANNEL`、套接字调优 | **P1a** |
| TCP 打洞 | `tcppunch.{c,h}`、`pathctl.{c,h}` | 端口复用与四元组分流、`OPTION_TCPPUNCH`、`TCP_ADDR_INFO`（客户端主动请求）、`SPTPS_CTRL` 跨中继可靠信令、全状态冲突裁决、同时连接 | **P1b** |
| 切换与观测 | `net_packet.c`、`info.c` | `PreferTCP`、退避恢复、`tinc info` | **P1c** |
| 传输层 + WS | `transport.{c,h}`、`endpoint.{c,h}`、`websocket.{c,h}`、`sha1.{c,h}`、`tls.{c,h}` | 事件驱动字节流、`endpoint_t` 地址模型、RFC 6455、同端口嗅探、TLS | **P2** |
| 调度与测量 | `multipath.{c,h}`、`sptps.{c,h}` | 发送方 `path_id` 映射、probe-only 无偏丢包率、SPTPS 重复包区分、UDP AIMD、TCP 队列控制、flowlet、防乒乓 | **P3** |

---

## 4. P1：独立数据通道（`TDC1`）+ TCP 打洞

### 4.1 唯一主线：打洞连接直接建成 `TDC1` 数据通道

打洞建立的连接**始终是 `TDC1` 独立数据通道，绝不建成 meta 连接**：

1. **避免四元组占用冲突**：若打洞连接做成了 meta 连接，后续无法在同一本地端口上再建数据通道。
2. **避免 `AutoConnect` 误杀中心节点**：tinc 1.1 默认开启 `AutoConnect = yes`（[`autoconnect.c:171-195`](../src/autoconnect.c#L171-L195)），活跃 `c->edge` > 3 时会断开带 `c->outgoing` 的连接；不把打洞连接纳入路由图，就不会误杀 `ConnectTo = center`，也不会触发全网 `ADD_EDGE`/`DEL_EDGE` 泛洪。
3. **彻底消除 meta 队头阻塞**：数据不挤占 meta 连接的 PING/控制协议，不受默认 15KB `MaxOutputBufferSize` 和 5s `PingTimeout` 限制。
4. **原生兼容 `Compression`**：[`send_sptps_packet()` L708-L729](../src/net_packet.c#L708-L729) 若在压缩后调用 `send_tcppacket()` 会损坏压缩包；`TDC1` 直接承载 SPTPS 加密数据报（与 `SPTPS_PACKET` 一致），完全避开该问题。

---

### 4.2 端口复用与四元组分流规则

natmap TCP 模式的核心是用 `SO_REUSEADDR` + `SO_REUSEPORT` 把监听套接字与保活出站套接字绑定到同一个本地端口 `Port`，从而在 EIM NAT 上复用同一公网映射 `pub_ip:P'`。

必须严格遵守 **TCP 四元组唯一性**（同一对 `(src_ip:src_port, dst_ip:dst_port)` 内核只允许存在一条连接；Linux 上重复 `connect()` 会返回 **`EADDRNOTAVAIL`**）：

| 连接类型 | 本地端口与源 IP 绑定规则 | 原因 |
|----------|--------------------------|------|
| 监听套接字（[`setup_listen_socket()`](../src/net_socket.c#L191)） | 绑定 `Port`，设置 `SO_REUSEADDR` + `SO_REUSEPORT` | 接受原版 meta、直连 `TDC1` 与打洞入站连接 |
| 出站 meta 连接（直连公网中心/邻居，无 Proxy） | 按同地址族绑定对应 `listen_socket` 的实际监听端口（设 `SO_REUSEADDR` + `SO_REUSEPORT`） | 维持 NAT 映射并让中心节点观察到 `pub_ip:P'` |
| 出站打洞 `TDC1` 尝试（NAT 同时连接） | 优先绑定**观察到该映射的那条 meta 连接的本地源 IP**（`getsockname()`）+ 共享 `Port`；若未指定则回退同族监听地址 + 共享 `Port` | 多网卡主机上 NAT 映射绑定内部 `(src_ip, src_port)`，复用同一源 IP 才能命中同一映射 |
| **经中心节点的 `TDC1` 中继 Trunk** | **必须使用随机临时端口（port 0）** | 本机到中心已有 `(A:Port -> center:Port)` meta 连接，再绑 `Port` 必报 `EADDRNOTAVAIL` |
| **对公网/NAT1 节点的直连 `TDC1`**（若目标 `ip:port` 已有 meta 连接，或为流 `1..N-1`） | **必须使用随机临时端口（port 0）** | 避免与既有 meta 连接或流 0 撞四元组 |
| 经 `Proxy` 的任何出站连接 | **随机临时端口（port 0）** | 目标是代理服务器，与 NAT 打洞无关 |

补充边界规则：
- **`Port = 0`**：不能盲取 `myport.tcp`（[`net_setup.c:1185`](../src/net_setup.c#L1185-L1192) 只回填了 `listen_socket[0]` 的端口，双栈下 IPv4/IPv6 端口可能不同）；出站绑定必须按目标 `sa_family` 从对应的 `listen_socket[i]` 取 `getsockname()` 实际端口。
- **绑定失败降级**：固定端口 `bind()` 失败时打警告并退回 port 0，不影响正常 meta 连接，仅本端无法主动打洞。
- **Windows 差异**：Windows 只有 `SO_REUSEADDR`（语义允许重复绑定），参考 natmap 实践，监听套接字需绑定具体内网 IP 而非 `0.0.0.0`；启用打洞且未配置 `BindToAddress` 时，按默认路由网卡 IP 绑定监听，并保留 `0.0.0.0` 作为兜底。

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
| `<session_id_hex>` | **必须为固定 16 位小写十六进制字符（含前导零，`%016" PRIx64`）**：非打洞直连/Trunk 为 `0000000000000000`；打洞为非零随机 64 位值。长度不为 16 或含非法十六进制字符一律拒绝 |
| `<from_name>` / `<to_name>` | 合法 tinc 节点名（通过 `check_id()`）；`to_name` 始终是本条 TCP 连接的直接终结节点名（例如连中心 Trunk 时 `to_name = center`） |
| `<stream_idx>` | 十进制无符号整数 `0..7`（P1a/P1b 仅接受 `0`；P4 放开至配置上限） |

安全与解析约束：
- 前导行最大长度 **`256` 字节**（含 `\n`）；超过 256 字节仍未见 `\n` 立即关闭；
- 前导行超时 **`5s`**（`accept()` 或 `connect()` 后 5 秒内未完成前导行与角色确认则关闭）；
- **半包缓冲嗅探**：`accept()` 后在初始状态先在 `inbuf` 累积字节，凑齐至少 6 字节或见到 `\n`（或 TLS 首两字节 `0x16 0x03`）再判定；首部为 `TDC1 ` 则立即移交 `datachannel_preamble_h()`，绝不进入 `receive_request()`（防止 `atoi("TDC1") == 0 == ID`）。

**不对称发送规则**：
- **主动 `connect()` 方**：TCP 连接就绪后**立即**发送 `TDC1 ...`；
- **被动 `accept()` 方**：连接可能是普通 tinc（`0 `）、控制口、邀请或 WebSocket，必须**先等待读完**对方的 `TDC1` 行并校验通过后，再回复自己的 `TDC1 <mode> <sid> <myself> <peer> <idx>\n`。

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

#### 4.3.3 SPTPS 握手 → Raw 帧切换与尾部字节（Tail-Byte）移交

现有 [`sptps_receive_data()`](../src/sptps.c#L605-L708) 在流模式下每次只消费一条 SPTPS record 并返回已消费字节数 `consumed`。在真实 TCP 流中，对端完成握手后立刻发出的第一条 raw 帧可能与最后一条 `SPTPS_ACK` record 合并在同一次 `recv()` 中到达：

```text
[最后一条 SPTPS 握手 record (N bytes)][第一条 raw TDC1 frame (M bytes)]
```

因此 `dc_receive()` 必须严格按以下状态机处理：

```c
/* 1. 发送规则：本端只有在 dc_recv_sptps() 收到 type == SPTPS_HANDSHAKE 后，
      才允许将 dc->state 切换为 DC_ACTIVE 并开始向对端发送 raw 帧。 */

/* 2. 接收循环（单次 recv 读入 buf[0..inlen)）： */
size_t off = 0;
while(off < inlen) {
    if(dc->state == DC_HANDSHAKING) {
        size_t consumed = sptps_receive_data(&dc->sptps, buf + off, inlen - off);
        if(!consumed) {
            /* 握手失败，或握手未完成时收到伪造/提前发送的 raw 字节 -> 立即关闭 */
            dc_close(dc);
            return;
        }
        off += consumed;
        /* dc_recv_sptps(type == SPTPS_HANDSHAKE) 会将 dc->state 置为 DC_ACTIVE */
        if(dc->state == DC_ACTIVE) {
            sptps_stop(&dc->sptps);
            /* 关键：不丢弃剩余字节！循环继续，将 buf[off..inlen) 交给 raw frame parser */
        }
    } else if(dc->state == DC_ACTIVE) {
        if(!dc_parse_raw_frames(dc, buf + off, inlen - off)) {
            dc_close(dc);
            return;
        }
        off = inlen;
    }
}
```

`dc_parse_raw_frames()` 解析规则：
- 维护独立线性缓冲 `dc->frame_inbuf`（最大容量 `3 + MAX_DC_PAYLOAD`）；
- 追加新字节后循环：
  1. 若 `frame_inbuf.len < 3`，退出等待下一次 `recv()`（处理半头）；
  2. 读取 3 字节帧头：`len = ntohs(u16)`、`kind = u8`；
  3. **立即校验边界**（在等待完整载荷前即可拒绝非法帧）：
     - `kind == 0`：必须满足 `12 <= len <= MAX_DC_PAYLOAD`；
     - `kind == 1`：必须满足 `len == 13`；
     - 其他 `kind` 或 `len` 越界 → 立即返回 `false` 关闭通道；
  4. 若 `frame_inbuf.len < 3 + len`，退出等待下一次 `recv()`（处理半包）；
  5. 分发该完整帧，消费 `3 + len` 字节并继续循环。

#### 4.3.4 帧格式、方向感知绑定与可信中继模型

```
 0               1               2               3
+---------------+---------------+---------------+---------------+
|            len (uint16 BE)    |   kind (u8)   |  payload ...  |
+---------------+---------------+---------------+---------------+
```

- **长度定义**：`len` 严格等于 **`payload` 的字节数**，**不包含** 2 字节 `len` 字段本身，也**不包含** 1 字节 `kind` 字段；整帧线上总字节数为 `3 + len`。
- **上限推导**：单个端到端 SPTPS 数据报最大字节数为 `MTU + SPTPS_DATAGRAM_OVERHEAD`（`MTU = 1518`，`SPTPS_DATAGRAM_OVERHEAD = 21`，即 `1539B`），加上 `to_id(6) + from_id(6)` = `1551B`。定义 `MAX_DC_PAYLOAD = 12 + MTU + SPTPS_DATAGRAM_OVERHEAD + 32`（约 `1583B`，严格 ≤ `MAXSIZE`）。
- **`kind = 0`（数据帧）**：`payload = to_id(6B) | from_id(6B) | sptps_datagram(len - 12)`。
- **`kind = 1`（通道保活帧）**：`payload = seq(u32 BE) | tx_time_us(u64 BE) | is_reply(u8)`（固定 `13` 字节）。
  - **威胁模型与语义边界**：`kind = 1` 是**未认证的传输层保活帧**，限速最多 1 次/秒，绝不影响路由或密钥状态。
    - P1 阶段：空闲 `15s` 发一次 `kind = 1` 以维持 NAT TCP 映射，并配合 OS `TCP_KEEPALIVE`（30s/10s）与 `45s` 无任何帧（`kind=0/1`）超时检测半开连接（注意：在 P1 下中心节点或链路攻击者本身就可丢弃/停滞 TCP 流量，注入假 `kind=1` 仅能延迟空闲断链感知，无法伪造或篡改加密载荷）；
    - P3 阶段：端到端加密认证的 `PATH_PING`（空闲 1 次/秒、活跃 5 次/秒）接管权威存活性与 RTT 判定，`kind = 1` 退化为纯 NAT 保活，**不再阻止**认证 `PATH_PING` 超时触发路径下线。

**方向感知的帧绑定校验（解决中继 `A -> center -> B` 语义一致性）**：

每个已认证的数据通道按建立方式严格赋予三个角色之一 `dc->role`：

| `dc->role` | 所属端与信任假设 | 入站 `kind = 0` 帧强制校验规则 | 交付 / 转发行为 |
|------------|------------------|--------------------------------|-----------------|
| `DC_ROLE_DIRECT` | 直连或打洞两端（`A ↔ B`） | **`from_id == dc->peer->id && to_id == myself->id`**（不满足立即丢弃并记日志） | 仅本地交付 `sptps_receive_data(&from->sptps, ...)` |
| `DC_ROLE_TRUNK_SERVER` | 中心节点侧，接受叶子节点入站 Trunk（`center ← A`） | **`from_id == dc->peer->id`**（防止认证为 A 的通道伪造 `from_id = X` 注入流量；二级中继仅在显式配置 `DataChannelAllowTransit = yes` 时放宽为 `from` 可达） | 1. `to == myself` → 本地交付；<br>2. `to != myself` 且 `to->status.reachable` 且允许中继（`!tunnelserver`）：查找 `to` 的活跃 `DC_ROLE_TRUNK_SERVER`（同 `stream_idx` 优先）：<br>  - 存在且 `outbuf.len < RelayQueueLimit`（默认 256KB）：**原帧（保持 `from_id = A, to_id = B`）**转发；<br>  - 队列满：**尾丢弃**（背压）；<br>  - `to` 无 Trunk：若 `to->nexthop->connection` 协议 ≥ 7，回退 `send_sptps_tcppacket()`，否则丢弃 |
| `DC_ROLE_TRUNK_CLIENT` | 叶子节点侧，连向可信中心节点（`B ← center`） | **`to_id == myself->id`**，且 `from = lookup_node_id(from_id)` 存在且 `from->status.reachable`（`dc->peer` 必须为本端允许的可信中继；`from_id` 允许为任意可达 VPN 节点，端到端真实性由 `from->sptps` AEAD 校验保证） | 仅本地交付 `sptps_receive_data(&from->sptps, ...)`（叶子不经客户端 Trunk 二次转发给第三节点） |

- 追踪 `A -> center -> B`：
  1. `A` 通过 `DC_ROLE_TRUNK_CLIENT` 发出 `(to_id=B, from_id=A, cipher(A↔B))`；
  2. `center` 在 `DC_ROLE_TRUNK_SERVER(peer=A)` 收到：`from_id == A == dc->peer->id` ✅ → 原帧转发到 `DC_ROLE_TRUNK_SERVER(peer=B)`；
  3. `B` 在 `DC_ROLE_TRUNK_CLIENT(peer=center)` 收到：`to_id == B == myself->id` 且 `from=A` 可达 ✅ → 用 `A->sptps` 解密认证 ✅。
- 中心侧某叶子的 `DC_ROLE_TRUNK_SERVER` 断开时立即从 `node->dc_list` 移除，后续转发自动回退 `send_sptps_tcppacket()`，无需广播。

#### 4.3.5 套接字调优（仅用于数据通道）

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

#### 4.4.1 `TCP_ADDR_INFO`（客户端按需请求，杜绝出站代理污染）

改为**客户端按需请求 / 服务端响应**模式（复用同一个新邻居请求号 `TCP_ADDR_INFO`）：

1. **客户端请求**：在 [`ack_h()`](../src/protocol_auth.c#L1019) 激活直连 meta 连接后，**仅当本端满足全部条件**才发送 `TCP_ADDR_INFO REQ`：
   - 对端通告了 `OPTION_TCPPUNCH`；
   - 本端 **`proxytype == PROXY_NONE`**（避免经过 HTTP/SOCKS 出站代理时把代理出口 IP:Port 误认为本机 NAT 映射！）；
   - 该连接是直连 raw TCP（非 WebSocket 代理/CDN 连接）。
2. **服务端响应**：收到 `TCP_ADDR_INFO REQ` 后，仅当本端确认该连接为直连 raw TCP（非经反向代理/WebSocket 代理入站），用 `accept()` 得到的 `c->address` 回复：
   - `TCP_ADDR_INFO ANS <observed_ip> <observed_port>`（IPv6 采用标准无方括号文本格式，与 `sockaddr2str()` / `ADD_EDGE` 一致，如 `2001:db8::1 61234`）；
   - 否则回复 `TCP_ADDR_INFO NONE`。
3. 仅在直接邻居间单跳收发，不转发不广播。

本地按地址族（`AF_INET` / `AF_INET6`）分别维护映射表 `tcp_mapping_t`（记录 `observed`、`local_src_ip`、`observer`、`updated`）：

| 观察结果 | 分类（`nat_type`） | 行为 |
|----------|-------------------|------|
| 仅 1 个观察者（常见单中心拓扑） | `NAT_UNKNOWN (0)` | 无法预判是否对称 NAT，默认尝试打洞，失败则退避回落 |
| 观察地址与本机监听 IP:Port 一致 | `NAT_PUBLIC (1)` | 无需打洞，对方直接连（IPv6 常见） |
| ≥ 2 个观察者且映射端口一致 | `NAT_EIM_LIKELY (2)` | 启发式 EIM 迹象（不保证过滤策略为全锥形），积极尝试打洞 |
| ≥ 2 个观察者且映射端口不同 | `NAT_SYMMETRIC_LIKELY (3)` | 不主动发起同时连接，仍响应对方请求（覆盖对方为公网/NAT1 的情况） |

meta 连接重连并收到新的 `TCP_ADDR_INFO ANS` 且端口变化时，更新映射表与 `local_src_ip`，在原通道断开后重新打洞。

#### 4.4.2 跨中继纯 meta TCP 信令通道：`REQ_KEY` 扩展 `SPTPS_CTRL`

> [!IMPORTANT]
> **解决跨中继强制走 TCP 的分层问题**：如果将打洞信令放进普通 `SPTPS_PACKET`，中间节点（[`net_packet.c:658`](../src/net_packet.c#L658)、[`protocol_key.c:167`](../src/protocol_key.c#L167)）会重新调用 `send_sptps_data()` 并可能经丢包 UDP 转发。
> 因此，需要跨中继强制走 meta TCP 的控制消息（`PUNCH_*` 与 P3 `PATH_REPORT`），全部通过 **扩展 `REQ_KEY` 子编号 `SPTPS_CTRL = 200`** 传输：
>
> ```
> REQ_KEY <from_name> <to_name> 200 <base64(sptps_datagram_with_PKT_CTRL)>
> ```

优势（已对照 [`src/protocol_key.c:190-195,271-273,336-340`](../src/protocol_key.c#L190-L195) 验证）：
1. **端到端加密认证**：base64 内仍然是 `from->sptps` 加密认证的 `PKT_CTRL` 数据报（原始载荷上限 `1200B`，base64 后远小于 `MAX_STRING_SIZE = 2048`），中间节点无法窃听或伪造；
2. **真·全链路 meta TCP**：无论是新版还是**未升级的原版 tinc 1.1 中继**，看到 `reqno == 200 != SPTPS_PACKET` 都执行 `send_request(to->nexthop->connection, "%s", request)` 原样经 meta TCP 逐跳转发，**绝不进入 `send_sptps_data()` / UDP**；
3. **误发安全**：即便在拓扑瞬态变化时误发到原版 tinc 1.1 终点，[`req_key_ext_h()` L271](../src/protocol_key.c#L271) 的 `default:` 分支也只是记录日志并返回 `true`，**不会断线、不会重启 SPTPS**。

#### 4.4.3 `PKT_CTRL` 独立记录类型与 TLV 线格式

在 [`net.h`](../src/net.h#L104-L109) 中定义：

```c
#define PKT_CTRL 8   /* 独立记录类型，不可与 PKT_COMPRESSED / PKT_MAC 位组合 */
```

在 [`receive_sptps_record()`](../src/net_packet.c#L1056) 中，必须在 bitmask 检查前按**精确相等**分发：`if(type == PKT_CTRL) { return pathctl_receive(from, data, len); }`。

**通用线格式（全部大端序 / Network Byte Order）**：

```
 0               1               2               3
+---------------+---------------+---------------+---------------+
|  subtype (u8) |   flags (u8)  |        reserved (u16)         |
+---------------+---------------+---------------+---------------+
|  tlv_type(u8) |         tlv_len (u16)         |  value ...    |
+---------------+---------------+---------------+---------------+
```

TLV 解析规则：
- TLV 顺序任意；未知 `tlv_type` 按 `tlv_len` 跳过；任意截断或越界丢弃整条消息；
- 仅 `TLV_CANDIDATE_ADDR` 允许重复（最多 8 个，超过 8 个丢弃整条消息）；**所有单值 TLV 重复出现均视为非法并丢弃整条消息**。

**子类型与承载通道**：

| 值 | 名称 | 阶段 | 承载通道 |
|----|------|------|----------|
| `1` | `PUNCH_REQ` | P1b | `REQ_KEY ... SPTPS_CTRL(200)`（全链路 meta TCP） |
| `2` | `PUNCH_ACK` | P1b | `REQ_KEY ... SPTPS_CTRL(200)`（全链路 meta TCP） |
| `3` | `PUNCH_NAK` | P1b | `REQ_KEY ... SPTPS_CTRL(200)`（全链路 meta TCP） |
| `4` | `PUNCH_CANCEL` | P1b | `REQ_KEY ... SPTPS_CTRL(200)`（全链路 meta TCP） |
| `10` | `PATH_PING` | P3 | 直接数据报 `SEND_MODE_PIN_PATH`（固定到被测路径 `path_id`） |
| `11` | `PATH_PONG` | P3 | 直接数据报 `SEND_MODE_PIN_PATH`（原路返回） |
| `12` | `PATH_REPORT` | P3 | `REQ_KEY ... SPTPS_CTRL(200)`（固定走 meta TCP，无反馈回路） |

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
| `0x12` | `TLV_PATH_REPORT` | 否 | `5 + 17*N` | `report_seq:u32 \| count:u8 \| [path_id:u8 \| rx_probe:u32 \| rx_unique:u32 \| rx_bytes:u32 \| rx_dup:u32] * count` |

#### 4.4.4 信令状态机与全非 `ACTIVE` 状态冲突裁决

即使走全链路 meta TCP，瞬态 meta 重连或 `random_early_drop` 仍可能丢包，因此叠加幂等重传与完整状态机：

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> REQ_SENT: 发起打洞 发 PUNCH_REQ
    REQ_SENT --> REQ_SENT: 1s 超时 重传同 session_id 最多3次
    REQ_SENT --> CONNECTING: 收到匹配 PUNCH_ACK
    REQ_SENT --> FAILED: 收到 PUNCH_NAK 或 3次超时
    IDLE --> CONNECTING: 收到合法 PUNCH_REQ 发 PUNCH_ACK
    CONNECTING --> CONNECTING: 收到同 session_id 重复 PUNCH_REQ 重发 PUNCH_ACK
    CONNECTING --> HANDSHAKING: connect 或 accept 完成 TDC1 交换
    HANDSHAKING --> ACTIVE: SPTPS 认证完成 挂入数据通道
    CONNECTING --> FAILED: PunchTimeout 10s 超时
    HANDSHAKING --> FAILED: 认证失败或 10s 超时
    FAILED --> IDLE: 指数退避后清理 30s..10m
    ACTIVE --> IDLE: 通道关闭 清理状态
```

**全状态冲突与边界事件处理表**（覆盖 `REQ_SENT`、`CONNECTING`、`HANDSHAKING`、`ACTIVE`）：

| 当前状态 | 收到事件 | 处理规则 |
|----------|----------|----------|
| `ACTIVE`（同 `stream_idx` 已有活跃通道） | 任意 `PUNCH_REQ(sid)` | 回复 `PUNCH_NAK(sid, ALREADY_CONNECTED)`；不中断现通道 |
| `ACTIVE` | 迟到的 `PUNCH_ACK(sid)` | 回复 `PUNCH_CANCEL(sid)`（防止对端空跑 10s 尝试器） |
| `REQ_SENT` / `CONNECTING` / `HANDSHAKING`（当前 `my_sid`） | `PUNCH_REQ(peer_sid)` 且 `peer_sid == my_sid` | 幂等：若本端是响应方，重发缓存的 `PUNCH_ACK(my_sid)`，不重复启动尝试器 |
| `REQ_SENT` / `CONNECTING` / `HANDSHAKING`（当前 `my_sid`） | `PUNCH_REQ(peer_sid)` 且 `peer_sid != my_sid`（双边交叉发起冲突） | **统一字典序裁决**：比较发起方节点名（即 `my_initiator` vs `peer`）：<br>• **若本端发起的 `my_sid` 胜出**（`myself < peer`）：维持 `my_sid`，向对方回 `PUNCH_NAK(peer_sid, CONFLICT_LOST)`；<br>• **若对端发起的 `peer_sid` 胜出**（`peer < myself`）：立刻中止 `my_sid`（关闭尝试器、干净关闭未完成握手连接、发 `PUNCH_CANCEL(my_sid)`，不记退避惩罚），切换到 `peer_sid`，回复 `PUNCH_ACK(peer_sid)` 进入 `CONNECTING`；<br>• 若两者均由对方发起（旧 `my_sid` vs 新 `peer_sid`）：仅当仍处于 `CONNECTING` 时替换为新会话，否则回 `CONFLICT_LOST` |
| 非 `ACTIVE` 且 `sid == my_sid` | `PUNCH_CANCEL(sid)` | 立即中止尝试器与未完成握手连接，退回 `IDLE`（不施加指数退避） |
| 任意状态 | 未知/已中止 `sid` 的迟到 `PUNCH_ACK` / `PUNCH_NAK` / `PUNCH_CANCEL` | 静默忽略 |

- 响应方幂等缓存保留 `PunchTimeout + 5s`；并发活跃会话 ≤ `PunchMaxConcurrent`（默认 4）；失败退避 `30s -> 1m -> 2m -> 5m -> 10m`；双 `NAT_SYMMETRIC_LIKELY` 直接回 `PUNCH_NAK(BOTH_SYMMETRIC)`。

#### 4.4.5 同时连接尝试器与 Tarpit 有界配额

进入 `CONNECTING` 后，按候选优先级启动非阻塞连接尝试器：

```c
punch_attempt(session, peer, addr):
    deadline = now + PunchTimeout (默认 10s)
    local_bind = mapping_for_family(addr.family).local_src_ip + shared_listen_port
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
                sleep_jitter(PunchRetryInterval 200ms)
                continue            /* 必须 continue，绝不落入等待可写 */
            if !sockinprogress(err):
                close(fd); sleep_jitter(PunchRetryInterval 200ms); continue

        等待可写，最多 PunchConnectTimeout (默认 1s)：
            连接成功 (SO_ERROR == 0) -> 立即发 TDC1 前导行，移交 §4.3.2
            失败或超时 -> close(fd); sleep_jitter(PunchRetryInterval 200ms); continue
```

- **`check_tarpit()` 有界豁免**：[`check_tarpit()`](../src/net_socket.c#L681-L728) 默认 `max_connection_burst = 10`。当入站源 IP 匹配某个处于 `CONNECTING` 状态的打洞会话候选地址时，改走独立有界配额（每个活跃打洞 peer IP 每 10 秒最多放行 `16` 条未认证连接），防止误限流也防止 tarpit 绕过。

---

### 4.5 P1c：`PreferTCP`、触发与观测

- **建立触发**（`DataChannel = auto（默认）| yes | no`，`TCPHolePunch = yes（默认）| always | no`）：
  - `TCPHolePunch = always`：对所有可达且支持 `OPTION_TCPPUNCH` 的节点主动尝试直连/打洞；
  - `TCPHolePunch = yes`：在 [`try_tx()`](../src/net_packet.c#L1541) 有流量时，若满足 `PreferTCP = yes`、UDP 不通或 P3 检测到 UDP 限速/高丢包，则触发建立数据通道：公网直连 → 打洞 → 打洞失败后启用经 `DataChannelVia`（默认 `to->nexthop`）的 `DC_ROLE_TRUNK_CLIENT`。
- **`PreferTCP = yes | no`**（全局或按 `hosts/<node>` 覆盖；仅本地生效）：
  - [`send_sptps_packet()` L725](../src/net_packet.c#L725)：当对端有活跃数据通道或 `PreferTCP = yes` / `Multipath` 启用时，**不走** `send_tcppacket(n->connection, origpkt)`，一律走 `sptps_send_record()`（`Compression` 完全正常）；
  - [`send_sptps_data()`](../src/net_packet.c#L965)：`type != SPTPS_HANDSHAKE` 且 `prefer_tcp(to)` 且存在可用数据通道时，直接经数据通道发送；未就绪时自动走现有路径，就绪后无缝切换。
- **可观测性**：`tinc info <node>` 输出 `TCP mapping (v4/v6)`、`NAT hint`、`DataChannel (direct/punched/trunk_client/trunk_server, rx/tx, queue)` 及最近打洞结果。

---

## 5. P2：事件驱动传输层 + WebSocket / TLS

### 5.1 事件驱动 `transport_t` 接口

非阻塞 WebSocket 与 TLS 存在交叉读写依赖（TLS write 可能需先 read，read 可能需先 write；WS ping/pong/close 与数据帧交织；帧部分写需内部缓冲），`transport_t` 设计为**分层事件驱动字节流**：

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
    sockaddr_t addr;        /* DNS 解析后的 IP:port */
    char *host;             /* 原始域名（Host 头与 TLS SNI） */
    char *port;
    char *path;             /* WS 路径 */
    char *ca_file;
    bool insecure;
    list_t *headers;        /* 自定义 HTTP 头 */
} endpoint_t;
```

原有磁盘缓存文件（`ADDRESS_CACHE_VERSION = 1`）保持仅缓存 `EP_RAW` 地址向下兼容；URL 端点由主机配置加载与轮询。

### 5.3 WebSocket 客户端、服务端与同端口嗅探

- **客户端**：RFC 6455（mask、binary 帧 opcode `0x2`、分片、ping/pong、close）；内嵌轻量 SHA-1（`src/sha1.{c,h}`）支持 `nolegacy` 构建；`WebSocketPingInterval` 默认 25s；支持 `WebSocketHost` / `WebSocketHeader` / 叠加 `Proxy`。
- **服务端同端口递归嗅探**（复用 P1 半包缓冲嗅探，凑齐 ≥ 6 字节或 `\n` 或 TLS 头）：
  - `0 ` → 原版 meta 连接；
  - `TDC1 ` → 独立数据通道；
  - `GET ` → HTTP Upgrade，校验 `WebSocketPath`（不匹配返回 404 伪装页），升级后**递归**分发 `0 ` 或 `TDC1 `；
  - `0x16 0x03` → TLS（编译启用 TLS 时），握手后**递归**分发。
- **反代部署**：nginx/Caddy 终结 TLS 并 `proxy_pass http://127.0.0.1:655`；仅当源地址匹配 `WebSocketTrustProxy` 时采信 `X-Forwarded-For`；经反代入站收到 `TCP_ADDR_INFO REQ` 时回复 `TCP_ADDR_INFO NONE`。
- **TLS**：构建选项 `-Dtls=auto|openssl|mbedtls|none`（OpenWrt 推荐 mbedTLS 或 `none` 交由 nginx）；安全性由 SPTPS 端到端保证。

---

## 6. P3：自适应加权多路径调度

### 6.1 SPTPS 重复包与解密失败分离

改造 [`sptps_receive_data_datagram()`](../src/sptps.c#L564-L575) 返回状态（新增 `sptps_recv_status_t` / `s->last_status`）：

| 状态 | 含义 | 处理 |
|------|------|------|
| `SPTPS_RECV_OK` | MAC 认证通过且序号新 | 交付上层；普通数据计入到达通道 `rx_unique` + `rx_bytes`；`PATH_PING/PONG` 计入 `rx_probe` |
| `SPTPS_RECV_DUP` | **MAC 认证已通过**，但序号在重放窗口内已收到 | 静默丢弃载荷，**不触发 `send_req_key()`**，仅计入到达通道 `rx_dup` |
| `SPTPS_RECV_ERR` | MAC/解密失败、过旧超出窗口或状态异常 | 记录日志，沿用 10s 节流触发 `send_req_key()` |

启用多路径且未显式配置 `ReplayWindow` 时，自动将 `ReplayWindow` 从 16 字节（128 包）提升至 **128 字节（1024 包）**。

### 6.2 `path_id` 方向映射与 Probe-Only 无偏丢包统计

**`path_id` 方向与映射规则（解决收发路径不对称）**：
1. **单向发送方分配**：每个发送方 A 为自己到 B 的每条出向路径分配唯一 8 位 `path_id`（例如 `0 = UDP direct`，`1 = UDP relay`，`2..9 = DC stream 0..7`，`10 = meta`）。
2. **接收方动态绑定**：A 定期在每条出向路径 `p` 上使用 `SEND_MODE_PIN_PATH` 发送 `PATH_PING(path_id = A_pid, seq, tx_time_us)`（活跃路径 `5 次/秒`，空闲路径 `1 次/秒`；**`PATH_PING` 永不双发**）。
3. B 在某个到达通道 `ch`（以 `(arrival_kind, src_sockaddr 或 dc 指针)` 为键）上收到 `PATH_PING(path_id = A_pid)` 后，将 `ch->remote_tx_path_id = A_pid` 绑定，并原路回 `PATH_PONG`（带 `hold_time_us`）。
4. B 在每 500ms 一次的 `PATH_REPORT` 中（固定通过 `REQ_KEY ... SPTPS_CTRL(200)` 经 meta TCP 发送，无反馈回路），使用 **`ch->remote_tx_path_id`**（即 A 自己的出向 `path_id`）回报累计统计（未完成绑定的通道暂不上报）。
5. A 收到 `PATH_REPORT`（按 `report_seq` 过滤旧乱序报告）后，用 `path_id` 直接索引自己的出向路径表 `mp->paths[path_id]`。

**无偏丢包率（Probe-Only）与模运算环绕**：
- 为避免冗余双发小包导致发送侧/接收侧样本集不一致，**丢包率严格仅由永不双发的探测包（`tx_probe` / `rx_probe`）计算**；`rx_bytes` 用于计算吞吐率（goodput），`rx_unique` / `rx_dup` 用于观测与诊断：

```c
/* 所有 u32 计数器差值均使用无符号模运算，防范 32 位环绕 */
uint32_t d_rx_probe = (uint32_t)(rep.rx_probe - p->last_rx_probe);
uint32_t d_tx_probe = (uint32_t)(p->tx_probe  - p->last_tx_probe);
uint32_t d_rx_bytes = (uint32_t)(rep.rx_bytes - p->last_rx_bytes);
if(d_rx_probe > 0x7fffffffU || d_tx_probe > 0x7fffffffU || d_rx_bytes > 0x7fffffffU)
    return; /* 异常跳变直接忽略本周期 */
```

$$
\text{loss}_i = \text{clamp}\!\left(1 - \frac{\Delta \text{rx\_probe}_i}{\Delta \text{tx\_probe}_i},\ 0,\ 1\right), \qquad
\text{delivered\_rate}_i = \frac{\Delta \text{rx\_bytes}_i}{\Delta t}
$$

- 当某周期 $\Delta \text{tx\_probe}_i == 0$ 时跳过丢包更新；指标经 EWMA（$\alpha = 0.25$）平滑；RTT 用 RFC 6298 `srtt/rttvar`。
- **冷启动 `srtt` 初始值**：路径刚就绪尚未收到首个 `PATH_PONG` 时，UDP 继承 `udp_ping_rtt`（若可用），否则统一初始化为 **`100ms`（`100000 us`）**。

### 6.3 UDP 速率控制（含时间单位与 `degraded` 恢复条件）与 TCP 队列控制

**UDP AIMD（每收到有效 `PATH_REPORT`，周期 $\Delta t \approx 0.5\text{s}$）**：

```c
double srtt_s = fmax(p->srtt_us / 1e6, 0.005);   /* 单位: 秒, 下限 5ms */
double dt_s   = fmax(dt_us / 1e6, 0.1);          /* 本次报告间隔, 单位: 秒 */

if(p->loss > udp_loss_high) {                    /* 默认 5% */
    p->rate_limit = fmax(udp_min_rate, p->delivered_rate * 0.85);
} else if(p->loss < udp_loss_low && p->bucket_exhausted_in_period) { /* 默认 1% */
    /* 每 RTT 增加 2*MTU 字节/秒，按 (dt_s / srtt_s) 折算到本报告周期，单周期涨幅封顶 25% */
    double additive = (2.0 * MTU / srtt_s) * (dt_s / srtt_s);
    double step = fmin(fmax(p->rate_limit * 0.05, additive), p->rate_limit * 0.25);
    p->rate_limit += step;
}

/* degraded 进入与退出条件 */
if(p->loss > 0.30) {
    if(++p->bad_periods >= 3) { p->degraded = true; p->good_periods = 0; }
} else if(p->degraded) {
    if(p->loss < udp_loss_low) {
        if(++p->good_periods >= 3) {             /* 连续 3 个周期 < 1% (或 5 个周期 < 5%) 退出 */
            p->degraded = false;
            p->bad_periods = 0;
            p->rate_limit = fmax(udp_min_rate, p->delivered_rate * 1.1);
        }
    } else if(p->loss < udp_loss_high) {
        if(++p->good_periods >= 5) {
            p->degraded = false;
            p->bad_periods = 0;
            p->rate_limit = fmax(udp_min_rate, p->delivered_rate * 1.1);
        }
    } else {
        p->good_periods = 0;
    }
} else {
    p->bad_periods = 0;
}
```

**TCP 数据通道队列控制**：

```c
queue_limit = clamp(max(delivered_rate, TCPProbeFloor) * TargetQueueDelay, 32KB, 1MB);
queued = dc->outbuf.len + kernel_notsent_bytes; /* Linux SIOCOUTQ / TCP_INFO */
/* queued < queue_limit 才接受新包 */
```

### 6.4 权重与逐包调度（防冷启动饥饿 + 防单流乒乓）

$$
w_i = \frac{C_i \cdot (1 - \text{loss}_i)^2}{\text{srtt}_i / \text{srtt}_{\min}}
$$

- UDP 路径：$C_i = \text{rate\_limit}_i$（`degraded` 时乘以 `0.05`）；
- TCP 数据通道：$C_i = \max(\text{delivered\_rate}_i,\ \text{TCPProbeFloor})$（`TCPProbeFloor` 默认 `128 KB/s`）。

逐包分配（使用加密前分类得到的 `{flow_hash, is_critical}`）：
1. **关键小包**（TCP 纯 ACK、SYN/FIN/RST、DNS(53)、ICMP、明文长度 ≤ 128B）→ 走「RTT 最低且 `loss < UDPLossHigh`」的路径；若 `MultipathRedundant = small` 且最佳路径 `loss > UDPLossHigh`，在第二路径再发一份（由 §6.1 `SPTPS_RECV_DUP` 去重，且因丢包率是 probe-only，不偏置统计）。
2. **普通包**：按 `flow_hash % 256` 映射到桶 `b`，路径 `p = bucket_path[b]`：
   - 桶空闲超过 **flowlet 间隔**（`max(路径 RTT 差, 20ms)`）→ 按权重在有余量路径中重选；
   - `p` 有余量 → 发送；
   - `p` 满 → 溢出到下一条有余量路径 `p'`，遵守两条护栏：
     1. **禁止从 TCP 溢出到 `degraded` 的 UDP**；
     2. **桶切换冷却期**（`SwitchCooldown = 500ms`）：刚从 UDP 切到 TCP 500ms 内，TCP 瞬时队满不溢回 UDP（短暂尾丢弃），避免单条大流逐包乒乓乱序。
   - 所有路径均满 → 尾丢弃。

策略模式 `MultipathMode`：`adaptive`（默认）| `udp` | `tcp`（兼容 P1 `PreferTCP = yes`）| `redundant`。

---

## 7. 兼容性与能力位协商

| 能力位 | 值 | 阶段 | 含义 |
|--------|----|------|------|
| `OPTION_DATACHANNEL` | `0x00200000` | **P1a** | 支持 `TDC1` 数据通道（直连与中心 Trunk） |
| `OPTION_TCPPUNCH` | `0x00400000` | **P1b** | 支持 `TCP_ADDR_INFO` 与 `SPTPS_CTRL(200)` 打洞信令 |
| `OPTION_MULTIPATH` | `0x00800000` | **P3** | 支持 `PATH_PING`/`PONG`/`REPORT` 与多路径调度 |

防污染与容错规则：
1. **只在 `send_ack()` 报文中临时携带**：效仿 [`protocol_auth.c:867`](../src/protocol_auth.c#L867) 的 `PROT_MINOR << 24`，**绝不在 `send_ack()` 前将这三个位写入 `c->options`**，避免 [`ack_h()` L1001](../src/protocol_auth.c#L1001) 的 `c->options |= options` 污染指向旧节点的边。
2. **节点级确认缓存**：因 [`graph.c:197`](../src/graph.c#L197) 会把当前选中边的 `e->options` 复制为 `e->to->options`，每个 `node_t` 额外维护 `cap_confirmed`（收到对方合法 `TDC1` / `SPTPS_CTRL` / `PATH_PONG` / 直连 `ACK` 后置位），避免图重算引起短暂能力抖动。
3. **跨中继控制安全**：`PUNCH_*` 与 `PATH_REPORT` 走 `REQ_KEY ... SPTPS_CTRL(200)`，原版中继原样转发，原版终点静默忽略并返回 `true`；仅 `PATH_PING/PONG` 走数据报 `PKT_CTRL = 8`，且只发给确认具备 `OPTION_MULTIPATH` 的节点，若发送后 2 秒内触发异常 `REQ_KEY` 则自动抑制 5 分钟。
4. 新增 meta 请求仅 `TCP_ADDR_INFO` 一条，追加在 `MTU_INFO` 之后，仅在直接邻居且双方支持 `OPTION_TCPPUNCH` 时按需单跳收发。不修改 `PROT_MAJOR` / `PROT_MINOR`。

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
| `DataChannelRelay` | `yes` | P1a | 本节点是否接受叶子节点的 `mode=trunk` 入站中继（`TunnelServer = yes` 时自动禁用） |
| `DataChannelAllowTransit` | `no` | P1a | 是否允许三级及以上的二级 Trunk 转发 |
| `RelayQueueLimit` | `256K` | P1a | 中心节点每条 Trunk 通道转发队列上限 |
| `TCPKeepAlive` | `yes` | P1a | 系统 TCP keepalive（30s/10s） |
| `TCPCongestion` | 系统默认 | P1a | 如 `bbr`（仅 Linux） |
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
| Linux | `SO_REUSEPORT`、`TCP_NOTSENT_LOWAT`、`TCP_INFO`、`SIOCOUTQ`、`TCP_CONGESTION` 全支持；重复四元组 `connect()` 返回 `EADDRNOTAVAIL` |
| Windows | 仅 `SO_REUSEADDR`，打洞时监听绑定具体内网 IP（§4.2）；`WSAEventSelect` 事件循环；无 `NOTSENT_LOWAT`，用 `SO_SNDBUF` + `SIO_IDEAL_SEND_BACKLOG_QUERY` |
| macOS / BSD | 有 `SO_REUSEPORT`；macOS 有 `TCP_NOTSENT_LOWAT`；`TCP_INFO` 字段按平台适配 |
| Android | Wi-Fi ↔ 移动网切换后 meta 重连重新请求 `TCP_ADDR_INFO` 并触发重建 |
| OpenWrt | 推荐 `-Dtls=mbedtls` 或由 nginx 终结 TLS；内存受限时 `DataChannelStreams = 1` |

---

## 11. 代码改动清单

| 文件 | 改动 | 阶段 |
|------|------|------|
| `src/datachannel.{c,h}`（新） | `TDC1` 前导行/去重/SPTPS 认证与 tail-byte 移交、方向感知帧绑定、中心 Trunk 中继、保活与调优 | P1a |
| `src/tcppunch.{c,h}`（新） | 分族映射表（含 `local_src_ip`）、NAT 启发式、全非 ACTIVE 状态冲突裁决、尝试器（处理 `EADDRNOTAVAIL`/`EADDRINUSE`）、退避 | P1b |
| `src/pathctl.{c,h}`（新） | `PKT_CTRL` TLV 编解码（P1b：`PUNCH_*`；P3：`PATH_*`） | P1b / P3 |
| `src/net_socket.c` | 监听 `SO_REUSEPORT`；按 §4.2 分流本地端口与源 IP 绑定；`check_tarpit` 有界打洞配额；`TCP_KEEPALIVE` | P1a / P1b |
| `src/meta.c` | 半包缓冲与首行嗅探（转交 `TDC1 `，P2 扩展 `GET `/TLS） | P1a / P2 |
| `src/connection.h`、`src/node.h` | `OPTION_DATACHANNEL` / `OPTION_TCPPUNCH` / `OPTION_MULTIPATH`；节点数据通道表、能力确认缓存与 `mp_state_t *` | P1a / P1b / P3 |
| `src/protocol.h`、`src/protocol.c`、`src/protocol_misc.c` | 新邻居请求 `TCP_ADDR_INFO`（`REQ` / `ANS` / `NONE`） | P1b |
| `src/protocol_auth.c` | `send_ack()` 临时携带能力位；`ack_h()` 后按条件发 `TCP_ADDR_INFO REQ` | P1a / P1b |
| `src/protocol_key.c` | `req_key_ext_h()` 新增 `case SPTPS_CTRL (200):` 解码并交付 `sptps_receive_data()` | P1b |
| `src/net.h` | `PKT_CTRL = 8` | P1b |
| `src/net_packet.c` | `send_ctx_t`（加密前分类 / `SPTPS_CTRL` 强制 meta TCP / 路径固定）；`receive_sptps_record` 精确匹配 `PKT_CTRL`；`try_tx` 触发；`PreferTCP` 与调度器接入 | P1a / P1b / P1c / P3 |
| `src/net_setup.c`、`src/tincctl.c`、`src/info.c`、`src/node.c` | 新配置项、`ReplayWindow` 自动提升、`tinc info` / `tinc dump paths` | P1 起 |
| `src/transport.{c,h}`、`src/endpoint.{c,h}`、`src/websocket.{c,h}`、`src/sha1.{c,h}`、`src/tls.{c,h}`（新） | 事件驱动传输层、`endpoint_t` 模型、RFC 6455、同端口嗅探、TLS | P2 |
| `src/sptps.{c,h}` | `sptps_receive_data` 区分 `SPTPS_RECV_OK` / `SPTPS_RECV_DUP` / `SPTPS_RECV_ERR` | P3 |
| `src/multipath.{c,h}`（新） | 发送方 `path_id` 映射、probe-only 无偏丢包、UDP AIMD（含 `degraded` 恢复）、TCP 队列控制、flowlet、防乒乓、小包双发 | P3 |
| `meson.build`、`meson_options.txt`、`doc/` | 构建、`-Dtls` 选项与手册 | 各阶段 |
| `test/unit/test_tdc1_parser.c`、`test_pathctl_tlv.c`（新） | 解析器单元测试与 fuzz 语料 | P1a / P1b |
| `test/integration/datachannel.py`、`tcp_punch.py`、`websocket.py`、`multipath.py`（新） | netns 集成测试 | 各阶段 |

---

## 12. 测试方案

### 12.1 解析器单元测试与 Fuzz（P1a / P1b）

新增 `test/unit/test_tdc1_parser.c` 与 `test/unit/test_pathctl_tlv.c`，覆盖：
- 超长 `TDC1` 前导行（>256B）、非法 `session_id_hex`（非 16 位 / 大写 / 非法字符）、非法 `mode`；
- 逐字节（1 byte）半包嗅探与半帧接收；
- **SPTPS 最后一条握手 record 与第一条 raw 帧合并在同一次 `read()` 的 tail-byte 移交**；
- `kind=0` `len < 12` / `len > MAX_DC_PAYLOAD`、`kind=1` `len != 13`、未知 `kind`；
- 三种角色（`DIRECT` / `TRUNK_SERVER` / `TRUNK_CLIENT`）下的合法与伪造 `from_id`/`to_id` 矩阵；
- `PKT_CTRL` TLV 截断、越界、未知 TLV 跳过、单值 TLV 重复拒绝、超过 8 个候选地址拒绝、IPv6 `fe80::/10` 过滤；
- `uint32_t` 计数器环绕模运算测试。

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
| P1a：公网直连 `TDC1` + 中心 Trunk 中继 `A -> center -> B` | 同主机已有 meta 连接无 `EADDRNOTAVAIL`；开启 `Compression = 10` 双向收发正常；A 伪造 `from_id = X` 发往 center 被丢弃；B 在 `DC_ROLE_TRUNK_CLIENT` 正确接收并解密 `from_id = A` |
| P1b：NAT ↔ NAT 同时连接（含 UDP 10% 丢包干扰） | **重复 20 次至少 19 次在 10 秒内打通**；抓包确认 `PUNCH_*` 经 `SPTPS_CTRL(200)` 全程走 meta TCP，打通后数据不经 center；双边同时发起交叉到 `CONNECTING` 时正确收敛为单通道 |
| P1b：出站 `Proxy = http` 连 center | 不发送 `TCP_ADDR_INFO REQ`，映射表不被代理出口地址污染 |
| P1b：端口随机化 NAT 回落 & 4+ 节点 `AutoConnect = yes` | 回落到 `DC_ROLE_TRUNK_CLIENT` 不断流；`ConnectTo = center` 不被 AutoConnect 断开 |
| P1b：新旧混合网络（旧版做 center 中继） | 新连旧不污染能力位；旧版 center 原样转发 `REQ_KEY ... 200` 令新↔新成功打洞；误发 `200` 给旧版终点不断线 |
| P1c：UDP 限速 100 KB/s + `PreferTCP = yes` | `iperf3` 吞吐接近 TCP 链路能力，无 PING 超时 |
| P2：只放行 80/443 / 经 nginx 反代 | `ws://`/`wss://` 正常建 meta 与 `TDC1`，反代收到 `TCP_ADDR_INFO REQ` 回 `NONE` |
| P3：UDP 限速 + 10% 丢包 | `PATH_PING` 固定走目标路径；`PATH_REPORT` 按发送方 `path_id` 精确映射；UDP 收敛至 ~85 KB/s，其余溢出到 TCP；双发小包不触发重协商且不偏置丢包率；QoS 解除后按 `degraded` 退出条件恢复 |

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
| **P1a** | `OPTION_DATACHANNEL`、`TDC1` 前导行/半包嗅探、SPTPS 认证与 tail-byte 移交、三角色方向感知帧绑定、公网直连与中心 Trunk、临时端口防冲突、保活与调优 | `test_tdc1_parser` + `datachannel.py` 全通过 |
| **P1b** | `OPTION_TCPPUNCH`、端口复用与源 IP 绑定、`TCP_ADDR_INFO REQ/ANS/NONE`、`REQ_KEY SPTPS_CTRL(200)`、`PKT_CTRL` TLV 与全非 ACTIVE 冲突状态机、同时连接（`EADDRNOTAVAIL` + tarpit 有界配额） | `test_pathctl_tlv` + `tcp_punch.py` 全通过（20 次至少 19 次 ≤ 10s 打通） |
| **P1c** | `PreferTCP = yes/no`、指数退避与映射变更重建、`tinc info`、Windows/macOS/Android 适配与文档 | UDP 限速 100 KB/s 场景吞吐达标 |
| **P2** | 事件驱动 `transport_t`、`endpoint_t` 模型、RFC 6455、同端口递归嗅探、nginx 反代、TLS | `websocket.py` 通过 |
| **P3** | 先做测量原型（发送方 `path_id` 绑定 + `PATH_PING` 固定路径 + `sptps` 重复包区分 + probe-only 无偏丢包 + UDP AIMD），验证无误后再接完整调度器 | `multipath.py` 通过 |
| **P4** | `DataChannelStreams`（按 NAT 区分）、CDN 适配、可选重排与 FEC | 按需交付 |

---

## 14. 风险与对策

| 风险 | 对策 |
|------|------|
| 对称 NAT / CGNAT 打不通 | 退避回落到中心 `DC_ROLE_TRUNK_CLIENT`；P2 WebSocket 保证严格防火墙下可达 |
| 四元组冲突导致建连失败 | §4.2 明确区分共享 `Port`（同源 IP）与临时端口；尝试器在 `EADDRNOTAVAIL`/`EADDRINUSE` 后安全返回或 `continue` |
| 跨中继信令误走丢包 UDP | 走 `REQ_KEY ... SPTPS_CTRL(200)`，原版/新版中继均原样经 meta TCP 逐跳转发，叠加幂等重传 |
| 握手与首条 raw 帧粘连 | `dc_receive()` 在 `DC_HANDSHAKING -> DC_ACTIVE` 切换后立即将剩余 tail bytes 喂给 `dc_parse_raw_frames()` |
| 出站代理污染 NAT 映射 | `TCP_ADDR_INFO` 改为客户端主动请求（`proxytype == PROXY_NONE` 才发） |
| 混合拓扑图重算引起能力位抖动 | 仅 `send_ack()` 临时携带 + 节点级 `cap_confirmed` 缓存 + `SPTPS_CTRL(200)` 误发安全 |
| TCP-over-TCP 性能塌陷 | 数据通道按目标时延限队列 + 尾丢弃 + BBR；UDP 正常时优先 UDP |
| 跨路径乱序与单流乒乓 | 加密前分类 + flowlet + 500ms 切换冷却 + 禁止向 `degraded` UDP 溢出 + 调大 `ReplayWindow` |
| Windows 端口复用与事件循环差异 | 监听绑定具体内网 IP；P1c 单独在 Windows 验证 |

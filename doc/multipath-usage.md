# 多路径传输功能使用指南

本文档面向使用者，说明 tinc `tcp` 分支实现的 TDC1 数据通道、TCP 打洞、WebSocket/TLS 传输与路径测量功能的开启方式、默认行为与观测命令。设计细节见 `multipath-websocket-design.md`，配置项完整参考见 `tinc.conf(5)` man 页。

## 1. 是自动的吗？——默认行为

**是，核心功能默认全部自动开启，零配置即可用：**

| 功能 | 配置项 | 默认值 | 默认行为 |
|------|--------|--------|----------|
| 数据通道 | `DataChannel` | `auto` | 自动维护到 `ConnectTo` 邻居的 Trunk 通道 |
| TCP 打洞 | `TCPHolePunch` | `yes` | UDP 长期不通或 `PreferTCP` 时按需自动打洞 |
| 路径测量 | `Multipath` | `yes` | 自动与支持的邻居交换 PATH_PING/REPORT 测量 |
| WebSocket 接收 | `WebSocket` | `yes` | 监听端口自动嗅探 ws/wss/meta/TDC1 |
| 多路径调度 | `MultipathMode` | `single` | 保守单路径（测量但不跨路径并发） |

两端都是新版本时，能力位（`OPTION_DATACHANNEL`/`OPTION_TCPPUNCH`/`OPTION_MULTIPATH`）在 meta 连接 ACK 中**自动协商**，无需任何手工配置。与旧版本节点混布时自动回退到原有行为。

## 2. 典型场景配置

### 2.1 公网中心 + NAT 叶子（Trunk 中继，最常用）

中心节点（公网）无需特殊配置。叶子节点：

```ini
# /etc/tinc/vpn/tinc.conf（叶子）
Name = leaf1
ConnectTo = center
```

默认 `DataChannel=auto` 下，叶子会自动向 center 建立 Trunk 数据通道；leaf1 ↔ leaf2 的流量经 center 的 TDC1 中继转发，不再依赖 UDP 打洞成功。

### 2.2 双 NAT 节点直连（TCP 打洞）

```ini
# 两端 tinc.conf（均为默认值，可省略）
TCPHolePunch = yes      # 按需打洞；always 表示主动保持直连通道
```

打洞在 `auto` 模式下也会自动触发（UDP 长时间不通且有流量时），并自动建立 direct 数据通道——NAT 环境下 direct 通道只能通过打洞建立。
若希望对**公网可达**的邻居主动直连拨号（不经打洞），可设 `DataChannel=yes`。
打洞期间已就绪的 Trunk 通道立即兜底，业务不中断。

### 2.3 UDP 被限速/丢包（优先 TCP）

```ini
PreferTCP = yes         # 可全局或写在 hosts/<node> 按节点覆盖
```

数据通道建立后流量立即走 TCP；打洞会自动触发以争取直连 TCP。

### 2.4 严格防火墙（仅 80/443 出站，WebSocket/TLS）

```ini
# 服务端 tinc.conf
TLSCertFile = /etc/tinc/vpn/cert.pem
TLSKeyFile = /etc/tinc/vpn/key.pem

# 客户端 hosts/server
Address = wss://vpn.example.com
WebSocketCAFile = /etc/tinc/vpn/ca.pem   # 或系统 CA
```

同一监听端口自动嗅探 meta/WebSocket/TLS/TDC1，无需单独开端口。`WebSocketInsecure=yes` 仅限调试，会输出显著警告。

### 2.5 反向代理部署（nginx/Caddy 终结 TLS）

nginx/Caddy 终结 TLS 并 `proxy_pass` 到 tinc 监听端口时：

```ini
# tinc.conf：信任反代源地址后才采信 X-Forwarded-For 做日志观测
WebSocketTrustProxy = 127.0.0.0/8
```

- 未配置 `WebSocketTrustProxy`（默认）时 `X-Forwarded-For` 一律忽略——这是 fail-closed 行为，防止伪造。
- 采信后以 NOTICE 日志行记录 XFF 最左条目（`Using X-Forwarded-For address ...`），便于诊断真实客户端来源。
- 注意：该选项**仅影响日志观测**，连接的承载地址始终保持为传输层真实对端（反代）。XFF 是客户端可控文本，
  若用于连接地址管理会被伪造/不可达地址污染拨号缓存——实现上有意不做此类覆写。
  经反代的连接也不会参与 TCP 打洞地址观测（`TCP_ADDR_INFO` 对 ws 连接本就保守禁用）。
- CIDR 前缀严格校验：`10.0.0.0/foo`、`/0` 之外的非数字/越界前缀一律拒绝，错误配置不会扩大信任范围。

### 2.6 出站代理（HTTP CONNECT / SOCKS5）+ WebSocket 组合

所有出站连接（meta 与派生 TDC1 数据通道）的传输层按统一顺序组合：

```
WebSocket -> TLS(仅 wss) -> Proxy(可选) -> raw TCP
```

代理协商（CONNECT/SOCKS 握手）在传输层独立完成，**任何协议字节（meta/TDC1 前导）在链路就绪前不会发出**——这保证了经代理时不会泄露 tinc 协议特征。

```ini
# tinc.conf（客户端）
Proxy = socks5 127.0.0.1 1080 user pass    # 或 http / socks4
# hosts/server
Address = wss://vpn.example.com            # CONNECT 目标即 ws 端点
```

行为要点：

- `Proxy` 与 `ws://`/`wss://` 地址自由组合；CONNECT/SOCKS 目标就是 WebSocket 端点。
- TDC1 派生数据通道与 meta 走完全相同的链——代理环境下数据通道不会"绕过代理直连"导致失败。
- `exec` 类型代理是进程管道、无法复制到多条通道：**仅 meta 使用 exec 代理**，数据通道回退直连或 Trunk（日志有明确提示）。
- `socks4a` 被显式拒绝：tinc 在拨号前已本地解析目标主机名，socks4a 与 socks4 无区别。
- socks5 支持匿名与用户名/密码认证；有凭据时**不允许降级**到匿名协商。

## 3. 观测与查询命令

### 3.1 如何确认 TCP 打洞成功？

**方法一：`tinc info <节点>`（推荐，人类可读）**

```
tinc -n vpn info leaf2
```

输出中关注三段：

```
DataChannel:  direct stream 0 active rx 1024 bytes tx 2048 bytes queue 0 tx_drops 0 rx_drops 0
TCP punch:    active initiator leaf1 sid 3f2a9104 failures 0
TCP mapping:  v4 203.0.113.5 port 41023 NAT hint endpoint-independent
```

- `TCP punch: active` —— **打洞会话处于成功状态**，`sid` 非零即为打洞建立的会话；
- `DataChannel: direct ... active` —— 直连数据通道已建立（NAT 环境下 direct 通道只能通过打洞建立）；
- `TCP mapping` —— 对端观测到的本端公网映射地址与 NAT 类型提示：
  `direct-public`（公网直连）、`endpoint-independent`（NAT1 型，打洞成功率高）、
  `symmetric-likely`（疑似对称 NAT，打洞成功率低）、`unknown`。

**方法二：`tinc dump punch`（机器可读）**

```
tinc -n vpn dump punch
```

```
SESSION leaf2 active 3f2a9104 0 leaf1 0
MAPPING leaf2 4 203.0.113.5 41023 2
```

字段依次为：`SESSION <对端> <状态> <session_id十六进制> <失败次数> <发起方> <退避截止unix时间>`。
状态机：`req_sent → connecting → handshaking → active`；`active` 即打洞成功。失败进入 `failed` 并指数退避。
`MAPPING` 行为 `<观测者> <地址族> <观测到的IP> <端口> <NAT提示数值>`（1=direct-public，2=endpoint-independent，3=symmetric-likely，0=unknown）。

**方法三：`tinc dump datachannels`（全部数据通道）**

```
tinc -n vpn dump datachannels
```

```
leaf2 direct active 0 0 84 188 0 0 1796454130
center trunk-client active 0 0 4096 8192 0 0 1796454100
```

字段：`<对端> <角色> <状态> <流编号> <排队字节> <rx字节> <tx字节> <rx丢弃> <tx丢弃> <建立时间>`。
角色含义：`direct` 直连；`trunk-client` 本端作为叶子连到中心；`trunk-server` 本端作为中心服务叶子。

### 3.2 路径测量观测（P3）

```
tinc -n vpn dump paths
```

```
PATH leaf2 udp-direct path_id=0 tx_probe=41 rtt=0.3ms loss1s=0.0% loss4s=0.0% rate=1116B/s rx_epoch=2
```

字段：`PATH <对端> <路径类型> path_id tx_probe（单向探测发送计数）rtt（平滑RTT）
loss1s/loss4s（1s/4s 双尺度滑窗丢包率，样本不足时前缀 `n/a:`，设计上的保守口径）
rate（对端报告的业务速率）rx_epoch（接收 epoch，通道重连后递增）`
limit（AIMD 速率限制状态与值）degraded（UDP 降级标记）verdict（对端 REORDER 判级）。

行尾的两个语义标注不是测量值：

- `trunk: unmeasured (composite)`——本端存在经中心中继到该对端的活跃 Trunk 通道。
  **Trunk 不参与路径测量**：它是端到端复合路径（A→center→B），RTT 混合两段链路与中继
  队列、丢包点不可归因，与 direct 链路质量不可比，因此作为未测量兜底路径照常承载业务，
  但不会出现在 `tdc1-sN` 测量行中，也不参与实验调度的权重竞争。
- `meta: control-only`——meta TCP 是控制面（认证/密钥/PATH_REPORT 本身经此传输），
  同样不作为可调度测量路径；控制面 RTT 由 meta 保活独立维护。

换言之：**测量覆盖 = UDP direct + TDC1 direct stream**；Trunk 与 meta 是语义边界明确的
非测量路径，这是设计决定而非缺失。

### 3.3 日志诊断

以 `-d5` 运行可看到关键事件：

```
Established direct data channel with leaf2        # 直连通道建立——NAT 环境下即打洞成功的标志
Established trunk-client data channel with center
Sending packet from leaf1 (...) to leaf2 (...) via TDC1   # 流量实际走数据通道
```

注意打洞成功本身没有独立日志行；`Established direct data channel`（NAT 场景）与
`tinc info` 中的 `TCP punch: active` 是确认依据。

## 4. 并行多流（P4）

```ini
DataChannelStreams = 4    # 1-8，默认 1；可写 hosts/<node> 按节点覆盖
```

并行流使用独立本地临时端口，发送时按最少排队字节自动均衡。NAT3↔NAT3 场景直连仍限 1 条流，额外流自动走中心 Trunk。`dump datachannels` 中同一对端会出现多条 `stream 0..N-1` 的 active 记录。

## 5. 常见问题

**Q: 什么都不配，打洞会发生吗？**
A: 默认 `TCPHolePunch=yes` 是**按需**模式：只在 UDP 持续不通（约 3 倍探测周期）或 `PreferTCP=yes` 且有流量时触发。若想始终保持直连 TCP 通道，用 `TCPHolePunch=always`。

**Q: 如何关闭数据通道/测量？**
A: `DataChannel=no` 完全禁用；`Multipath=no` 关闭测量探测。

**Q: 打洞一直失败怎么看原因？**
A: `tinc info <节点>` 中 `failures` 计数与 `backoff` 剩余时间；`TCP mapping` 的 NAT hint 若显示 `symmetric-likely`（疑似对称 NAT），打洞成功率低，流量会自动走中心 Trunk 兜底。

**Q: `MultipathMode=adaptive` 可以用吗？**
A: 目前是实验原型：重排反馈（PATH_REORDER）尚未实现，按设计会**安全降级为单路径**并输出告警。正式跨路径并发默认关闭。

#!/usr/bin/env python3

"""P3 §6.3/§12.2 验收：UDP 限速 100KB/s + 10% 丢包下 AIMD 收敛与 QoS 解除后恢复。

拓扑：两节点 localhost 直连，DataChannel=no（UDP 为唯一业务路径，纯粹验证 AIMD）。
用 tc prio+u32 将 lo 上 UDP 导入 tbf(800kbit)+netem(loss 10%) 整形——仿真设计
动机场景（UDP 被 QoS 限速 ~100KB/s 且丢包）。TCP meta 不受影响。

验收点（设计 §12.2 P3 行）：
1. 滑窗丢包有效化后 AIMD 激活 rate_limit 并收敛到整形链路可维持的水平
2. 接收端实测吞吐有界且不崩溃（令牌桶尾丢弃而非无界排队）
3. QoS 解除后按 degraded 退出条件恢复吞吐
"""

import subprocess as subp
import threading
import time
import typing as T

from testlib import cmd, external as ext, template, util
from testlib.log import log
from testlib.proc import Script, Tinc
from testlib.test import Test

util.require_root()
util.require_command("ip", "netns", "list")
util.require_command("tc", "-V")
util.require_path("/dev/net/tun")

MASK = 24
IP_A = "192.168.61.1"
IP_B = "192.168.61.2"
BLAST_PORT = 17301
BLAST_RATE_KBS = 300  # 发送速率 300KB/s，远超整形 100KB/s—— AIMD 必须收敛


def sh(*args: str) -> None:
    subp.run(args, check=True)


def tc_setup() -> None:
    """lo 上 UDP 进入 tbf 100KB/s + netem 10% 丢包；其余流量（TCP meta）不受影响。"""
    sh("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio")
    sh("tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip",
       "u32", "match", "ip", "protocol", "17", "0xff", "flowid", "1:3")
    sh("tc", "qdisc", "add", "dev", "lo", "parent", "1:3", "handle", "30:",
       "tbf", "rate", "800kbit", "burst", "16k", "latency", "50ms")
    sh("tc", "qdisc", "add", "dev", "lo", "parent", "30:", "handle", "40:",
       "netem", "loss", "10%")


def tc_teardown() -> None:
    subp.run(["tc", "qdisc", "del", "dev", "lo", "root"], check=False,
             stdout=subp.DEVNULL, stderr=subp.DEVNULL)


class UdpBlast:
    """netns 内 UDP 流量发生器：发送方定速 blast，接收方统计每秒字节数。"""

    RX_SCRIPT = r"""
import socket, threading, time
rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
rx.bind(("0.0.0.0", %d))
rx.settimeout(2.0)
count = 0
running = True
def drain():
    global count
    while running:
        try:
            data, _ = rx.recvfrom(2048)
            count += len(data)
        except socket.timeout:
            pass
t = threading.Thread(target=drain, daemon=True)
t.start()
while True:
    time.sleep(1.0)
    print(count, flush=True)
    count = 0
""" % BLAST_PORT

    TX_SCRIPT = r"""
import socket, time
tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
payload = b"x" * 1024
interval = len(payload) / (%d * 1024.0)  # 每包间隔实现定速
dst = ("%s", %d)
while True:
    tx.sendto(payload, dst)
    time.sleep(interval)
"""

    def __init__(self, rx_ns: str, tx_ns: str, dst_ip: str):
        rx_src = self.RX_SCRIPT
        tx_src = self.TX_SCRIPT % (BLAST_RATE_KBS, dst_ip, BLAST_PORT)
        self.rx_proc = subp.Popen(
            ["ip", "netns", "exec", rx_ns, "python3", "-c", rx_src],
            stdout=subp.PIPE, stderr=subp.DEVNULL, text=True)
        self.tx_proc = subp.Popen(
            ["ip", "netns", "exec", tx_ns, "python3", "-c", tx_src],
            stdout=subp.DEVNULL, stderr=subp.DEVNULL)
        self.samples: T.List[int] = []
        self._lock = threading.Lock()
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        assert self.rx_proc.stdout
        for line in self.rx_proc.stdout:
            try:
                with self._lock:
                    self.samples.append(int(line.strip()))
            except ValueError:
                pass

    def recent_kbs(self, window: int = 3) -> float:
        """最近 window 秒平均接收 KB/s。"""
        with self._lock:
            tail = self.samples[-window:]
        if not tail:
            return 0.0
        return sum(tail) / len(tail) / 1024.0

    def stop(self) -> None:
        for p in (self.tx_proc, self.rx_proc):
            p.kill()
        for p in (self.tx_proc, self.rx_proc):
            p.wait()


def start_node(node: Tinc) -> None:
    new_script = Script.TINC_UP.name not in node._scripts
    if new_script:
        node.add_script(Script.TINC_UP)
    tinc_up = node[Script.TINC_UP]
    node.cmd("start", "--logfile", node.sub("log"), "-d5")
    tinc_up.wait()
    if new_script:
        tinc_up.disable()

    node._port = node.read_port()
    node.cmd("set", "Port", str(node._port))


def init_node(ctx: Test, ip_addr: str) -> Tinc:
    node = ctx.node()
    assert ext.netns_add(node.name)
    node.cmd(stdin=f"""
        init {node}
        set Port 0
        set Subnet {ip_addr}
        set Interface {node}
        set Address localhost
        set AutoConnect no
        set DataChannel no
        set Multipath yes
    """)
    node.add_script(Script.TINC_UP, template.make_netns_config(node.name, ip_addr, MASK))
    return node


def dump_paths(node: Tinc) -> str:
    out, _ = node.cmd("dump", "paths")
    return out


def parse_limit(out: str) -> int:
    """解析 limit=on(N) 中的速率值；off 返回 0。"""
    for token in out.split():
        if token.startswith("limit=on("):
            try:
                return int(token[len("limit=on("):].rstrip(")"))
            except ValueError:
                pass
    return 0


def wait_for(node: Tinc, pred, timeout: float, desc: str) -> str:
    deadline = time.monotonic() + timeout
    out = ""
    while time.monotonic() < deadline:
        out = dump_paths(node)
        if pred(out):
            return out
        time.sleep(0.5)
    raise AssertionError(f"timeout waiting {desc}: {out!r}")


def test_aimd_convergence_and_recovery(ctx: Test) -> None:
    blast = None
    try:
        foo = init_node(ctx, IP_A)
        bar = init_node(ctx, IP_B)

        foo.add_script(bar.script_up)
        start_node(foo)
        cmd.exchange(foo, bar)
        bar.add_script(foo.script_up)
        bar.cmd("add", "ConnectTo", foo.name)
        start_node(bar)
        foo[bar.script_up].wait()
        bar[foo.script_up].wait()

        # 持续 UDP blast：foo netns -> bar VPN IP，提供活跃业务流量。
        blast = UdpBlast(bar.name, foo.name, IP_B)
        log.info("UDP blast started at %d KB/s nominal", BLAST_RATE_KBS)

        # 测量预热：滑窗有效化（活跃流量下 20/s 探测，数秒内达标）。
        out = wait_for(foo, lambda o: "loss4s=" in o and "loss4s=n/a" not in o,
                       15.0, "loss window validity")
        log.info("measurement warm: %s", out.strip())

        # ---- 阶段 1：施加 UDP 整形（100KB/s + 10% 丢包）----
        tc_setup()
        log.info("tc shaping applied: tbf 100KB/s + netem loss 10%% on UDP")

        # AIMD 应激活限速（loss 10% > UDPLossHigh 5%）。
        out = wait_for(foo, lambda o: "limit=on" in o, 20.0, "AIMD rate limit activation")
        log.info("aimd active: %s", out.strip())

        # 收敛观察期：rate_limit 应落在整形链路可维持的合理区间（40-120KB/s），
        # 且实测吞吐有界——不得超过整形太多，也不得崩溃到零。
        time.sleep(6.0)
        out = dump_paths(foo)
        limit = parse_limit(out)
        kbs = blast.recent_kbs()
        log.info("shaped steady: limit=%d B/s measured=%.1f KB/s paths: %s", limit, kbs, out.strip())

        if not (30 * 1024 <= limit <= 130 * 1024):
            raise AssertionError(f"rate_limit {limit} not converged near shaped capacity (30-130KB/s)")
        if not (10.0 < kbs < 130.0):
            raise AssertionError(f"shaped throughput {kbs:.1f} KB/s out of expected bounds (10-130)")

        # ---- 阶段 2：QoS 解除，按 degraded 退出条件恢复 ----
        tc_teardown()
        log.info("tc shaping removed; expecting recovery")

        # 恢复判定：loss 回落后 good_periods 积累，吞吐显著回升。
        deadline = time.monotonic() + 25.0
        recovered = False
        while time.monotonic() < deadline:
            kbs = blast.recent_kbs()
            if kbs > 150.0:
                recovered = True
                break
            time.sleep(1.0)

        out = dump_paths(foo)
        log.info("after recovery: %.1f KB/s paths: %s", blast.recent_kbs(), out.strip())
        if not recovered:
            raise AssertionError(f"throughput did not recover after QoS removal: {blast.recent_kbs():.1f} KB/s")

        log.info("AIMD convergence and recovery acceptance passed")
    finally:
        if blast:
            blast.stop()
        tc_teardown()


with Test("UDP AIMD convergence under netem shaping") as context:
    test_aimd_convergence_and_recovery(context)

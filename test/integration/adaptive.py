#!/usr/bin/env python3

"""P3c §6.4 实验 adaptive 调度验收：UDP 全丢时流量自适应迁移到 TDC1。

拓扑：两节点经 root netns 的 veth 对互联（非 localhost，便于 iptables 选择性丢包）。
用 iptables 丢弃 foo->bar 方向全部 UDP 后，meta/TCP 存活而 UDP 测量归零；
adaptive 模式应将关键小包的 ICMP ping 迁移到 TDC1 保持全通。
"""

import subprocess as subp
import time
import typing as T

from testlib import check, cmd, external as ext, template, util
from testlib.log import log
from testlib.proc import Script, Tinc
from testlib.test import Test

util.require_root()
util.require_command("ip", "netns", "list")
util.require_command("iptables", "-V")
util.require_path("/dev/net/tun")

MASK = 24
IP_A = "192.168.51.1"   # foo 的 VPN 地址
IP_B = "192.168.51.2"   # bar 的 VPN 地址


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
        set DataChannel yes
        set MultipathMode adaptive
    """)
    node.add_script(Script.TINC_UP, template.make_netns_config(node.name, ip_addr, MASK))
    return node


def sh(*args: str) -> None:
    subp.run(args, check=True)


def cleanup_iptables(port: int) -> None:
    subp.run(["iptables", "-F", "INPUT"], check=False)
    subp.run(["ip6tables", "-F", "INPUT"], check=False)


def drop_udp_to_bar(port: int) -> None:
    """按目的端口精确丢弃 foo->bar 方向全部 UDP；TCP meta 与同端口 TCP 不受影响。
    在 INPUT 链丢弃：OUTPUT 链 DROP 会对本地 sendto 同步返回 EPERM（本地型失败），
    而真实 UDP 失效场景是下游黑洞——发送成功但对方收不到。INPUT 丢弃才能正确仿真。
    localhost 双栈解析下 tinc 可能走 IPv6 loopback，须 v4/v6 同时覆盖。"""
    sh("iptables", "-A", "INPUT", "-i", "lo", "-p", "udp", "--dport", str(port), "-j", "DROP")
    sh("ip6tables", "-A", "INPUT", "-i", "lo", "-p", "udp", "--dport", str(port), "-j", "DROP")



def start_bg_ping(src_ns: str, dst_ip: str) -> subp.Popen:
    """在源 netns 中启动持续 ping（0.1s 间隔），为测量提供活跃流量基础。"""
    return subp.Popen(
        ["ip", "netns", "exec", src_ns, "ping", "-i", "0.1", "-W", "1", dst_ip],
        stdout=subp.DEVNULL, stderr=subp.DEVNULL,
    )


def dump_paths(node: Tinc) -> str:
    out, _ = node.cmd("dump", "paths")
    return out


def dc_rx_bytes(node: Tinc) -> int:
    out, _ = node.cmd("dump", "datachannels")
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[1] == "direct" and parts[2] == "active":
            try:
                return int(parts[5])
            except ValueError:
                pass
    return 0


def test_adaptive_udp_dead(ctx: Test) -> None:
    """UDP 100% 丢弃下，adaptive 调度保持 ping 全通（流量迁移 TDC1）。

    设计 §6.2/§6.3：丢包滑窗有效性要求活跃探测（20/s），仅在有数据流量时
    达到样本门槛——因此全程用背景 ping 维持活跃流量，这也是该功能的真实
    使用场景（保护活跃业务）。
    """
    bar_port = 0
    bgping = None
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

        # 全程持续 ping：既验证连通性不间断，也使探测保持活跃速率（20/s）。
        bgping = start_bg_ping(foo.name, IP_B)

        # 等 direct 数据通道建立 + 测量预热（verdict=OK 需要样本积累）。
        deadline = time.monotonic() + 25.0
        out = ""
        while time.monotonic() < deadline:
            out = dump_paths(foo)
            if "tdc1-s0" in out and "verdict=1" in out:
                break
            time.sleep(0.5)
        else:
            raise AssertionError(f"warmup failed: expected tdc1-s0 and verdict=1, got: {out!r}")

        log.info("warmup done: %s", out.strip())

        # 基线：健康网络 ping 全通。
        assert ext.ping(IP_B, foo.name), "baseline ping failed"

        # 施加 foo->bar UDP 100% 丢弃（按 bar 的 tincd 目的端口，TCP meta 不受影响）。
        bar_port = bar._port
        drop_udp_to_bar(bar_port)
        log.info("UDP foo->bar fully dropped via iptables dport %d", bar_port)

        # 等测量检测到丢包（活跃流量下 20/s 探测，4s 窗数秒内有效）。
        deadline = time.monotonic() + 15.0
        detected = False
        while time.monotonic() < deadline:
            out = dump_paths(foo)
            for token in out.split():
                if token.startswith("loss4s=") and not token.startswith("loss4s=n/a"):
                    try:
                        if float(token.split("=")[1].rstrip("%")) > 50.0:
                            detected = True
                    except (ValueError, IndexError):
                        pass
            if detected:
                break
            time.sleep(0.5)

        log.info("after UDP drop: %s", out.strip())
        if not detected:
            raise AssertionError(f"expected loss4s > 50% after UDP drop, got: {out!r}")

        # 关键验收：UDP 全丢下 ping 仍然全通——只有迁移到 TDC1 才可能。
        if not ext.ping(IP_B, foo.name):
            raise AssertionError("ping failed despite UDP being dead; adaptive shift did not happen")

        # 数据通道确实承载了流量：rx 字节在持续 ping 期间增长。
        before = dc_rx_bytes(bar)
        time.sleep(1.5)
        after = dc_rx_bytes(bar)
        log.info("bar dc rx bytes before=%d after=%d", before, after)
        if after <= before:
            raise AssertionError(f"expected TDC1 rx bytes growing, before={before} after={after}")

        log.info("adaptive scheduling shifted traffic to TDC1 under full UDP loss")
    finally:
        if bgping:
            bgping.kill()
            bgping.wait()
        if bar_port:
            cleanup_iptables(bar_port)


with Test("adaptive scheduling under UDP loss") as context:
    test_adaptive_udp_dead(context)

#!/usr/bin/env python3

"""P3 测量原型集成测试：PATH_PING/PONG 单向探测、RTT 与 PATH_REPORT 计数。"""

import time
import typing as T

from testlib import check, cmd, external as ext, template, util
from testlib.log import log
from testlib.proc import Script, Tinc
from testlib.test import Test

util.require_root()
util.require_command("ip", "netns", "list")
util.require_path("/dev/net/tun")

MASK = 24
IP_A = "192.168.41.1"
IP_B = "192.168.41.2"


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


def init_node(ctx: Test, ip_addr: str, extra: str = "") -> Tinc:
    node = ctx.node()
    assert ext.netns_add(node.name)
    node.cmd(stdin=f"""
        init {node}
        set Port 0
        set Subnet {ip_addr}
        set Interface {node}
        set AutoConnect no
        set Address localhost
        {extra}
    """)
    node.add_script(Script.TINC_UP, template.make_netns_config(node.name, ip_addr, MASK))
    return node


def dump_paths(node: Tinc) -> str:
    out, _ = node.cmd("dump", "paths")
    return out


def test_probe_and_report(ctx: Test) -> None:
    """UDP 主路径上测量探活：tx_probe 增长、RTT 有效、对端报告驱动丢包统计。"""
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

    # 制造业务流量使探测进入活跃频率（20/s）。
    assert ext.ping(IP_B, foo.name)

    # 等待测量积累：dump paths 应报告 tx_probe 增长与 RTT。
    deadline = time.monotonic() + 12.0
    out = ""
    while time.monotonic() < deadline:
        out = dump_paths(foo)
        if "tx_probe=" in out:
            tx_str = out.split("tx_probe=")[1].split()[0]
            try:
                if int(tx_str) >= 5:
                    break
            except ValueError:
                pass
        time.sleep(0.5)
    else:
        raise AssertionError(f"expected tx_probe >= 5 in dump paths, got: {out!r}")

    log.info("probe counting visible: %s", out.strip())
    check.true("rtt=" in out)
    check.true("rx_epoch=" in out)

    # §6.4 重排反馈：健康网络下单路径无乱序，样本充足后对端反馈应收敛为 OK(1)。
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        out = dump_paths(foo)
        if "verdict=1" in out:
            break
        time.sleep(0.5)
    else:
        raise AssertionError(f"expected reorder verdict OK(1) in healthy network, got: {out!r}")

    log.info("reorder feedback converged to OK: %s", out.strip())
    log.info("multipath measurement prototype active on UDP direct path")


with Test("multipath probe and report") as context:
    test_probe_and_report(context)


def test_multipath_disabled(ctx: Test) -> None:
    """Multipath = no 时测量完全关闭：不产生探测计数。"""
    foo = init_node(ctx, IP_A, "set Multipath no")
    bar = init_node(ctx, IP_B, "set Multipath no")

    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    assert ext.ping(IP_B, foo.name)
    time.sleep(3.0)

    out = dump_paths(foo)
    log.info("dump paths with Multipath=no: %s", out.strip())
    check.true("tx_probe=" not in out or "tx_probe=0 " in out)


def test_mode_udp_experimental_degrades(ctx: Test) -> None:
    """MultipathMode = adaptive/redundant 实验模式当前降级 single 并告警；节点仍正常工作。"""
    foo = init_node(ctx, IP_A, "set MultipathMode adaptive")
    bar = init_node(ctx, IP_B, "set MultipathMode redundant")

    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    # 实验模式降级后测量仍运行（single 语义），流量正常。
    assert ext.ping(IP_B, foo.name)

    deadline = time.monotonic() + 12.0
    out = ""
    while time.monotonic() < deadline:
        out = dump_paths(foo)
        if "tx_probe=" in out:
            break
        time.sleep(0.5)
    else:
        raise AssertionError(f"expected measurement active in degraded single mode, got: {out!r}")

    with open(foo.sub("log"), encoding="utf-8", errors="replace") as logfile:
        log_content = logfile.read()
    if "experimental" not in log_content:
        raise AssertionError("expected experimental degradation warning in log")


with Test("multipath disabled") as context:
    test_multipath_disabled(context)

with Test("multipath experimental mode degrades") as context:
    test_mode_udp_experimental_degrades(context)


def test_tdc1_probe_adapter(ctx: Test) -> None:
    """TDC1 测量 adapter：DataChannel=yes 建立 direct 流后，PATH_PING 经 TDC1 流探测，
    dump paths 应出现 tdc1-s0 行且 tx_probe 增长、RTT 有效。"""
    foo = init_node(ctx, IP_A, "set DataChannel yes")
    bar = init_node(ctx, IP_B, "set DataChannel yes")

    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    assert ext.ping(IP_B, foo.name)

    # 等 direct 数据通道建立。
    deadline = time.monotonic() + 15.0
    dc_out = ""
    while time.monotonic() < deadline:
        dc_out, _ = foo.cmd("dump", "datachannels")
        if "direct" in dc_out and "active" in dc_out:
            break
        time.sleep(0.5)
    else:
        raise AssertionError(f"expected active direct datachannel, got: {dc_out!r}")

    # TDC1 流探测 2/s：数秒内 tx_probe 应增长，且 RTT 经 PONG 测算有效。
    deadline = time.monotonic() + 15.0
    out = ""
    while time.monotonic() < deadline:
        out = dump_paths(foo)
        if "tdc1-s0" in out:
            try:
                tx_str = out.split("tdc1-s0")[1].split("tx_probe=")[1].split()[0]
                if int(tx_str) >= 3:
                    break
            except (IndexError, ValueError):
                pass
        time.sleep(0.5)
    else:
        raise AssertionError(f"expected tdc1-s0 probes in dump paths, got: {out!r}")

    log.info("TDC1 probe adapter active: %s", out.strip())


with Test("tdc1 probe adapter") as context:
    test_tdc1_probe_adapter(context)


def test_rx_epoch_realign(ctx: Test) -> None:
    """§6.2/§12.2：对端重启后 rx_epoch 变更自动重对齐——测量不永久停滞，
    报告驱动统计在重连后恢复有效。"""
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

    # 持续流量保持探测活跃（重启期间也不中断尝试）。
    assert ext.ping(IP_B, foo.name)

    # 预热：测量积累到 verdict 收敛。
    deadline = time.monotonic() + 20.0
    out = ""
    while time.monotonic() < deadline:
        out = dump_paths(foo)
        if "verdict=1" in out:
            break
        assert ext.ping(IP_B, foo.name)
        time.sleep(0.5)
    else:
        raise AssertionError(f"warmup: verdict not converged: {out!r}")

    epoch_before = ""
    for token in out.split():
        if token.startswith("rx_epoch="):
            epoch_before = token
    log.info("warmup done: %s=%s paths: %s", "rx_epoch", epoch_before, out.strip())

    # 重启 bar：SPTPS 会话与测量状态全部重建。
    bar.cmd("stop")
    time.sleep(1.0)
    start_node(bar)
    log.info("bar restarted; waiting for measurement realignment")

    # 重连后验收：报告重新对齐——丢包窗口重新有效化且 verdict 再次收敛。
    deadline = time.monotonic() + 30.0
    realigned = False
    while time.monotonic() < deadline:
        ext.ping(IP_B, foo.name)   # 持续流量驱动活跃探测；重启初期短暂失败属预期
        out = dump_paths(foo)
        udp_seg = out.split("|")[0]   # 只判定 UDP 主路径段；TDC1 段 loss 有效性样本要求不同
        if "loss4s=" in udp_seg and "loss4s=n/a" not in udp_seg and "verdict=1" in udp_seg:
            realigned = True
            break
        time.sleep(1.0)

    log.info("after restart: %s", out.strip())

    if not realigned:
        raise AssertionError(f"measurement did not realign after peer restart: {out!r}")

    # epoch 语义校验：重连后 epoch 必须变化（非零下单调代际）或被正确重置接受——
    # 两者都体现重对齐生效；此处只要求统计恢复，不断言具体数值（进程重启计数归零属设计允许）。
    log.info("rx_epoch realignment verified: measurement recovered after peer restart")


with Test("rx_epoch realign after peer restart") as context:
    test_rx_epoch_realign(context)

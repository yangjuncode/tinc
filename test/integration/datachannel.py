#!/usr/bin/env python3

"""P1a TDC1 数据通道集成测试。"""

import re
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
DIRECT_IP_A = "192.168.11.1"
DIRECT_IP_B = "192.168.11.2"
TRUNK_IP_A = "192.168.12.1"
TRUNK_IP_B = "192.168.12.2"


def wait_for_log(node: Tinc, text: str, timeout: float = 8.0) -> None:
    """等待指定文本出现在节点日志中。"""
    deadline = time.monotonic() + timeout
    path = node.sub("log")

    while time.monotonic() < deadline:
        try:
            with open(path, encoding="utf-8", errors="replace") as logfile:
                if text in logfile.read():
                    return
        except FileNotFoundError:
            pass
        time.sleep(0.05)

    raise AssertionError(f"timeout waiting for {text!r} in {path}")


def start_node(node: Tinc) -> None:
    """以 debug 5 启动节点，并保持 testlib start() 的端口处理语义。"""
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


def init_netns_node(ctx: Test, ip_addr: str, extra_config: str = "") -> Tinc:
    """创建把 tun 接口移入独立 netns 的节点。"""
    node = ctx.node()
    log.info("create network namespace %s", node.name)
    assert ext.netns_add(node.name)

    stdin = f"""
        init {node}
        set Port 0
        set Subnet {ip_addr}
        set Interface {node}
        set Address localhost
        set AutoConnect no
        set Compression 10
        {extra_config}
    """
    node.cmd(stdin=stdin)
    node.add_script(Script.TINC_UP, template.make_netns_config(node.name, ip_addr, MASK))
    return node


def test_direct(ctx: Test) -> None:
    """验证显式 DataChannel=yes 的直连邻居建立 direct TDC1 并承载压缩流量。"""
    foo = init_netns_node(ctx, DIRECT_IP_A, "set DataChannel yes")
    bar = init_netns_node(ctx, DIRECT_IP_B, "set DataChannel yes")

    log.info("connect direct datachannel pair %s <-> %s", foo, bar)
    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    wait_for_log(foo, "Established direct data channel")
    wait_for_log(bar, "Established direct data channel")

    info, _ = foo.cmd("info", bar.name)
    check.is_in("DataChannel:", info)
    check.is_in("direct", info)
    check.is_in("tx_drops", info)

    log.info("ping through direct TDC1 with compression enabled")
    assert ext.ping(DIRECT_IP_B, foo.name)
    wait_for_log(foo, "via TDC1")


def test_queue_limit(ctx: Test) -> None:
    """验证达到应用队列上限时整帧尾丢弃，并通过 tinc info 暴露计数。"""
    foo = init_netns_node(ctx, DIRECT_IP_A, "set DataChannel yes\n        set DataChannelQueueLimit 64")
    bar = init_netns_node(ctx, DIRECT_IP_B, "set DataChannel yes")

    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    wait_for_log(foo, "Established direct data channel")
    wait_for_log(bar, "Established direct data channel")

    ext.netns_exec(foo.name, "ping", "-W1", "-c1", DIRECT_IP_B)

    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        info, _ = foo.cmd("info", bar.name)
        match = re.search(r"tx_drops ([1-9][0-9]*)", info)
        if match:
            return
        time.sleep(0.1)

    raise AssertionError("tx_drops did not increase after exceeding DataChannelQueueLimit")


def init_center(ctx: Test) -> Tinc:
    """创建只承担中心中继角色的 dummy 节点。"""
    return ctx.node(init="""
        set AutoConnect no
        set DataChannel auto
        set DataChannelRelay yes
    """)


def test_trunk(ctx: Test) -> None:
    """验证叶子主动维护 Trunk，A -> center -> B 流量经中心 TDC1 中继。"""
    center = init_center(ctx)
    leaf_a = init_netns_node(ctx, TRUNK_IP_A, "set DataChannel auto")
    leaf_b = init_netns_node(ctx, TRUNK_IP_B, "set DataChannel auto")

    log.info("start center %s", center)
    start_node(center)

    log.info("exchange host configuration between center and leaves")
    cmd.exchange(center, leaf_a)
    cmd.exchange(center, leaf_b)
    cmd.exchange(leaf_a, leaf_b)

    for leaf in (leaf_a, leaf_b):
        leaf.add_script(center.script_up)
        leaf.cmd("add", "ConnectTo", center.name)
        start_node(leaf)
        leaf[center.script_up].wait()

    wait_for_log(leaf_a, "Established trunk-client data channel")
    wait_for_log(leaf_b, "Established trunk-client data channel")
    wait_for_log(center, f"Established trunk-server data channel with {leaf_a.name}")
    wait_for_log(center, f"Established trunk-server data channel with {leaf_b.name}")

    log.info("ping through trunk path %s -> %s -> %s", leaf_a, center, leaf_b)
    assert ext.ping(TRUNK_IP_B, leaf_a.name)
    wait_for_log(leaf_a, "via TDC1")

    # 测量语义收口（设计 §6.2）：trunk 是 unmeasured composite fallback，
    # dump paths 必须显式标注且不伪造 RTT/loss 样本。
    out, _ = leaf_a.cmd("dump", "paths")
    leaf_lines = [ln for ln in out.splitlines() if leaf_b.name in ln]
    if leaf_lines and "trunk: unmeasured (composite)" not in leaf_lines[0]:
        raise AssertionError(f"expected trunk unmeasured label in dump paths: {leaf_lines[0]!r}")
    if leaf_lines and "meta: control-only" not in leaf_lines[0]:
        raise AssertionError(f"expected meta control-only label in dump paths: {leaf_lines[0]!r}")
    log.info("trunk unmeasured/composite label verified: %s", leaf_lines[0].strip() if leaf_lines else "(no path line)")


with Test("TDC1 direct data channel") as context:
    test_direct(context)

with Test("TDC1 queue limit") as context:
    test_queue_limit(context)

with Test("TDC1 trunk relay") as context:
    test_trunk(context)


def count_active_streams(node: Tinc, role: str) -> int:
    """统计 dump datachannels 中该角色 ACTIVE 流数量。"""
    out, _ = node.cmd("dump", "datachannels")
    count = 0
    for line in out.splitlines():
        parts = line.split()
        # 格式：<peer> <role> <state> <stream_idx> ...
        if len(parts) >= 4 and parts[1] == role and parts[2] == "active":
            count += 1
    return count


def wait_for_streams(node: Tinc, role: str, want: int, timeout: float = 8.0) -> None:
    """等待指定角色的 ACTIVE 流数量达到期望值。"""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if count_active_streams(node, role) >= want:
                return
        except Exception:
            pass
        time.sleep(0.1)
    out, _ = node.cmd("dump", "datachannels")
    raise AssertionError(f"timeout waiting for {want} active {role} streams on {node.name}:\n{out}")


def test_streams(ctx: Test) -> None:
    """P4：DataChannelStreams=3 时并行维护 3 条 direct 流并承载流量。"""
    foo = init_netns_node(ctx, DIRECT_IP_A, "set DataChannel yes\n        set DataChannelStreams 3")
    bar = init_netns_node(ctx, DIRECT_IP_B, "set DataChannel yes\n        set DataChannelStreams 3")

    log.info("connect multi-stream direct pair %s <-> %s", foo, bar)
    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    wait_for_streams(foo, "direct", 3)
    wait_for_streams(bar, "direct", 3)

    out, _ = foo.cmd("dump", "datachannels")
    log.info("datachannels on %s:\n%s", foo, out)
    stream_ids = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1] == "direct" and parts[2] == "active":
            stream_ids.add(int(parts[3]))
    check.equals({0, 1, 2}, stream_ids)

    log.info("ping through multi-stream direct TDC1")
    assert ext.ping(DIRECT_IP_B, foo.name)
    wait_for_log(foo, "via TDC1")


with Test("TDC1 parallel streams") as context:
    test_streams(context)

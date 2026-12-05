#!/usr/bin/env python3

"""P2c WebSocket 集成测试：meta 连接经 ws:// 升级建立，错误路径回 404 伪装。"""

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
IP_A = "192.168.31.1"
IP_B = "192.168.31.2"


def wait_for_log(node: Tinc, text: str, timeout: float = 10.0) -> None:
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


def log_has(node: Tinc, text: str) -> bool:
    try:
        with open(node.sub("log"), encoding="utf-8", errors="replace") as logfile:
            return text in logfile.read()
    except FileNotFoundError:
        return False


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
        set DataChannel auto
        {extra}
    """)
    node.add_script(Script.TINC_UP, template.make_netns_config(node.name, ip_addr, MASK))
    return node


def set_ws_address(node: Tinc, peer: Tinc, port: int, path: str) -> None:
    """在 node 的 hosts/peer 文件中写入 ws:// 地址（替换 localhost 行）。"""
    host_file = node.sub("hosts", peer.name)
    with open(host_file, encoding="utf-8") as f:
        lines = [ln for ln in f.read().splitlines() if not ln.startswith("Address")]
    lines.append(f"Address = ws://127.0.0.1:{port}{path}")
    with open(host_file, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def test_meta_over_ws(ctx: Test) -> None:
    """ws:// 端点上 meta 连接经 HTTP Upgrade 建立并承载流量。"""
    foo = init_node(ctx, IP_A, "set WebSocketPath /tinc")
    bar = init_node(ctx, IP_B)

    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    set_ws_address(bar, foo, foo._port, "/tinc")
    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    # 服务端日志出现 WS 升级证据；若裸 TCP meta 直连则不会有此行。
    wait_for_log(foo, "WebSocket upgrade attempt")

    # meta 建立后流量可达。
    assert ext.ping(IP_B, foo.name)

    log.info("meta over WebSocket established and carries traffic")


def test_wrong_path_404(ctx: Test) -> None:
    """路径不匹配：服务端回 404 伪装页，客户端升级失败，meta 不建立。"""
    foo = init_node(ctx, IP_A, "set WebSocketPath /tinc")
    bar = init_node(ctx, IP_B)

    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    set_ws_address(bar, foo, foo._port, "/wrong")
    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)
    start_node(bar)

    # 客户端日志应见证非 101 拒绝；服务端不应出现成功升级后的 meta ID。
    wait_for_log(bar, "WebSocket upgrade rejected", timeout=10.0)
    time.sleep(2)
    check.false(log_has(foo, "became reachable"))

    log.info("wrong path correctly rejected with 404 camouflage")


def count_log(node: Tinc, text: str) -> int:
    try:
        with open(node.sub("log"), encoding="utf-8", errors="replace") as logfile:
            return logfile.read().count(text)
    except FileNotFoundError:
        return 0


def test_tdc1_over_ws(ctx: Test) -> None:
    """meta 为 ws 时数据通道同样经 ws 建立并承载流量（同端口递归分发）。"""
    foo = init_node(ctx, IP_A, "set WebSocketPath /tinc")
    bar = init_node(ctx, IP_B)

    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    set_ws_address(bar, foo, foo._port, "/tinc")
    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    # meta + TDC1 各一次升级：同端口递归嗅探分发两条 ws 连接。
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if count_log(foo, "WebSocket upgrade attempt") >= 2:
            break
        time.sleep(0.1)
    else:
        raise AssertionError("expected >=2 WebSocket upgrades (meta + TDC1)")

    # 客户端见证 dc 的 ws 升级完成并建立 trunk 数据通道。
    wait_for_log(bar, "Data channel WebSocket upgrade", timeout=8.0)
    wait_for_log(bar, "Established trunk-client data channel", timeout=8.0)
    wait_for_log(foo, "Established trunk-server data channel", timeout=8.0)

    assert ext.ping(IP_B, foo.name)
    wait_for_log(foo, "via TDC1", timeout=8.0)

    log.info("TDC1 over WebSocket established and carries traffic")


with Test("WebSocket meta upgrade") as context:
    test_meta_over_ws(context)

with Test("TDC1 over WebSocket") as context:
    test_tdc1_over_ws(context)

with Test("WebSocket wrong path 404") as context:
    test_wrong_path_404(context)


def test_xff_trust_proxy(ctx: Test) -> None:
    """XFF 采信（设计 §5.3）：源命中 WebSocketTrustProxy 时替换观测地址，未配置则忽略。"""
    # 服务端 foo 信任整个 IPv4 loopback 段（测试直连源即 127.0.0.1）。
    foo = init_node(ctx, IP_A, "set WebSocketTrustProxy 127.0.0.0/8")
    bar = init_node(ctx, IP_B)

    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    set_ws_address(bar, foo, foo._port, "/")

    # 客户端注入伪造 XFF 头（模拟反代追加）。
    host_file = bar.sub("hosts", foo.name)
    with open(host_file, "a", encoding="utf-8") as f:
        f.write("WebSocketHeader = X-Forwarded-For: 203.0.113.7\n")

    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    wait_for_log(foo, "Using X-Forwarded-For address 203.0.113.7", timeout=8.0)
    log.info("XFF accepted from trusted proxy source")


def test_xff_untrusted_ignored(ctx: Test) -> None:
    """未配置 WebSocketTrustProxy 时 XFF 一律不采信。"""
    foo = init_node(ctx, IP_A)
    bar = init_node(ctx, IP_B)

    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    set_ws_address(bar, foo, foo._port, "/")

    host_file = bar.sub("hosts", foo.name)
    with open(host_file, "a", encoding="utf-8") as f:
        f.write("WebSocketHeader = X-Forwarded-For: 203.0.113.9\n")

    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    wait_for_log(foo, "WebSocket upgrade attempt", timeout=8.0)

    if log_has(foo, "X-Forwarded-For address 203.0.113.9"):
        raise AssertionError("XFF must be ignored without WebSocketTrustProxy")

    log.info("XFF ignored without trust configuration")


with Test("XFF trusted proxy") as context:
    test_xff_trust_proxy(context)

with Test("XFF untrusted ignored") as context:
    test_xff_untrusted_ignored(context)

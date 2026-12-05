#!/usr/bin/env python3

"""P1c PreferTCP 集成测试：TCPHolePunch=yes 时由流量触发打洞，观测输出完整。"""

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
IP_A = "192.168.22.1"
IP_B = "192.168.22.2"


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
        set Compression 10
        set DataChannel auto
        set TCPHolePunch yes
        set PreferTCP yes
    """)
    node.add_script(Script.TINC_UP, template.make_netns_config(node.name, ip_addr, MASK))
    return node


def test_prefer_tcp_trigger(ctx: Test) -> None:
    """TCPHolePunch=yes + PreferTCP=yes：流量触发打洞，direct 通道承载流量。"""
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

    # PreferTCP=yes 时 try_tx 流量触发打洞；ping 提供触发流量。
    assert ext.ping(IP_B, foo.name)
    wait_for_log(foo, "Established direct data channel")
    wait_for_log(bar, "Established direct data channel")

    assert ext.ping(IP_B, foo.name)
    wait_for_log(foo, "via TDC1")

    # 观测性：info 输出打洞状态与 TCP 映射。
    info, _ = foo.cmd("info", bar.name)
    check.is_in("TCP punch:", info)
    check.is_in("active", info)

    # TCP_ADDR_INFO 由出站方（bar 持 ConnectTo）请求，映射在 bar 上以 foo 为观察者。
    binfo, _ = bar.cmd("info", foo.name)
    check.is_in("TCP punch:", binfo)
    check.is_in("TCP mapping:", binfo)
    check.is_in("NAT hint", binfo)


with Test("PreferTCP triggered punch and observability") as context:
    test_prefer_tcp_trigger(context)

#!/usr/bin/env python3

"""proxy + WebSocket 组合链集成测试（设计 §5.3 叠加 Proxy）。

矩阵覆盖：
- meta 经 HTTP CONNECT / SOCKS5 代理承载 ws 升级
- TDC1 派生拨号同样走代理链（connects 计数 >= 2 证明 meta+TDC1 双通道均经代理）
- 裸 TCP meta 经代理（netns 配置下的回归对照）

节点与代理服务器同处宿主命名空间（netns 仅承载 tun 接口），
代理监听 127.0.0.1，与 proxy.py 装置一致。
"""

import os
import subprocess
import tempfile
import time
import typing as T
from threading import Thread

from testlib import cmd, external as ext, template, util
from testlib.log import log
from testlib.proc import Script, Tinc
from testlib.test import Test
from testlib.util import random_string
from testlib import proxies
from testlib.proxies import (
    ThreadingTCPServer,
    HttpProxy,
    AnonymousSocks5Proxy,
)

util.require_root()
util.require_command("ip", "netns", "list")
util.require_path("/dev/net/tun")
util.require_command("openssl", "-version")

MASK = 24
IP_A = "192.168.32.1"
IP_B = "192.168.32.2"

USERNAME = random_string(8)
PASSWORD = random_string(8)
proxies.USERNAME = USERNAME
proxies.PASSWORD = PASSWORD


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


def count_log(node: Tinc, text: str) -> int:
    try:
        with open(node.sub("log"), encoding="utf-8", errors="replace") as logfile:
            return logfile.read().count(text)
    except FileNotFoundError:
        return 0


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
    host_file = node.sub("hosts", peer.name)
    with open(host_file, encoding="utf-8") as f:
        lines = [ln for ln in f.read().splitlines() if not ln.startswith("Address")]
    lines.append(f"Address = ws://127.0.0.1:{port}{path}")
    with open(host_file, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def set_plain_address(node: Tinc, peer: Tinc, port: int) -> None:
    host_file = node.sub("hosts", peer.name)
    with open(host_file, encoding="utf-8") as f:
        lines = [ln for ln in f.read().splitlines() if not ln.startswith("Address")]
    lines.append(f"Address = 127.0.0.1 {port}")
    with open(host_file, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


class Socks5NoAuth(AnonymousSocks5Proxy):
    """testlib 匿名 socks5 的别名（语义可读性）。"""


def run_ws_proxy_case(
    ctx: Test,
    handler: T.Type,
    proxy_args: str,
    expect_tdc1: bool,
    case_name: str,
) -> None:
    """ws 端点 + 代理的组合链通用用例。

    expect_tdc1=True 时要求 trunk 通道也建立且代理 tunnels >= 2。
    """
    foo = init_node(ctx, IP_A, "set WebSocketPath /tinc")
    bar = init_node(ctx, IP_B)

    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    set_ws_address(bar, foo, foo._port, "/tinc")
    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)

    with ThreadingTCPServer(("127.0.0.1", 0), handler) as server:
        proxy_port = server.server_address[1]
        # 代理端口在启动后才知道：写入 bar 配置（覆盖占位）
        bar.cmd("set", "Proxy", proxy_args.split()[0], f"127.0.0.1 {proxy_port}")
        worker = Thread(target=server.serve_forever)
        worker.start()

        start_node(bar)
        foo[bar.script_up].wait()
        bar[foo.script_up].wait()

        # ws 升级在服务端可见——证明 meta 字节流穿过了代理隧道到达 ws 端点
        wait_for_log(foo, "WebSocket upgrade attempt")
        assert ext.ping(IP_B, foo.name), f"{case_name}: ping over proxied ws meta failed"

        if expect_tdc1:
            wait_for_log(bar, "Established trunk-client data channel", timeout=8.0)
            wait_for_log(foo, "Established trunk-server data channel", timeout=8.0)
            wait_for_log(foo, "via TDC1", timeout=8.0)
            # meta + TDC1 至少两条 CONNECT 隧道
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and server.connects < 2:
                time.sleep(0.1)
            if server.connects < 2:
                raise AssertionError(
                    f"{case_name}: expected >=2 proxied connections (meta+TDC1), got {server.connects}"
                )
        else:
            if server.connects < 1:
                raise AssertionError(f"{case_name}: proxy saw no CONNECT tunnel")

        bar.cmd("stop")
        foo.cmd("stop")
        server.shutdown()
        worker.join()

    log.info("%s: meta over ws via proxy established (connects=%d)", case_name, server.connects)


def test_meta_ws_via_http(ctx: Test) -> None:
    """meta 经 HTTP CONNECT 代理承载 ws。"""
    run_ws_proxy_case(ctx, HttpProxy, "http placeholder", expect_tdc1=False, case_name="ws+http")


def test_tdc1_ws_via_socks5(ctx: Test) -> None:
    """meta+TDC1 均经 SOCKS5 代理承载 ws。"""
    run_ws_proxy_case(ctx, Socks5NoAuth, "socks5 placeholder", expect_tdc1=True, case_name="ws+socks5+tdc1")


def test_meta_bare_via_http(ctx: Test) -> None:
    """裸 TCP meta 经 HTTP CONNECT 代理（组合矩阵回归对照）。"""
    foo = init_node(ctx, IP_A)
    bar = init_node(ctx, IP_B)

    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    set_plain_address(bar, foo, foo._port)
    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)

    with ThreadingTCPServer(("127.0.0.1", 0), HttpProxy) as server:
        proxy_port = server.server_address[1]
        bar.cmd("set", "Proxy", "http", f"127.0.0.1 {proxy_port}")
        worker = Thread(target=server.serve_forever)
        worker.start()

        start_node(bar)
        foo[bar.script_up].wait()
        bar[foo.script_up].wait()

        assert ext.ping(IP_B, foo.name), "bare meta via http proxy: ping failed"
        if server.connects < 1:
            raise AssertionError("proxy saw no CONNECT tunnel for bare meta")

        bar.cmd("stop")
        foo.cmd("stop")
        server.shutdown()
        worker.join()

    log.info("bare meta via http proxy established (connects=%d)", server.connects)


CERT_HOST = "127.0.0.1"


def gen_cert() -> tuple:
    """生成自签名测试证书（SAN IP:127.0.0.1），复用 wss_tls.py 装置。"""
    cert_dir = tempfile.mkdtemp(prefix="wsproxy-cert-")
    cert = os.path.join(cert_dir, "cert.pem")
    key = os.path.join(cert_dir, "key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", key, "-out", cert, "-days", "2", "-nodes",
            "-subj", f"/CN={CERT_HOST}",
            "-addext", f"subjectAltName=IP:{CERT_HOST}",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def set_wss_address(node: Tinc, peer: Tinc, port: int, path: str) -> None:
    host_file = node.sub("hosts", peer.name)
    with open(host_file, encoding="utf-8") as f:
        lines = [ln for ln in f.read().splitlines() if not ln.startswith("Address")]
    lines.append(f"Address = wss://{CERT_HOST}:{port}{path}")
    with open(host_file, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def test_tdc1_wss_via_socks5(ctx: Test) -> None:
    """wss+SOCKS5 完整链 ws->tls->proxy->raw：meta+TDC1 均经代理且 TLS 验证通过。

    直接回归 gpt62 审查 Major 1：TDC1 派生拨号 TLS 曾错用 raw 绕开 proxy，
    导致代理协商不执行且 transport 对象泄漏。connects>=2 证明 meta 与 TDC1
    两条独立 CONNECT 隧道都承载完整链。
    """
    cert, key = gen_cert()
    foo = init_node(ctx, IP_A, f"""set WebSocketPath /tinc
set TLSCertFile {cert}
set TLSKeyFile {key}""")
    bar = init_node(ctx, IP_B, f"set WebSocketCAFile {cert}")

    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    set_wss_address(bar, foo, foo._port, "/tinc")
    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)

    with ThreadingTCPServer(("127.0.0.1", 0), Socks5NoAuth) as server:
        proxy_port = server.server_address[1]
        bar.cmd("set", "Proxy", "socks5", f"127.0.0.1 {proxy_port}")
        worker = Thread(target=server.serve_forever)
        worker.start()

        start_node(bar)
        foo[bar.script_up].wait()
        bar[foo.script_up].wait()

        # 服务端见证完整链：TLS 在 ws 之前终结（wss 嗅探顺序）。
        wait_for_log(foo, "TLS handshake attempt")
        wait_for_log(foo, "WebSocket upgrade")
        assert ext.ping(IP_B, foo.name), "wss+socks5: ping over proxied meta failed"

        # TDC1 派生通道同样走 proxy->tls->ws 链。
        wait_for_log(bar, "Established trunk-client data channel", timeout=8.0)
        wait_for_log(foo, "Established trunk-server data channel", timeout=8.0)
        wait_for_log(foo, "via TDC1", timeout=8.0)

        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline and server.connects < 2:
            time.sleep(0.1)
        if server.connects < 2:
            raise AssertionError(
                f"wss+socks5: expected >=2 proxied tunnels (meta+TDC1), got {server.connects}"
            )

        bar.cmd("stop")
        foo.cmd("stop")
        server.shutdown()
        worker.join()

    log.info("wss+socks5 full chain verified: meta+TDC1 via proxy with TLS validation (connects=%d)", server.connects)


with Test("meta ws via HTTP CONNECT proxy") as context:
    test_meta_ws_via_http(context)

with Test("meta+TDC1 ws via SOCKS5 proxy") as context:
    test_tdc1_ws_via_socks5(context)

with Test("bare meta via HTTP CONNECT proxy") as context:
    test_meta_bare_via_http(context)

with Test("meta+TDC1 wss via SOCKS5 proxy") as context:
    test_tdc1_wss_via_socks5(context)

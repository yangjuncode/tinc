#!/usr/bin/env python3

"""P2d TLS 集成测试：wss:// meta 经 TLS+WebSocket 建立；验证 CA/主机名/insecure 语义。"""

import os
import subprocess
import tempfile
import time
import typing as T

from testlib import check, cmd, external as ext, template, util
from testlib.log import log
from testlib.proc import Script, Tinc
from testlib.test import Test

util.require_root()
util.require_command("ip", "netns", "list")
util.require_command("openssl", "-version")
util.require_path("/dev/net/tun")

MASK = 24
IP_A = "192.168.33.1"
IP_B = "192.168.33.2"

# 端点主机为 127.0.0.1（见 websocket.py 同端口架构），证书 SAN 须含 IP:127.0.0.1。
CERT_HOST = "127.0.0.1"


def gen_cert(_ctx: Test) -> tuple:
    """生成测试 CA/服务端证书（自签名，SAN IP:127.0.0.1），返回 (cert, key) 路径。"""
    cert_dir = tempfile.mkdtemp(prefix="wss-cert-")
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


def set_wss_address(node: Tinc, peer: Tinc, port: int, path: str) -> None:
    host_file = node.sub("hosts", peer.name)
    with open(host_file, encoding="utf-8") as f:
        lines = [ln for ln in f.read().splitlines() if not ln.startswith("Address")]
    lines.append(f"Address = wss://{CERT_HOST}:{port}{path}")
    with open(host_file, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def test_wss_meta(ctx: Test) -> None:
    """wss://：TLS 握手 + WS 升级 + meta 承载流量；CA 验证通过。"""
    cert, key = gen_cert(ctx)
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
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    # 服务端见证 TLS 接入与 WS 升级；客户端见证 TLS 验证通过。
    wait_for_log(foo, "TLS handshake attempt")
    wait_for_log(foo, "WebSocket upgrade")
    assert ext.ping(IP_B, foo.name)

    log.info("wss meta established with CA verification and carries traffic")


def test_wss_untrusted_rejected(ctx: Test) -> None:
    """无 CA 覆盖时系统根证书不含自签名证书：wss 连接必须失败。"""
    cert, key = gen_cert(ctx)
    foo = init_node(ctx, IP_A, f"""set WebSocketPath /tinc
set TLSCertFile {cert}
set TLSKeyFile {key}""")
    bar = init_node(ctx, IP_B)

    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    set_wss_address(bar, foo, foo._port, "/tinc")
    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)
    start_node(bar)

    wait_for_log(bar, "certificate verify failed", timeout=10.0)
    time.sleep(2)
    check.false(log_has(foo, "became reachable"))

    log.info("untrusted self-signed certificate correctly rejected")


def test_wss_insecure(ctx: Test) -> None:
    """WebSocketInsecure=yes 调试模式放行自签名证书，并产生显著警告。"""
    cert, key = gen_cert(ctx)
    foo = init_node(ctx, IP_A, f"""set WebSocketPath /tinc
set TLSCertFile {cert}
set TLSKeyFile {key}""")
    bar = init_node(ctx, IP_B, "set WebSocketInsecure yes")

    foo.add_script(bar.script_up)
    start_node(foo)
    cmd.exchange(foo, bar)
    set_wss_address(bar, foo, foo._port, "/tinc")
    bar.add_script(foo.script_up)
    bar.cmd("add", "ConnectTo", foo.name)
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    wait_for_log(bar, "disables ALL TLS certificate verification")
    assert ext.ping(IP_B, foo.name)

    log.info("insecure debug mode works with prominent warning")


def test_wss_tdc1(ctx: Test) -> None:
    """meta 为 wss 时数据通道同样经 wss 建立并承载流量。"""
    cert, key = gen_cert(ctx)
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
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    wait_for_log(bar, "Established trunk-client data channel", timeout=8.0)
    wait_for_log(foo, "Established trunk-server data channel", timeout=8.0)

    assert ext.ping(IP_B, foo.name)
    wait_for_log(foo, "via TDC1", timeout=8.0)

    log.info("TDC1 over wss established and carries traffic")


def count_log(node: Tinc, text: str) -> int:
    try:
        with open(node.sub("log"), encoding="utf-8", errors="replace") as logfile:
            return logfile.read().count(text)
    except FileNotFoundError:
        return 0


def test_wss_reconnect_no_downgrade(ctx: Test) -> None:
    """重连不得降级为裸 meta（gpt62 审查 Major 3 回归）。

    首次 wss 连接建立后，对端裸 socket 地址会进入 recent 地址缓存
    （graph.c 连接成功即记账并持久化）。修复前重连优先命中缓存，
    wss 静默退化为无 TLS 的裸 meta——同端口嗅探会正常受理，功能看似
    正常但证书验证丢失。修复后显式 ws/wss 端点优先于一切缓存。
    """
    cert, key = gen_cert(ctx)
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
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    wait_for_log(foo, "WebSocket upgrade")
    upgrades_before = count_log(foo, "WebSocket upgrade")
    tls_before = count_log(foo, "TLS handshake")
    assert upgrades_before >= 1

    # 重启 bar：地址缓存（含首连写入的裸地址）面临真实重用决策。
    bar.cmd("stop")
    time.sleep(1.0)
    start_node(bar)
    foo[bar.script_up].wait()
    bar[foo.script_up].wait()

    assert ext.ping(IP_B, foo.name)

    # 重连必须再次经 TLS+WS 升级；若降级为裸 meta，计数不会增长。
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if count_log(foo, "WebSocket upgrade") > upgrades_before:
            break
        time.sleep(0.1)
    else:
        raise AssertionError(
            f"reconnect downgraded to raw meta: upgrades {upgrades_before} -> "
            f"{count_log(foo, 'WebSocket upgrade')}, tls {tls_before} -> {count_log(foo, 'TLS handshake')}"
        )

    log.info("reconnect stayed on wss (no silent downgrade)")


with Test("wss meta with CA verification") as context:
    test_wss_meta(context)

with Test("wss reconnect no downgrade") as context:
    test_wss_reconnect_no_downgrade(context)

with Test("TDC1 over wss") as context:
    test_wss_tdc1(context)

with Test("wss untrusted cert rejected") as context:
    test_wss_untrusted_rejected(context)

with Test("wss insecure debug mode") as context:
    test_wss_insecure(context)

#!/usr/bin/env python3

"""Test that tincd works through proxies."""

from threading import Thread

from testlib import check, cmd, path, util
from testlib import proxies
from testlib.proxies import (
    ProxyServer,
    ThreadingTCPServer,
    HttpProxy,
    Socks4Proxy,
    AnonymousSocks4Proxy,
    Socks5Proxy,
    AnonymousSocks5Proxy,
)
from testlib.proc import Tinc, Script
from testlib.test import Test
from testlib.util import random_string
from testlib.log import log
from testlib.feature import HAVE_SANDBOX

import os
import time
import typing as T
import multiprocessing.connection as mp

USERNAME = random_string(8)
PASSWORD = random_string(8)

# 共享装置使用随机凭据（类定义时的默认值需同步覆盖）
proxies.USERNAME = USERNAME
proxies.PASSWORD = PASSWORD
Socks4Proxy.username = USERNAME

def init(ctx: Test) -> T.Tuple[Tinc, Tinc]:
    """Create a new tinc node."""

    foo, bar = ctx.node(), ctx.node()
    stdin = f"""
        init {foo}
        set Address 127.0.0.1
        set Port 0
        set DeviceType dummy
    """
    foo.cmd(stdin=stdin)

    stdin = f"""
        init {bar}
        set Address 127.0.0.1
        set Port 0
        set DeviceType dummy
    """
    bar.cmd(stdin=stdin)

    return foo, bar


def create_exec_proxy(port: int) -> str:
    """Create a fake exec proxy program."""

    code = f"""
import os
import time
import multiprocessing.connection as mp

with mp.Client(("127.0.0.1", {port}), family="AF_INET") as client:
    client.send({{ **os.environ }})
"""
    return util.temp_file(code)


def test_proxy(ctx: Test, handler: T.Type[ProxyServer], user="", passw="") -> None:
    """Test socks proxy support."""

    foo, bar = init(ctx)

    if HAVE_SANDBOX:
        for node in foo, bar:
            node.cmd("set", "Sandbox", "high")

    bar.add_script(Script.TINC_UP)
    bar.start()

    cmd.exchange(foo, bar)
    foo.cmd("set", f"{bar}.Port", str(bar.port))

    with ThreadingTCPServer(("127.0.0.1", 0), handler) as server:
        _, port, *_ = server.server_address

        worker = Thread(target=server.serve_forever)
        worker.start()

        foo.cmd("set", "Proxy", handler.name, f"127.0.0.1 {port} {user} {passw}")

        foo.add_script(Script.TINC_UP)
        foo.cmd("start")
        foo[Script.TINC_UP].wait()
        time.sleep(1)

        foo.cmd("stop")
        bar.cmd("stop")

        server.shutdown()
        worker.join()


def test_proxy_exec(ctx: Test) -> None:
    """Test that exec proxies work as expected."""
    foo, bar = init(ctx)

    log.info("exec proxy without arguments fails")
    foo.cmd("set", "Proxy", "exec")
    _, stderr = foo.cmd("start", code=1)
    check.is_in("Argument expected for proxy type", stderr)

    log.info("exec proxy with correct arguments works")
    bar.cmd("start")
    cmd.exchange(foo, bar)

    with mp.Listener(("127.0.0.1", 0), family="AF_INET") as listener:
        port = int(listener.address[1])
        proxy = create_exec_proxy(port)

        foo.cmd("set", "Proxy", "exec", f"{path.PYTHON_INTERPRETER} {proxy}")
        foo.cmd("start")

        with listener.accept() as conn:
            env: T.Dict[str, str] = conn.recv()

            for var in "NAME", "REMOTEADDRESS", "REMOTEPORT":
                check.true(env.get(var))

            for var in "NODE", "NETNAME":
                if var in env:
                    check.true(env[var])

        os.remove(proxy)


if os.name != "nt":
    with Test("exec proxy") as context:
        test_proxy_exec(context)

with Test("HTTP CONNECT proxy") as context:
    proxies.stats["tx"] = 0
    test_proxy(context, HttpProxy)
    check.greater(proxies.stats["tx"], 0)

with Test("socks4 proxy with username") as context:
    proxies.stats["tx"] = 0
    test_proxy(context, Socks4Proxy, USERNAME)
    check.greater(proxies.stats["tx"], 0)

with Test("anonymous socks4 proxy") as context:
    proxies.stats["tx"] = 0
    test_proxy(context, AnonymousSocks4Proxy)
    check.greater(proxies.stats["tx"], 0)

with Test("authenticated socks5 proxy") as context:
    proxies.stats["tx"] = 0
    test_proxy(context, Socks5Proxy, USERNAME, PASSWORD)
    check.greater(proxies.stats["tx"], 0)

with Test("anonymous socks5 proxy") as context:
    proxies.stats["tx"] = 0
    test_proxy(context, AnonymousSocks5Proxy)
    check.greater(proxies.stats["tx"], 0)

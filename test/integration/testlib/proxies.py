"""共享模拟代理服务器装置：HTTP CONNECT / SOCKS4 / SOCKS5。

供 proxy.py（裸 meta 代理矩阵）与 ws_proxy.py（proxy+ws/wss 组合矩阵）复用。
服务器实例带 connects 计数器：每成功 CONNECT 一条隧道 +1，用于断言流量确实经代理。
"""

import logging
import re
import select
import socket
import struct
import typing as T
from socketserver import StreamRequestHandler, ThreadingMixIn, TCPServer
from threading import Lock

from . import check
from .log import log

# socks4
SOCKS_VERSION_4 = 4
CMD_STREAM = 1
REQUEST_GRANTED = 0x5A

# socks5
SOCKS_VERSION_5 = 5
METHOD_NONE = 0
METHOD_USERNAME_PASSWORD = 2
NO_METHODS = 0xFF
ADDR_TYPE_IPV4 = 1
ADDR_TYPE_DOMAIN = 3
CMD_CONNECT = 1
REP_SUCCESS = 0
RESERVED = 0
AUTH_OK = 0
AUTH_FAILURE = 0xFF

# 经代理转发的字节统计（各用例前清零验证流量确实过境）
stats = {"tx": 0}

# 测试用全局认证凭据（proxy.py 在 import 后覆盖为随机值）
USERNAME = "testuser"
PASSWORD = "testpass"


def send_all(sock: socket.socket, data: bytes) -> bool:
    """Send all data to socket, retrying as necessary."""

    total = 0

    while total < len(data):
        sent = sock.send(data[total:])
        if sent <= 0:
            break
        total += sent

    return total == len(data)


def proxy_data(client: socket.socket, remote: socket.socket) -> None:
    """Pipe data between the two sockets."""

    while True:
        read, _, _ = select.select([client, remote], [], [])

        if client in read:
            data = client.recv(4096)
            stats["tx"] += len(data)
            if not data or not send_all(remote, data):
                return

        if remote in read:
            data = remote.recv(4096)
            stats["tx"] += len(data)
            if not data or not send_all(client, data):
                return


def error_response(address_type: int, error: int) -> bytes:
    """Create error response for SOCKS client."""
    return struct.pack("!BBBBIH", SOCKS_VERSION_5, error, 0, address_type, 0, 0)


def read_ipv4(sock: socket.socket) -> str:
    """Read IPv4 address from socket and convert it into a string."""
    ip_addr = sock.recv(4)
    return socket.inet_ntoa(ip_addr)


def ip_to_int(addr: str) -> int:
    """Convert address to integer."""
    return struct.unpack("!I", socket.inet_aton(addr))[0]


def addr_response(address: str, port: int) -> bytes:
    """Create address response. Format:
    version    rep    rsv    atyp    bind_addr    bind_port
    """
    return struct.pack(
        "!BBBBIH",
        SOCKS_VERSION_5,
        REP_SUCCESS,
        RESERVED,
        ADDR_TYPE_IPV4,
        ip_to_int(address),
        port,
    )


class ThreadingTCPServer(ThreadingMixIn, TCPServer):
    """TCPServer which handles each request in a separate thread.

    connects 计数每成功建立一条 CONNECT 隧道 +1（线程安全）。
    """

    daemon_threads = True

    def __init__(self, *args: T.Any, **kwargs: T.Any) -> None:
        super().__init__(*args, **kwargs)
        self.connects = 0
        self._lock = Lock()

    def count_connect(self) -> None:
        with self._lock:
            self.connects += 1


class ProxyServer(StreamRequestHandler):
    """Parent class for proxy server implementations."""

    name: T.ClassVar[str] = ""

    server: ThreadingTCPServer


class HttpProxy(ProxyServer):
    """HTTP proxy server that handles CONNECT requests."""

    name = "http"
    _re = re.compile(r"CONNECT ([^:]+):(\d+) HTTP/1\.[01]")

    def handle(self) -> None:
        try:
            self._handle_connection()
        finally:
            self.server.close_request(self.request)

    def _handle_connection(self) -> None:
        """Handle a single proxy connection"""
        data = b""
        while not data.endswith(b"\r\n\r\n"):
            chunk = self.connection.recv(1)
            if not chunk:
                return
            data += chunk
        log.info("got request: '%s'", data)

        match = self._re.match(data.decode("utf-8"))
        assert match

        address, port = match.groups()
        log.info("matched target address %s:%s", address, port)

        with socket.socket() as sock:
            sock.connect((address, int(port)))
            log.info("connected to target")

            self.connection.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            self.server.count_connect()
            log.info("sent successful response")

            proxy_data(self.connection, sock)


class Socks4Proxy(ProxyServer):
    """SOCKS 4 proxy server."""

    name = "socks4"
    username = USERNAME

    def handle(self) -> None:
        try:
            self._handle_connection()
        finally:
            self.server.close_request(self.request)

    def _handle_connection(self) -> None:
        """Handle a single proxy connection."""

        version, command, port = struct.unpack("!BBH", self.connection.recv(4))
        check.equals(SOCKS_VERSION_4, version)
        check.equals(command, CMD_STREAM)
        check.port(port)

        addr = read_ipv4(self.connection)
        log.info("received address %s:%d", addr, port)

        user = ""
        while True:
            byte = self.connection.recv(1)
            if byte == b"\0":
                break
            user += byte.decode("utf-8")

        log.info("received username %s", user)
        self._check_username(user)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as remote:
            remote.connect((addr, port))
            logging.info("connected to %s:%s", addr, port)
            self._process_remote(remote)

    def _check_username(self, user: str) -> bool:
        """Authenticate by comparing socks4 username."""
        return user == self.username

    def _process_remote(self, sock: socket.socket) -> None:
        """Process a single proxy connection."""

        addr, port = sock.getsockname()
        reply = struct.pack("!BBHI", 0, REQUEST_GRANTED, port, ip_to_int(addr))
        log.info("sending reply %s", reply)
        self.connection.sendall(reply)
        self.server.count_connect()

        proxy_data(self.connection, sock)


class AnonymousSocks4Proxy(Socks4Proxy):
    """socks4 server without any authentication."""

    def _check_username(self, user: str) -> bool:
        return True


class Socks5Proxy(ProxyServer):
    """SOCKS 5 proxy server."""

    name = "socks5"

    def handle(self) -> None:
        """Handle a proxy connection."""
        try:
            self._process_connection()
        finally:
            self.server.close_request(self.request)

    def _process_connection(self) -> None:
        """Handle a proxy connection."""

        methods = self._read_header()
        if not self._authenticate(methods):
            raise RuntimeError("authentication failed")

        command, address_type = self._read_command()
        address = self._read_address(address_type)
        port = struct.unpack("!H", self.connection.recv(2))[0]
        log.info("got address %s:%d", address, port)

        if command != CMD_CONNECT:
            raise RuntimeError(f"bad command {command}")

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as remote:
                remote.connect((address, port))
                bind_address = remote.getsockname()
                logging.info("connected to %s:%d", address, port)

                reply = addr_response(*bind_address)
                log.debug("sending address '%s'", reply)
                self.connection.sendall(reply)
                self.server.count_connect()

                proxy_data(self.connection, remote)
        except OSError as ex:
            log.error("socks server failed", exc_info=ex)
            reply = error_response(address_type, 5)
            self.connection.sendall(reply)
            raise ex

    def _read_address(self, address_type: int) -> str:
        """Read target address."""

        if address_type == ADDR_TYPE_IPV4:
            return read_ipv4(self.connection)

        if address_type == ADDR_TYPE_DOMAIN:
            domain_len = self.connection.recv(1)[0]
            domain = self.connection.recv(domain_len)
            return socket.gethostbyname(domain.decode())

        raise RuntimeError(f"unknown address type {address_type}")

    def _read_command(self) -> T.Tuple[int, int]:
        """Check protocol version and get command code and address type."""

        version, command, _, address_type = struct.unpack(
            "!BBBB", self.connection.recv(4)
        )
        check.equals(SOCKS_VERSION_5, version)
        return command, address_type

    @property
    def _method(self) -> int:
        """Supported authentication method."""
        return METHOD_USERNAME_PASSWORD

    def _authenticate(self, methods: T.List[int]) -> bool:
        """Perform client authentication."""

        found = self._method in methods
        choice = self._method if found else NO_METHODS
        result = struct.pack("!BB", SOCKS_VERSION_5, choice)

        log.debug("sending authentication result '%s'", result)
        self.connection.sendall(result)

        if not found:
            log.error("auth method not found in %s", methods)
            return False

        if not self._read_creds():
            log.error("could not verify credentials")
            return False

        return True

    def _read_header(self) -> T.List[int]:
        """Get the list of methods supported by the client."""

        version, methods = struct.unpack("!BB", self.connection.recv(2))
        check.equals(SOCKS_VERSION_5, version)
        check.greater(methods, 0)
        return [ord(self.connection.recv(1)) for _ in range(methods)]

    def _read_creds(self) -> bool:
        """Read and verify auth credentials."""

        version = ord(self.connection.recv(1))

        user_len = ord(self.connection.recv(1))
        user = self.connection.recv(user_len).decode("utf-8")

        passw_len = ord(self.connection.recv(1))
        passw = self.connection.recv(passw_len).decode("utf-8")

        passed = user == USERNAME and passw == PASSWORD
        response = struct.pack("!BB", version, AUTH_OK if passed else AUTH_FAILURE)
        self.connection.sendall(response)

        return passed


class AnonymousSocks5Proxy(Socks5Proxy):
    """SOCKS 5 server without authentication support."""

    @property
    def _method(self) -> int:
        return METHOD_NONE

    def _read_creds(self) -> bool:
        return True

"""ProxyPilot networking. Standard library only; no TLS interception."""
from __future__ import annotations

from functools import cached_property
import dataclasses
import ipaddress
import json
import re
import select
import socket
import socketserver
import ssl
import struct
import threading
import time
import urllib.parse

SOURCES = [
    ("Proxifly HTTP", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt", "http"),
    ("Proxifly SOCKS5", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt", "socks5"),
    ("SpeedX HTTP", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", "http"),
    ("SpeedX SOCKS5", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt", "socks5"),
]
AI_DOMAINS = [
    "antigravity.google", "google.com", "googleapis.com", "gstatic.com",
    "googleusercontent.com", "gemini.google", "openai.com", "chatgpt.com",
    "oaistatic.com", "oaiusercontent.com", "anthropic.com", "claude.ai",
]
SSL_CONTEXT = ssl.create_default_context()


@dataclasses.dataclass(frozen=True)
class Proxy:
    scheme: str
    host: str
    port: int
    source: str = "手动导入"
    country: str = ""

    https_hint: bool = False

    @cached_property
    def key(self):
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"


@dataclasses.dataclass
class Result:
    proxy: Proxy
    ok: bool = False
    latency: int = 0
    exit_ip: str = ""
    country: str = ""
    google: str = "未测"
    antigravity: str = "未测"
    error: str = ""
    checked_at: float = 0
    tcp_ms: int = 0
    stage: str = ""
    speed_mbps: float | None = None
    speed_error: str = ""
    speed_time: float = 0
    exit_error: str = ""
    latency_target: str = ""
    detail: str = ""

    @property
    def ag_ok(self):
        return self.ok and self.antigravity.startswith("可达 ")

    @property
    def ready(self):
        return self.ag_ok and self.google == "可达 204"

    @property
    def category(self):
        if self.ready:
            return "两站可达"
        if self.ag_ok:
            return "反重力可达"
        if self.ok:
            return "仅 Google"
        return self.stage or "未通过"


def parse_proxy(value, source="手动导入", country="", default_scheme="http"):
    """Accept public, literal IP endpoints only. Never scan networks or resolve lists' hosts."""
    try:
        value = str(value).strip()
        if "://" not in value:
            value = default_scheme + "://" + value
        p = urllib.parse.urlsplit(value)
        if p.scheme not in ("http", "socks5", "socks4") or p.username or p.password:
            return None
        if p.path not in ("", "/") or p.query or p.fragment:
            return None
        ip = ipaddress.ip_address(p.hostname)
        if (not ip.is_global or ip.is_multicast or ip.is_loopback or ip.is_unspecified
                or "%" in str(ip) or not p.port or not 1 <= p.port <= 65535):
            return None
        return Proxy(p.scheme, str(ip), p.port, source, str(country)[:8])
    except (ValueError, TypeError, AttributeError):
        return None


def parse_source(data, name, kind):
    found = {}
    if kind == "json":
        items = json.loads(data)
        if not isinstance(items, list):
            raise ValueError("节点源 JSON 应为数组")
        for item in items[:50000]:
            if not isinstance(item, dict):
                continue
            geo = item.get("geolocation") or {}
            country = geo.get("country", "") if isinstance(geo, dict) else ""
            country = country or item.get("country", "")
            proxy = parse_proxy(item.get("proxy", ""), name, country)
            if proxy:
                if item.get("https") is True:
                    proxy = dataclasses.replace(proxy, https_hint=True)
                found[proxy.key] = proxy
    else:
        for line in data.splitlines()[:50000]:
            proxy = parse_proxy(line, name, default_scheme=kind)
            if proxy:
                found[proxy.key] = proxy
    return list(found.values())


def recv_exact(sock, length):
    data = bytearray()
    original_timeout = sock.gettimeout()
    deadline = time.monotonic() + (original_timeout or 15)
    try:
        while len(data) < length:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("代理握手超时")
            sock.settimeout(remaining)
            part = sock.recv(length - len(data))
            if not part:
                raise ConnectionError("代理提前断开连接")
            data.extend(part)
        return bytes(data)
    finally:
        sock.settimeout(original_timeout)


def recv_headers(sock, limit=32768):
    data = bytearray()
    deadline = time.monotonic() + 15
    while b"\r\n\r\n" not in data:
        if time.monotonic() > deadline:
            raise TimeoutError("读取请求头超时")
        part = sock.recv(min(4096, limit + 1 - len(data)))
        if not part:
            raise ConnectionError("未收到完整 HTTP 响应头")
        data.extend(part)
        if len(data) > limit:
            raise ValueError("HTTP 头过长")
    return bytes(data).split(b"\r\n\r\n", 1)


def authority(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


class ProxyRefused(ConnectionError):
    """The proxy answered, but rejected this specific target."""

    def __init__(self, message, retry_target=True):
        self.retry_target = retry_target
        super().__init__(message)


def open_tunnel(proxy, host, port, timeout=6, *, probe=None):
    if not host or any(c in host for c in "\r\n\x00 /\\") or not 1 <= port <= 65535:
        raise ValueError("目标地址无效")
    encoded = host.encode("idna")
    if len(encoded) > 253:
        raise ValueError("目标域名过长")
    if probe:
        sock = probe.dial(proxy, host, port)
    else:
        sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    try:
        if proxy is None and probe:
            return sock
        if probe:
            probe.phase("代理握手")
        if proxy.scheme == "http":
            target = authority(host, port)
            sock.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n\r\n".encode("ascii"))
            headers, extra = recv_headers(sock)
            status = headers.split(b"\r\n", 1)[0].split()
            if len(status) < 2 or status[1] != b"200":
                code = status[1].decode("ascii", "replace") if len(status) > 1 else "?"
                raise ProxyRefused("代理拒绝隧道 HTTP " + code, code in ("403", "502", "503", "504"))
            if extra:
                raise ConnectionError("代理返回了异常隧道数据")
        elif proxy.scheme == "socks5":
            sock.sendall(b"\x05\x01\x00")
            if recv_exact(sock, 2) != b"\x05\x00":
                raise ConnectionError("SOCKS5 不支持免认证连接")
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(encoded)]) + encoded + struct.pack("!H", port))
            reply = recv_exact(sock, 4)
            if reply[:3] != b"\x05\x00\x00":
                raise ProxyRefused(f"SOCKS5 拒绝目标 ({reply[1]})", reply[0] == 5 and reply[1] in (2, 3, 4, 5, 6))
            lengths = {1: 4, 4: 16}
            size = recv_exact(sock, 1)[0] if reply[3] == 3 else lengths.get(reply[3])
            if size is None:
                raise ConnectionError("SOCKS5 响应格式错误")
            recv_exact(sock, size + 2)
        elif proxy.scheme == "socks4":
            sock.sendall(b"\x04\x01" + struct.pack("!H", port) + b"\x00\x00\x00\x01\x00" + encoded + b"\x00")
            if recv_exact(sock, 8)[1] != 90:
                raise ConnectionError("SOCKS4a 连接失败")
        else:
            raise ValueError("不支持的代理协议")
        return sock
    except BaseException:
        sock.close()
        raise


def short_error(exc):
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "TLS 证书验证失败"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "连接超时"
    if isinstance(exc, PermissionError):
        return "网络访问被本机阻止"
    if isinstance(exc, ConnectionRefusedError):
        return "端口拒绝连接"
    if isinstance(exc, ConnectionResetError):
        return "对方重置连接"
    if isinstance(exc, ssl.SSLError):
        return "TLS 握手失败"
    if isinstance(exc, socket.gaierror):
        return "域名解析失败"
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(exc))[:120] or type(exc).__name__


def status_label(code):
    if 200 <= code < 400:
        return f"可达 {code}"
    if code == 429:
        return "限流 429"
    if code in (401, 403):
        return f"拒绝 {code}"
    return f"HTTP {code}"


def make_pac(port, domains):
    domains = [d.strip().lower().lstrip(".") for d in domains if d.strip()]
    return ("function FindProxyForURL(url, host) {\n"
            "  host = host.toLowerCase();\n"
            "  if (isPlainHostName(host) || host === 'localhost' || host === '127.0.0.1' || host === '::1') return 'DIRECT';\n"
            f"  var domains = {json.dumps(domains)};\n"
            "  for (var i=0; i<domains.length; i++) {\n"
            "    if (host === domains[i] || dnsDomainIs(host, '.' + domains[i]))\n"
            f"      return 'PROXY 127.0.0.1:{port}';\n"
            "  }\n  return 'DIRECT';\n}\n")


class RelayServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = False
    daemon_threads = True

    def __init__(self, port=17890, domains=None, log=lambda msg: None):
        self.active = None
        self.generation = 0
        self.domains = domains or list(AI_DOMAINS)
        self.log = log
        self.guard = threading.Lock()
        self.clients = set()
        self.slots = threading.BoundedSemaphore(96)
        super().__init__(("127.0.0.1", port), RelayHandler)
        self.port = self.server_address[1]

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def select_proxy(self, proxy):
        with self.guard:
            self.active = proxy
            self.generation += 1
            for sock in list(self.clients):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def handle_error(self, request, client_address):
        pass


class RelayHandler(socketserver.BaseRequestHandler):
    def respond(self, code, body):
        payload = body.encode("utf-8")
        self.request.sendall(f"HTTP/1.1 {code}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("ascii") + payload)

    def handle(self):
        client = self.request
        client.settimeout(12)
        remote = None
        established = False
        with self.server.guard:
            self.server.clients.add(client)
            generation = self.server.generation
            proxy = self.server.active
        try:
            headers, extra = recv_headers(client)
            lines = headers.decode("iso-8859-1").split("\r\n")
            method, target, version = lines[0].split(" ")
            if method == "GET" and target.split("?", 1)[0] == "/proxy.pac":
                body = make_pac(self.server.port, self.server.domains).encode("utf-8")
                client.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
                return
            if method != "CONNECT":
                self.respond("405 Method Not Allowed", "ProxyPilot 仅转发 HTTPS CONNECT。请使用 https:// 地址。")
                return
            if proxy is None:
                self.respond("503 Service Unavailable", "尚未选择节点。请在 ProxyPilot 中连接一个检测通过的节点。")
                return
            parsed = urllib.parse.urlsplit("//" + target)
            host, port = parsed.hostname, parsed.port
            if not host or port != 443 or parsed.username or parsed.path:
                self.respond("403 Forbidden", "仅支持目标端口 443 的 HTTPS 隧道。")
                return
            try:
                target_ip = ipaddress.ip_address(host)
            except ValueError:
                target_ip = None
            if host.lower() == "localhost" or host.lower().endswith(".localhost") or (target_ip and not target_ip.is_global):
                self.respond("403 Forbidden", "不向代理转发本地地址。")
                return
            remote = open_tunnel(proxy, host, port, 8)
            with self.server.guard:
                if generation != self.server.generation:
                    return
                self.server.clients.add(remote)
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            established = True
            if extra:
                remote.sendall(extra)
            # Bounded backpressure, half-close support, and long idle time for AI streaming.
            sockets = (client, remote)
            pending = {client: bytearray(), remote: bytearray()}
            reading = set(sockets)
            shutdown_sent = set()
            for sock in sockets:
                sock.setblocking(False)
            last_activity = time.monotonic()
            while reading or any(pending.values()):
                if generation != self.server.generation or time.monotonic() - last_activity > 600:
                    return
                for sock in sockets:
                    other = remote if sock is client else client
                    if other not in reading and not pending[sock] and sock not in shutdown_sent:
                        sock.shutdown(socket.SHUT_WR)
                        shutdown_sent.add(sock)
                reads = [sock for sock in reading if len(pending[remote if sock is client else client]) < 262144]
                writes = [sock for sock in sockets if pending[sock]]
                readable, writable, _ = select.select(reads, writes, [], 1)
                for sock in readable:
                    try:
                        data = sock.recv(65536)
                    except BlockingIOError:
                        continue
                    if data:
                        pending[remote if sock is client else client].extend(data)
                        last_activity = time.monotonic()
                    else:
                        reading.discard(sock)
                for sock in writable:
                    try:
                        sent = sock.send(pending[sock])
                    except BlockingIOError:
                        continue
                    if not sent:
                        return
                    del pending[sock][:sent]
                    last_activity = time.monotonic()
        except Exception:
            if not established:
                try:
                    self.respond("502 Bad Gateway", "节点连接失败。请重新检测或切换节点。")
                except OSError:
                    pass
        finally:
            with self.server.guard:
                self.server.clients.discard(client)
                self.server.clients.discard(remote)
            if remote:
                remote.close()

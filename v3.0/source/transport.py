"""Bounded HTTP(S) probes. The relay and the tester use the same proxy handshake."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, replace
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
import urllib.error

import core

AG = ("antigravity.google", "/")
GOOGLE = ("www.google.com", "/generate_204")
TRACE = ("www.cloudflare.com", "/cdn-cgi/trace")
SPEED_HOST = "speed.cloudflare.com"
CLOCK = time.monotonic


@dataclass(frozen=True)
class Profile:
    workers: int
    dial: float
    tunnel: float
    response: float
    total: float


# Fast failure is limited to the initial dial. A responding server gets time for TLS.
QUICK = Profile(16, 2.0, 5.5, 12.0, 18.0)
PATIENT = Profile(12, 4.5, 7.0, 16.0, 24.0)
SPEED = Profile(1, 4.5, 7.0, 16.0, 28.0)


class Cancelled(Exception):
    pass


def _interrupt(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except (AttributeError, OSError, ValueError):
        pass
    try:
        sock.close()
    except (AttributeError, OSError, ValueError):
        pass


class StopToken:
    """A cancellation signal that also breaks sockets blocked on slow peers."""
    def __init__(self):
        self.event = threading.Event()
        self.lock = threading.Lock()
        self.active = set()

    def is_set(self):
        return self.event.is_set()

    def wait(self, seconds):
        return self.event.wait(seconds)

    def check(self):
        if self.is_set():
            raise Cancelled()

    def add(self, probe):
        with self.lock:
            self.check()
            self.active.add(probe)

    def remove(self, probe):
        with self.lock:
            self.active.discard(probe)

    def set(self):
        self.event.set()
        with self.lock:
            active = list(self.active)
        for probe in active:
            probe.interrupt()


class Probe:
    def __init__(self, profile, stop):
        self.profile = profile
        self.stop = stop
        self.sock = None
        self.stage = "连接"
        self.tcp_ms = 0
        self.started = CLOCK()
        self.until = self.started + profile.total
        self.timed_out = threading.Event()
        self.timer = None

    def interrupt(self):
        if self.sock is not None:
            _interrupt(self.sock)

    def _expire(self):
        self.timed_out.set()
        self.interrupt()

    def phase(self, name):
        self.stage = name
        self.stop.check()
        remaining = self.until - CLOCK()
        if remaining <= 0 or self.timed_out.is_set():
            raise TimeoutError()
        limit = self.profile.tunnel if name == "代理握手" else self.profile.response
        self.sock.settimeout(min(remaining, limit))

    def dial(self, proxy, host, port):
        self.stop.check()
        if proxy is None:
            # Direct network diagnostics are explicit, restricted to the fixed public test hosts.
            if host not in {AG[0], GOOGLE[0], TRACE[0], SPEED_HOST} or port != 443:
                raise ValueError("不支持的直连测试地址")
            self.sock = socket.create_connection((host, port), timeout=self.profile.dial)
        else:
            address = ipaddress.ip_address(proxy.host)
            sock = socket.socket(socket.AF_INET6 if address.version == 6 else socket.AF_INET, socket.SOCK_STREAM)
            self.sock = sock
            self.stop.check()
            sock.settimeout(self.profile.dial)
            sock.connect((proxy.host, proxy.port))
        self.tcp_ms = max(1, round((CLOCK() - self.started) * 1000))
        self.stop.check()
        self.timer = threading.Timer(max(0.01, self.until - CLOCK()), self._expire)
        self.timer.daemon = True
        self.timer.start()
        return self.sock

    def close(self):
        if self.timer:
            self.timer.cancel()
        self.stop.remove(self)
        if self.sock is not None:
            self.sock.close()

    @contextmanager
    def response(self, proxy, host, path, *, tls=None, method="GET", port=443):
        self.stop.add(self)
        try:
            sock = core.open_tunnel(proxy, host, port, probe=self)
            self.phase("TLS")
            secure = (tls or core.SSL_CONTEXT).wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
            self.sock = secure
            self.phase("TLS")
            secure.do_handshake()
            self.phase("网站响应")
            request = (
                f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n"
                "User-Agent: ProxyPilot/3.0\r\nAccept-Encoding: identity\r\n"
                "Connection: close\r\n\r\n"
            )
            secure.sendall(request.encode("ascii"))
            with http.client.HTTPResponse(secure, method=method) as response:
                response.begin()
                self.stop.check()
                yield response
        except Exception as exc:
            self.stop.check()
            if self.timed_out.is_set():
                raise TimeoutError() from exc
            raise
        finally:
            self.close()


def https_request(proxy, host, path="/", timeout=6, method="GET", context=None, port=443):
    """Small TLS request used in local fixture checks."""
    probe = Probe(Profile(1, timeout, timeout, timeout, timeout * 3), StopToken())
    with probe.response(proxy, host, path, tls=context, method=method, port=port) as response:
        return response.status, response.read(65536)


def describe(exc):
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, BaseException):
        return describe(exc.reason)
    if isinstance(exc, http.client.BadStatusLine):
        return "无效的 HTTP 响应"
    return core.short_error(exc)


def stage_label(probe, exc):
    if isinstance(exc, PermissionError):
        return "本机限制"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "证书错误"
    if probe.stage == "连接":
        return "连接超时" if isinstance(exc, TimeoutError) else "连接失败"
    if probe.stage == "代理握手":
        return "握手超时" if isinstance(exc, TimeoutError) else "握手失败"
    if probe.stage == "TLS":
        return "TLS 超时" if isinstance(exc, TimeoutError) else "TLS 失败"
    return "响应超时" if isinstance(exc, TimeoutError) else "响应失败"


@dataclass(frozen=True)
class Site:
    label: str
    ms: int = 0
    tcp_ms: int = 0
    success: bool = False
    usable_tunnel: bool = False
    stage: str = ""
    note: str = ""


def probe_site(proxy, target, stop, profile=QUICK):
    probe = Probe(profile, stop)
    try:
        # Read only verified response headers. Many homepages handle HEAD differently.
        with probe.response(proxy, *target) as response:
            ms = max(1, round((CLOCK() - probe.started) * 1000))
            code = response.status
            success = code == 204 if target == GOOGLE else 200 <= code < 400
            label = core.status_label(code)
            if not success and 200 <= code < 400:
                label = f"非预期 {code}"
            return Site(label, ms, probe.tcp_ms, success, True, "" if success else "网站拒绝", label)
    except Cancelled:
        raise
    except Exception as exc:
        went_through = probe.stage in ("TLS", "网站响应") or (isinstance(exc, core.ProxyRefused) and exc.retry_target)
        stage = stage_label(probe, exc)
        return Site(stage, 0, probe.tcp_ms, False, went_through, stage, describe(exc))


def primary(proxy, stop, profile=QUICK):
    site = probe_site(proxy, AG, stop, profile)
    result = core.Result(proxy, ok=site.success, latency=site.ms, antigravity=site.label, checked_at=time.time(),
                         tcp_ms=site.tcp_ms, stage=site.stage, latency_target="反重力" if site.ms else "",
                         error="" if site.success else site.note, detail=site.note)
    # A dead proxy is eliminated once. Any completed tunnel is worth an independent Google check.
    return result, site.usable_tunnel


def secondary(result, stop, profile=QUICK):
    site = probe_site(result.proxy, GOOGLE, stop, profile)
    better = not result.ag_ok and site.success
    ok = result.ag_ok or site.success
    error = "" if ok else f"反重力 {result.error}，Google {site.note}"
    detail = "" if result.ag_ok else f"反重力 {result.error}"
    if not site.success:
        detail = (detail + "  " if detail else "") + "Google " + site.note
    return replace(result, google=site.label, ok=ok, latency=site.ms if better else result.latency,
                   latency_target="Google" if better else result.latency_target,
                   stage="" if ok else result.stage, error=error, detail=detail)


def check_proxy(proxy, stop=None, profile=PATIENT):
    stop = stop or StopToken()
    result, follow = primary(proxy, stop, profile)
    return secondary(result, stop, profile) if follow else result


def exit_info(proxy, stop, profile=QUICK):
    # Metadata is optional and never used as the gate for either target.
    try:
        probe = Probe(profile, stop)
        with probe.response(proxy, *TRACE) as response:
            if response.status != 200:
                raise ValueError(f"出口查询 HTTP {response.status}")
            lines = response.read(4096).decode("utf-8", "replace").splitlines()
            fields = dict(s.split("=", 1) for s in lines if "=" in s)
            ip = ipaddress.ip_address(fields.get("ip", ""))
            if not ip.is_global or ip.is_multicast:
                raise ValueError("出口 IP 无效")
            country = fields.get("loc", "").upper()
            return str(ip), country if re.fullmatch("[A-Z]{2}", country) else "", ""
    except Cancelled:
        raise
    except Exception as exc:
        return "", "", describe(exc)


@dataclass(frozen=True)
class Speed:
    mbps: float | None = None
    error: str = ""
    count: int = 0
    seconds: float = 0


def download_speed(proxy, stop, *, size=262144, profile=SPEED, tls=None, sample_window=5.0):
    """A small, bounded single-stream sample. Never infer Mbps from latency."""
    probe = Probe(profile, stop)
    try:
        size = max(65536, min(1048576, int(size)))
        with probe.response(proxy, SPEED_HOST, f"/__down?bytes={size}", tls=tls) as response:
            if response.status != 200:
                return Speed(error=f"测速站 HTTP {response.status}")
            if (response.getheader("Content-Encoding") or "identity").lower() != "identity":
                return Speed(error="测速站返回压缩数据")
            mime = (response.getheader("Content-Type") or "").split(";")[0].lower()
            if mime in ("text/html", "application/json", "text/plain"):
                return Speed(error="测速站返回了非测试内容")
            if response.length is not None and response.length != size:
                return Speed(error="测速数据长度不符")
            start = CLOCK()
            count = 0
            complete_size_known = response.length == size
            while count < size:
                stop.check()
                remaining = sample_window - (CLOCK() - start)
                if remaining <= 0:
                    break
                probe.sock.settimeout(min(remaining, profile.response))
                try:
                    chunk = response.read1(min(32768, size - count))
                except TimeoutError:
                    break
                if not chunk:
                    return Speed(error="测速下载提前中断")
                count += len(chunk)
            elapsed = CLOCK() - start
            if count < size and not complete_size_known:
                return Speed(error="测速数据不完整，点击重测")
            if count < 16384 or elapsed <= 0:
                return Speed(error="有效样本不足，点击重测")
            if elapsed < 0.001:
                return Speed(error="传输太快，样本时间不足")
            return Speed(count * 8 / elapsed / 1_000_000, "", count, elapsed)
    except Cancelled:
        raise
    except Exception as exc:
        return Speed(error=describe(exc))

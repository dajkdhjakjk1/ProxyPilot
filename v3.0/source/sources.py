"""Download candidate lists incrementally and select fresh, diverse batches."""
from __future__ import annotations

import collections
from dataclasses import replace
import json
import queue
import random
import threading
import time
import urllib.parse
import urllib.request
import urllib.error

import core
from transport import describe

RANKED_URL = "https://raw.githubusercontent.com/maximilianfeix/free-proxy-list/main/https.txt"
RANKED = ("HTTPS 参考源", RANKED_URL, "http")
DEFAULTS = [RANKED, *core.SOURCES]
MANUAL = "手动导入"
CAP = 20000
MAX_PER_FEED = 12000
MAX_BYTES = 8_000_000


def validate(entry):
    if not isinstance(entry, (list, tuple)) or len(entry) != 3 or not all(isinstance(s, str) for s in entry):
        return False
    name, url, kind = entry
    try:
        parsed = urllib.parse.urlsplit(url)
        return bool(name and len(url) <= 2048 and kind in ("http", "socks4", "socks5", "json")
                    and parsed.scheme == "https" and parsed.hostname and "@" not in parsed.netloc
                    and not parsed.fragment)
    except ValueError:
        return False


def normalized_sources(entries):
    valid = [tuple(entry) for entry in (entries or []) if validate(entry)][:12]
    if not valid or {(url, kind) for _, url, kind in valid} == {(u, k) for _, u, k in core.SOURCES}:
        return list(DEFAULTS)
    return valid


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not validate(("跳转", newurl, "http")):
            raise ValueError("列表不允许跳转到非 HTTPS 地址")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def iter_feed(response, name, kind, stop, deadline, ranked=False):
    """Yield early. Never parse a partial line as an endpoint."""
    remaining, carry, count = MAX_BYTES, b"", 0
    batch, seen = [], set()
    while not stop.is_set() and count < MAX_PER_FEED:
        if time.monotonic() >= deadline:
            raise TimeoutError()
        chunk = response.read1(min(32768, remaining + 1))
        remaining -= len(chunk)
        if remaining < 0:
            raise ValueError("列表超过 8 MB")
        if stop.is_set():
            return
        if kind == "json":
            carry += chunk
            if not chunk:
                rows = core.parse_source(carry.decode("utf-8-sig"), name, kind)
                for i in range(0, min(len(rows), MAX_PER_FEED), 384):
                    if stop.is_set():
                        return
                    yield rows[i:i + 384]
                return
            continue
        lines = (carry + chunk).split(b"\n")
        carry = lines.pop() if chunk else b""
        if len(carry) > 2048:
            raise ValueError("列表行过长")
        for line in lines:
            p = core.parse_proxy(line.decode("utf-8-sig", "replace"), name, default_scheme=kind)
            if p is None or p.key in seen:
                continue
            if ranked:
                p = replace(p, https_hint=True)
            seen.add(p.key)
            batch.append(p)
            count += 1
            if count == MAX_PER_FEED:
                break
            if len(batch) >= 384:
                yield batch
                batch = []
        if batch:
            yield batch
            batch = []
        if not chunk:
            return


def fetch_one(entry, stop, push, bootstrap=None):
    name, url, kind = entry
    if not validate(entry):
        raise ValueError("不是有效的 HTTPS 来源")
    count = 0
    end = time.monotonic() + 20
    configs = [{}]
    if bootstrap:
        configs.append(bootstrap)
    for i, settings in enumerate(configs):
        if stop.is_set():
            return count
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler(settings), SafeRedirect())
            request = urllib.request.Request(url, headers={"User-Agent": "ProxyPilot/3.0", "Accept-Encoding": "identity"})
            with opener.open(request, timeout=8) as response:
                for batch in iter_feed(response, name, kind, stop, end, url == RANKED_URL):
                    if stop.is_set():
                        return count
                    push(batch)
                    count += len(batch)
                return count
        except Exception:
            if count:
                return count
            if i + 1 == len(configs) or time.monotonic() >= end:
                raise
    return count


def start_sources(entries, stop, emit, bootstrap=None, fetcher=fetch_one):
    """Daemon loaders don't block cancellation when a DNS or HTTP read stalls."""
    pending = queue.Queue()
    for entry in entries:
        pending.put(entry)

    def worker():
        while not stop.is_set():
            try:
                entry = pending.get_nowait()
            except queue.Empty:
                return
            name = entry[0]
            try:
                count = fetcher(entry, stop, lambda rows: emit("batch", rows), bootstrap)
                if not stop.is_set():
                    emit("source", (name, count, "" if count else "没有有效节点"))
            except Exception as exc:
                if not stop.is_set():
                    # Don't log full subscription URLs or query strings.
                    note = f"HTTP {exc.code}" if isinstance(exc, urllib.error.HTTPError) else describe(exc)
                    emit("source", (name, 0, note[:80]))

    for i in range(min(4, len(entries))):
        threading.Thread(target=worker, name=f"source-{i}", daemon=True).start()


class Pool:
    """Use previously successful, newly sourced and never tried nodes before retrying failures."""
    def __init__(self, cached, favorites, history=None, seen=None, *, retry_favorites=True):
        self.queues = [collections.deque() for _ in range(7)]
        self.ranked_new = collections.deque()
        self.tried = set(seen or ())
        self.used = set()
        self.previous = history or {}
        self.favorites = set(favorites)
        self.retry_favorites = retry_favorites
        self.by_host = collections.Counter()
        self.deferred = collections.deque()
        self.now = time.time()
        self.add(cached, fresh=False)

    def add(self, items, fresh=True):
        buckets = collections.defaultdict(list)
        for p in items:
            key = p.key
            if key in self.used:
                continue
            last = self.previous.get(key) or {}
            recent = self.now - last.get("time", 0)
            if key in self.tried and not (self.retry_favorites and key in self.favorites):
                rank = 6
            elif key in self.favorites or (p.source == MANUAL and not last):
                rank = 0
            elif last.get("ok") and recent < 2 * 86400:
                rank = 1
            elif last and not last.get("ok") and recent < 1800:
                rank = 6
            elif p.https_hint:
                rank = 2
            elif p.source == MANUAL or fresh:
                rank = 3
            elif not last:
                rank = 4
            else:
                rank = 5
            buckets[rank, p.scheme, p.source].append(p)
        for (rank, _, _), rows in buckets.items():
            if rank == 1:
                rows.sort(key=lambda p: (not self.previous[p.key].get("ag"), self.previous[p.key].get("ms", 999999)))
            elif rank not in (0, 2):
                random.shuffle(rows)
        for rank in range(len(self.queues)):
            groups = [collections.deque(v) for (k, _, _), v in buckets.items() if k == rank]
            groups = collections.deque(groups)
            ordered = []
            while groups:
                group = groups.popleft()
                ordered.append(group.popleft())
                if group:
                    groups.append(group)
            # Fresh ranked entries should supersede stale copies in the cache.
            if fresh and rank == 2:
                self.ranked_new.extend(ordered)
            elif fresh and rank == 3:
                self.queues[rank].extendleft(reversed(ordered))
            else:
                self.queues[rank].extend(ordered)

    def take(self, max_rank=6):
        queues = self.queues[:max_rank + 1]
        if max_rank >= 2:
            queues.insert(2,self.ranked_new)
        for q in queues:
            while q:
                p = q.popleft()
                if p.key in self.used:
                    continue
                if self.by_host[p.host] and p.key not in self.favorites:
                    self.deferred.append(p)
                    continue
                self.used.add(p.key)
                self.by_host[p.host] += 1
                return p
        if max_rank == 6:
            while self.deferred:
                p = self.deferred.popleft()
                if p.key not in self.used:
                    self.used.add(p.key)
                    return p
        return None


def local_route(config, own_port=17890):
    """Only accept an existing, unauthenticated loopback HTTP proxy. Never discover ports."""
    raw = config.get("https") or config.get("http") or ""
    try:
        p = urllib.parse.urlsplit(raw if "://" in raw else "http://" + raw)
        if (p.scheme != "http" or not p.port or p.port == own_port or "@" in p.netloc
                or p.hostname not in ("localhost", "127.0.0.1", "::1") or p.path not in ("", "/")
                or p.fragment or p.query):
            return None
        return core.Proxy("http", "::1" if p.hostname == "::1" else "127.0.0.1", p.port, "本机已有代理")
    except (TypeError, ValueError):
        return None


def load_cached(path, favorites):
    found = {}
    try:
        rows = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(rows, list):
            rows = []
    except (OSError, ValueError):
        rows = []
    for row in rows[:CAP]:
        if not isinstance(row, dict):
            continue
        p = core.parse_proxy(row.get("url", ""), str(row.get("source") or "缓存")[:50], row.get("country", ""))
        if p:
            found[p.key] = replace(p, https_hint=row.get("https_hint") is True)
    for key in favorites:
        p = core.parse_proxy(key, "收藏")
        if p:
            found.setdefault(p.key, p)
    return found


def cache_rows(proxies, favorites, history, fresh=()):
    fresh = set(fresh)
    def priority(p):
        last = history.get(p.key) or {}
        return (p.key not in favorites, p.source != MANUAL, not last.get("ok"), p.key not in fresh,
                not p.https_hint, -last.get("time", 0) if last.get("ok") else 0)
    return [{"url": p.key, "source": p.source, "country": p.country, "https_hint": p.https_hint}
            for p in sorted(proxies, key=priority)[:CAP]]

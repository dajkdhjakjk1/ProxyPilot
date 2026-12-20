"""Backward-compatible, bounded local cache. No connection is restored automatically."""
from __future__ import annotations

from pathlib import Path
import json
import math
import queue
import threading
import time

import core
import sources
from winproxy import atomic_json

MODES = {"仅 AI 网站（分流）": "ai", "系统 HTTPS 代理": "system", "仅本地端口": "local"}
VERSION = "2.0"


def read_dict(path):
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        if isinstance(value, dict):
            return value
    except (OSError, ValueError):
        pass
    return {}


def read_history(path):
    now = time.time()
    rows = read_dict(path)
    clean = {}
    for key, row in rows.items():
        if not isinstance(row, dict):
            continue
        when, ms = row.get("time"), row.get("ms")
        if not isinstance(when, (int, float)) or not (0 <= now - when < 7 * 86400):
            continue
        if not isinstance(ms, (float, int)) or not math.isfinite(ms) or ms < 0:
            continue
        clean[key] = {"time": when, "ms": ms, "ok": row.get("ok") is True, "ag": row.get("ag") is True}
    return clean


class Storage:
    def __init__(self, directory, report):
        self.folder = Path(directory)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.report = report
        self.pending = queue.Queue()
        self.writer = threading.Thread(target=self._save, name="cache-write", daemon=True)
        self.writer.start()

    def write(self, config, proxies, history, fresh):
        self.pending.put((config, tuple(proxies), dict(history), frozenset(fresh)))

    def _save(self):
        while True:
            value = self.pending.get()
            if value is None:
                return
            config, proxies, history, fresh = value
            try:
                atomic_json(self.folder / "settings.json", config)
                hist = sorted(history.items(), key=lambda x: -x[1]["time"])[:4000]
                atomic_json(self.folder / "history-v2.json", dict(hist))
                if proxies:
                    rows = sources.cache_rows(proxies, set(config["favorites"]), history, fresh)
                    atomic_json(self.folder / "nodes.json", rows)
            except Exception as exc:
                self.report("保存配置失败  " + core.short_error(exc))

    def finish(self):
        self.pending.put(None)
        self.writer.join(4)

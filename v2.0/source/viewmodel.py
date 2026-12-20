"""Display-only filtering; stale history is never treated as a live test."""
from __future__ import annotations

import time

FILTERS = ("检测结果", "反重力可达", "两站可达", "仅收藏", "未通过", "全部候选")
SORTS = ("推荐优先", "延迟从低到高", "下载从高到低")
PAGE = 80
TTL = 1800


def fresh(result, now):
    return result is not None and 0 <= now - result.checked_at < TTL


def matched(keys, nodes, results, active, favorites, group=FILTERS[0], search="", max_ms=0,
            min_mbps=0.0, order=SORTS[0], now=None):
    now = time.time() if now is None else now
    search = search.strip().lower()
    output = []
    for key in keys:
        p = nodes.get(key)
        if p is None:
            continue
        r = results.get(key)
        running = key in active
        live = fresh(r, now)
        ok = bool(live and r.ok)
        if group == FILTERS[0] and not (running or r):
            continue
        if group == FILTERS[1] and not (ok and r.ag_ok):
            continue
        if group == FILTERS[2] and not (ok and r.ready):
            continue
        if group == FILTERS[3] and key not in favorites:
            continue
        if group == FILTERS[4] and not (r and not r.ok and not running):
            continue
        if max_ms > 0 and not (ok and 0 < r.latency <= max_ms):
            continue
        if min_mbps > 0 and not (ok and r.speed_mbps is not None and r.speed_mbps >= min_mbps):
            continue
        if search and search not in (key + " " + p.source + " " + ((r.country + " " + r.exit_ip) if r else "")).lower():
            continue
        output.append(key)

    def sort_key(key):
        r = results.get(key)
        running = key in active
        valid = bool(fresh(r, now) and r.ok)
        if valid:
            speed = r.speed_mbps or 0.0
            ms = r.latency or 10**9
            if order == SORTS[1]:
                return (0, ms, not r.ready, -speed)
            if order == SORTS[2]:
                return (0, -speed, not r.ready, ms)
            return (0, not r.ready, not r.ag_ok, ms, -speed)
        if running:
            return (1, )
        if r:
            return (2, -r.checked_at)
        return (3, key not in favorites)
    output.sort(key=sort_key)
    return output


def speed_text(r, measuring=False):
    if measuring:
        return "测速中"
    if not r or r.speed_mbps is None:
        return "未测成" if r and r.speed_error else "未测"
    return f"{r.speed_mbps:.2f}" if r.speed_mbps >= 0.01 else "<0.01"


def row(p, result, now, *, favorite=False, running=False, measuring=False, connected=False):
    mark = "本机" if p.source == "本机已有代理" else ("★" if favorite else "☆")
    if result is None:
        values = (mark, p.key, "检测中" if running else "候选", "—", "—", "—", "—", "—")
        return values, "running" if running else "pending"
    r = result
    live = fresh(r, now)
    status = r.category if live else "需重测"
    if running and not (r.ag_ok and r.google == "未测"):
        status = "复测中"
    if connected:
        status = "已连接" if live and r.ok else "连接待查"
    tag = "active" if connected else "ready" if live and r.ready else "ag" if live and r.ag_ok else "other" if live and r.ok else "failed"
    site = "检测中" if running and r.google == "未测" else r.google
    ms = str(r.latency) if r.latency and r.ok else "—"
    return (mark, p.key, status, r.antigravity, site, ms, speed_text(r, measuring), r.country or "—"), tag


def guidance(summary, active_total=0):
    if summary.reason == "已停止":
        return "已停止。已完成的结果仍可查看，也可以直接开始下一轮。"
    if summary.reason == "检测异常":
        return "本轮检测遇到问题，请打开“日志”查看原因。"
    if summary.ready:
        return "已找到两站可达的节点。点“连接推荐”会复验并连接，切换前可先选中其他节点。"
    if summary.eligible:
        return "有网站能打开，但没有节点同时通过两站。查看反重力一栏，或换一批继续检测。"
    if active_total:
        return "本轮未找到新节点，仍有之前通过的结果。连接前会重新验证。"
    if summary.started == 0:
        return "没有取到候选。检查“日志”中的来源状态，或用“导入”添加自己的节点。"
    if summary.errors.get("本机限制", 0) >= max(1, summary.completed // 2):
        return "本机拒绝了网络连接。请检查网络访问权限，继续换节点通常无效。"
    if summary.errors.get("证书错误", 0):
        return "发现证书验证失败，相关节点已排除。可选“直连对比”检查当前网络。"
    return "这批没有通过。可点“本机代理”测试已有线路，或点“直连对比”。想再测其他节点，点“换一批”。"

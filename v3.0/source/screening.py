"""An interruptible, streaming test run. This module never calls Tk."""
from __future__ import annotations

import collections
import concurrent.futures
from dataclasses import dataclass, replace
import queue
import time

import sources
import transport as net
from core import Result

QUICK_LIMIT = 48
ENOUGH = 3
BUDGET = 38.0


@dataclass(frozen=True)
class Summary:
    reason: str
    started: int
    completed: int
    seconds: float
    eligible: int
    ready: int
    errors: dict
    sources_done: int
    sources_total: int


def _probe_one(proxy, stop, profile, notify):
    try:
        result, follow = net.primary(proxy, stop, profile)
        if follow:
            notify(result)
            stop.check()
            result = net.secondary(result, stop, profile)
        return result
    except net.Cancelled:
        raise
    except Exception as exc:
        return Result(proxy, checked_at=time.time(), stage="检测失败", error=net.describe(exc))


def run(cached, favorites, history, seen, entries, bootstrap, emit, stop, *, quick=True,
        limit=120, reload=False, single=False, probe=_probe_one, fetcher=sources.fetch_one,
        quick_budget=BUDGET, workers=None):
    if stop.is_set():
        emit("end", Summary("已停止", 0, 0, 0.0, 0, 0, {}, 0, 0))
        return
    start = time.monotonic()
    inbox = queue.Queue()
    feeds_stopped = net.StopToken()
    workers_stop = net.StopToken()
    profile = net.QUICK if quick else net.PATIENT
    slots = max(1, min(workers or profile.workers, 24))
    limit = min(QUICK_LIMIT if quick else 500, max(1, int(limit)))
    entries = list(entries) if reload else []
    if entries:
        sources.start_sources(entries, feeds_stopped, lambda k, v: inbox.put((k, v)), bootstrap, fetcher)
    pool = sources.Pool(cached, favorites, history, seen, retry_favorites=reload or single)
    complete_sources = received = 0
    started = done = good = ready = 0
    reason = "完成"
    errors = collections.Counter()
    futures = {}
    workers_pool = concurrent.futures.ThreadPoolExecutor(max_workers=slots, thread_name_prefix="check")
    last_launch = 0.0
    emit("limit", limit)

    def schedule(proxy):
        nonlocal started
        patient = single or proxy.key in favorites or proxy.source == sources.MANUAL
        p = net.PATIENT if patient else profile
        emit("begin", proxy)
        job = workers_pool.submit(probe, proxy, workers_stop, p, lambda r: inbox.put(("partial", r)))
        futures[job] = proxy
        job.add_done_callback(lambda f: inbox.put(("done", f)))
        started += 1

    def handle(kind, value):
        nonlocal complete_sources, received, done, good, ready
        if kind == "batch":
            if not value:
                return
            received += len(value)
            pool.add(value)
            emit("batch", value)
        elif kind == "source":
            complete_sources += 1
            emit("source", value)
        elif kind == "partial":
            emit("partial", value)
        elif kind == "done":
            proxy = futures.pop(value)
            try:
                result = value.result()
            except net.Cancelled:
                return
            except Exception as exc:
                result = Result(proxy, stage="检测失败", error=net.describe(exc), checked_at=time.time())
            done += 1
            if result.ok:
                good += 1
                if result.ready:
                    ready += 1
            else:
                errors[result.stage or "其他"] += 1
            emit("result", result)

    try:
        while True:
            if stop.is_set():
                reason = "已停止"
                break
            for _ in range(100):
                try:
                    handle(*inbox.get_nowait())
                except queue.Empty:
                    break
            now = time.monotonic()
            elapsed = now - start
            if quick and ready >= ENOUGH:
                reason = "已找到推荐节点"
                break
            if quick and elapsed >= quick_budget:
                reason = "快速筛选到时"
                break
            # No more than 20 new public connections per second, even on immediate rejection.
            # Start cached favorites now, reserve some room for newly validated sources.
            waiting_feeds = complete_sources < len(entries) and elapsed < 24
            rank_limit = 5 if waiting_feeds else 6
            if waiting_feeds and not received and elapsed < 1.4 and started >= min(8, max(3, limit // 3)):
                rank_limit = 2
            no_candidates = False
            if started < limit and len(futures) < slots and now >= last_launch:
                p = pool.take(rank_limit)
                if p:
                    schedule(p)
                    last_launch = now + 0.05
                    continue
                no_candidates = True
            if not futures and (started >= limit or (no_candidates and not waiting_feeds)):
                reason = "完成" if started else "没有候选"
                break
            delay = 0.05
            if started < limit and len(futures) < slots and last_launch > now:
                delay = min(delay, last_launch - now)
            try:
                handle(*inbox.get(timeout=max(0.002, delay)))
            except queue.Empty:
                pass
    except Exception as exc:
        reason = "检测异常"
        emit("log", net.describe(exc))
    finally:
        feeds_stopped.set()
        workers_stop.set()
        workers_pool.shutdown(wait=False, cancel_futures=True)
        emit("end", Summary(reason, started, done, time.monotonic() - start,
                            good, ready, dict(errors), complete_sources, len(entries)))


def recommend(results, now=None, max_age=1800):
    now = time.time() if now is None else now
    candidates = [r for r in results if r.ag_ok and now - r.checked_at < max_age]
    if not candidates:
        return None
    return min(candidates, key=lambda r: (not r.ready, r.latency or 10**9, -(r.speed_mbps or 0)))


def summarize(summary):
    tail = "，".join(f"{label} {n}" for label, n in sorted(summary.errors.items(), key=lambda p: -p[1])[:3])
    status = f"{summary.reason}  ·  {summary.seconds:.1f} 秒  ·  已测 {summary.completed}  ·  两站可达 {summary.ready}"
    if tail:
        status += "  ·  " + tail
    return status

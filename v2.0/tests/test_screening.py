"""Behavioral tests for the new screener. All feeds and websites are local fixtures."""
import collections
import dataclasses
import io
import json
import os
from pathlib import Path
import queue
import ssl
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from test_relay import fixture, make_contexts
import core
import transport as net
import screening
import sources
import viewmodel as vm


def candidates(count=20):
    return [core.Proxy("http", f"8.8.8.{n+1}", 8000, "fixture") for n in range(count)]


def ok(proxy, ms=125, speed=None):
    return core.Result(proxy, ok=True, latency=ms, google="可达 204", antigravity="可达 200",
                       checked_at=time.time(), speed_mbps=speed, latency_target="反重力")


def good(proxy, stop, profile, notify):
    return ok(proxy)


def failure(proxy, stop, profile, notify):
    return core.Result(proxy, error="未收到完整 HTTP 响应头", stage="握手失败", checked_at=time.time())


def run_screen(nodes, **options):
    notes = []
    screening.run(nodes, set(), {}, set(), [], {}, lambda k, v: notes.append((k, v)), net.StopToken(), **options)
    return notes


class PoolTests(unittest.TestCase):
    def test_carry_across_reads_dedup_and_ignore_local(self):
        class Chunks:
            data=iter([b"\xef\xbb\xbf1.1.1.",b"1:8888\n127.0.0.1:9\nhtt",b"p://1.1.1.1:8888\n8.8.8.8:3128",b""])
            def read1(self, n):
                return next(self.data)
        batches = list(sources.iter_feed(Chunks(),"fixture","http",net.StopToken(),time.monotonic()+2))
        self.assertEqual([[p.key for p in b] for b in batches], [["http://1.1.1.1:8888"],["http://8.8.8.8:3128"]])

    def test_legacy_sources_upgraded_and_user_source_preserved(self):
        self.assertEqual(sources.normalized_sources([list(s) for s in core.SOURCES]), sources.DEFAULTS)
        custom = [("mine","https://example.test/nodes","http")]
        self.assertEqual(sources.normalized_sources(custom),custom)
        self.assertFalse(sources.validate(("bad","http://example.test/nodes","http")))
        self.assertFalse(sources.validate(("bad","https://admin:password@example.test/nodes","http")))

    def test_favorites_working_and_unseen_precede_failures(self):
        a,b,c,d,e=candidates(5)
        history={a.key:{"time":time.time(),"ok":False}, b.key:{"time":time.time(),"ok":True,"ms":1,"ag":True}}
        pool=sources.Pool([a,b,c,d,e], {d.key},history, {e.key})
        self.assertEqual([pool.take(),pool.take(),pool.take()], [d,b,c])
        self.assertEqual({pool.take(),pool.take()}, {a,e})
        self.assertIsNone(pool.take())

    def test_no_repeat_after_swap_or_feed_merge(self):
        a,b,c=candidates(3)
        pool=sources.Pool([a,b],{a.key},seen={a.key},retry_favorites=False)
        self.assertEqual(pool.take(),b)
        pool.add([a,b,c])
        self.assertEqual(pool.take(),c)
        self.assertEqual(pool.take(),a)
        self.assertIsNone(pool.take())

    def test_favorite_recovers_even_if_cache_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'nodes.json'
            path.write_text('incomplete JSON')
            p=candidates(1)[0]
            self.assertEqual(list(sources.load_cached(path,{p.key})),[p.key])

    def test_fastest_available_before_source_download_finishes(self):
        release=threading.Event()
        observed=threading.Event()
        notes=[]
        def fake(entry, stop, push, bootstrap):
            push(candidates(5))
            release.wait(2)
            return 5
        def emit(k,v):
            notes.append((k,v))
            if k=="result": observed.set()
        try:
            task=threading.Thread(target=screening.run,args=([],set(),{},set(),[sources.RANKED],{},emit,net.StopToken()),
                                  kwargs=dict(reload=True,limit=5,probe=good,fetcher=fake))
            task.start()
            self.assertTrue(observed.wait(1))
            task.join(1)
            self.assertFalse(task.is_alive())
            self.assertEqual(notes[-1][1].ready,3)
        finally:
            release.set()

    def test_empty_feeds_cancel_and_budget(self):
        def fail_feed(entry, stop, push, bootstrap):
            raise TimeoutError()
        out=[]
        screening.run([],set(),{},set(),[sources.RANKED],{},lambda k,v:out.append((k,v)),net.StopToken(),
                      reload=True,fetcher=fail_feed,probe=good)
        self.assertEqual(out[-1][1].started,0)
        self.assertTrue(any(k=="source" and v[2] for k,v in out))
        def blocked(p, stop, profile, notify):
            stop.wait(2)
            stop.check()
        t=time.perf_counter()
        tasks=run_screen(candidates(),quick_budget=.15,probe=blocked)
        self.assertLess(time.perf_counter()-t,1)
        self.assertEqual(tasks[-1][1].reason,"快速筛选到时")
        self.assertLess(tasks[-1][1].started,10)

    def test_quick_early_stop_and_full_exact_count(self):
        quick = run_screen(candidates(8),limit=8,quick=True,probe=good)
        self.assertEqual(quick[-1][1].ready,3)
        self.assertEqual(quick[-1][1].started,3)
        full=run_screen(candidates(8),limit=7,quick=False,probe=good)
        self.assertEqual(full[-1][1].ready,7)
        self.assertEqual(full[-1][1].completed,7)

    def test_zero_pass_retains_reasons(self):
        summary=run_screen(candidates(5),probe=failure)[-1][1]
        self.assertEqual(summary.errors,{"握手失败":5})
        self.assertIn("直连对比",vm.guidance(summary))
        self.assertEqual(summary.completed,5)

    def test_cancellation_interrupts_real_blocked_recv(self):
        started=threading.Event()
        release=threading.Event()
        class Blocked(socketserver.BaseRequestHandler):
            def handle(self):
                core.recv_headers(self.request)
                started.set()
                release.wait(3)
        with fixture(Blocked) as server:
            p=core.Proxy('http','127.0.0.1',server.server_address[1],"fixture")
            stop=net.StopToken()
            worker_out=[]
            def worker():
                try:
                    net.check_proxy(p,stop)
                except net.Cancelled:
                    worker_out.append("cancelled")
            worker_t=threading.Thread(target=worker)
            worker_t.start()
            try:
                self.assertTrue(started.wait(2))
                t=time.perf_counter()
                stop.set()
                worker_t.join(1)
                self.assertFalse(worker_t.is_alive())
                self.assertLess(time.perf_counter()-t,1)
                self.assertEqual(worker_out,["cancelled"])
            finally:
                release.set()


class SortAndFilterTests(unittest.TestCase):
    def setUp(self):
        a,b,c,d=candidates(4)
        self.keys=[p.key for p in (a,b,c,d)]
        self.nodes={p.key:p for p in (a,b,c,d)}
        self.rows={a.key:ok(a,85,0.45),b.key:ok(b,2100,12.1),c.key:ok(c,125,None),
                   d.key:dataclasses.replace(ok(d,40,30.0),antigravity="拒绝 403")}
    def matched(self, **kw):
        return vm.matched(self.keys,self.nodes,self.rows,set(),set(),**kw)
    def test_real_speed_is_separate_from_low_latency(self):
        a,b,c,d=self.keys
        self.assertEqual(self.matched(order=vm.SORTS[2]),[d,b,a,c])
        self.assertEqual(self.matched(order=vm.SORTS[1]),[d,a,c,b])
        self.assertEqual(self.matched(group=vm.FILTERS[1],min_mbps=.5),[b])
        self.assertEqual(self.matched(group=vm.FILTERS[2],max_ms=200),[a,c])
        self.assertEqual(self.matched(min_mbps=.1,max_ms=200),[a,d])
        self.assertIn("未测",vm.speed_text(self.rows[c]))
        self.assertNotEqual(self.rows[d].category,"两站可达")

    def test_unavailable_and_old_never_recommended(self):
        a,b,c,d=self.keys
        for r in self.rows.values():r.checked_at-=3600
        self.assertEqual(self.matched(group=vm.FILTERS[1]),[])
        self.assertEqual(self.matched(min_mbps=0.1),[])
        self.assertIsNone(screening.recommend(self.rows.values()))


class HttpsTests(unittest.TestCase):
    def simulator(self, mode="normal"):
        class Server(socketserver.BaseRequestHandler):
            def handle(self):
                headers,_=core.recv_headers(self.request)
                host=headers.split(b" ",2)[1].split(b":")[0]
                self.request.sendall(b"HTTP/1.1 200 Established\r\n\r\n")
                with self.server.context.wrap_socket(self.request,server_side=True) as tls:
                    req,_=core.recv_headers(tls)
                    if host==b"ag.example.test":
                        if mode=="drop_ag":
                            return
                        status=b"403 Forbidden" if mode=="refused" else b"200 OK"
                        tls.sendall(b"HTTP/1.1 "+status+b"\r\nContent-Length: 0\r\n\r\n")
                    elif host==b"google.example.test":
                        status=b"302 Found" if mode=="redirect_google" else b"204 No Content"
                        tls.sendall(b"HTTP/1.1 "+status+b"\r\nContent-Length: 0\r\n\r\n")
                    elif host==b"trace.example.test":
                        data=b"ip=1.1.1.1\nloc=AU\n" if mode=="normal" else b"ip=127.0.0.1\nloc=??\n"
                        tls.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"+data)
                    elif host==b"speed.example.test":
                        size=int(req.split(b"bytes=")[1].split(b" ")[0])
                        mime = b"text/html" if mode=="html" else b"application/octet-stream"
                        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: "+mime+b"\r\nContent-Length: "+str(size).encode()+b"\r\n\r\n")
                        if mode=="truncated":
                            tls.sendall(b"x"*1200)
                            return
                        for i in range(8):
                            time.sleep(.02)
                            tls.sendall(b"x"*(size//8))
        return Server

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.server_ctx,self.trusted=make_contexts(self.tmp.name)
        for key,value in [("AG",("ag.example.test","/")),("GOOGLE",("google.example.test","/generate_204")),
                          ("TRACE",("trace.example.test","/trace")),("SPEED_HOST","speed.example.test")]:
            p=patch.object(net,key,value)
            p.start()
            self.addCleanup(p.stop)
        p=patch.object(core,"SSL_CONTEXT",self.trusted)
        p.start()
        self.addCleanup(p.stop)

    def endpoint(self,server):
        server.context=self.server_ctx
        return core.Proxy("http","127.0.0.1",server.server_address[1],"fixture")

    def test_verified_sites_even_if_ip_metadata_missing(self):
        with fixture(self.simulator("invalid_ip")) as server:
            p=self.endpoint(server)
            result=net.check_proxy(p)
            ip,country,error=net.exit_info(p,net.StopToken())
            self.assertEqual((ip,country),("",""))
            self.assertTrue(error)
            self.assertTrue(result.ready)
            self.assertTrue(result.ag_ok)
            self.assertGreater(result.latency,0)

    def test_google_ok_does_not_imply_ag_ok(self):
        for mode in ("refused","drop_ag"):
            with self.subTest(mode=mode),fixture(self.simulator(mode)) as server:
                p=self.endpoint(server)
                result=net.check_proxy(p)
                self.assertFalse(result.ag_ok)
                self.assertFalse(result.ready)
                self.assertTrue(result.ok)
                self.assertEqual(result.latency_target,"Google")
                self.assertIsNone(screening.recommend([result]))

    def test_redirect_is_not_a_google_204(self):
        with fixture(self.simulator("redirect_google")) as server:
            p=self.endpoint(server)
            r=net.check_proxy(p)
            self.assertTrue(r.ag_ok)
            self.assertFalse(r.ready)
            self.assertEqual(r.google,"非预期 302")

    def test_speed_sample_and_exit(self):
        with fixture(self.simulator()) as server:
            p=self.endpoint(server)
            speed=net.download_speed(p,net.StopToken(),size=65536)
            self.assertEqual(speed.count,65536)
            self.assertGreater(speed.mbps,0)
            self.assertLess(speed.mbps,8)
            self.assertEqual(net.exit_info(p,net.StopToken()),("1.1.1.1","AU",""))

    def test_incomplete_or_html_does_not_generate_speed(self):
        for mode in ("truncated","html"):
            with self.subTest(mode=mode),fixture(self.simulator(mode)) as server:
                p=self.endpoint(server)
                speed=net.download_speed(p,net.StopToken(),size=65536)
                self.assertIsNone(speed.mbps)
                self.assertTrue(speed.error)

    def test_local_route_whitelist_excludes_self_and_remote(self):
        for raw in ("http://127.0.0.1:17890","http://127.0.0.1:0","http://10.0.0.1:8080",
                    "http://user:pw@127.0.0.1:7890","https://127.0.0.1:8080","http://example.test:1234",
                    "http://127.0.0.1:8090/path"):
            self.assertIsNone(sources.local_route({"https":raw}))
        self.assertEqual(sources.local_route({"https":"http://127.0.0.1:7890"}).port,7890)
        self.assertIsNone(core.parse_proxy("http://127.0.0.1:7890"))

"""Isolated Tk integration test. Never writes system settings or dials a public proxy."""
import collections
from contextlib import ExitStack
from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import tkinter as tk
import unittest
from unittest.mock import patch

from test_relay import fixture, make_contexts
from test_screening import candidates, ok
import app, core, transport, screening, sources, viewmodel as vm
from winproxy import WindowsProxy, atomic_json


class Desktop(unittest.TestCase):
    def setUp(self):
        self.original=WindowsProxy().read()
        self.folder=tempfile.TemporaryDirectory()
        self.data=Path(self.folder.name)
        self.root=tk.Tk()
        self.root.withdraw()
        self.failures=[]
        self.root.report_callback_exception=lambda typ,e,tb:self.failures.append(e)
        self.app=None
        self.stack=ExitStack()
        self.stack.enter_context(patch.object(WindowsProxy,"write",side_effect=AssertionError("live system writes forbidden")))
        self.stack.enter_context(patch.object(app,"PORT",0))
        self.stack.enter_context(patch.object(transport,"exit_info",return_value=("1.1.1.1","AU","")))
        self.stack.enter_context(patch.object(transport,"download_speed",return_value=transport.Speed(1.5,"",65536,.35)))

    def tearDown(self):
        if self.app and not self.app.closing:
            self.app.close()
        self.stack.close()
        self.folder.cleanup()
        self.assertEqual(self.original,WindowsProxy().read())
        self.assertFalse(self.failures,self.failures)

    def open(self):
        self.app=app.App(self.root,self.data,auto_fetch=False)
        self.root.deiconify()
        self.root.update()
        return self.app

    def until(self,predicate,timeout=5):
        deadline=time.monotonic()+timeout
        while not predicate():
            self.root.update()
            if self.failures:raise self.failures[0]
            if time.monotonic()>deadline:self.fail('timed out: '+str(list(self.app.log_rows)[-2:]))
            time.sleep(.008)
        self.root.update()

    def test_large_legacy_cache_filters_paging_and_layout(self):
        rows=[{"url":f"http://11.2.{i//254}.{1+i%254}:8080","source":"cache"} for i in range(10000)]
        cfg=dict(favorites=[rows[23]["url"],rows[9199]["url"]],mode=list(app.MODES)[1],
                 sources=core.SOURCES,domains=core.AI_DOMAINS,limit=500,auto_refresh=False)
        atomic_json(self.data/'nodes.json',rows)
        atomic_json(self.data/'settings.json',cfg)
        gui=self.open()
        self.assertEqual(len(gui.proxies),10000)
        self.assertEqual(gui.user_limit,500)
        self.assertEqual(len(gui.favorites),2)
        self.assertEqual(gui.mode.get(),cfg["mode"])
        self.assertEqual(gui.sources,sources.DEFAULTS)
        self.root.geometry("946x604")
        self.root.update()
        for widget in (gui.footer,gui.quick_button,gui.local_button,gui.compare_button,gui.mode_box,gui.connect_button,gui.speed_button,gui.table):
            self.assertTrue(widget.winfo_ismapped())
            self.assertLessEqual(widget.winfo_rootx()-self.root.winfo_rootx()+widget.winfo_width(),self.root.winfo_width()+2)
            self.assertLessEqual(widget.winfo_rooty()-self.root.winfo_rooty()+widget.winfo_height(),self.root.winfo_height()+2)
        gui.group.set(vm.FILTERS[-1])
        gui.filter_changed()
        self.assertEqual(len(gui.matches),10000)
        self.assertEqual(len(gui.table.get_children()),80)
        gui.turn_page(1)
        self.assertEqual(gui.page,1)
        self.assertEqual(gui.table.get_children()[0],gui.matches[80])
        gui.search.set(rows[4890]["url"])
        self.until(lambda:len(gui.matches)==1)
        self.assertEqual(gui.matches,[rows[4890]["url"]])
        gui.clear_filters()
        gui.close()
        saved=json.loads((self.data/'settings.json').read_text(encoding='utf-8'))
        self.assertEqual(set(saved['favorites']),set(cfg['favorites']))
        self.assertEqual(saved['limit'],500)
        self.assertEqual(len(json.loads((self.data/'nodes.json').read_text(encoding='utf-8'))),10000)

    def test_recommendation_tracks_sort_and_visible_filters(self):
        gui=self.open()
        a,b,c=candidates(3)
        for p,r in ((a,ok(a,50,.45)),(b,ok(b,80,12.1)),(c,replace(ok(c,12,13),antigravity="拒绝 403"))):
            gui.proxies[p.key]=p
            gui.remember(r)
        gui.refresh()
        self.assertEqual(gui.recommended_key,a.key)
        gui.heading("speed")
        self.assertEqual(gui.matches[0],c.key)
        self.assertEqual(gui.recommended_key,b.key)
        gui.group.set(vm.FILTERS[2]);gui.filter_changed()
        self.assertEqual(gui.matches,[b.key,a.key])
        gui.max_ms.set("300 ms");gui.min_mbps.set("1 Mbps");gui.filter_changed()
        self.assertEqual(gui.matches,[b.key])
        gui.search.set("cannot match")
        self.until(lambda:not gui.matches)
        self.assertIsNone(gui.recommended_key)
        self.assertTrue(gui.connect_button.instate(['disabled']))

    def test_streamed_results_stop_and_retry(self):
        gui=self.open()
        nodes=candidates(12)
        gui.proxies.update((p.key,p) for p in nodes)
        started=threading.Event()
        def stall(p,stop,profile):
            started.set()
            stop.wait(3)
            stop.check()
            raise RuntimeError("Unexpected fallthrough")
        with patch.object(transport,"primary",stall):
            gui.start(True,False)
            self.until(lambda:started.is_set() and gui.started_count>0)
            t=time.perf_counter()
            gui.stop()
            self.until(lambda:not gui.running,1)
            self.assertLess(time.perf_counter()-t,.75)
            self.assertFalse(gui.trying)
        with patch.object(transport,"primary",side_effect=lambda p,*args:(ok(p),False)):
            gui.start(True,False)
            self.until(lambda:not gui.running and not gui.busy_metadata,2)
        self.assertEqual(gui.summary.ready,3)
        self.assertEqual(len(gui.results),3)
        self.assertTrue(all(r.speed_mbps==1.5 for r in gui.results.values()))
        self.assertTrue(all(r.country=="AU" for r in gui.results.values()))
        self.assertTrue(gui.recommended_key)
        self.assertFalse(gui.connect_button.instate(["disabled"]))

    def test_local_comparison_is_separate_from_public_and_cannot_write_settings(self):
        gui=self.open()
        route=sources.local_route({"https":"http://127.0.0.1:7890"})
        with patch.object(transport,"check_proxy",return_value=ok(route)):
            gui.test_local(route)
            self.until(lambda:not gui.local_testing and not gui.busy_metadata)
        self.assertIn("已测 0",gui.stats.get())
        self.assertIn("反重力可达 0",gui.stats.get())
        self.assertEqual(gui.table.item(route.key,'values')[0],"本机")
        self.assertEqual(gui.selected_key(),route.key)
        self.assertFalse(gui.active_key)
        gui.close()
        if (self.data/"nodes.json").exists():
            self.assertNotIn("127.0.0.1",(self.data/"nodes.json").read_text(encoding='utf-8'))

    def test_failed_reverification_keeps_current_local_connection(self):
        gui=self.open()
        gui.mode.set("仅本地端口")
        a,b=candidates(2)
        for p in (a,b):
            gui.proxies[p.key]=p
            gui.remember(ok(p))
        gui.refresh()
        gui.table.selection_set(a.key)
        with patch.object(transport,"check_proxy",return_value=ok(a)):
            gui.connect()
            self.until(lambda:not gui.connecting)
        self.assertEqual(gui.active_key,a.key)
        self.assertEqual(gui.relay.active,a)
        gui.table.selection_set(b.key)
        with patch.object(transport,"check_proxy",return_value=replace(ok(b),google="响应超时")):
            gui.connect()
            self.until(lambda:not gui.connecting)
        self.assertEqual(gui.active_key,a.key)
        self.assertEqual(gui.relay.active,a)
        self.assertFalse(self.app.state_path.exists())
        gui.disconnect()
        self.assertIsNone(gui.relay.active)

    def test_compare_reports_actual_speed_separately_from_node_results(self):
        gui=self.open()
        site=transport.Site("可达 200",250,5,True,True)
        with patch.object(transport,"probe_site",return_value=site):
            gui.compare()
            self.until(lambda:not gui.comparing)
        self.assertIn("1.50 Mbps",gui.compare_text.get())
        self.assertFalse(gui.results)
        self.assertFalse(gui.active_key)
        self.assertTrue(gui.connect_button.instate(["disabled"]))

    def test_first_speed_arrives_before_slowest_node_and_total_is_bounded(self):
        gui=self.open()
        nodes=candidates(6)
        gui.proxies.update((p.key,p) for p in nodes)
        release=threading.Event()
        def check(p,stop,profile):
            if p==nodes[-1]:
                release.wait(6)
            return ok(p),False
        with patch.object(transport,"primary",side_effect=check):
            try:
                gui.start(False,False)
                self.until(lambda:any(r.speed_mbps for r in gui.results.values()),3)
                self.assertTrue(gui.running)
                self.assertEqual(sum(bool(r.speed_mbps) for r in gui.results.values()),1)
            finally:
                release.set()
            self.until(lambda:not gui.running and not gui.busy_metadata,3)
        self.assertEqual(len(gui.results),6)
        self.assertEqual(sum(bool(r.speed_mbps) for r in gui.results.values()),3)
        self.assertEqual(transport.download_speed.call_count,3)
        self.assertTrue(all(r.country=="AU" for r in gui.results.values()))

    def test_manual_measurement_survives_secondary_and_overrides_cached_speed(self):
        gui=self.open()
        p=candidates(1)[0]
        gui.proxies[p.key]=p
        gui.remember(replace(ok(p,230,0.2),speed_time=time.time()-5))
        gui.want_speed=False
        release=threading.Event()
        def secondary(first,stop,profile):
            final=replace(first,google="可达 204")
            release.wait(6)
            return final
        with patch.object(transport,"primary",side_effect=lambda *a:(replace(ok(p),google="未测"),True)), patch.object(transport,"secondary",side_effect=secondary):
            try:
                gui.start(False,False,[p])
                self.until(lambda:p.key in gui.partial)
                gui.refresh()
                gui.table.selection_set(p.key)
                gui.speed_selected()
                self.until(lambda:not gui.busy_metadata)
                self.assertEqual(gui.partial[p.key].speed_mbps,1.5)
            finally:
                release.set()
            self.until(lambda:not gui.running and not gui.busy_metadata)
        self.assertTrue(gui.results[p.key].ready)
        self.assertEqual(gui.results[p.key].speed_mbps,1.5)
        self.assertEqual(transport.download_speed.call_count,1)

    def test_direct_and_proxy_measurements_do_not_compete_or_disappear(self):
        gui=self.open()
        p=candidates(1)[0]
        gui.proxies[p.key]=p
        gui.remember(ok(p))
        gui.refresh()
        started=threading.Event()
        release=threading.Event()
        def sample(route,*args,**kwargs):
            if route is not None:
                started.set()
                release.wait(6)
            return transport.Speed(3.7 if route else 2.1,"",65000,.3)
        site=transport.Site("可达 200",250,5,True,True)
        with patch.object(transport,"probe_site",return_value=site), patch.object(transport,"download_speed",side_effect=sample) as mocked:
            try:
                gui.speed_selected()
                self.until(started.is_set)
                gui.compare()
                self.until(lambda:len(gui.compare_results)==2)
                self.assertTrue(gui.comparing)
                self.assertEqual(mocked.call_count,1)
            finally:
                release.set()
            self.until(lambda:not gui.comparing and not gui.busy_metadata)
        self.assertIn("2.10 Mbps",gui.compare_text.get())
        self.assertEqual(gui.results[p.key].speed_mbps,3.7)

    def test_failed_batch_hidden_by_default_but_explained_and_inspectable(self):
        gui=self.open()
        nodes=candidates(5)
        gui.proxies.update((p.key,p) for p in nodes)
        def reject(p,stop,profile):
            return (core.Result(p,checked_at=time.time(),stage="握手超时",error="超时"),False)
        with patch.object(transport,"primary",reject):
            gui.start(True,False)
            self.until(lambda:not gui.running)
        self.assertEqual(len(gui.table.get_children()),0)
        self.assertIn("未通过",gui.empty.cget("text"))
        gui.group.set(vm.FILTERS[4])
        gui.filter_changed()
        self.assertEqual(len(gui.table.get_children()),5)
        self.assertIn("握手超时",gui.timing.get())
        self.assertIn("本机代理",gui.hint.get())
        self.assertTrue(gui.connect_button.instate(["disabled"]))

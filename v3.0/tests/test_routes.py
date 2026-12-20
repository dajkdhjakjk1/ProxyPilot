"""Only local synthetic endpoints. No calls to the user's real Mihomo instance."""
from __future__ import annotations
import datetime as dt
from dataclasses import replace
import http.server
import json
from pathlib import Path
import sys
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit, parse_qs, unquote
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'source'))
import routes as rt
import sources, core


def history(ms=80,age=15):
    return {"time":dt.datetime.fromtimestamp(time.time()-age,dt.timezone.utc).isoformat(),"delay":ms}


def sample(name="Paris / 甲 #25", ag=90, google=95, *, repeated=False, when=None):
    return rt.Score(name,rt.Reading(ag,"" if ag else "检测失败"),rt.Reading(google,"" if google else "超时"),
                    when or time.time(),repeated)


def example():
    return {
        "DIRECT":{"type":"Direct"},
        "REJECT":{"type":"Reject"},
        "COMPATIBLE":{"type":"Compatible"},
        "auto":{"type":"URLTest","all":["Paris / 甲 #25","new"],"now":"new"},
        "Paris / 甲 #25":{"type":"Http","alive":True,"history":[history(55)]},
        "new":{"type":"Vless","alive":False,"history":[history(0)]},
        "alternate":{"type":"AnyTLS"},
        "Google only":{"type":"Hysteria2"},
        "bad":{"type":"Http"},
        "restricted":{"type":"Selector","now":"new","all":["new"]},
        "Main":{"type":"Selector","now":"Paris / 甲 #25",
                "all":["auto","DIRECT","REJECT","COMPATIBLE","Paris / 甲 #25","new","new","alternate","Google only","bad"]},
        "GLOBAL":{"type":"Selector","now":"DIRECT","all":["new","Main"]}
    }


def inv():
    return rt.inventory(example(),{"mode":"rule","mixed-port":7890},[{"type":"Match","proxy":"Main"}],9090)


class Fake:
    def __init__(self, port=9090, token=""):
        self.port=port
        self.initial=inv()
        self.now=self.initial.selected().current
        self.writes=[]
        self.broken=False
        self.results={"Paris / 甲 #25":sample(),"new":sample("new",170,123),
                      "alternate":sample("alternate",100,0),"Google only":sample("Google only",0,76),
                      "bad":sample("bad",0,0)}
    def discover(self):
        o=inv()
        o.groups["Main"]=replace(o.groups["Main"],current=self.now)
        return o
    def info(self,group):
        return dict(type="Selector",now=self.now,all=list(self.initial.selected().all_names))
    def probe(self,name,cancel,timeout_ms):
        if cancel.is_set():raise rt.Cancelled()
        if self.broken:raise rt.RouteError("unavailable")
        return replace(self.results[name],checked=time.time())
    def choose(self,group,choice,previous):
        if self.now!=previous:
            raise rt.RouteError("external")
        self.writes.append((group,choice))
        self.now=choice


class Selection(unittest.TestCase):
    def test_only_selectable_unique_leaves_and_active_rule(self):
        o=inv()
        self.assertTrue(o.matched_rule)
        self.assertEqual(o.preferred,"Main")
        self.assertEqual(len(o.selected().leaves),5)
        self.assertEqual(o.mixed_port,7890)
        self.assertNotIn("auto",o.nodes)
        self.assertEqual(rt.ordered(o,o.selected())[0],"Paris / 甲 #25")
        blocked=rt.inventory(example(),{"mode":"global","port":7890},[],9090)
        self.assertEqual(blocked.preferred,'GLOBAL')
        with self.assertRaises(rt.RouteError):
            rt.verify_group(blocked,blocked.selected("Main"),"new")
    def test_specific_rule_overrides_largest_candidate(self):
        o=rt.inventory(example(),{"mode":"rule","port":7890},[{"type":"DomainSuffix","payload":"google","proxy":"restricted"},{"type":"Match","proxy":"Main"}],9090)
        self.assertEqual(o.preferred,"restricted")
    def test_invalid_ports_keys_names_and_pseudo_only(self):
        for port in (0,-1,True,17890,65536):
            with self.assertRaises(rt.RouteError):
                rt.Controller(port)
        with self.assertRaises(rt.RouteError):rt.Controller(9090,"a\nb")
        for name in ("..",".","\r","\n",None,""):
            with self.assertRaises(rt.RouteError):rt.segment(name)
        with self.assertRaises(rt.RouteError):rt.inventory({"TEST":{"type":"Direct"}},{},[],9090)
        self.assertNotIn("://",rt.caption("https://private.example/path?token=0123"))
    def test_status_must_match_even_for_positive_delay_and_old_records(self):
        test={rt.AG[0]:dict(alive=False,history=[history(0,0)])}
        reading=rt.exact_reading({"extra":test},rt.AG,expected_ms=50)
        self.assertFalse(reading.passed)
        test[rt.AG[0]]=dict(alive=True,history=[history(50,1)])
        self.assertFalse(rt.exact_reading({"extra":test},rt.AG,expected_ms=60).passed)
        self.assertFalse(rt.exact_reading({"extra":test},rt.AG,after=time.time()).passed)
        self.assertTrue(rt.exact_reading({"extra":test},rt.AG,expected_ms=50).passed)
        self.assertFalse(rt.exact_reading({},rt.AG).passed)
    def test_cache_requires_same_pair_and_two_prior_successes(self):
        now=time.time()
        info={"extra":{k[0]:dict(alive=True,history=[history(60,240),history(37,20)]) for k in (rt.AG,rt.GOOGLE)}}
        hit=rt.cached_score("node",info,now)
        self.assertTrue(hit.repeated and hit.ready)
        info["extra"][rt.AG[0]]["history"][0]=history(0,221)
        self.assertFalse(rt.cached_score("node",info,now).repeated)
        info["extra"][rt.AG[0]]["history"][-1]=history(40,1000)
        self.assertIsNone(rt.cached_score("node",info,now))
    def test_views_sort_never_promote_stale_or_google_only(self):
        o=inv()
        rows=Fake().results
        rows["new"]=replace(rows["new"],repeated=True)
        self.assertEqual([p[0] for p in rt.selection(o,o.selected(),rows)],[2,1,3])
        self.assertEqual([p[0] for p in rt.selection(o,o.selected(),rows,category=rt.FILTERS[1],order=rt.SORTS[1])],[1,2])
        self.assertEqual(len(rt.selection(o,o.selected(),rows,category=rt.FILTERS[2])),4)
        self.assertEqual(rt.selection(o,o.selected(),rows,search="#002")[0][1].name,"new")
        rows["new"]=replace(rows["new"],checked=time.time()-rt.TTL-1)
        self.assertFalse(rt.selection(o,o.selected(),rows,search="#002"))
    def test_read_only_scan_and_recheck(self):
        c=Fake()
        names=inv().selected().leaves
        rows=[]
        self.assertEqual(rt.scan(c,list(names)+list(names),threading.Event(),rows.append,prior=c.results),len(names))
        self.assertEqual(sum(r.repeated for r in rows),2)
        self.assertFalse(c.writes)
        stop=threading.Event()
        stop.set()
        self.assertEqual(rt.scan(c,names,stop,rows.append),0)
        c.broken=True
        with self.assertRaises(rt.RouteError):rt.scan(c,names,threading.Event(),rows.append)
    def test_live_recheck_fail_no_mutation(self):
        c=Fake()
        o=inv()
        c.results["new"]=sample("new",132,0)
        with self.assertRaises(rt.RouteError):rt.switch_verified(c,o,o.selected(),sample("new"))
        self.assertFalse(c.writes)
    def test_selector_external_change_is_preserved(self):
        c=Fake()
        o=inv()
        c.now="alternate"
        with self.assertRaises(rt.RouteError):rt.switch_verified(c,o,o.selected(),sample("new"))
        self.assertFalse(c.writes)
    def test_listener_failure_rolls_back_and_respects_external(self):
        c=Fake()
        o=inv()
        with self.assertRaises(rt.RouteError):
            rt.switch_verified(c,o,o.selected(),sample("new"),confirm_listener=lambda port:(True,False))
        self.assertEqual(c.writes,[("Main","new"),("Main",o.selected().current)])
        c=Fake()
        def interferes(port):
            c.now="alternate"
            return False,False
        with self.assertRaises(rt.RouteError):rt.switch_verified(c,o,o.selected(),sample("new"),confirm_listener=interferes)
        self.assertEqual(c.writes,[("Main","new")])
        self.assertEqual(c.now,"alternate")
    def test_verified_switch_and_no_write_to_wrong_group(self):
        c=Fake()
        o=inv()
        self.assertTrue(rt.switch_verified(c,o,o.selected(),sample("new"),confirm_listener=lambda port:(True,True)).ready)
        self.assertEqual(c.writes,[("Main","new")])
        with self.assertRaises(rt.RouteError):rt.verify_group(o,o.selected(),"DIRECT")
    def test_new_feed_chunks_keep_original_order(self):
        items=[core.Proxy("http",f"8.8.8.{i}",8000,"input",https_hint=True) for i in range(1,6)]
        p=sources.Pool([items[-1]],set())
        p.add(items[:2])
        p.add(items[2:4])
        self.assertEqual([p.take() for i in range(5)],items)


class LocalHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def reply(self,obj,status=200):
        body=json.dumps(obj,ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        parsed=urlsplit(self.path)
        path=parsed.path
        self.server.calls.append(("get",path))
        if self.headers.get("Authorization")!="Bearer sample":
            return self.reply({},401)
        if path=="/version":return self.reply({"meta":True})
        if path=="/proxies":return self.reply({"proxies":example()})
        if path=="/configs":return self.reply({"mode":"rule","mixed-port":7890})
        if path=="/rules":return self.reply({"rules":[{"type":"Match","proxy":"Main"}]})
        if path=="/proxies/Main":
            return self.reply(dict(example()["Main"],now=self.server.choice))
        if path.endswith("/delay"):
            q=parse_qs(parsed.query)
            url=q["url"][0]
            self.server.expected[url]=q["expected"][0]
            good=self.server.ok
            self.server.extra[url]={"alive":good,"history":[history(80 if good else 0,0)]}
            return self.reply({"delay":80})
        if unquote(path[len("/proxies/"):])=="Paris / 甲 #25":
            return self.reply({"extra":self.server.extra})
        return self.reply({},404)
    def do_PUT(self):
        body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.calls.append(("put",self.path))
        self.server.choice=body["name"]
        self.reply({},204)


class Api(unittest.TestCase):
    def setUp(self):
        self.server=s=http.server.HTTPServer(("127.0.0.1",0),LocalHandler)
        s.calls=[]
        s.extra={}
        s.expected={}
        s.ok=True
        s.choice="Paris / 甲 #25"
        self.addCleanup(s.server_close)
        threading.Thread(target=s.serve_forever,kwargs={"poll_interval":.04},daemon=True).start()
        self.addCleanup(s.shutdown)
        self.c=rt.Controller(s.server_port,"sample")
    def test_exact_endpoints_percent_escaping_and_no_group_write(self):
        o=self.c.discover()
        r=self.c.probe(o.selected().current,threading.Event())
        self.assertTrue(r.ready)
        self.assertTrue(any("%2F" in p and "%23" in p for _,p in self.server.calls))
        self.assertEqual(self.server.expected,dict((rt.AG,rt.GOOGLE)))
        self.assertFalse(any(m=="put" for m,p in self.server.calls))
        self.server.ok=False
        r=self.c.probe(o.selected().current,threading.Event())
        self.assertFalse(r.any_ok)
        with self.assertRaises(rt.RouteError):
            self.c.delay("new",("https://other.invalid","204"),threading.Event())
    def test_manual_switch_and_undo_use_checked_group(self):
        initial=self.server.choice
        self.c.choose("Main","new",initial)
        self.assertEqual(self.server.choice,"new")
        with self.assertRaises(rt.RouteError):self.c.choose("Main","bad",initial)
        self.c.choose("Main",initial,"new")
        self.assertEqual(self.server.choice,initial)
        self.assertEqual([x for x in self.server.calls if x[0]=="put"],[("put","/proxies/Main")]*2)
    def test_unauthorized_never_attempts_alternatives(self):
        client=rt.Controller(self.server.server_port)
        with self.assertRaises(rt.ApiError) as caught:client.discover()
        self.assertEqual(caught.exception.status,401)
        self.assertEqual(self.server.calls,[("get","/version")])

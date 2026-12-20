"""Desktop tests use an isolated fake catalog. Never touch a live controller or Windows proxy."""
import csv
from contextlib import ExitStack
import json
from pathlib import Path
import tempfile
import time
import threading
import tkinter as tk
import unittest
from unittest.mock import patch

from test_routes import Fake,inv,sample
import catalog_ui as ui
import routes as rt
import transport
from winproxy import WindowsProxy


class Catalog(unittest.TestCase):
    def setUp(self):
        self.before=WindowsProxy().read()
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)
        self.stack=ExitStack()
        self.stack.enter_context(patch.object(WindowsProxy,"write",side_effect=AssertionError("real settings write")))
        self.stack.enter_context(patch.object(ui.messagebox,"askyesno",return_value=True))
        self.stack.enter_context(patch.object(rt.Controller,"_request",side_effect=AssertionError("real controller forbidden")))
        self.stack.enter_context(patch.object(transport,"check_proxy",return_value=type('OK',(),{'ag_ok':True,'ready':True})()))
        self.stack.enter_context(patch.object(transport,"download_speed",return_value=transport.Speed(6.75)))
        self.root=tk.Tk()
        self.root.withdraw()
        self.errors=[]
        self.root.report_callback_exception=lambda t,e,tb:self.errors.append(e)
        self.gui=ui.Dashboard(self.root,self.path,auto=False,factory=Fake)
        self.root.geometry("958x608")
        self.root.deiconify()
        self.root.update()
    def tearDown(self):
        if not self.gui.closed:self.gui.close()
        self.stack.close()
        self.tmp.cleanup()
        self.assertFalse(self.errors)
        self.assertEqual(WindowsProxy().read(),self.before)
    def wait(self,predicate,timeout=4):
        end=time.monotonic()+timeout
        while not predicate():
            self.root.update()
            if self.errors:raise self.errors[0]
            if time.monotonic()>=end:self.fail(self.gui.message.get())
            time.sleep(.01)
        self.root.update()
    def scan(self):
        self.gui.discover()
        self.wait(lambda:not self.gui.busy)
    def test_first_screen_verified_rows_only_layout_and_all_filters(self):
        self.scan()
        g=self.gui
        self.assertEqual(len(g.display),3)
        self.assertEqual(sum(r.repeated for r in g.scores.values()),2)
        for w in (g.use_btn,g.speed_btn,g.group_box,g.public_btn,g.table,g.settings_btn,g.windows_btn,g.copy_btn,g.find_box):
            self.assertTrue(w.winfo_ismapped(),str(w))
            self.assertLessEqual(w.winfo_rootx()-self.root.winfo_rootx()+w.winfo_width(),self.root.winfo_width()+2)
            self.assertLessEqual(w.winfo_rooty()-self.root.winfo_rooty()+w.winfo_height(),self.root.winfo_height()+2)
        for cat,length in zip(rt.FILTERS,[3,2,4,0,1,5]):
            g.filter_by(cat)
            self.assertEqual(len(g.display),length)
        g.filter_by(rt.FILTERS[2])
        g.table.selection_set(rt.route_id("Google only"))
        g.buttons()
        self.assertTrue(g.use_btn.instate(["disabled"]))
        g.reset()
        g.search.set("#002")
        self.assertEqual([node.name for _,node,r,f in g.display],["new"])
        self.assertFalse(g.client.writes)
    def test_switch_undo_and_actual_port_speed_with_mocks(self):
        self.scan()
        g=self.gui
        old=g.group.current
        g.table.selection_set(rt.route_id("new"))
        g.buttons()
        self.assertFalse(g.use_btn.instate(["disabled"]))
        g.use()
        self.wait(lambda:not g.applying)
        self.assertEqual(g.group.current,'new')
        self.assertEqual(len(g.client.writes),1)
        self.assertFalse(g.lease.token)
        g.speed()
        self.wait(lambda:not g.measuring)
        self.assertIn("6.75 Mbps",g.download.get())
        g.undo()
        self.wait(lambda:not g.applying)
        self.assertEqual(g.group.current,old)
        self.assertEqual(len(g.client.writes),2)
        self.assertIsNone(g.last_choice)
    def test_stop_preserves_data_and_discards_late_results(self):
        self.scan()
        g=self.gui
        old=dict(g.scores)
        signal=threading.Event()
        def slow(name,stop,timeout_ms):
            signal.set()
            stop.wait(3)
            raise rt.Cancelled()
        with patch.object(g.client,'probe',side_effect=slow):
            g.verify_hits()
            self.wait(signal.is_set)
            serial=g.serial
            g.stop()
            g.handle("row",serial,sample("new",0,0))
            self.assertFalse(g.busy)
            self.assertEqual(g.scores,old)
        self.assertFalse(g.client.writes)
    def test_export_is_opt_in_and_only_includes_ag(self):
        self.scan()
        g=self.gui
        doc=self.path/"测试.csv"
        with patch.object(ui.filedialog,"asksaveasfilename",return_value=str(doc)):
            g.export()
        with doc.open(encoding="utf-8-sig",newline="") as f:rows=list(csv.reader(f))
        self.assertEqual(len(rows),4)
        self.assertNotIn("Google only",str(rows))
        self.assertTrue(ui.safe_cell(" =1+2").startswith("'"))
        g.stars.add(rt.route_id("Paris / 甲 #25"))
        g.token="never-write-this-test-token"
        g.save()
        text=g.path.read_text(encoding="utf-8")
        self.assertNotIn("Paris",text)
        self.assertNotIn(g.token,text)
    def test_unavailable_controller_offers_backup_and_no_false_success(self):
        g=self.gui
        with patch.object(g.client,"discover",side_effect=rt.RouteError("示例接口不可达")):
            self.scan()
        self.assertIn("不可达",g.message.get())
        self.assertFalse(g.public_btn.instate(["disabled"]))
        self.assertTrue(g.use_btn.instate(["disabled"]))
        g.public()
        self.assertTrue(g.closed)
        self.assertEqual(g.next_page,"public")
    def test_switch_cancel_does_nothing(self):
        self.scan()
        g=self.gui
        g.table.selection_set(rt.route_id("new"))
        with patch.object(ui.messagebox,"askyesno",return_value=False):
            g.use()
        self.assertFalse(g.applying)
        self.assertFalse(g.client.writes)
        self.assertFalse(g.lease.token)
    def test_system_opt_in_with_mock_lease(self):
        self.scan()
        g=self.gui
        with patch.object(g.lease,"enable") as enable,patch.object(rt,"check_forward",return_value=(True,True)):
            g.windows()
            self.wait(lambda:not g.applying)
            enable.assert_called_once_with('system',7890)
        with patch.object(g.lease,"enable") as enable,patch.object(rt,"check_forward",return_value=(False,False)):
            g.windows()
            self.wait(lambda:not g.applying)
            enable.assert_not_called()

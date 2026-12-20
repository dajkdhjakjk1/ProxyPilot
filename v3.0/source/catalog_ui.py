"""A Tk dashboard for the user's own running Mihomo client."""
from __future__ import annotations

import csv
from dataclasses import replace
import json
import os
from pathlib import Path
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

import core
import routes as rt
import transport as net
from storage import read_dict, VERSION
from winproxy import atomic_json, restore, process_alive, read_state, ProxyLease

BG, WHITE, NAVY = "#F3F6F8", "#FFFFFF", "#10333D"
GREEN, INK, MUTED = "#087668", "#163641", "#546D78"
FONT = "Microsoft YaHei UI"

def launch(fn):
    thread=threading.Thread(target=fn,daemon=True)
    thread.start()
    return thread


def safe_cell(value):
    s = str(value).replace("\r"," ").replace("\n"," ").replace("\t"," ")
    return "'" + s if s.lstrip().startswith(("=", "+", "-", "@")) else s


class Dashboard:
    def __init__(self, root, data_dir, *, auto=True, factory=rt.Controller):
        self.root=root
        self.data_dir=Path(data_dir)
        self.path=self.data_dir/"catalog-v3.json"
        self.path.parent.mkdir(exist_ok=True,parents=True)
        self.preferences=cfg=read_dict(self.path)
        self.port=cfg.get("controller",9090)
        if type(self.port) is not int or self.port not in range(1,65536) or self.port==17890:
            self.port=9090
        self.token=""
        self.factory=factory
        self.client=factory(self.port,self.token)
        self.stars={k for k in cfg.get("stars",[]) if isinstance(k,str) and len(k)==20} if isinstance(cfg.get("stars"),list) else set()
        self.auto=bool(cfg.get("auto",True))
        self.events=queue.Queue()
        self.serial=0
        self.cancel=None
        self.net_stop=None
        self.busy=False
        self.applying=False
        self.measuring=False
        self.closed=False
        self.next_page=None
        self.inv=self.group=None
        self.scores={}
        self.display=[]
        self.groups=[]
        self.items={}
        self.mapping={}
        self.last_choice=None
        self.last_scan=0
        self.session_started=0
        self.clock=0
        self.dirty=False
        self.rendered_at=0
        self.total=self.completed=0
        self.pending=[]
        self.next_pass=False
        self.last_info=""
        self.progress_title=""
        self.state_path=self.data_dir/"network-backup.json"
        self.lease=ProxyLease(self.state_path)
        self.lease_port=None
        self.build()
        self.root.protocol("WM_DELETE_WINDOW",self.close)
        self.root.after(70,self.pump)
        self.root.after(700,self.tick)
        self.render()
        if self.state_path.exists():
            try:
                state=read_state(self.state_path)
                if state and not process_alive(int(state["pid"])):
                    self.note(restore(self.state_path))
                elif state:
                    self.note("旧版可能还在使用系统代理，请先关闭旧版。",True)
            except Exception:
                self.note("上次的网络设置未能自动恢复，请关闭旧版后使用恢复工具。",True)
        if auto:
            self.root.after(180,lambda:self.discover(run=self.auto))

    def save(self):
        try:
            atomic_json(self.path,{"controller":self.port,"stars":sorted(self.stars),"auto":self.auto,
                                   "version":VERSION})
        except OSError:
            self.note("未能保存偏好设置。",True)

    def build(self):
        r=self.root
        r.title("轻舟代理 3.0   ·   可用线路")
        r.geometry(f"{min(1180,max(958,r.winfo_screenwidth()-72))}x{min(784,max(610,r.winfo_screenheight()-94))}")
        r.minsize(958,608)
        r.configure(bg=BG)
        r.option_add("*Font",(FONT,-14))
        try:
            r.iconbitmap(str(Path(getattr(sys,"_MEIPASS",Path(__file__).parent))/"proxypilot.ico"))
        except (OSError,tk.TclError):
            pass
        st=ttk.Style()
        st.theme_use("clam")
        st.configure(".",font=(FONT,-14),foreground=INK,background=BG,bordercolor="#D8E3E5",
                     lightcolor="#D8E3E5",darkcolor="#D8E3E5",focuscolor=GREEN)
        st.configure("TLabel",background=BG,foreground=INK)
        st.configure("TButton",background=WHITE,foreground=INK,borderwidth=1,padding=(12,6),
                     font=(FONT,-14),relief="flat",focusthickness=0,width=0)
        st.map("TButton",background=[("active","#E1EFED"),("disabled","#E6ECEF")],
               foreground=[("disabled","#90A1AB")])
        st.configure("Accent.TButton",font=(FONT,-14,"bold"),foreground=WHITE,background=GREEN,
                     borderwidth=0,padding=(17,8))
        st.map("Accent.TButton",background=[("disabled","#C8DFDB"),("active","#056255")],
               foreground=[("disabled","#5B7977"),("!disabled",WHITE)])
        st.configure("Link.TButton",font=(FONT,-13),foreground=GREEN,background=BG,padding=(8,6),borderwidth=0)
        st.configure("Tag.TButton",font=(FONT,-13),foreground=MUTED,background=BG,padding=(10,6),borderwidth=0)
        st.configure("On.TButton",font=(FONT,-13,"bold"),foreground="#056659",background="#D6EFE7",padding=(10,6),borderwidth=0)
        st.configure("TCombobox",fieldbackground=WHITE,padding=5,arrowsize=13)
        st.map("TCombobox",fieldbackground=[("readonly",WHITE)],selectbackground=[("readonly",WHITE)],
               selectforeground=[("readonly",INK)])
        st.configure("Treeview",font=(FONT,-14),rowheight=37,background=WHITE,fieldbackground=WHITE,
                     foreground=INK,borderwidth=0)
        st.configure("Treeview.Heading",font=(FONT,-13,"bold"),background="#E3EBEF",
                     foreground="#45616D",padding=(4,9),borderwidth=0,relief="flat")
        st.map("Treeview",background=[("selected","#C7ECE1")],foreground=[("selected","#073E36")])
        st.configure("Horizontal.TProgressbar",background=GREEN,lightcolor=GREEN,darkcolor=GREEN,
                     troughcolor="#DEE7E9",borderwidth=0,thickness=4)
        head=tk.Frame(r,bg=NAVY,padx=22,pady=15)
        head.pack(fill="x")
        tk.Label(head,text="轻舟代理",bg=NAVY,fg=WHITE,font=(FONT,-23,"bold")).pack(side="left")
        tk.Label(head,text="3.0    /    本机线路",bg=NAVY,fg="#9DCCC5",font=(FONT,-14)).pack(side="left",padx=12)
        self.current=tk.StringVar(value="等待读取 Mihomo")
        tk.Label(head,textvariable=self.current,bg=NAVY,fg="#C2F5DC",font=(FONT,-14,"bold")).pack(side="right")
        body=ttk.Frame(r,padding=(18,12,18,10))
        body.pack(fill="both",expand=True)
        body.grid_columnconfigure(0,weight=1)
        body.grid_rowconfigure(5,weight=1)
        def line(num,bottom=9):
            frame=ttk.Frame(body)
            frame.grid(row=num,column=0,sticky="ew",pady=(0,bottom))
            return frame
        def btn(bar,label,action,style="TButton",side="left"):
            b=ttk.Button(bar,text=label,command=action,style=style)
            b.pack(side=side,padx=(0,7) if side=="left" else (6,0))
            return b
        top=line(0)
        self.refresh_btn=btn(top,"检测全部",lambda:self.discover(run=True),"Accent.TButton")
        self.verify_btn=btn(top,"复测可用",self.verify_hits)
        self.stop_btn=btn(top,"停止",self.stop)
        self.group_var=tk.StringVar(value="自动识别分组")
        self.group_box=ttk.Combobox(top,width=19,state="readonly",textvariable=self.group_var,font=(FONT,-13))
        self.group_box.pack(side="left",padx=(3,8))
        self.group_box.bind("<<ComboboxSelected>>",self.change_group)
        self.settings_btn=btn(top,"设置",self.settings,"Link.TButton","right")
        btn(top,"怎么用",self.help,"Link.TButton","right")
        self.public_btn=btn(top,"公开代理 / 导入",self.public,"TButton","right")
        self.save_btn=btn(top,"导出可用",self.export,"TButton","right")
        stats=line(1,5)
        self.count=tk.StringVar(value="可用 0")
        self.status=tk.StringVar(value="准备就绪")
        ttk.Label(stats,textvariable=self.count,font=(FONT,-16,"bold"),foreground=INK).pack(side="left")
        ttk.Label(stats,textvariable=self.status,font=(FONT,-13),foreground=MUTED).pack(side="right")
        self.progress=ttk.Progressbar(body,maximum=100,mode="determinate")
        self.progress.grid(row=2,column=0,sticky="ew",pady=(0,10))
        self.message=tk.StringVar(value="选中一行后可以切换。检测不会改动当前线路或 Windows 代理。")
        self.banner=tk.Label(body,textvariable=self.message,anchor="w",bg="#E0F2EC",fg="#116250",
                             font=(FONT,-14),padx=13,pady=8)
        self.banner.grid(row=3,column=0,sticky="ew",pady=(0,9))
        filters=line(4)
        self.category=tk.StringVar(value=rt.FILTERS[0])
        self.order=tk.StringVar(value=rt.SORTS[0])
        self.search=tk.StringVar()
        self.tabs=[]
        for label in rt.FILTERS:
            b=btn(filters,label,lambda s=label:self.filter_by(s),"Tag.TButton")
            self.tabs.append(b)
        btn(filters,"重置",self.reset,"Link.TButton","right")
        self.sort_box=ttk.Combobox(filters,textvariable=self.order,values=rt.SORTS,width=14,
                                   state="readonly",font=(FONT,-13))
        self.sort_box.pack(side="right",padx=(8,0))
        self.sort_box.bind("<<ComboboxSelected>>",lambda e:self.render())
        ttk.Label(filters,text="搜索",foreground=MUTED,font=(FONT,-13)).pack(side="left",padx=(4,6))
        self.find_box=ttk.Entry(filters,textvariable=self.search,width=10,font=(FONT,-13))
        self.find_box.pack(side="left",fill="x",expand=True,ipady=4)
        self.search.trace_add("write",lambda *_:self.render())
        box=tk.Frame(body,background=WHITE,highlightthickness=1,highlightbackground="#DAE4E7")
        box.grid(row=5,column=0,sticky="nsew")
        columns=(("index","编号",64),("name","线路名称",237),("kind","协议",85),("state","检测结果",105),
                 ("ag","反重力",105),("google","Google",105),("stamp","检测时间",91),("star","收藏",52))
        self.table=ttk.Treeview(box,columns=[x[0] for x in columns],show="headings",selectmode="browse",height=3)
        for key,label,width in columns:
            self.table.column(key,width=width,minwidth=42,stretch=key not in ("star","index"),
                              anchor="w" if key=="name" else "center")
            self.table.heading(key,text=label,command=lambda k=key:self.heading(k))
        for key,fg,bg in (("even",INK,WHITE),("odd",INK,"#F7FAFC"),("weak","#69532B","#FFFAEF"),
                          ("inactive","#77878F",WHITE),("current","#09604D","#E3F5EF")):
            self.table.tag_configure(key,foreground=fg,background=bg)
        scroll=ttk.Scrollbar(box,orient="vertical",command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right",fill="y")
        self.table.pack(side="left",fill="both",expand=True)
        self.table.bind("<<TreeviewSelect>>",lambda e:self.buttons())
        self.table.bind("<ButtonRelease-1>",self.star_click)
        self.table.bind("<Return>",lambda e:self.use())
        self.empty=tk.Label(box,text="",fg=MUTED,bg=WHITE,font=(FONT,-15),justify="center",wraplength=775)
        detail=line(6,6)
        self.detail=tk.StringVar()
        self.download=tk.StringVar(value="本机端口下载  ·  未测")
        ttk.Label(detail,textvariable=self.download,font=(FONT,-13,"bold"),foreground=GREEN).pack(side="right",pady=(5,0))
        ttk.Label(detail,textvariable=self.detail,font=(FONT,-13),foreground=MUTED).pack(side="left",pady=(5,0))
        action=line(7,8)
        self.use_btn=btn(action,"使用选中线路",self.use,"Accent.TButton")
        self.undo_btn=btn(action,"撤销切换",self.undo)
        self.test_btn=btn(action,"复测选中",self.verify_selected)
        self.speed_btn=btn(action,"测当前下载",self.speed)
        self.windows_btn=btn(action,"启用系统 HTTPS",self.windows,"TButton","right")
        self.copy_btn=btn(action,"复制代理地址",self.copy_address,"TButton","right")
        self.footer=tk.StringVar(value="本机线路来自正在运行的 Mihomo。可达性只代表公开网页响应，账号资格和模型调用需另行确认。")
        ttk.Label(body,textvariable=self.footer,font=(FONT,-12),foreground=MUTED).grid(row=8,column=0,sticky="ew")

    @staticmethod
    def enabled(widget, state):
        widget.configure(state="normal" if state else "disabled")

    def note(self, text, warn=False):
        self.last_info=text
        self.message.set(text)
        self.banner.configure(bg="#FFF1D8" if warn else "#E0F2EC",fg="#7B4A12" if warn else "#116250")

    def filter_by(self, label):
        self.category.set(label)
        self.render()
        self.table.yview_moveto(0)

    def reset(self):
        self.order.set(rt.SORTS[0])
        self.category.set(rt.FILTERS[0])
        self.search.set("")
        self.render()

    def heading(self, key):
        if key=="star":
            self.filter_by(rt.FILTERS[3])
        else:
            self.order.set(rt.SORTS[{"ag":1,"google":2,"index":3}.get(key,0)])
            self.render()

    def star_click(self, e):
        item = self.table.identify_row(e.y)
        if self.table.identify_column(e.x)=="#8" and item in self.items:
            self.stars.symmetric_difference_update({rt.route_id(self.items[item])})
            self.save()
            self.render()

    def selected(self):
        choices=self.table.selection()
        return self.items.get(choices[0]) if choices else None

    def usable(self):
        now=time.time()
        if self.group is None:
            return []
        return [self.scores[n] for n in self.group.leaves if n in self.scores
                and self.scores[n].fresh(now) and self.scores[n].ag.passed]

    def render(self):
        if self.closed:
            return
        self.dirty=False
        self.rendered_at=time.monotonic()
        now=time.time()
        group=self.group
        rows=[]
        names=group.leaves if group else ()
        scores=[self.scores[n] for n in names if n in self.scores and self.scores[n].fresh(now)]
        ag=sum(r.ag.passed for r in scores)
        both=sum(r.ready for r in scores)
        stable=sum(r.ready and r.repeated for r in scores)
        self.count.set(f"反重力可用  {ag}      两站通过  {both}      连续通过  {stable}      共  {len(names)}  条")
        if group:
            rows=rt.selection(self.inv,group,self.scores,self.category.get(),self.order.get(),self.search.get(),self.stars,now)
            active=rt.caption(group.current)
            prefix=f"#{names.index(group.current)+1:03d}  " if group.current in names else ""
            self.current.set("当前   "+prefix+active[:36]+("…" if len(active)>36 else ""))
        for b in self.tabs:
            b.configure(style="On.TButton" if b.cget("text")==self.category.get() else "Tag.TButton")
        self.display=rows
        keep=set()
        for pos,(number,node,score,star) in enumerate(rows):
            iid=rt.route_id(node.name)
            keep.add(iid)
            self.items[iid]=node.name
            is_current=group.current==node.name
            live=score and score.fresh(now)
            status=score.label() if live else ("已过期" if score else "等待检测")
            text=("●  " if is_current else "")+rt.caption(node.name)
            when=time.strftime("%H:%M:%S", time.localtime(score.checked)) if score else "—"
            cells=(f"#{number:03d}",text,node.kind,status,score.ag.label() if live else "—",
                   score.google.label() if live else "—",when,"★" if star else "☆")
            tag=("inactive" if not live or not score.any_ok else "current" if is_current else
                 "weak" if not score.ready else "even" if not pos%2 else "odd")
            if not self.table.exists(iid):
                self.table.insert("",pos,iid=iid,values=cells,tags=(tag,))
            else:
                if self.mapping.get(iid)!=(cells,tag):
                    self.table.item(iid,values=cells,tags=(tag,))
                if self.table.index(iid)!=pos:
                    self.table.move(iid,"",pos)
            self.mapping[iid]=(cells,tag)
        for key in tuple(self.items):
            if key not in keep:
                self.items.pop(key,None)
                self.mapping.pop(key,None)
                if self.table.exists(key):
                    self.table.delete(key)
        if rows:
            self.empty.place_forget()
        else:
            msg="点“检测全部”读取本机线路。\n如未运行 Mihomo，可以使用右上方的“公开代理 / 导入”。"
            if self.search.get():
                msg="没有符合搜索条件的线路。点“重置”查看可用线路。"
            elif self.busy:
                msg="正在核对网页响应，符合条件的线路会逐条显示。\n点“全部线路”可查看进度。"
            elif self.category.get()==rt.FILTERS[3]:
                msg="尚未收藏线路。点击线路右侧的 ☆ 收藏。"
            elif group:
                msg=("目前没有符合条件的线路。点“全部线路”查看检测详情。" if scores else
                     "当前没有近期检测结果。点“检测全部”开始检查。")
            self.empty.configure(text=msg)
            self.empty.place(relx=.49,rely=.58,anchor="center")
        if group:
            addr=f"127.0.0.1:{self.inv.mixed_port}" if self.inv.mixed_port else "未启用 HTTP 端口"
            self.footer.set(f"本机代理  {addr}     ·     耗时越小越好，下载速度只测当前端口。检测公开网页，无法验证登录或模型调用。")
        self.buttons()

    def buttons(self):
        if self.closed:
            return
        name=self.selected()
        row=self.scores.get(name)
        eligible=row and row.fresh() and row.ag.passed
        free=not self.applying
        can_switch=free and not self.measuring and eligible and self.group and name!=self.group.current
        if can_switch:
            try:
                rt.verify_group(self.inv,self.group,name)
            except rt.RouteError:
                can_switch=False
        self.enabled(self.use_btn,can_switch)
        self.use_btn.configure(text="正在处理…" if self.applying else "当前已选用" if self.group and name==self.group.current else "使用选中线路")
        self.enabled(self.undo_btn,self.last_choice and free and not self.measuring)
        self.enabled(self.stop_btn,free and (self.busy or self.measuring))
        self.enabled(self.refresh_btn,free and not self.busy and not self.measuring)
        self.enabled(self.verify_btn,free and not self.busy and self.usable())
        self.enabled(self.test_btn,free and name and not self.busy)
        self.enabled(self.settings_btn,free and not self.measuring and not self.busy and not self.lease.token)
        self.enabled(self.save_btn,self.usable())
        has_port=self.inv and self.inv.mixed_port
        self.enabled(self.speed_btn,has_port and free and not self.measuring)
        self.enabled(self.windows_btn,free and (has_port or self.lease.token))
        self.windows_btn.configure(text="恢复系统代理" if self.lease.token else "启用系统 HTTPS")
        self.enabled(self.public_btn,free)
        self.enabled(self.copy_btn,has_port)
        self.group_box.configure(state="readonly" if self.groups and free and not self.busy and not self.measuring else "disabled")
        if name:
            line=rt.caption(name)[:32]
            state=row.label() if row and row.fresh() else "请先复测"
            text=f"{line}  ·  {state}" + ("  ·  正在使用" if self.group and name==self.group.current else "")
        elif self.inv and self.inv.mode=="direct":
            text="当前为直连模式。请在原软件启用规则模式再选线路。"
        else:
            text=f"显示 {len(self.display)} 条    ·    选中一行再切换    ·    点表头排序，点 ☆ 收藏"
        self.detail.set(text)

    def discover(self,run=True,preserve=True):
        if self.busy or self.applying or self.closed or self.measuring:
            return
        self.serial+=1
        seq=self.serial
        self.busy=True
        self.progress.configure(value=0)
        self.status.set("正在读取本机线路…")
        self.session_started=0
        self.note("正在连接本机 Mihomo。检测只读取分组和测试网页，不切换线路。")
        client=self.client
        prior=self.group.name if self.group and preserve else ""
        self.render()
        def worker():
            try:
                inv=client.discover()
                self.events.put(("inventory",seq,(inv,prior,run)))
            except rt.RouteError as e:
                self.events.put(("failed",seq,str(e)))
            except Exception:
                self.events.put(("failed",seq,"本机线路数据异常。请检查接口设置或使用“公开代理 / 导入”。"))
        launch(worker)

    def set_inventory(self,inv,preferred,run):
        self.busy=False
        self.inv=inv
        self.groups=sorted(inv.groups,key=lambda n:(n!=inv.preferred,n=="GLOBAL",n))
        self.group_box.configure(values=[f"{rt.caption(n)}  ({len(inv.groups[n].leaves)})" for n in self.groups])
        self.group=inv.selected(preferred)
        self.group_box.current(self.groups.index(self.group.name))
        self.scores=dict(inv.cache)
        if self.lease.token and self.lease_port != inv.mixed_port:
            self.note("原代理端口已更改。请先恢复系统代理，再启用新端口。",True)
        if self.last_choice and inv.groups.get(self.last_choice[0]) and inv.groups[self.last_choice[0]].current!=self.last_choice[1]:
            self.last_choice=None
        self.render()
        if run:
            self.all_checks()
        else:
            self.status.set("已读取本机线路")
            self.note("显示近 15 分钟的可用结果。点“检测全部”重新检查。")

    def change_group(self,event=None):
        if not self.inv or self.busy or self.applying or self.measuring:
            return
        idx=self.group_box.current()
        if idx<0 or idx>=len(self.groups):
            return
        self.group=self.inv.groups[self.groups[idx]]
        self.reset()
        self.note("已切换列表视图，当前网络保持不变。点“检测全部”检查这个分组。")
        self.status.set("已读取分组")
        self.progress.configure(value=0)

    def all_checks(self):
        favorites={n for n in self.group.leaves if rt.route_id(n) in self.stars}
        names=rt.ordered(self.inv,self.group,favorites,self.scores)
        self.begin(names,"全量检测",reconfirm=True)

    def verify_hits(self):
        if self.group:
            self.begin([n for n in self.group.leaves if n in self.scores and self.scores[n].fresh() and self.scores[n].any_ok],
                       "复测可用",patient=True)

    def verify_selected(self):
        if self.selected():
            self.begin([self.selected()],"复测选中",patient=True)

    def begin(self,names,label,*,reconfirm=False,patient=False):
        if not names or self.applying or self.busy or self.closed:
            return
        self.serial+=1
        seq=self.serial
        client=self.client
        prior=dict(self.scores)
        stop=self.cancel=threading.Event()
        self.busy=True
        self.completed=0
        self.total=len(names)
        self.session_started=time.monotonic()
        self.progress_title=label
        self.progress.configure(value=0)
        self.status.set(f"{label}    0 / {len(names)}")
        self.note("可用线路会逐条出现。连续通过两站的优先显示，可以随时选中使用。")
        self.render()
        def process():
            try:
                seen=[]
                def first(row):
                    seen.append(row)
                    self.events.put(("row",seq,row))
                rt.scan(client,names,stop,first,prior=prior,timeout_ms=14000 if patient else 9500)
                if reconfirm and not stop.is_set():
                    retry=[r.name for r in seen if r.any_ok and not r.repeated]
                    if retry:
                        self.events.put(("phase",seq,len(retry)))
                        rt.scan(client,retry,stop,lambda r:self.events.put(("row",seq,r)),
                                prior={r.name:r for r in seen},timeout_ms=14000,workers=6)
                if not stop.is_set():
                    self.events.put(("finish",seq,None))
            except rt.RouteError as exc:
                self.events.put(("failed",seq,str(exc)))
            except Exception:
                self.events.put(("failed",seq,"检测未完成。可以重新检测，已完成的结果仍保留。"))
        launch(process)

    def stop(self):
        if self.busy:
            self.serial+=1
            if self.cancel:
                self.cancel.set()
            self.busy=False
            self.status.set("已停止")
            self.session_started=0
            self.note("已停止发起新检测，已通过的线路仍可选用。")
        if self.measuring and self.net_stop:
            self.net_stop.set()
            self.measuring=False
            self.download.set("下载测速已停止")
        self.render()

    def handle(self,event,seq,payload):
        if event=="action":
            self.apply_done(*payload)
            return
        if event=="speed":
            if seq is not self.net_stop or seq.is_set():
                return
            self.measuring=False
            value=payload.mbps
            self.download.set(f"本机端口下载  {value:.2f} Mbps" if value is not None else "本机端口下载  ·  未测成")
            if value is None:
                self.note("下载测速未完成。"+payload.error[:60],True)
            self.buttons()
            return
        if seq!=self.serial:
            return
        if event=="inventory":
            self.set_inventory(*payload)
        elif event=="row":
            self.scores[payload.name]=payload
            self.completed+=1
            self.progress.configure(value=100*self.completed/max(1,self.total))
            self.status.set(f"{self.progress_title}    {self.completed} / {self.total}    ·    {time.monotonic()-self.session_started:.0f} 秒")
            self.dirty=True
        elif event=="phase":
            self.completed=0
            self.total=payload
            self.progress_title="二次复测"
            self.status.set(f"二次复测    0 / {self.total}")
            self.progress.configure(value=0)
            self.note("首轮完成，正在复核通过任一网页的线路。可以先选择已经通过的线路。")
        elif event=="finish":
            elapsed=time.monotonic()-self.session_started
            self.session_started=0
            self.busy=False
            self.progress.configure(value=100)
            self.status.set(f"已完成    ·    {elapsed:.1f} 秒")
            self.last_scan=time.time()
            if self.usable():
                if self.inv.mode=="direct":
                    self.note("Mihomo 当前使用直连模式。可以检测线路，切换前请先在原软件启用规则模式。", True)
                else:
                    self.note("点一条线路，再点“使用选中线路”。切换时会复验，切换失败会尝试恢复原线路。")
            else:
                self.note("这个分组暂无反重力可用线路。可查看“任一通过”、更换分组，或打开“公开代理 / 导入”。",True)
            self.render()
        elif event=="failed":
            self.busy=False
            self.session_started=0
            self.status.set("读取或检测未完成")
            self.note(payload,True)
            self.render()

    def pump(self):
        if self.closed:
            return
        try:
            for _ in range(120):
                try:
                    self.handle(*self.events.get_nowait())
                except queue.Empty:
                    break
                if self.closed:
                    return
            if self.dirty and time.monotonic()-self.rendered_at>=.16:
                self.render()
        finally:
            if not self.closed:
                self.root.after(80,self.pump)

    def tick(self):
        if self.closed:
            return
        if self.session_started and self.busy:
            self.status.set(f"{self.progress_title}    {self.completed} / {self.total}    ·    {time.monotonic()-self.session_started:.0f} 秒")
        elif self.inv and time.monotonic()-self.rendered_at>=8:
            self.render()
        self.root.after(800,self.tick)

    def do_action(self,kind,fn):
        if self.applying or self.closed:
            return
        self.applying=True
        self.buttons()
        def run():
            try:
                data=fn()
                payload=(kind,True,data)
            except rt.RouteError as exc:
                payload=(kind,False,str(exc))
            except Exception as exc:
                if kind=="win":
                    msg="系统代理设置未完成，请核对原代理和网络备份。"
                else:
                    msg="操作未完成，请在原软件检查所选线路后刷新。"
                payload=(kind,False,msg)
            self.events.put(("action",0,payload))
        launch(run)

    def use(self):
        name=self.selected()
        row=self.scores.get(name)
        if not row or not row.fresh() or not row.ag.passed or self.applying or self.measuring or not self.group:
            return
        group,inv,client=self.group,self.inv,self.client
        if name==group.current:
            return
        try:
            rt.verify_group(inv,group,name)
        except rt.RouteError as exc:
            self.note(str(exc),True)
            return
        label=rt.caption(name)[:90]
        warning="" if row.ready else "\n这条线路只通过了反重力，Google 未通过。"
        if not inv.matched_rule or inv.preferred!=group.name:
            warning+="\n当前分组可能不负责反重力流量，请在原软件核对规则。"
        if not messagebox.askyesno("切换本机线路",
                f"把 Mihomo 分组“{rt.caption(group.name)[:45]}”切换到以下线路？\n\n{label}\n{warning}\n"
                "这会影响使用此分组的新连接。关闭软件后仍保留选择，本次可用“撤销切换”恢复。"
                "\n此操作不会开启 Windows 系统代理。",parent=self.root):
            return
        self.stop()
        self.note("正在复验线路和本机代理。完成之前请保留窗口。")
        self.do_action("use",lambda:(group,rt.switch_verified(client,inv,group,row)))

    def undo(self):
        if not self.last_choice or self.applying or self.measuring:
            return
        group,active,prior=self.last_choice
        if not messagebox.askyesno("撤销上次切换",f"将“{rt.caption(group)}”恢复到“{rt.caption(prior)}”吗？",parent=self.root):
            return
        self.stop()
        self.note("正在核对原软件的当前选择…")
        client=self.client
        def apply():
            client.choose(group,prior,active)
            return group,prior
        self.do_action("undo",apply)

    def change_current(self,group,name):
        self.inv.groups[group]=replace(self.inv.groups[group],current=name)
        if self.group.name==group:
            self.group=self.inv.groups[group]
        self.download.set("本机端口下载  ·  未测")

    def apply_done(self,kind,success,data):
        self.applying=False
        if not success:
            self.note(data,True)
            self.render()
            return
        if kind=="use":
            group,row=data
            self.change_current(group.name,row.name)
            self.scores[row.name]=row
            self.last_choice=(group.name,row.name,group.current)
            self.note(f"已切换到 {rt.caption(row.name)[:30]}。请重新打开反重力验证登录。需要时可点“撤销切换”。")
        elif kind=="undo":
            self.change_current(*data)
            self.last_choice=None
            self.note("已恢复上一次选择。")
        elif kind=="win":
            self.lease_port=self.inv.mixed_port if self.lease.token else None
            self.note(data)
        self.render()

    def speed(self):
        if self.measuring or self.applying or not self.inv or not self.inv.mixed_port:
            return
        token=self.net_stop=net.StopToken()
        self.measuring=True
        p=core.Proxy("http","127.0.0.1",self.inv.mixed_port,"本机已有代理")
        self.download.set("本机端口下载  ·  测速中")
        self.buttons()
        def sample():
            try:
                score=net.download_speed(p,token,size=524288)
                self.events.put(("speed",token,score))
            except net.Cancelled:
                pass
        launch(sample)

    def copy_address(self):
        if self.inv and self.inv.mixed_port:
            url=f"http://127.0.0.1:{self.inv.mixed_port}"
            self.root.clipboard_clear()
            self.root.clipboard_append(url)
            self.note("已复制 "+url+"。需要手动设置的应用可将它填在 HTTP 代理一栏。")

    def windows(self):
        if self.applying:
            return
        if self.lease.token:
            self.do_action("win",self.lease.disable)
            return
        if not self.inv or not self.inv.mixed_port:
            return
        port=self.inv.mixed_port
        if not messagebox.askyesno("启用系统 HTTPS 代理",
                f"把 Windows 的 HTTPS 代理临时设为 127.0.0.1:{port}？\n\n"
                "其他使用系统代理的应用也会受影响。请保持 Mihomo 运行。"
                "点“恢复系统代理”或关闭本窗口会尝试还原之前的设置。",parent=self.root):
            return
        self.note("正在验证本机端口并启动网络恢复助手…")
        def enable():
            ag,_=rt.check_forward(port)
            if not ag:
                raise rt.RouteError("本机端口没有通过反重力网页检测，未启用系统代理。")
            self.lease.enable("system",port)
            return f"Windows HTTPS 代理已指向 127.0.0.1:{port}。用完点“恢复系统代理”。"
        self.do_action("win",enable)

    def export(self):
        if not self.group:
            return
        rows=rt.selection(self.inv,self.group,self.scores,category=rt.FILTERS[0],order=self.order.get(),favorites=self.stars)
        if not rows:
            return
        filename=filedialog.asksaveasfilename(parent=self.root,title="导出反重力可用线路（含显示名，仅供自己查看）",
                     defaultextension=".csv",filetypes=[("CSV 表格","*.csv")],
                     initialfile="轻舟可用线路-"+time.strftime("%Y%m%d-%H%M")+".csv")
        if not filename:
            return
        try:
            with open(filename,"w",newline="",encoding="utf-8-sig") as f:
                writer=csv.writer(f)
                writer.writerow(["分组内编号","显示名","协议","结果","反重力 ms","Google ms","检测时间"])
                for number,node,r,star in rows:
                    writer.writerow([f"#{number:03d}",safe_cell(rt.caption(node.name)),safe_cell(node.kind),r.label(),
                                     r.ag.ms,r.google.ms or "",time.strftime("%Y-%m-%d %H:%M:%S",time.localtime(r.checked))])
            self.note(f"已导出 {len(rows)} 条反重力可用线路。表格包含本机显示名，不含订阅配置。")
        except OSError:
            self.note("未能写入文件。请关闭占用表格的程序，或选择其他目录。",True)

    def settings(self):
        if self.busy or self.applying or self.measuring or self.lease.token:
            return
        w=tk.Toplevel(self.root)
        w.title("本机接口设置")
        w.transient(self.root)
        w.resizable(False,False)
        frame=ttk.Frame(w,padding=22)
        frame.pack(fill="both",expand=True)
        ttk.Label(frame,text="连接正在运行的 Mihomo",font=(FONT,-17,"bold")).pack(anchor="w")
        ttk.Label(frame,text="仅读取本机控制接口。若在用其他端口，请按原软件填写。",foreground=MUTED).pack(anchor="w",pady=(6,14))
        port=tk.StringVar(value=str(self.port))
        token=tk.StringVar(value=self.token)
        auto=tk.BooleanVar(value=self.auto)
        bar=ttk.Frame(frame)
        bar.pack(fill="x")
        ttk.Label(bar,text="控制接口     127.0.0.1:").pack(side="left")
        ttk.Entry(bar,textvariable=port,width=8).pack(side="left",ipady=4)
        row=ttk.Frame(frame)
        row.pack(fill="x",pady=12)
        ttk.Label(row,text="接口密钥  ").pack(side="left")
        ttk.Entry(row,textvariable=token,width=24,show="●").pack(side="left",fill="x",expand=True,ipady=4)
        ttk.Label(frame,text="没有密钥可以留空。密钥只在本次运行中使用。",foreground=MUTED).pack(anchor="w")
        ttk.Checkbutton(frame,variable=auto,text="打开软件后自动检测所有本机线路").pack(anchor="w",pady=14)
        ttk.Label(frame,text="控制端口通常为 9090，和应用使用的 7890 代理端口不同。",foreground=MUTED).pack(anchor="w")
        def accept():
            if not port.get().strip().isascii() or not port.get().strip().isdecimal():
                messagebox.showerror("端口无效","请输入正确的控制端口。",parent=w)
                return
            try:
                client=self.factory(int(port.get()),token.get())
            except (ValueError,rt.RouteError) as e:
                messagebox.showerror("设置无效",str(e),parent=w)
                return
            if self.port!=client.port or token.get()!=self.token:
                self.last_choice=None
            self.client=client
            self.port=client.port
            self.token=token.get()
            self.auto=auto.get()
            self.inv=self.group=None
            self.groups=[]
            self.group_box.configure(values=[])
            self.group_var.set("自动识别分组")
            self.current.set("等待读取 Mihomo")
            self.scores.clear()
            self.download.set("本机端口下载  ·  未测")
            self.save()
            w.destroy()
            self.discover(run=self.auto,preserve=False)
        ttk.Button(frame,text="保存并读取",command=accept,style="Accent.TButton").pack(anchor="e",pady=(15,0))
        w.grab_set()

    def help(self):
        messagebox.showinfo("轻舟代理 3.0 的使用方法",
            "1. 保持原有 Mihomo 运行，打开后等几秒。默认只列出反重力网页通过的线路。"
            "两站连续通过的排在前面。点“任一通过”可以查看仅 Google 通过的线路。\n\n"
            "2. 点一行，再点“使用选中线路”。只会切换当前手动分组，已有连接可能需要重开应用。"
            "检测和预览不会切换线路。关闭窗口后保留分组选择。\n\n"
            "3. 如果应用已用本机代理，可直接验证反重力。若没有，可以点“复制代理地址”填入应用，"
            "或明确开启系统 HTTPS 代理。关闭窗口会恢复本工具临时设置的系统代理。\n\n"
            "4. 点击表头可按延迟从低到高排序。编号来自分组原顺序。下载测速只测当前端口，"
            "实际分流取决于 Mihomo 规则。网页检测不登录账号。结果 15 分钟后过期。\n\n"
            "没有本机线路时，点“公开代理 / 导入”。免费线路可能随时失效。",parent=self.root)

    def public(self):
        if self.applying:
            return
        if self.lease.token and not messagebox.askyesno("进入公开代理",
                "将先恢复临时启用的系统代理，再打开公开代理工具。继续吗？",parent=self.root):
            return
        self.next_page="public"
        if not self.close():
            self.next_page=None

    def close(self):
        if self.closed:
            return True
        if self.applying:
            self.note("正在处理切换，请完成后再关闭窗口。",True)
            return False
        if self.cancel:
            self.cancel.set()
        if self.net_stop:
            self.net_stop.set()
        try:
            self.lease.disable()
        except Exception:
            messagebox.showerror("无法恢复系统代理","备份已保留，请重试或使用恢复网络工具。",parent=self.root)
            return False
        self.closed=True
        self.save()
        for key in self.root.tk.splitlist(self.root.tk.call("after","info")):
            try:
                self.root.after_cancel(key)
            except tk.TclError:
                pass
        self.root.destroy()
        return True

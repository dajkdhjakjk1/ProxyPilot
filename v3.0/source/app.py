"""轻舟代理 3.0 — Windows HTTPS proxy selector. All Tk calls stay on the UI thread."""
from __future__ import annotations

import argparse
import collections
import ctypes
from dataclasses import replace
import math
import os
from pathlib import Path
import queue
import re
import sys
import threading
import time
import urllib.request
import urllib.parse

import core
import screening
import sources
import transport as net
import viewmodel as vm
from storage import MODES, VERSION, Storage, read_dict, read_history
from winproxy import ProxyLease, process_alive, read_state, restore, watchdog

DATA_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "ProxyPilot"
PORT = 17890
FONT = "Microsoft YaHei UI"
BG = "#F1F5F5"
NAVY = "#103C43"
INK = "#173841"
MUTED = "#526D75"
GREEN = "#087D70"
WHITE = "#FFFFFF"
COLUMNS = (
    ("star", "收藏", 48), ("proxy", "节点地址", 246), ("state", "检测结果", 112),
    ("ag", "反重力", 114), ("google", "Google", 112),
    ("latency", "延迟 ms", 88), ("speed", "下载 Mbps", 108), ("country", "出口地区", 78),
)


def threaded(fn, *args):
    t = threading.Thread(target=fn, args=args, daemon=True)
    t.start()
    return t


def number(value, fallback, lo, hi):
    try:
        num = float(value)
        if math.isfinite(num):
            return min(hi, max(lo, num))
    except (TypeError, ValueError):
        pass
    return fallback


class App:
    def __init__(self, root, data_dir=DATA_DIR, auto_fetch=True):
        import tkinter as tk
        from tkinter import messagebox, ttk
        self.tk, self.ttk, self.messagebox = tk, ttk, messagebox
        self.root, self.data_dir = root, Path(data_dir)
        self.events = queue.Queue()
        self.log_rows = collections.deque(maxlen=250)
        self.storage = Storage(self.data_dir, self.log)
        self.state_path = self.data_dir / "network-backup.json"
        self.lease = ProxyLease(self.state_path)
        self.config = cfg = read_dict(self.data_dir / "settings.json")
        self.sources = sources.normalized_sources(cfg.get("sources"))
        self.domains = cfg.get("domains") or list(core.AI_DOMAINS)
        self.favorites = {s for s in cfg.get("favorites", []) if isinstance(s, str) and core.parse_proxy(s)}
        self.history = read_history(self.data_dir / "history-v2.json")
        self.proxies = sources.load_cached(self.data_dir / "nodes.json", self.favorites)
        self.results, self.measuring = {}, set()
        self.fresh_keys, self.trying, self.seen, self.track = set(), set(), set(), set()
        self.partial = {}
        self.refreshed_at = 0
        self.running = self.connecting = self.closing = False
        self.control = self.detail_stop = self.compare_stop = self.connect_stop = None
        self.serial = self.details_id = self.compare_id = self.connect_id = 0
        self.active_key = self.active_mode = None
        self.relay = None
        self.applying = self.pending_disconnect = self.pending_close = False
        self.scan_ended = 0
        self.dirty = True
        self.drawn = 0
        self.page = 0
        self._rendered = {}
        self.matches = []
        self.recommended_key = None
        self.started_count = self.complete = self.limit = 0
        self.user_limit = int(number(cfg.get("limit"), 120, 10, 500))
        self.auto_start = cfg.get("auto_start", True)
        self.want_speed = cfg.get("speed_auto", True)
        self.auto_refresh = cfg.get("auto_refresh", True)
        self.comparing = self.local_testing = False
        self.local_stop = self.local_key = None
        self.local_id = 0
        self.compare_results = {}
        self.busy_metadata = False
        self.speed_gate = threading.Lock()
        self.early_key = None
        self.after_batch = []
        self.log_window = None
        self.search_timer = None
        self.summary = None
        if self.state_path.exists():
            try:
                state = read_state(self.state_path)
                if state and process_alive(int(state["pid"])):
                    raise RuntimeError("上一版仍在运行，请先退出旧版")
                self.log(restore(self.state_path))
            except Exception as exc:
                self.messagebox.showerror("网络恢复", f"未能恢复上次的设置。请先关闭旧版，使用恢复网络工具重试。\n{exc}")
        self.bootstrap = {k: v for k, v in urllib.request.getproxies().items() if k in ("http", "https")}
        self.build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.log(f"已读取 {len(self.proxies):,} 个候选、{len(self.favorites)} 个收藏。连接前始终重新验证。")
        self.refresh()
        self.root.after(60, self.pump)
        self.root.after(500, self.timer)
        if auto_fetch and self.auto_start:
            self.root.after(400, self.auto_begin)

    def auto_begin(self):
        if not self.running and not self.closing and not self.serial and not self.root.grab_current():
            self.start(True, True)

    def build_ui(self):
        tk, ttk = self.tk, self.ttk
        root = self.root
        root.title("轻舟代理 3.0   ·   公开代理与导入")
        width = min(1140, max(960, root.winfo_screenwidth() - 60))
        height = min(762, max(615, root.winfo_screenheight() - 92))
        root.geometry(f"{width}x{height}")
        root.minsize(946, 604)
        root.configure(bg=BG)
        try:
            icon = Path(getattr(sys, "_MEIPASS", Path(__file__).parent)) / "proxypilot.ico"
            if icon.is_file():
                root.iconbitmap(str(icon))
        except tk.TclError:
            pass
        root.option_add("*Font", (FONT, -14))
        st = ttk.Style()
        st.theme_use("clam")
        st.configure(".", font=(FONT, -14), background=BG, foreground=INK, bordercolor="#D8E3E4",
                     lightcolor="#D8E3E4", darkcolor="#D8E3E4", focuscolor=GREEN)
        st.configure("TLabel", background=BG, foreground=INK)
        st.configure("TButton", background=WHITE, foreground=INK, font=(FONT, -14), padding=(13, 7),
                     borderwidth=1, relief="flat", anchor="center", focusthickness=0, width=0)
        st.map("TButton", background=[("active", "#E3F3F0"), ("disabled", "#E5EBED")],
               foreground=[("disabled", "#8A9DA3")])
        st.configure("Go.TButton", background=GREEN, foreground=WHITE, font=(FONT, -15, "bold"),
                     padding=(18, 7), borderwidth=0)
        st.map("Go.TButton", background=[("disabled", "#C7D9D9"), ("active", "#07685F")],
               foreground=[("disabled", "#537279"), ("!disabled", WHITE)])
        st.configure("Flat.TButton", padding=(9, 5), background=BG, borderwidth=0, foreground=GREEN)
        st.configure("TCombobox", padding=5, arrowsize=13, fieldbackground=WHITE)
        st.map("TCombobox", fieldbackground=[("readonly", WHITE)], selectbackground=[("readonly", WHITE)],
               selectforeground=[("readonly", INK)])
        st.configure("Treeview", rowheight=34, background=WHITE, fieldbackground=WHITE,
                     foreground=INK, borderwidth=0, font=(FONT, -13))
        st.configure("Treeview.Heading", background="#E5EDED", foreground="#39616A",
                     font=(FONT, -13, "bold"), relief="flat", padding=(5, 8), borderwidth=0)
        st.map("Treeview", background=[("selected", "#CAE9E3")], foreground=[("selected", "#083F38")])
        st.configure("Horizontal.TProgressbar", troughcolor="#D9E5E5", background=GREEN,
                     lightcolor=GREEN, darkcolor=GREEN, borderwidth=0, thickness=5)

        head = tk.Frame(root, bg=NAVY, padx=22, pady=12)
        head.pack(fill="x")
        tk.Label(head, text="轻舟代理", bg=NAVY, fg=WHITE, font=(FONT, -24, "bold")).pack(side="left")
        ttk.Button(head, text="‹  本机线路", command=self.catalog).pack(side="left", padx=(12,4))
        tk.Label(head, text="3.0   /   公开代理", bg=NAVY, fg="#96CEBF", font=(FONT, -13, "bold")).pack(side="left", padx=8)
        self.connect_text = tk.StringVar(value="●  未连接")
        tk.Label(head, textvariable=self.connect_text, bg=NAVY, fg="#BEF1DC", font=(FONT, -14, "bold")).pack(side="right")
        body = ttk.Frame(root, padding=(18, 12, 18, 12))
        body.pack(fill="both", expand=True)
        body.grid_columnconfigure(0, weight=1)
        body.grid_rowconfigure(6, weight=1)
        def line(index, pady=(0, 8)):
            frame = ttk.Frame(body)
            frame.grid(row=index, column=0, sticky="ew", pady=pady)
            return frame
        toolbar = line(0)
        def button(parent, label, action, style="TButton", side="left", gap=6):
            b = ttk.Button(parent, text=label, command=action, style=style)
            b.pack(side=side, padx=(0, gap) if side == "left" else (gap, 0))
            return b
        self.quick_button = button(toolbar, "快速筛选", lambda: self.start(True, True), "Go.TButton")
        self.more_button = button(toolbar, "换一批", lambda: self.start(True, False))
        self.full_button = button(toolbar, "完整检测", lambda: self.start(False, True))
        self.stop_button = button(toolbar, "停止检测", self.stop)
        self.import_button = button(toolbar, "导入", self.import_nodes)
        button(toolbar, "设置", self.settings, "Flat.TButton", "right")
        button(toolbar, "日志", self.show_logs, "Flat.TButton", "right")
        button(toolbar, "怎么用", self.help, "Flat.TButton", "right")
        self.compare_button = button(toolbar, "直连对比", self.compare, "TButton", "right")
        self.local_button = button(toolbar, "本机代理", self.local_dialog, "TButton", "right")

        stats = line(1, (0, 5))
        self.stats = tk.StringVar()
        self.timing = tk.StringVar(value="准备就绪")
        ttk.Label(stats, textvariable=self.stats, font=(FONT, -15, "bold")).pack(side="left")
        ttk.Label(stats, textvariable=self.timing, foreground=MUTED, font=(FONT, -13)).pack(side="right")
        self.progress = ttk.Progressbar(body, maximum=100, mode="determinate")
        self.progress.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        self.hint = tk.StringVar(value="点“快速筛选”开始。找到两站可达的节点后，点“连接推荐”。")
        self.compare_text = tk.StringVar(value="“直连对比”单独检测当前网络，不改变系统设置。")
        self.hint_label = tk.Label(body, textvariable=self.hint, bg="#E1F2EE", fg="#136052",
                                   font=(FONT, -14), anchor="w", padx=12, pady=7)
        self.hint_label.grid(row=3, column=0, sticky="ew", pady=(0, 4))
        self.extra_line = line(4)
        ttk.Label(self.extra_line, textvariable=self.compare_text, foreground=MUTED, font=(FONT, -13)).pack(side="left")
        self.metadata_text = tk.StringVar(value="")
        ttk.Label(self.extra_line, textvariable=self.metadata_text, foreground=GREEN, font=(FONT, -13)).pack(side="right")
        filters = line(5)
        self.group = tk.StringVar(value=vm.FILTERS[0])
        self.order = tk.StringVar(value=vm.SORTS[0])
        self.max_ms = tk.StringVar(value="不限")
        self.min_mbps = tk.StringVar(value="不限")
        self.search = tk.StringVar()
        def combo(var, options, width):
            w = ttk.Combobox(filters, textvariable=var, state="readonly", values=options, width=width, font=(FONT, -13))
            w.pack(side="left", padx=(0, 9))
            w.bind("<<ComboboxSelected>>", self.filter_changed)
            return w
        combo(self.group, vm.FILTERS, 11)
        combo(self.order, vm.SORTS, 14)
        ttk.Label(filters, text="延迟 ≤ ", font=(FONT, -13)).pack(side="left")
        combo(self.max_ms, ("不限", "300 ms", "500 ms", "1000 ms", "2000 ms", "5000 ms"), 9)
        ttk.Label(filters, text="下载 ≥ ", font=(FONT, -13)).pack(side="left")
        combo(self.min_mbps, ("不限", "0.1 Mbps", "0.5 Mbps", "1 Mbps", "2 Mbps", "5 Mbps", "10 Mbps"), 10)
        ttk.Label(filters, text="搜索 ", font=(FONT, -13)).pack(side="left")
        self.search_box = ttk.Entry(filters, textvariable=self.search, width=12, font=(FONT, -13))
        self.search_box.pack(side="left", fill="x", expand=True, ipady=4)
        self.search.trace_add("write", self.delayed_search)
        button(filters, "重置", self.clear_filters, "Flat.TButton", "right", 4)

        tablebox = tk.Frame(body, background=WHITE, highlightthickness=1, highlightbackground="#DAE4E5")
        tablebox.grid(row=6, column=0, sticky="nsew")
        self.table = ttk.Treeview(tablebox, columns=[c[0] for c in COLUMNS], show="headings",
                                  selectmode="browse", height=3)
        for col, label, width in COLUMNS:
            self.table.column(col, width=width, minwidth=40, stretch=col != "star",
                              anchor="w" if col == "proxy" else "center")
            self.table.heading(col, text=label, command=lambda k=col: self.heading(k))
        self.table.tag_configure("ready", foreground="#056854", background="#EFFAF6")
        self.table.tag_configure("active", foreground="#064E42", background="#D2F1E6")
        self.table.tag_configure("ag", foreground="#226C69")
        self.table.tag_configure("failed", foreground="#795A50")
        self.table.tag_configure("pending", foreground="#788991")
        self.table.tag_configure("running", foreground="#417795")
        scrollbar = ttk.Scrollbar(tablebox, orient="vertical", command=self.table.yview)
        self.table.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.table.pack(side="left", fill="both", expand=True)
        self.table.bind("<<TreeviewSelect>>", self.selection_change)
        self.table.bind("<ButtonRelease-1>", self.star_click)
        self.table.bind("<Return>", lambda e: self.connect())
        self.table.bind("<Escape>", lambda e: self.unselect())
        self.empty = tk.Label(tablebox, text="等候检测结果", justify="center", background=WHITE,
                              fg=MUTED, font=(FONT, -15), wraplength=740)
        bottom = line(7, (6, 3))
        self.page_text = tk.StringVar()
        self.detail = tk.StringVar(value="选中节点可看详细结果。星标可收藏，点击延迟或下载表头可排序。")
        self.next_page = button(bottom, "下一页", lambda: self.turn_page(1), "Flat.TButton", "right")
        ttk.Label(bottom, textvariable=self.page_text, font=(FONT, -12), foreground=MUTED).pack(side="right")
        self.prev_page = button(bottom, "上一页", lambda: self.turn_page(-1), "Flat.TButton", "right")
        self.detail_label = ttk.Label(bottom, textvariable=self.detail, font=(FONT, -13), foreground=MUTED, anchor="w")
        self.detail_label.pack(fill="x", expand=True, side="left")
        bottom.bind("<Configure>", lambda e: self.detail_label.configure(wraplength=max(380, e.width-252)))
        bar = line(8, (2, 6))
        self.mode = tk.StringVar(value=self.config.get("mode", list(MODES)[0]))
        if self.mode.get() not in MODES:
            self.mode.set(list(MODES)[0])
        self.mode_box = ttk.Combobox(bar, textvariable=self.mode, state="readonly", values=list(MODES), width=18)
        self.mode_box.pack(side="left", padx=(0, 8))
        self.connect_button = button(bar, "连接推荐", self.connect, "Go.TButton")
        self.disconnect_button = button(bar, "断开并恢复", self.disconnect)
        self.speed_button = button(bar, "测下载", self.speed_selected)
        self.retest_button = button(bar, "复测选中", self.retest)
        button(bar, "复制本地地址", self.copy_address, "Flat.TButton", "right")
        self.footer = ttk.Label(body, text="只检测公开网页，账号资格需另行验证。选择系统 HTTPS 模式会影响其他遵循系统代理设置的应用。",
                                foreground=MUTED, font=(FONT, -12))
        self.footer.grid(row=9, column=0, sticky="ew")

    def set_hint(self, msg, warn=False):
        self.hint.set(msg)
        self.hint_label.configure(bg="#FCF0DB" if warn else "#E1F2EE", fg="#7B510F" if warn else "#136052")

    def log(self, text):
        self.events.put(("global", 0, "log", str(text)))

    def log_now(self, text):
        row = time.strftime("%H:%M:%S") + "   " + text
        self.log_rows.append(row)
        if self.log_window and self.log_window.winfo_exists():
            self.log_text.configure(state="normal")
            self.log_text.insert("end", row + "\n")
            self.log_text.see("end")
            self.log_text.configure(state="disabled")

    def save(self):
        settings = dict(self.config)
        settings.update(favorites=sorted(self.favorites), mode=self.mode.get(), sources=self.sources,
                        domains=self.domains, limit=self.user_limit, auto_refresh=self.auto_refresh,
                        auto_start=self.auto_start, speed_auto=self.want_speed, version=VERSION)
        self.storage.write(settings, [p for p in self.proxies.values() if p.source != "本机已有代理"],
                           self.history, self.fresh_keys)

    def delayed_search(self, *_):
        if self.search_timer:
            self.root.after_cancel(self.search_timer)
        self.search_timer = self.root.after(180, self.filter_changed)

    def filter_changed(self, *_):
        self.search_timer = None
        self.page = 0
        self.refresh()

    def clear_filters(self):
        self.group.set(vm.FILTERS[0])
        self.order.set(vm.SORTS[0])
        self.max_ms.set("不限")
        self.min_mbps.set("不限")
        self.search.set("")
        self.filter_changed()

    def heading(self, key):
        if key in ("speed", "latency", "state"):
            self.order.set({"speed": vm.SORTS[2], "latency": vm.SORTS[1], "state": vm.SORTS[0]}[key])
            self.filter_changed()
        elif key in ("ag", "star"):
            group = vm.FILTERS[1 if key == "ag" else 3]
            self.group.set(vm.FILTERS[0] if self.group.get() == group else group)
            self.filter_changed()

    def turn_page(self, delta):
        self.page = max(0, self.page + delta)
        self.refresh()
        self.table.yview_moveto(0)

    def selected_key(self):
        selection = self.table.selection()
        return selection[0] if selection else None

    def unselect(self):
        self.table.selection_remove(*self.table.selection())
        self.selection_change()

    def star_click(self, event):
        key = self.table.identify_row(event.y)
        if key and self.table.identify_column(event.x) == "#1" and self.proxies[key].source != "本机已有代理":
            self.favorites.symmetric_difference_update({key})
            self.save()
            self.refresh()

    @staticmethod
    def enabled(widget, value):
        widget.configure(state="normal" if value else "disabled")

    def _rows(self):
        if self.partial:
            return {**self.results, **self.partial}
        return self.results

    def refresh(self):
        self.drawn = time.monotonic()
        self.dirty = False
        group = self.group.get()
        now = time.time()
        before = self.selected_key()
        rows = self._rows()
        ongoing = self.trying | ({self.local_key} if self.local_testing else set())
        if group == vm.FILTERS[5]:
            keys = self.proxies.keys()
        elif group == vm.FILTERS[3]:
            keys = sorted(self.favorites)
        else:
            keys = list(rows) + sorted(ongoing.difference(rows))
        self.matches = matched = vm.matched(
            keys, self.proxies, rows, ongoing, self.favorites, group, self.search.get(),
            number(self.max_ms.get().split()[0], 0, 0, 99999), number(self.min_mbps.get().split()[0], 0, 0, 10000),
            self.order.get(), now)
        pages = max(1, (len(matched) + vm.PAGE - 1) // vm.PAGE)
        self.page = min(self.page, pages - 1)
        visible = matched[self.page * vm.PAGE:(self.page + 1) * vm.PAGE]
        available = set(visible)
        previous = self.table.get_children()
        obsolete = [key for key in previous if key not in available]
        if obsolete:
            self.table.delete(*obsolete)
        for i, key in enumerate(visible):
            values, tag = vm.row(self.proxies[key], rows.get(key), now, favorite=key in self.favorites,
                                 running=key in ongoing, measuring=key in self.measuring, connected=key == self.active_key)
            row_value = (values, tag)
            if not self.table.exists(key):
                self.table.insert("", i, iid=key, values=values, tags=(tag,))
            else:
                if self._rendered.get(key) != row_value:
                    self.table.item(key, values=values, tags=(tag,))
                if self.table.index(key) != i:
                    self.table.move(key, "", i)
            self._rendered[key] = row_value
        for key in obsolete:
            self._rendered.pop(key, None)
        if not visible:
            if self.running and group == vm.FILTERS[0] and not self.search.get() and self.min_mbps.get() == self.max_ms.get() == "不限":
                msg = "正在检测公开代理。通过的线路会在这里出现。\n选“未通过”可以查看失败原因。"
            elif self.min_mbps.get() != "不限":
                msg = "没有符合最低下载速度的实测结果。\n重置筛选后，选中已通过的节点，点“测下载”。"
            elif group != vm.FILTERS[0] or self.search.get() or self.max_ms.get() != "不限":
                msg = "没有符合这些条件的节点。点“重置”查看可用线路。"
            elif self.summary:
                msg = "当前没有通过的线路。可点左上角“本机线路”或“换一批”。\n选“未通过”查看失败原因。"
            else:
                msg = "点“快速筛选”开始检测\n结果会逐条显示，无需等完整批次。"
            self.empty.configure(text=msg)
            self.empty.place(relx=0.49, rely=0.58, anchor="center")
        else:
            self.empty.place_forget()
        self.page_text.set(f"{len(matched)} 条 · {self.page + 1}/{pages} 页")
        self.enabled(self.prev_page, self.page > 0)
        self.enabled(self.next_page, self.page < pages - 1)
        local_rows = {k for k in rows if self.proxies[k].source == "本机已有代理"}
        public = [r for k, r in rows.items() if k not in local_rows]
        self.stats.set(f"公开及导入 {sum(p.source != '本机已有代理' for p in self.proxies.values()):,}    已测 {len(self.results.keys() - local_rows):,}    "
                       f"反重力可达 {sum(r.ag_ok and vm.fresh(r, now) for r in public)}    "
                       f"两站可达 {sum(r.ready and vm.fresh(r, now) for r in public)}    收藏 {len(self.favorites)}")
        self.recommended_key = next((k for k in matched if k in rows and vm.fresh(rows[k], now) and rows[k].ag_ok), None)
        if before in available and self.selected_key() != before:
            self.table.selection_set(before)
        self.selection_change()

    def selection_change(self, *_):
        key = self.selected_key()
        r = self.partial.get(key) or self.results.get(key)
        now = time.time()
        if key and key in self.proxies:
            p = self.proxies[key]
            info = [p.source]
            if r:
                info.append(time.strftime("%H:%M:%S", time.localtime(r.checked_at)))
                if r.ok:
                    info.extend([f"{r.latency_target}延迟 {r.latency} ms", f"出口 {r.exit_ip}" if r.exit_ip else "出口未查到" if r.exit_error else "出口待查"])
                    if r.speed_error:
                        info.append("下载 " + r.speed_error[:30])
                    elif r.speed_mbps is not None:
                        info.append("下载为小样本估算")
                if r.error or r.detail:
                    info.append((r.error or r.detail)[:65])
            else:
                info.append("检测中" if key in self.trying else "点“复测选中”单独验证这个节点")
            self.detail.set("  ·  ".join(info))
        elif self.recommended_key:
            self.detail.set(f"将连接  {self.recommended_key}    按当前排序推荐，单击一行可更换。")
        else:
            self.detail.set("单击星号收藏，选中一行查看原因。延迟越低越快，下载越高越快。")
        target = key or self.recommended_key
        current = self.partial.get(target) or self.results.get(target)
        valid = bool(vm.fresh(current, now) and current.ok)
        self.connect_button.configure(text="复验中…" if self.connecting else ("连接选中" if key else "连接推荐"))
        self.enabled(self.connect_button, not self.connecting and valid)
        self.enabled(self.disconnect_button, self.connecting or bool(self.active_key))
        self.enabled(self.retest_button, bool(key) and not self.running and not self.connecting)
        self.enabled(self.speed_button, valid and not self.connecting and target not in self.measuring)
        self.enabled(self.stop_button, self.running or self.busy_metadata or self.comparing or self.local_testing)
        self.enabled(self.quick_button, not self.running)
        self.enabled(self.more_button, not self.running and bool(self.proxies))
        self.enabled(self.full_button, not self.running)
        self.enabled(self.compare_button, not self.comparing)
        self.enabled(self.local_button, not self.local_testing)
        self.mode_box.configure(state="disabled" if self.connecting else "readonly")

    def start(self, quick=True, reload=True, only=None):
        if self.running or self.closing:
            return
        self.stop_details()
        self.early_key = None
        self.running = True
        self.summary = None
        self.serial += 1
        self.control = net.StopToken()
        self.complete = self.started_count = 0
        self.trying.clear()
        self.track.clear()
        self.partial.clear()
        self.start_time = time.monotonic()
        self.limit = len(only) if only else (screening.QUICK_LIMIT if quick else self.user_limit)
        self.single = bool(only and len(only) == 1)
        self.label = "复测" if only else "快速筛选" if quick else "完整检测"
        self.progress.configure(value=0)
        self.timing.set(f"{self.label}   0 / {self.limit}")
        if reload:
            self.refreshed_at = time.monotonic()
        if not only:
            self.unselect()
            if reload and self.serial == 1:
                self.clear_filters()
            elif self.group.get() in ("仅收藏", "未通过", "全部候选"):
                self.group.set(vm.FILTERS[0])
                self.page = 0
        self.set_hint("正在筛选。结果会逐条显示，可直接选中已通过的节点连接，也可以随时停止。")
        self.log_now(f"{self.label}开始，最多 {self.limit} 个。优先复测收藏和近期成功的节点。")
        cached = list(only) if only else [p for p in self.proxies.values() if p.source != "本机已有代理"]
        if not cached:
            reload = True
        serial = self.serial
        def emit(kind, value):
            self.events.put(("scan", serial, kind, value))
        def launch():
            try:
                screening.run(cached, favorites, history, seen, entries, bootstrap, emit, token, quick=quick,
                              limit=limit, reload=reload, single=single)
            except Exception as exc:
                emit("log", "检测异常  " + net.describe(exc))
                emit("end", screening.Summary("检测异常", 0, 0, 0, 0, 0, {}, 0, 0))
        favorites, history = set(self.favorites), dict(self.history)
        seen = set() if only or reload else set(self.seen)
        entries, bootstrap = list(self.sources), dict(self.bootstrap)
        token, limit, single = self.control, self.limit, self.single
        threaded(launch)
        self.refresh()

    def retest(self):
        key = self.selected_key()
        if key:
            if self.proxies[key].source == "本机已有代理":
                if not self.local_testing:
                    self.test_local(self.proxies[key])
            else:
                self.start(False, False, [self.proxies[key]])

    def stop(self):
        if self.running and self.control:
            self.control.set()
        if self.local_testing and self.local_stop:
            self.local_stop.set()
            self.local_id += 1
            self.local_testing = False
        if self.comparing and self.compare_stop:
            self.compare_stop.set()
            self.compare_id += 1
            self.comparing = False
            self.compare_text.set("直连对比已停止。")
        self.stop_details()
        self.set_hint("检测已停止，已完成的结果会保留。当前代理连接不受影响。")
        self.selection_change()

    def remember(self, r):
        key = r.proxy.key
        old = self.results.get(key)
        if old and old.checked_at > r.checked_at:
            return
        if r.ok and old and old.ok and r.speed_time < old.speed_time and time.time() - old.speed_time < 300:
            r = replace(r, speed_mbps=old.speed_mbps, speed_time=old.speed_time, speed_error=old.speed_error)
        self.results[key] = r
        self.seen.add(key)
        self.history[key] = {"time": r.checked_at, "ok": r.ok, "ag": r.ag_ok, "ms": r.latency}
        self.dirty = True

    def feed_event(self, event, data):
        if event == "limit":
            self.limit = data
        elif event == "batch":
            for p in data:
                old = self.proxies.get(p.key)
                if not old or (old.source != sources.MANUAL and (not old.https_hint or p.https_hint)):
                    self.proxies[p.key] = p
                self.fresh_keys.add(p.key)
        elif event == "source":
            name, count, error = data
            self.log_now(f"{name}  " + (f"取得 {count:,} 个候选" if count else "获取失败  " + error))
        elif event == "begin":
            self.proxies.setdefault(data.key, data)
            self.track.add(data.key)
            self.trying.add(data.key)
            self.started_count += 1
        elif event == "partial":
            if data.ok:
                self.partial[data.proxy.key] = data
        elif event == "result":
            self.trying.discard(data.proxy.key)
            first = self.partial.pop(data.proxy.key, None)
            if first and first.checked_at == data.checked_at and first.ok and data.ok:
                # Speed can finish while the second site is still responding.
                data = replace(data, speed_mbps=first.speed_mbps, speed_time=first.speed_time,
                               speed_error=first.speed_error, exit_ip=first.exit_ip,
                               country=first.country, exit_error=first.exit_error)
            self.complete += 1
            self.remember(data)
            if (self.want_speed and data.ag_ok and self.early_key is None and not self.busy_metadata
                    and not self.control.is_set() and not data.speed_time and not self.local_testing):
                self.early_key = data.proxy.key
                self.start_details([data], 1, early=True)
        elif event == "log":
            self.log_now(data)

        elif event == "end":
            self.running = False
            self.summary = data
            self.scan_ended = time.monotonic()
            self.trying.clear()
            for r in self.partial.values():
                self.remember(r)
            self.partial.clear()
            # Include verified primary replies that arrived just before early stop.
            valid = [self.results[k] for k in self.track if k in self.results
                     and self.results[k].ok and vm.fresh(self.results[k], time.time())]
            valid.sort(key=lambda r: (not r.ready, not r.ag_ok, r.latency))
            self.timing.set(f"{data.reason}   {data.completed}/{data.started} 已测   ·   {data.seconds:.1f} 秒")
            self.progress.configure(value=100 if data.reason in ("完成", "已找到推荐节点") else 100 * data.completed / max(1, data.started))
            self.log_now(screening.summarize(data))
            counts = sorted(data.errors.items(), key=lambda kv: -kv[1])
            if not data.eligible and counts:
                tail = "，".join(f"{k} {v}" for k, v in counts[:3])
                self.timing.set(f"{data.seconds:.1f} 秒   ·   {tail}")
            guidance = vm.guidance(data, sum(r.ok and vm.fresh(r, time.time()) for r in self.results.values()))
            if self.single and data.completed:
                value = self.results.get(next(iter(self.track), ""))
                if value:
                    guidance = f"复测结果为“{value.category}”。" + ("现在可点“连接选中”。" if value.ok else (value.error[:78] or "可尝试其他节点。"))
            local_selected = bool(self.local_key and self.selected_key() == self.local_key)
            if not self.connecting and not self.active_key and not self.local_testing and not local_selected:
                self.set_hint(guidance, not bool(valid))
            self.save()
            if data.reason != "已停止" and valid and not self.control.is_set():
                self.after_batch = valid[:8]
                self.finish_details()
        self.dirty = True

    def finish_details(self):
        if self.busy_metadata or not self.after_batch:
            return
        rows, self.after_batch = self.after_batch, []
        count = (3 - int(self.early_key is not None)) if self.want_speed else 0
        sample = [r for r in rows if r.proxy.key != self.early_key and time.time() - r.speed_time >= 60][:count]
        rest = [r for r in rows if r not in sample]
        self.start_details(sample + rest, len(sample))

    def sample_download(self, proxy, stop, size=262144):
        # Direct comparisons and proxy tests must not share download bandwidth.
        while not self.speed_gate.acquire(timeout=0.1):
            stop.check()
        try:
            stop.check()
            return net.download_speed(proxy, stop, size=size)
        finally:
            self.speed_gate.release()

    def stop_details(self):
        self.after_batch = []
        self.details_id += 1
        if self.detail_stop:
            self.detail_stop.set()
        self.measuring.clear()
        self.busy_metadata = False
        self.metadata_text.set("")
        self.dirty = True

    def start_details(self, rows, speed_count, manual=False, early=False):
        self.stop_details()
        if not rows:
            return
        stop = self.detail_stop = net.StopToken()
        serial = self.details_id
        self.busy_metadata = True
        self.metadata_text.set("正在查询出口信息…")
        def emit(kind, payload):
            self.events.put(("detail", serial, kind, payload))

        def worker():
            # Small transfers are serial, so samples don't compete with one another.
            try:
                for index, r in enumerate(rows[:speed_count]):
                    stop.check()
                    emit("measuring", (r.proxy.key, index + 1, speed_count))
                    sample = self.sample_download(r.proxy, stop, size=524288 if manual else 262144)
                    emit("speed", (r.proxy.key, r.checked_at, sample))
                if early:
                    return
                def locate(r):
                    stop.check()
                    info = net.exit_info(r.proxy, stop)
                    emit("exit", (r.proxy.key, r.checked_at, info))
                import concurrent.futures
                with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                    jobs = [pool.submit(locate, r) for r in rows if not r.exit_ip and not stop.is_set()]
                    if jobs:
                        emit("locating", None)
                    for job in jobs:
                        job.result()
            except net.Cancelled:
                pass
            except Exception as exc:
                emit("log", "附加检测未完成  " + net.describe(exc))
            finally:
                emit("end", None)
        threaded(worker)
        self.selection_change()

    def detail_event(self, event, data):
        if event == "measuring":
            key, index, count = data
            self.measuring.add(key)
            self.metadata_text.set(f"后台测下载  {index}/{count}，不影响连接")
        elif event == "locating":
            self.metadata_text.set("正在查询出口信息…")
        elif event in ("speed", "exit"):
            key, checked, info = data
            r = self.partial.get(key) or self.results.get(key)
            self.measuring.discard(key)
            if r and r.ok and r.checked_at == checked:
                if event == "speed":
                    r.speed_mbps = info.mbps
                    r.speed_time = time.time()
                    r.speed_error = info.error
                    desc = f"约 {info.mbps:.2f} Mbps，取样 {info.count / 1024:.0f} KiB" if info.mbps is not None else info.error
                    self.log_now(f"{key}  下载  {desc}")
                else:
                    r.exit_ip, r.country, r.exit_error = info
                    if r.exit_error:
                        self.log_now(f"{key}  出口未查到  {r.exit_error}，不影响网站检测结果。")
        elif event == "end":
            self.busy_metadata = False
            self.metadata_text.set("")
            self.measuring.clear()
            self.finish_details()
        elif event == "log":
            self.log_now(data)
        self.dirty = True

    def speed_selected(self):
        key = self.selected_key() or self.recommended_key
        r = self.partial.get(key) or self.results.get(key)
        if r and r.ok and vm.fresh(r, time.time()):
            self.start_details([r], 1, manual=True)

    def local_dialog(self):
        if self.local_testing:
            return
        tk, ttk = self.tk, self.ttk
        win = self.dialog("测试已有的本机代理", 620, 335)
        panel = ttk.Frame(win, padding=20)
        panel.pack(fill="both", expand=True)
        ttk.Label(panel, text="测试电脑上已经运行的 HTTP 代理", font=(FONT, -17, "bold")).pack(anchor="w")
        detected = sources.local_route(self.bootstrap, PORT)
        suggested = self.config.get("local_port") or (detected.port if detected else 7890)
        text = "从当前代理配置读取了端口，请确认提供代理的程序仍在运行。" if detected and not self.config.get("local_port") else "请确认端口与本机的代理软件一致。程序只测试这里填写的端口。"
        ttk.Label(panel, text=text, wraplength=550, foreground=MUTED).pack(anchor="w", pady=(10, 15))
        row = ttk.Frame(panel)
        row.pack(fill="x")
        ttk.Label(row, text="http://127.0.0.1:", font=("Consolas", -17)).pack(side="left")
        port = tk.StringVar(value=str(suggested))
        ttk.Entry(row, textvariable=port, width=9, font=("Consolas", -17)).pack(side="left", ipady=4)
        ttk.Label(panel, text="结果将标为“本机”。测试不会切换系统代理，也不会把这条线路算作免费节点。若已有程序在管理系统代理，直接使用它即可。", wraplength=555, foreground=MUTED).pack(anchor="w", pady=14)
        def accept():
            raw = port.get().strip()
            p = sources.local_route({"https": "http://127.0.0.1:" + raw}, PORT)
            if not raw.isascii() or not raw.isdecimal() or not p:
                self.messagebox.showerror("端口无效", "请输入 1 至 65535 的端口，不能使用轻舟自己的 17890。", parent=win)
                return
            self.config["local_port"] = p.port
            win.destroy()
            self.test_local(p)
        ttk.Button(panel, text="检测本机代理", command=accept, style="Go.TButton").pack(anchor="e")

    def test_local(self, p):
        self.local_id += 1
        self.local_testing = True
        token = self.local_stop = net.StopToken()
        serial = self.local_id
        self.proxies[p.key] = p
        self.local_key = p.key
        self.clear_filters()
        self.unselect()
        self.set_hint(f"正在验证本机已有代理 {p.host}:{p.port}。仅测试公开网页，不更改网络。")
        self.refresh()
        def run():
            try:
                result = net.check_proxy(p, token)
                token.check()
                self.events.put(("local", serial, "done", result))
            except net.Cancelled:
                pass
            except Exception as exc:
                result = core.Result(p, stage="检测失败", error=net.describe(exc), checked_at=time.time())
                self.events.put(("local", serial, "done", result))
        threaded(run)

    def local_result(self, result):
        self.local_testing = False
        self.results[result.proxy.key] = result
        self.log_now(f"本机代理 {result.proxy.port}  {result.category}  {result.detail or result.error}")
        self.set_hint("本机代理测试通过。保持原代理程序运行。若它已接管系统网络，直接打开反重力即可。"
                      if result.ag_ok else "本机代理未通过反重力检测。请检查原代理程序是否运行、端口是否正确。", not result.ag_ok)
        self.refresh()
        if self.table.exists(result.proxy.key):
            self.table.selection_set(result.proxy.key)
            self.table.see(result.proxy.key)
        if result.ok:
            self.start_details([result], 1 if self.want_speed else 0)
        self.save()

    def compare(self):
        if self.comparing:
            return
        self.compare_id += 1
        serial = self.compare_id
        stop = self.compare_stop = net.StopToken()
        self.comparing = True
        self.compare_results.clear()
        self.compare_text.set("正在直连测试两个公开网页，不使用本工具的代理…")
        def check(name, target):
            try:
                site = net.probe_site(None, target, stop, net.PATIENT)
                self.events.put(("compare", serial, name, site))
            except net.Cancelled:
                return
        for name, dest in (("反重力", net.AG), ("Google", net.GOOGLE)):
            threaded(check, name, dest)
        self.selection_change()

    def compare_event(self, name, site):
        if name == "download":
            self.comparing = False
            speed = f"约 {site.mbps:.2f} Mbps" if site.mbps is not None else "未测成"
            self.compare_text.set(self.compare_text.get().split("  ·  下载")[0] + "  ·  下载 " + speed)
            self.log_now("直连下载  " + (site.error or speed))
            self.selection_change()
            return
        self.compare_results[name] = site
        desc = []
        for label in ("反重力", "Google"):
            score = self.compare_results.get(label)
            desc.append(label + " " + (f"{score.ms} ms" if score and score.success else score.label if score else "检测中"))
        msg = "直连对比   " + "  ·  ".join(desc)
        self.compare_text.set(msg)
        if len(self.compare_results) == 2:
            self.comparing = False
            self.log_now(msg)
            if self.want_speed and any(s.success for s in self.compare_results.values()):
                self.comparing = True
                self.compare_text.set(msg + "  ·  下载测速中")
                token, serial = self.compare_stop, self.compare_id
                def sample():
                    try:
                        data = self.sample_download(None, token)
                        self.events.put(("compare", serial, "download", data))
                    except net.Cancelled:
                        return
                threaded(sample)
            if all(s.success for s in self.compare_results.values()) and not self.active_key and not self.running:
                self.set_hint("直连已能打开这两个网页。可以先直接使用反重力，若仍提示地区不可用，请检查账号资格。")
            self.selection_change()

    def connect(self):
        if self.connecting or self.closing:
            return
        selected = self.selected_key()
        key = selected or self.recommended_key
        previous = self.partial.get(key) or self.results.get(key)
        if not previous or not previous.ok or not vm.fresh(previous, time.time()):
            self.set_hint("请先筛选或复测。只会连接刚通过 HTTPS 验证的节点。", True)
            return
        if not previous.ag_ok and not self.messagebox.askyesno(
                "仅 Google 可达", "这个节点的反重力网页未通过检测。仍要用于其他 HTTPS 应用吗？", parent=self.root):
            return
        self.connect_id += 1
        serial = self.connect_id
        mode = MODES[self.mode.get()]
        self.connecting = True
        token = self.connect_stop = net.StopToken()
        self.set_hint("正在重新验证目标网站。复验成功后才切换，点“断开并恢复”可取消。")
        self.selection_change()
        def verify():
            try:
                result = net.check_proxy(previous.proxy, token)
                token.check()
                self.events.put(("connect", serial, "verified", (mode, result, previous.ag_ok, previous.ready)))
            except net.Cancelled:
                return
            except Exception as exc:
                self.events.put(("connect", serial, "failed", net.describe(exc)))
        threaded(verify)

    def on_verified(self, mode, result, need_ag, need_both):
        self.remember(result)
        if not result.ok or (need_ag and not result.ag_ok) or (need_both and not result.ready):
            self.connecting = False
            self.set_hint("复验未通过，未切换节点。请选择其他节点或点“换一批”。", True)
            self.log_now("复验未通过  " + (result.detail or result.error or result.category))
            self.selection_change()
            return
        try:
            if self.relay is None:
                self.relay = core.RelayServer(PORT, self.domains, self.log)
                threaded(self.relay.serve_forever)
        except OSError as exc:
            self.connecting = False
            self.set_hint("本地端口 17890 无法使用。请检查是否还有旧版运行。", True)
            self.log_now(net.describe(exc))
            self.selection_change()
            return

        self.applying = True
        self.set_hint("正在启用所选模式…")
        serial = self.connect_id
        old_mode = self.active_mode
        def apply_mode():
            try:
                if mode != old_mode:
                    self.lease.disable()
                    if mode != "local":
                        self.lease.enable(mode, PORT)
                self.events.put(("connect", serial, "applied", (mode, result)))
            except Exception as exc:
                self.events.put(("connect", serial, "apply_error", net.describe(exc)))
        threaded(apply_mode)

    def connect_event(self, event, data):
        if event == "verified":
            self.on_verified(*data)
            return
        self.applying = self.connecting = False
        if self.pending_disconnect:
            self.pending_disconnect = False
            if self.pending_close:
                self.pending_close = False
                self.close()
            else:
                self.disconnect()
            return
        if event == "applied":
            mode, r = data
            self.relay.select_proxy(r.proxy)
            self.active_key, self.active_mode = r.proxy.key, mode
            self.connect_text.set(f"●  已连接    {self.mode.get()}    {r.latency} ms")
            if mode == "local":
                self.set_hint("已连接。在应用的代理设置里填入 http://127.0.0.1:17890 即可。")
            else:
                self.set_hint("已连接。请重新打开反重力验证登录和模型请求，用完点“断开并恢复”。")
            self.log_now(f"已连接  {r.proxy.key}  ·  {self.mode.get()}")
            self.save()
        else:
            if event == "apply_error":
                self.disconnect()
            self.set_hint("连接未完成。请在日志中查看原因。", True)
            self.log_now("连接失败  " + str(data))
        self.dirty = True
        self.selection_change()

    def disconnect(self):
        if self.applying:
            self.pending_disconnect = True
            self.set_hint("正在恢复原来的网络设置，请稍候…")
            return False
        self.connect_id += 1
        self.connecting = False
        if self.connect_stop:
            self.connect_stop.set()
        try:
            note = self.lease.disable()
        except Exception as exc:
            self.messagebox.showerror("恢复网络失败", "备份已保留。请在关闭程序后使用恢复工具重试。\n" + str(exc))
            return False
        if self.relay:
            self.relay.select_proxy(None)
        self.active_key = self.active_mode = None
        self.connect_text.set("●  未连接")
        self.set_hint("已断开。" + (note if note != "无需恢复" else "未修改系统代理。"))
        self.log_now("已断开  " + note)
        self.dirty = True
        self.selection_change()
        return True

    def copy_address(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(f"http://127.0.0.1:{PORT}")
        self.set_hint("本地代理地址已复制。先连接一个节点，再将地址粘贴到应用的 HTTP 代理设置里。")

    def pump(self):
        if self.closing:
            return
        try:
            for _ in range(150):
                try:
                    kind, seq, event, data = self.events.get_nowait()
                except queue.Empty:
                    break
                if kind == "global":
                    self.log_now(data)
                elif kind == "scan" and seq == self.serial:
                    self.feed_event(event, data)
                elif kind == "connect" and seq == self.connect_id:
                    self.connect_event(event, data)
                elif kind == "local" and seq == self.local_id:
                    self.local_result(data)
                elif kind == "compare" and seq == self.compare_id:
                    self.compare_event(event, data)
                elif kind == "detail" and seq == self.details_id:
                    self.detail_event(event, data)
                if self.closing:
                    return
            if self.dirty and (not self.running or time.monotonic() - self.drawn >= 0.22):
                self.refresh()
        except Exception as exc:
            self.log_now("界面更新异常  " + net.describe(exc))
            raise
        finally:
            if not self.closing:
                self.root.after(75, self.pump)

    def timer(self):
        if self.closing:
            return
        now = time.monotonic()
        if self.running:
            self.timing.set(f"{self.label}  {self.complete}/{self.limit}  ·  进行中 {len(self.trying)}  ·  {now-self.start_time:.1f} 秒")
            self.progress.configure(value=100 * self.complete / max(1, self.limit))
        elif self.auto_refresh and self.refreshed_at and now - self.refreshed_at >= 1800 and not self.connecting and not self.root.grab_current():
            self.start(True, True)
        elif now - self.drawn > 15 and self.results:
            self.dirty = True
        self.root.after(400, self.timer)

    def catalog(self):
        if self.applying:
            self.set_hint("当前连接处理完成后可以返回。")
            return
        if self.active_key and not self.messagebox.askyesno("返回本机线路", "先断开公开代理并恢复原设置，再返回本机线路吗？", parent=self.root):
            return
        self.next_page = "catalog"
        self.close()
        if not self.closing:
            self.next_page = None

    def close(self):
        if self.closing:
            return
        if self.applying:
            self.pending_close = self.pending_disconnect = True
            self.set_hint("正在恢复原来的网络设置，完成后会自动关闭…")
            return
        if not self.disconnect():
            return
        self.closing = True
        for token in (self.control, self.detail_stop, self.compare_stop, self.local_stop, self.connect_stop):
            if token:
                token.set()
        self.save()
        if self.relay:
            self.relay.shutdown()
            self.relay.server_close()
        self.storage.finish()
        for task_id in self.root.tk.splitlist(self.root.tk.call("after", "info")):
            try:
                self.root.after_cancel(task_id)
            except self.tk.TclError:
                pass
        self.root.destroy()

    def dialog(self, title, width=740, height=510, modal=True):
        win = self.tk.Toplevel(self.root)
        win.title(title)
        win.configure(bg=BG)
        height = min(height, max(460, self.root.winfo_screenheight()-100))
        left = max(0, min(self.root.winfo_screenwidth()-width-20, self.root.winfo_rootx()+(self.root.winfo_width()-width)//2))
        top = max(0, min(self.root.winfo_screenheight()-height-75, self.root.winfo_rooty()+(self.root.winfo_height()-height)//2))
        win.geometry(f"{width}x{height}+{left}+{top}")
        win.minsize(min(width, 580), min(height, 400))
        win.transient(self.root)
        if modal:
            win.grab_set()
        return win

    def show_logs(self):
        if self.log_window and self.log_window.winfo_exists():
            self.log_window.lift()
            return
        win = self.log_window = self.dialog("检测日志", modal=False)
        self.log_text = self.tk.Text(win, wrap="word", bg=WHITE, fg=INK, padx=12, pady=12,
                                     relief="flat", font=(FONT, -14))
        self.log_text.pack(fill="both", expand=True, padx=14, pady=14)
        self.log_text.insert("end", "\n".join(self.log_rows) + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def help(self):
        win = self.dialog("怎么用轻舟代理", 740, 545)
        text = self.tk.Text(win, wrap="word", bg=WHITE, fg=INK, relief="flat", padx=20, pady=16,
                            font=(FONT, -14), spacing3=5)
        scrollbar = self.ttk.Scrollbar(win, command=text.yview)
        text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(fill="y", side="right", pady=14, padx=(0, 10))
        text.pack(fill="both", expand=True, padx=(14, 0), pady=14)
        text.tag_configure("head", font=(FONT, -16, "bold"), foreground=GREEN, spacing1=5)
        for head, body in [
            ("第一次用", "打开后等快速筛选。出现“两站可达”时点“连接推荐”，再重开反重力。先点某一行就能改为“连接选中”。按 Esc 取消选择。"),
            ("怎么看速度", "延迟是代理建立连接到网站返回响应头的用时，越低越好。下载是 Cloudflare 的小样本估算，越高越好。点击表头排序。未测或测速站失败不代表目标网站不可用。"),
            ("一批都没通过", "点“直连对比”看当前网络。电脑已运行其他代理软件时，点“本机代理”确认 HTTP 端口并测试。也可以点“换一批”或导入自己的节点。"),
            ("选哪种连接方式", "仅 AI 网站通过系统 PAC 分流，也包含部分 Google 域名。若应用不读 PAC，可选系统 HTTPS 代理。仅本地端口需要在应用里填 http://127.0.0.1:17890。"),
            ("用完怎么关", "点“断开并恢复”或关闭窗口。“停止检测”只停检测。退出异常时重开软件会尝试恢复原配置。"),
            ("能验证什么", "只检查两个公开网页，不能验证账号资格或模型调用。第三方代理能看到目标域名。工具只转发 443 端口的 HTTPS 隧道，不解密 HTTPS，不接管 UDP。"),
        ]:
            text.insert("end", head + "\n", "head")
            text.insert("end", body + "\n")
        text.configure(state="disabled")

    def import_nodes(self):
        from tkinter import filedialog
        win = self.dialog("导入节点", 680, 430)
        self.ttk.Label(win, text="每行一个：http://IP:端口、socks5://IP:端口、socks4://IP:端口\n不带协议时按 HTTP 处理。只接受公网 IP，不接受账号密码。", padding=14).pack(fill="x")
        text = self.tk.Text(win, height=12, wrap="none")
        text.pack(fill="both", expand=True, padx=14)
        buttons = self.ttk.Frame(win, padding=14)
        buttons.pack(fill="x")
        def read_file():
            path = filedialog.askopenfilename(filetypes=[("文本列表", "*.txt"), ("全部文件", "*.*")])
            if path:
                try:
                    with open(path, "r", encoding="utf-8-sig") as handle:
                        text.insert("end", handle.read(2_000_000))
                except Exception as exc:
                    self.messagebox.showerror("读取失败", str(exc), parent=win)
        def accept():
            items = core.parse_source(text.get("1.0", "end"), "手动导入", "http")
            if not items:
                self.messagebox.showinfo("未发现有效节点", "请输入一行或多行公网 IP 和端口，例如 http://公网IP:端口。", parent=win)
                return
            items = items[:sources.MAX_PER_FEED]
            self.proxies.update({p.key: p for p in items})
            self.fresh_keys.update(p.key for p in items)
            self.clear_filters()
            self.group.set(vm.FILTERS[0])
            self.refresh()
            self.save()
            self.log(f"导入 {len(items)} 个有效公网候选节点。")
            win.destroy()
            if not self.running:
                self.start(False, False, items[:min(self.user_limit, 500)])
            else:
                self.set_hint("已导入。当前轮结束后，可点“换一批”检测新节点。")
        self.ttk.Button(buttons, text="读取 TXT 文件", command=read_file).pack(side="left")
        self.ttk.Button(buttons, text="导入", command=accept, style="Accent.TButton").pack(side="right")

    def settings(self):
        tk, ttk = self.tk, self.ttk
        win = self.dialog("筛选与分流设置", 780, 595)
        body = ttk.Frame(win, padding=16)
        body.pack(fill="both", expand=True)
        tools = ttk.Frame(body)
        tools.pack(side="bottom", fill="x", pady=(12, 0))
        notebook = ttk.Notebook(body)
        notebook.pack(fill="both", expand=True)
        def tab(title):
            frame = ttk.Frame(notebook, padding=16)
            notebook.add(frame, text="  " + title + "  ")
            return frame
        main = tab("筛选")
        origins = tab("节点来源")
        split = tab("AI 分流")
        at_start = tk.BooleanVar(value=self.auto_start)
        periodic = tk.BooleanVar(value=self.auto_refresh)
        measure = tk.BooleanVar(value=self.want_speed)
        quantity = tk.StringVar(value=str(self.user_limit))
        for var, text in [(at_start, "打开软件后自动快速筛选"), (periodic, "每 30 分钟自动更新并进行快速筛选"),
                          (measure, "首个反重力可达节点先测速，每轮最多自动测 3 个节点")]:
            ttk.Checkbutton(main, variable=var, text=text).pack(anchor="w", pady=8)
        row = ttk.Frame(main)
        row.pack(anchor="w", pady=(16, 8))
        ttk.Label(row, text="完整检测每批数量   ").pack(side="left")
        ttk.Spinbox(row, from_=10, to=500, increment=10, textvariable=quantity, width=6).pack(side="left")
        ttk.Label(main, text="快速筛选每轮最多 48 个，找到 3 个两站可达的节点就提前结束，时间上限约 38 秒。完整检测每批 10 至 500 个，等待时间更长。", wraplength=665, foreground=MUTED).pack(fill="x", pady=8)
        ttk.Label(main, text="自动测速每节点最多下载 256 KiB，手动点“测下载”最多 512 KiB。样本过小或测速站不可用时，界面会显示“未测成”。", wraplength=665, foreground=MUTED).pack(fill="x", pady=8)
        def editor(parent, caption, initial):
            ttk.Label(parent, text=caption, wraplength=665).pack(fill="x", pady=(0, 10))
            field = tk.Text(parent, height=7, wrap="word", padx=8, pady=8, font=("Consolas", -14), relief="solid", bd=1)
            field.pack(fill="both", expand=True)
            field.insert("1.0", initial)
            return field
        urls = editor(origins, "每行填写类型和 HTTPS 链接，用空格分隔。支持 http、socks5、socks4 和 Proxifly 数组格式 json。仅在下一轮获取时生效。",
                      "\n".join(k + " " + u for _, u, k in self.sources))
        domains = editor(split, "每行填一个域名，包括该域名下的子域名。未匹配的地址直连。部分 Google 服务也在列表中，应用须支持 Windows 自动代理脚本。",
                         "\n".join(self.domains))
        def reset():
            urls.delete("1.0", "end")
            urls.insert("1.0", "\n".join(k + " " + u for _, u, k in sources.DEFAULTS))
            domains.delete("1.0", "end")
            domains.insert("1.0", "\n".join(core.AI_DOMAINS))
            quantity.set("120")
            at_start.set(True)
            periodic.set(True)
            measure.set(True)
        def apply():
            try:
                num = int(quantity.get())
                if not 10 <= num <= 500:
                    raise ValueError("完整检测数量需在 10 到 500 之间。")
                entries = []
                typed = [line.strip() for line in urls.get("1.0", "end").splitlines() if line.strip()]
                known = {(u, k): n for n, u, k in self.sources + sources.DEFAULTS}
                for i, value in enumerate(typed):
                    pair = value.split(None, 1)
                    if len(pair) != 2:
                        raise ValueError(f"第 {i+1} 个来源缺少类型或 HTTPS 地址。")
                    kind, url = pair
                    item = (known.get((url, kind), f"自定义源 {i+1}"), url, kind)
                    if not sources.validate(item):
                        raise ValueError(f"第 {i+1} 个来源无效，请检查链接和类型。")
                    if item not in entries:
                        entries.append(item)
                if not 1 <= len(entries) <= 12:
                    raise ValueError("请设置 1 至 12 个来源。")
                hostnames = [x.strip().lower().lstrip(".") for x in domains.get("1.0", "end").splitlines() if x.strip()]
                if not hostnames or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,24}", d) for d in hostnames):
                    raise ValueError("请输入普通域名，例如 antigravity.google，不带 https:// 或星号。")
                if set(hostnames) != set(self.domains) and (self.connecting or self.active_key):
                    raise ValueError("请先断开当前节点，再修改分流域名。")
                self.domains = list(dict.fromkeys(hostnames))
                if self.relay:
                    self.relay.domains = self.domains
                self.user_limit, self.auto_start = num, at_start.get()
                self.auto_refresh, self.want_speed = periodic.get(), measure.get()
                if self.auto_refresh and not self.refreshed_at:
                    self.refreshed_at = time.monotonic()
                self.sources = entries
                self.save()
                self.log("设置已保存。")
                win.destroy()
            except (ValueError, TypeError) as exc:
                self.messagebox.showerror("请检查设置", str(exc), parent=win)
        ttk.Button(tools, text="恢复默认值", command=reset).pack(side="left")
        ttk.Button(tools, text="保存", command=apply, style="Go.TButton").pack(side="right")
        ttk.Button(tools, text="取消", command=win.destroy).pack(side="right", padx=8)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--watchdog", nargs=3, metavar=("PID", "STATE", "TOKEN"))
    parser.add_argument("--restore", action="store_true")
    parser.add_argument("--no-auto-fetch", action="store_true")
    parser.add_argument("--public", action="store_true")
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    parser.add_argument("--smoke-test", action="store_true")
    args = parser.parse_args()
    if args.watchdog:
        pid, path, token = args.watchdog
        watchdog(int(pid), path, token)
        return
    import tkinter as tk
    from tkinter import messagebox
    root = tk.Tk()
    root.withdraw()
    root.option_add("*Font", (FONT, -14))
    if args.restore:
        try:
            path = args.data_dir / "network-backup.json"
            state = read_state(path)
            if state and process_alive(state["pid"]):
                messagebox.showinfo("恢复网络", "轻舟代理仍在运行，请先点击软件内的“断开并恢复”或关闭软件。")
            else:
                messagebox.showinfo("恢复网络", restore(path))
        except Exception as exc:
            messagebox.showerror("恢复失败", str(exc))
        root.destroy()
        return
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    kernel.CreateMutexW.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    import hashlib
    identity = hashlib.sha256(str(args.data_dir.resolve()).lower().encode()).hexdigest()[:16]
    mutex = kernel.CreateMutexW(None, False, "Local\\ProxyPilot-" + identity)
    if not mutex:
        messagebox.showerror("启动失败", "无法创建单实例锁")
        root.destroy()
        return
    if ctypes.get_last_error() == 183:
        messagebox.showinfo("轻舟代理", "轻舟代理已在运行，请切换到现有窗口。")
        root.destroy()
        kernel.CloseHandle(mutex)
        return
    try:
        from catalog_ui import Dashboard
        page = "public" if args.public else "catalog"
        auto = not (args.no_auto_fetch or args.smoke_test)
        while page:
            app = App(root, args.data_dir, auto) if page == "public" else Dashboard(root, args.data_dir, auto=auto)
            root.deiconify()
            if args.smoke_test:
                root.after(800, app.close)
            root.mainloop()
            page = getattr(app, "next_page", None)
            if page:
                root = tk.Tk()
                root.withdraw()
                root.option_add("*Font", (FONT, -14))
    except Exception as exc:
        try:
            backup = args.data_dir / "network-backup.json"
            if read_state(backup) and read_state(backup).get("pid") == os.getpid():
                restore(backup)
        except Exception:
            pass
        if not args.smoke_test:
            messagebox.showerror("启动失败", str(exc))
        raise
    finally:
        kernel.CloseHandle(mutex)


if __name__ == "__main__":
    main()

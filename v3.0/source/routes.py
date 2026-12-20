"""Local Mihomo selector inventory and explicit, status-checked public page tests."""
from __future__ import annotations

import collections
import datetime as dt
from dataclasses import dataclass, field, replace
import hashlib
import http.client
import json
import math
import queue
import re
import socket
import threading
import time
from urllib.parse import quote, urlencode

AG = ("https://antigravity.google/", "200-399")
GOOGLE = ("https://www.google.com/generate_204", "204")
TTL = 900
PSEUDO = frozenset(("direct", "pass", "passrule", "reject", "rejectdrop", "compatible", "fallback",
                    "urltest", "loadbalance", "selector", "relay", "dns", "reject-tinygif", "block"))
MAX_RESPONSE = 12_000_000
MAPPING = {"ss":"Shadowsocks", "vmess":"VMess", "vless":"VLESS", "http":"HTTP", "socks5":"SOCKS5",
           "anytls":"AnyTLS", "hysteria2":"Hysteria2", "hysteria":"Hysteria", "trojan":"Trojan"}

class RouteError(Exception):
    pass

class Cancelled(Exception):
    pass


class ApiError(RouteError):
    def __init__(self, status):
        self.status = status
        super().__init__({401: "本机接口需要密钥，请在“设置”中填写。", 403: "本机接口拒绝访问，请检查控制端设置。",
                          404: "线路已变动，请重新读取。", 503: "目标未响应", 504: "检测超时"}.get(status, f"本机接口返回 HTTP {status}"))


def valid_name(value):
    return (isinstance(value, str) and 0 < len(value) <= 512 and value not in (".", "..")
            and not re.search(r"[\x00-\x1f\x7f]", value))


def caption(name):
    value = re.sub(r"[\u202a-\u202e\u2066-\u2069]", "", name)
    if "://" in value or re.search(r"(?i)(token|secret|password|uuid|passwd)\s*[:=]", value):
        return "线路 " + hashlib.sha256(name.encode()).hexdigest()[:6].upper()
    return value


def segment(name):
    if not valid_name(name):
        raise RouteError("线路名称无效，请刷新。")
    return quote(name, safe="")


def stamp(iso):
    try:
        return dt.datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError, TypeError, OverflowError, OSError):
        return 0


def valid_ms(v):
    return type(v) is int and 0 < v < 65535


@dataclass(frozen=True)
class Reading:
    ms: int = 0
    error: str = ""
    when: float = 0

    @property
    def passed(self):
        return valid_ms(self.ms) and not self.error

    def label(self):
        return f"{self.ms} ms" if self.passed else self.error or "未测"


@dataclass(frozen=True)
class Score:
    name: str
    ag: Reading
    google: Reading
    checked: float
    repeated: bool = False

    @property
    def ready(self):
        return self.ag.passed and self.google.passed

    @property
    def any_ok(self):
        return self.ag.passed or self.google.passed

    def fresh(self, now=None):
        return -3 <= (time.time() if now is None else now) - self.checked < TTL

    def label(self):
        if self.ready:
            return "复测通过" if self.repeated else "两站通过"
        if self.ag.passed:
            return "反重力通过"
        if self.google.passed:
            return "仅 Google"
        return "未通过"


@dataclass(frozen=True)
class Leaf:
    name: str
    kind: str
    previous_ms: int = 0
    previous_alive: bool = False


@dataclass(frozen=True)
class Group:
    name: str
    current: str
    leaves: tuple[str, ...]
    all_names: tuple[str, ...]


@dataclass
class Inventory:
    nodes: dict[str, Leaf]
    groups: dict[str, Group]
    preferred: str
    mode: str
    mixed_port: int
    control_port: int
    cache: dict[str, Score] = field(default_factory=dict)
    matched_rule: bool = False

    def selected(self, name=""):
        return self.groups.get(name) or self.groups[self.preferred]


def exact_reading(info, target, *, expected_ms=0, after=0):
    """Mihomo may return a positive delay even when the HTTP status is wrong."""
    try:
        state = info["extra"][target[0]]
        latest = state["history"][-1]
        tested = stamp(latest["time"])
        if not tested or not math.isfinite(tested) or tested < after or tested > time.time() + 5:
            return Reading(error="记录已过期")
        if state.get("alive") is not True or not valid_ms(latest.get("delay")):
            return Reading(error="状态不符", when=tested)
        if expected_ms and expected_ms != latest["delay"]:
            return Reading(error="记录已变动", when=tested)
        return Reading(latest["delay"], when=tested)
    except (KeyError, IndexError, TypeError, AttributeError):
        return Reading(error="状态未知")


def cached_score(name, info, now):
    a, b = (exact_reading(info, target, after=now-TTL) for target in (AG, GOOGLE))
    # Both records must be from the same recent pair of tests. Recheck before use.
    if not (a.when and b.when and abs(a.when - b.when) < 80 and (a.passed or b.passed)):
        return None
    previous = []
    try:
        for target in (AG, GOOGLE):
            record = info["extra"][target[0]]["history"][-2]
            if valid_ms(record.get("delay")):
                previous.append(stamp(record.get("time")))
    except (IndexError, KeyError, TypeError, AttributeError):
        pass
    repeated = (a.passed and b.passed and len(previous)==2 and abs(previous[0]-previous[1]) < 80
                and min(previous) >= now-TTL and max(previous) < min(a.when,b.when))
    return Score(name, a, b, min(a.when, b.when), repeated)


def rule_selector(rules, groups):
    host = "antigravity.google"
    for row in rules:
        if not isinstance(row,dict):
            continue
        kind = str(row.get("type", "")).casefold()
        val = str(row.get("payload", "")).lower().lstrip(".")
        if (kind == "match" or (kind == "domain" and host == val)
            or (kind == "domainsuffix" and (host == val or host.endswith("." + val)))
            or (kind == "domainkeyword" and val and val in host)):
            group = row.get("proxy")
            return group if isinstance(group,str) and group in groups else ""
    return ""


def inventory(proxies, config, rules, port):
    if not isinstance(proxies, dict) or not isinstance(config, dict) or len(proxies)>15000:
        raise RouteError("本机没有返回有效的线路列表。")
    now = time.time()
    leaves, groups, cache = {}, {}, {}
    for name, info in proxies.items():
        if not valid_name(name) or not isinstance(info, dict):
            continue
        kind = info.get("type","")
        if not isinstance(kind,str) or not kind or "all" in info or kind.lower() in PSEUDO:
            continue
        try:
            last = info["history"][-1].get("delay", 0)
        except (ValueError, AttributeError, KeyError, IndexError, TypeError):
            last = 0
        leaves[name] = Leaf(name, MAPPING.get(kind.casefold(), kind[:25]), last if valid_ms(last) else 0,
                            info.get("alive") is True and valid_ms(last))
        hit = cached_score(name, info, now)
        if hit:
            cache[name] = hit
    mode = str(config.get("mode", "rule")).casefold()
    for name, info in proxies.items():
        if not valid_name(name) or not isinstance(info,dict) or info.get("type") != "Selector":
            continue
        if not isinstance(info.get("all"),list):
            continue
        choices = tuple(dict.fromkeys(x for x in info["all"] if valid_name(x)))
        direct = tuple(x for x in choices if x in leaves)
        if direct and valid_name(info.get("now")):
            groups[name] = Group(name, info["now"], direct, choices)
    if not groups:
        raise RouteError("未找到可手动选择的线路分组。可打开“公开代理”或检查 Mihomo 配置。")
    matched = ("GLOBAL" if "GLOBAL" in groups else "") if mode=="global" else rule_selector(rules or [], groups)
    best = matched or max(groups, key=lambda n: (n!="GLOBAL", len(groups[n].leaves)))
    mixed = next((v for v in (config.get("mixed-port"),config.get("port")) if type(v) is int and 1<=v<=65535),0)
    return Inventory(leaves,groups,best,mode,mixed,port,cache,bool(matched) and mode!="direct")


class Controller:
    def __init__(self, port=9090, token=""):
        if type(port) is not int or not 1 <= port <= 65535 or port == 17890:
            raise RouteError("请输入正确的本机控制端口。")
        if not isinstance(token,str) or token and (len(token)>1024 or not token.isascii() or not token.isprintable()):
            raise RouteError("请检查接口密钥格式。")
        self.port = port
        self._token = token

    def _request(self, path, *, timeout=5, selected=None):
        """Loopback only, no redirects, no environment proxies and no subscription access."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            headers = {"Connection":"close", "Accept":"application/json"}
            if self._token:
                headers["Authorization"] = "Bearer " + self._token
            data = None
            if selected is not None:
                data = json.dumps({"name":selected},ensure_ascii=False).encode()
                headers["Content-Type"]="application/json"
            conn.request("GET" if selected is None else "PUT",path,body=data,headers=headers)
            with conn.getresponse() as res:
                if res.status not in ((200,204) if selected is not None else (200,)):
                    raise ApiError(res.status)
                raw = res.read(MAX_RESPONSE + 1)
                if len(raw)>MAX_RESPONSE:
                    raise RouteError("本机接口返回的数据过大。")
                if selected is not None:
                    return {}
                result = json.loads(raw)
                if not isinstance(result,dict):
                    raise ValueError()
                return result
        except (TimeoutError,socket.timeout):
            raise RouteError("本机接口超时") from None
        except (ValueError,UnicodeError,RecursionError):
            raise RouteError("本机接口数据格式不符。") from None
        except (OSError,http.client.HTTPException):
            raise RouteError(f"无法连接本机 Mihomo 控制端口 {self.port}，请启动原代理软件或检查设置。") from None
        finally:
            conn.close()

    def discover(self):
        version = self._request("/version")
        if version.get("meta") is not True:
            raise RouteError("这个端口没有返回 Mihomo 版本，请检查本机控制端口。")
        cfg = self._request("/configs")
        proxies = self._request("/proxies").get("proxies")
        try:
            rules = self._request("/rules").get("rules",[])
        except RouteError:
            rules = []
        return inventory(proxies, cfg, rules if isinstance(rules,list) else [], self.port)

    def info(self,name):
        return self._request("/proxies/"+segment(name))

    def delay(self, name, target, cancel, timeout_ms=9500):
        if cancel.is_set():
            raise Cancelled()
        if target not in (AG,GOOGLE):
            raise RouteError("只支持预设的两个网页检测地址。")
        url,expected = target
        query = urlencode(dict(url=url, timeout=timeout_ms,expected=expected))
        start = time.time()
        try:
            data = self._request("/proxies/"+segment(name)+"/delay?"+query,timeout=timeout_ms/1000+3)
            if not valid_ms(data.get("delay")):
                return Reading(error="无有效响应")
            if cancel.is_set():
                raise Cancelled()
            info=self.info(name)
            return exact_reading(info, target, expected_ms=data["delay"], after=start-1)
        except ApiError as exc:
            if exc.status in (401,403):
                raise
            return Reading(error={503:"连接失败",504:"超时",404:"已移除",400:"不支持"}.get(exc.status,"检测失败"))

    def probe(self, name, cancel, timeout_ms=9500):
        a = self.delay(name,AG,cancel,timeout_ms)
        b = self.delay(name,GOOGLE,cancel,timeout_ms)
        return Score(name,a,b,time.time())

    def choose(self, group, selection, previous):
        """Compare before writing. The caller must have explicitly requested this selection."""
        item = self.info(group)
        if item.get("type") != "Selector" or selection not in item.get("all",[]):
            raise RouteError("分组已变动，请刷新后重新选择。")
        if item.get("now") != previous:
            raise RouteError("原软件已切换线路，已保留外部选择，请刷新。")
        if selection == previous:
            return
        self._request("/proxies/"+segment(group), selected=selection)
        if self.info(group).get("now") != selection:
            raise RouteError("Mihomo 未确认切换结果，请刷新核对。")


def ordered(inv, group, favorites=(), prior=None):
    prior = prior or inv.cache
    def order(n):
        node = inv.nodes[n]
        prev = prior.get(n)
        return (n!=group.current,n not in favorites,not (prev and prev.ready),
                not (prev and prev.ag.passed),not node.previous_alive,node.previous_ms or 999999)
    return sorted(group.leaves,key=order)


def scan(controller, names, stop, emit, *, prior=None, timeout_ms=9500, workers=8):
    """Test only members of the local selector. The scan never writes to the controller."""
    prior = prior or {}
    tasks = collections.deque(dict.fromkeys(names))
    results = queue.Queue()
    def worker():
        while not stop.is_set():
            try:
                name = tasks.popleft()
            except IndexError:
                return
            try:
                result = controller.probe(name,stop,timeout_ms)
                prev = prior.get(name)
                if prev and prev.ready and result.ready and prev.checked < result.checked and prev.fresh():
                    result=replace(result,repeated=True)
                results.put(("score",result))
            except Cancelled:
                return
            except RouteError as exc:
                results.put(("error",str(exc)))
                return
            except Exception:
                results.put(("error","检测出现异常，请刷新本机线路。"))
                return
    count = len(tasks)
    threads = [threading.Thread(target=worker,daemon=True,name="mihomo-check")
               for _ in range(min(max(1,workers),10,count))]
    for t in threads:
        t.start()
    done = 0
    while not stop.is_set() and done < count:
        try:
            event,item=results.get(timeout=.1)
        except queue.Empty:
            continue
        if event=="error":
            stop.set()
            raise RouteError(item)
        if not stop.is_set():
            emit(item)
            done += 1
    return done


FILTERS = ("反重力可用", "两站通过", "任一通过", "已收藏", "未通过", "全部线路")
SORTS = ("优先复测通过", "反重力延迟", "Google 延迟", "按原始编号")


def route_id(name):
    return hashlib.sha256(name.encode()).hexdigest()[:20]


def selection(inv, group, scores, category=FILTERS[0], order=SORTS[0], search="", favorites=(), now=None):
    now = time.time() if now is None else now
    target = search.strip().casefold()
    rows = []
    for number, name in enumerate(group.leaves,1):
        node = inv.nodes[name]
        r = scores.get(name)
        live = r and r.fresh(now)
        favorite = route_id(name) in favorites
        if category == FILTERS[0] and not (live and r.ag.passed):
            continue
        if category == FILTERS[1] and not (live and r.ready):
            continue
        if category == FILTERS[2] and not (live and r.any_ok):
            continue
        if category == FILTERS[3] and not favorite:
            continue
        if category == FILTERS[4] and not (live and not r.any_ok):
            continue
        if target and target not in (caption(name)+" "+node.kind+f" #{number:03d}").casefold():
            continue
        rows.append((number,node,r, favorite))

    def sortkey(item):
        number, node, r, star = item
        live = r and r.fresh(now)
        ag = r.ag.ms if live and r.ag.passed else 10**7
        google = r.google.ms if live and r.google.passed else 10**7
        if order == SORTS[1]:
            return ag,google,number
        if order == SORTS[2]:
            return google,ag,number
        if order == SORTS[3]:
            return number,
        return (not (live and r.ready and r.repeated),not (live and r.ready),not (live and r.ag.passed),
                not (live and r.google.passed),not star, ag,google,number)
    return sorted(rows,key=sortkey)


def verify_group(inv, group, candidate):
    if inv.mode == "direct" or inv.mode == "global" and group.name != "GLOBAL" or inv.mode == "rule" and group.name == "GLOBAL":
        raise RouteError("当前模式不使用该分组，请在原软件中核对模式。")
    if candidate not in group.leaves:
        raise RouteError("该线路不属于当前分组，请重新读取。")
    if not inv.mixed_port:
        raise RouteError("没有可用于复验的本机 HTTP 代理端口。")


def check_forward(port):
    """Post-check the real local HTTP listener using the same TLS checks as the public tool."""
    import core, transport
    p=core.Proxy("http","127.0.0.1", port,"本机已有代理")
    r=transport.check_proxy(p)
    return r.ag_ok, r.ready


def switch_verified(client, inv, group, row, *, confirm_listener=check_forward):
    """An explicit switch only. Never replace an independently changed selector."""
    verify_group(inv, group, row.name)
    if not row.fresh() or not row.ag.passed:
        raise RouteError("请先复测反重力网页，再切换线路。")
    live=client.discover()
    actual=live.groups.get(group.name)
    if actual is None or actual.current != group.current or live.mode != inv.mode or live.mixed_port != inv.mixed_port:
        raise RouteError("原软件的分组、端口或选择已改变，请刷新。")
    verify_group(live,actual,row.name)
    if group.current not in actual.all_names:
        raise RouteError("当前选择无法恢复，请先在原软件核对。")
    checked=client.probe(row.name,threading.Event(),14000)
    if not checked.ag.passed or row.ready and not checked.ready:
        raise RouteError("切换前复测未通过，保留原线路。")
    if actual.current==row.name:
        return checked
    try:
        client.choose(group.name, row.name, group.current)
        ag, both=confirm_listener(live.mixed_port)
        if not ag or row.ready and not both:
            raise RouteError("切换后本机代理未通过实际网页检测。")
        if client.info(group.name).get("now") != row.name:
            raise RouteError("原软件已独立切换线路。")
    except Exception as exc:
        try:
            selected=client.info(group.name).get("now")
            if selected == row.name:
                client.choose(group.name,group.current,row.name)
                note="已恢复原线路。"
            elif selected == group.current:
                note="已保留原线路。"
            else:
                note="原软件已独立切换，已保留外部选择。"
        except Exception:
            note="无法确认当前选择，请在原软件核对。"
        raise RouteError("切换未完成。"+note) from exc
    return replace(checked,repeated=checked.ready and row.ready)

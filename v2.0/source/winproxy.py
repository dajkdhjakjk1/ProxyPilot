"""Per-user Windows proxy settings via supported WinINet APIs, with crash recovery."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid


def atomic_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temporary, path)


class Value(ctypes.Union):
    _fields_ = [("number", wintypes.DWORD), ("text", ctypes.c_void_p), ("filetime", wintypes.FILETIME)]


class Option(ctypes.Structure):
    _fields_ = [("option", wintypes.DWORD), ("value", Value)]


class Options(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("connection", wintypes.LPWSTR),
                ("count", wintypes.DWORD), ("error", wintypes.DWORD),
                ("options", ctypes.POINTER(Option))]


class WindowsProxy:
    def __init__(self):
        self.api = ctypes.WinDLL("wininet", use_last_error=True)
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.api.InternetQueryOptionW.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
        self.api.InternetQueryOptionW.restype = wintypes.BOOL
        self.api.InternetSetOptionW.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
        self.api.InternetSetOptionW.restype = wintypes.BOOL
        self.kernel.GlobalFree.argtypes = [ctypes.c_void_p]
        self.kernel.GlobalFree.restype = ctypes.c_void_p

    def read(self):
        array = (Option * 4)()
        for opt, number in zip(array, [10, 2, 3, 4]):
            opt.option = number
        listing = Options(ctypes.sizeof(Options), None, 4, 0, array)
        size = wintypes.DWORD(ctypes.sizeof(listing))
        if not self.api.InternetQueryOptionW(None, 75, ctypes.byref(listing), ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        result = {"flags": int(array[0].value.number)}
        try:
            for index, key in enumerate(["server", "bypass", "pac"], 1):
                pointer = array[index].value.text
                result[key] = ctypes.wstring_at(pointer) if pointer else ""
        finally:
            for index in range(1, 4):
                if array[index].value.text:
                    self.kernel.GlobalFree(array[index].value.text)
        return result

    def write(self, settings):
        array = (Option * 4)()
        buffers = []
        array[0].option = 1
        array[0].value.number = settings["flags"]
        for index, (number, key) in enumerate([(2, "server"), (3, "bypass"), (4, "pac")], 1):
            array[index].option = number
            buf = ctypes.create_unicode_buffer(settings.get(key, ""))
            buffers.append(buf)
            array[index].value.text = ctypes.cast(buf, ctypes.c_void_p).value
        listing = Options(ctypes.sizeof(Options), None, 4, 0, array)
        if not self.api.InternetSetOptionW(None, 75, ctypes.byref(listing), ctypes.sizeof(listing)):
            raise ctypes.WinError(ctypes.get_last_error())
        self.api.InternetSetOptionW(None, 95, None, 0)
        self.api.InternetSetOptionW(None, 37, None, 0)


def desired_settings(original, mode, port):
    result = dict(original)
    if mode == "ai":
        result.update(flags=5, pac=f"http://127.0.0.1:{port}/proxy.pac")
    elif mode == "system":
        result.update(flags=3, server=f"https=127.0.0.1:{port}", bypass="<local>;localhost;127.*;[::1]", pac="")
    else:
        raise ValueError("代理模式无效")
    return result


def read_state(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


def same_settings(a, b):
    # DIRECT can be normalised by Windows; the three effective proxy flags matter.
    return (a["flags"] & 14) == (b["flags"] & 14) and all(a.get(k, "") == b.get(k, "") for k in ("server", "bypass", "pac"))


def restore(path, adapter=None, token=None):
    state = read_state(path)
    if not state or (token and state.get("token") != token):
        return "无需恢复"
    adapter = adapter or WindowsProxy()
    current = adapter.read()
    if same_settings(current, state["expected"]):
        adapter.write(state["original"])
        message = "已恢复原来的 Windows 代理设置"
    elif same_settings(current, state["original"]):
        message = "Windows 代理设置已是原配置"
    else:
        message = "检测到其他程序修改了代理，已保留其设置"
    Path(path).unlink(missing_ok=True)
    return message


def process_alive(pid):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x100000, False, pid)
    if not handle:
        return False
    try:
        return kernel.WaitForSingleObject(handle, 0) == 258
    finally:
        kernel.CloseHandle(handle)


def watchdog(pid, state_path, token):
    """Separate hidden process. No network access; exits when its lease is removed."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x100000, False, pid)
    ready = Path(str(state_path) + "." + token + ".ready")
    try:
        ready.write_text("ready", encoding="ascii")
        while handle:
            state = read_state(state_path)
            if not state or state.get("token") != token:
                return
            outcome = kernel.WaitForSingleObject(handle, 500)
            if outcome == 0:
                break
            if outcome != 258:
                return
        restore(state_path, token=token)
    except Exception as exc:
        Path(str(state_path) + ".error.txt").write_text(str(exc), encoding="utf-8")
    finally:
        ready.unlink(missing_ok=True)
        if handle:
            kernel.CloseHandle(handle)


class ProxyLease:
    def __init__(self, state_path, adapter=None):
        self.path = Path(state_path)
        self.adapter = adapter or WindowsProxy()
        self.token = None

    def enable(self, mode, port, launch_watchdog=True):
        if self.path.exists():
            self.disable()
        if self.path.exists():
            raise RuntimeError("检测到尚未处理的网络备份，请先恢复网络")
        original = self.adapter.read()
        expected = desired_settings(original, mode, port)
        self.token = uuid.uuid4().hex
        state = {"original": original, "expected": expected, "pid": os.getpid(), "token": self.token}
        atomic_json(self.path, state)
        try:
            if launch_watchdog:
                if getattr(sys, "frozen", False):
                    command = [sys.executable]
                else:
                    executable = str(Path(sys.executable).with_name("pythonw.exe"))
                    command = [executable, str(Path(__file__).with_name("app.py"))]
                ready = Path(str(self.path) + "." + self.token + ".ready")
                env = os.environ.copy()
                if getattr(sys, "frozen", False):
                    # A one-file watchdog must outlive its parent and own its extraction folder.
                    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
                child = subprocess.Popen(command + ["--watchdog", str(os.getpid()), str(self.path), self.token],
                                         creationflags=0x08000000, close_fds=True, env=env)
                deadline = time.monotonic() + 15
                while not ready.exists():
                    if child.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("网络恢复助手未能启动，未启用系统代理")
                    time.sleep(0.05)
                ready.unlink(missing_ok=True)
            self.adapter.write(expected)
        except BaseException:
            self.disable()
            raise

    def disable(self):
        if not self.token:
            return "无需恢复"
        message = restore(self.path, self.adapter, self.token)
        self.token = None
        return message

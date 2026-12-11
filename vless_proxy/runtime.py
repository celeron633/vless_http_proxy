"""File-based lifecycle for one explicitly started background proxy instance."""
from __future__ import annotations

import asyncio
import contextlib
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import time

INSTANCE_PATTERN = re.compile(r"[a-f0-9]{32,64}\Z")


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def process_identity(pid: int):
    """Read process creation identity. Never use Windows os.kill(pid, 0)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel.GetProcessTimes.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.FILETIME),
                                          ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME),
                                          ctypes.POINTER(wintypes.FILETIME)]
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            return None
        try:
            exit_code = wintypes.DWORD()
            if not kernel.GetExitCodeProcess(handle, ctypes.byref(exit_code)) or exit_code.value != 259:
                return None
            created, exited, kernel_time, user_time = [wintypes.FILETIME() for _ in range(4)]
            if not kernel.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited),
                                          ctypes.byref(kernel_time), ctypes.byref(user_time)):
                return None
            return str((created.dwHighDateTime << 32) | created.dwLowDateTime)
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError):
        return None
    stat = Path(f"/proc/{pid}/stat")
    try:
        # Linux field22 is stable across the process lifetime; comm may contain spaces.
        return stat.read_text().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return "alive"


def retry_permission(operation):
    # Windows readers/antivirus can briefly hold a handle that denies rename.
    # Retry only the sharing/permission race; other I/O failures remain visible.
    for attempt in range(10):
        try:
            return operation()
        except PermissionError:
            if attempt == 9:
                raise
            time.sleep(0.01 * (attempt + 1))


def atomic_json(path: Path, document: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + secrets.token_hex(8) + ".tmp")
    created = False
    try:
        with temporary.open("x", encoding="utf-8") as stream:
            created = True
            json.dump(document, stream, ensure_ascii=True)
            stream.write("\n")
        retry_permission(lambda: temporary.replace(path))
    finally:
        if created:
            with contextlib.suppress(OSError):
                retry_permission(lambda: temporary.unlink(missing_ok=True))


def read_state(runtime_dir):
    try:
        document = json.loads(retry_permission(lambda: (Path(runtime_dir) / "state.json").read_text(encoding="utf-8")))
        return document if isinstance(document, dict) else None
    except (OSError, ValueError):
        return None


def state_process_matches(state):
    """An owned live process; a delayed heartbeat does not mean it stopped."""
    if not isinstance(state, dict):
        return False
    instance = state.get("instance")
    if not isinstance(instance, str) or not INSTANCE_PATTERN.fullmatch(instance):
        return False
    identity = process_identity(state.get("pid"))
    return identity is not None and identity == state.get("process_started")


def state_is_running(state, *, heartbeat_age=6):
    if not state_process_matches(state) or state.get("ready") is not True:
        return False
    try:
        heartbeat = datetime.fromisoformat(state["heartbeat_utc"])
        age = (datetime.now(timezone.utc) - heartbeat).total_seconds()
    except (KeyError, ValueError, TypeError):
        return False
    return -5 <= age <= heartbeat_age


class ManagedRuntime:
    def __init__(self, runtime_dir, instance, config_path):
        if not INSTANCE_PATTERN.fullmatch(instance):
            raise ValueError("Invalid managed instance identifier")
        self.directory = Path(runtime_dir).resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.instance = instance
        self.state_path = self.directory / "state.json"
        self.stop_path = self.directory / f"stop-{instance}.json"
        self.state = {
            "pid": os.getpid(), "instance": instance,
            "process_started": process_identity(os.getpid()),
            "config": str(Path(config_path).resolve()), "started_utc": utc_now(), "ready": True,
        }
        self._published = False

    def publish(self, listeners):
        if not self.state["process_started"]:
            raise RuntimeError("Unable to determine managed process identity")
        existing = read_state(self.directory)
        if state_process_matches(existing) and existing.get("instance") != self.instance:
            raise RuntimeError("Another managed instance is already running")
        self.state["listeners"] = [{"host": endpoint[0], "port": endpoint[1]} for endpoint in listeners]
        self.state["host"] = listeners[0][0]
        self.state["port"] = listeners[0][1]
        self.state["heartbeat_utc"] = utc_now()
        atomic_json(self.state_path, self.state)
        self._published = True

    async def wait_for_stop(self):
        while True:
            try:
                request = json.loads(self.stop_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                request = None
            if isinstance(request, dict) and request.get("instance") == self.instance:
                return
            self.state["heartbeat_utc"] = utc_now()
            atomic_json(self.state_path, self.state)
            await asyncio.sleep(0.5)

    def cleanup(self):
        state = read_state(self.directory)
        if self._published and state and state.get("instance") == self.instance and state.get("pid") == os.getpid():
            with contextlib.suppress(OSError):
                retry_permission(lambda: self.state_path.unlink(missing_ok=True))
        with contextlib.suppress(OSError):
            retry_permission(lambda: self.stop_path.unlink(missing_ok=True))


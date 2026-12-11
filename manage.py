"""Start, gracefully stop, and inspect this local proxy's background instance."""
from __future__ import annotations

import argparse
import contextlib
import errno
import json
import math
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time

from vless_proxy.config import load_config
from vless_proxy.runtime import atomic_json, read_state, state_is_running, state_process_matches, utc_now

ROOT = Path(__file__).resolve().parent


@contextlib.contextmanager
def startup_lock(directory, timeout=12):
    """Serialize start AND stop with an OS-owned lock, released on process exit.

    The lock file is permanent. Do not unlink/reclaim it: that would let two
    processes hold locks on different files bearing the same pathname.
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    stream = (directory / "manager.lock").open("a+b")
    os.set_inheritable(stream.fileno(), False)
    acquired = False
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                stream.seek(0)
                if os.name == "nt":
                    import msvcrt
                    # Windows permits locking a range beyond EOF.
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError as exc:
                busy = exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK) or getattr(exc, "winerror", None) == 33
                if not busy:
                    raise
                if time.monotonic() >= deadline:
                    raise TimeoutError("Another start/stop operation is still in progress; try again shortly") from exc
                time.sleep(0.03)
        yield
    finally:
        try:
            if acquired:
                stream.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
        finally:
            stream.close()


def summary(state):
    return {"running": True, "responsive": state_is_running(state), "pid": state["pid"],
            "host": state.get("host"), "port": state.get("port"), "started_utc": state.get("started_utc")}


def start(args):
    args.runtime_dir.mkdir(parents=True, exist_ok=True)
    args.log_dir.mkdir(parents=True, exist_ok=True)
    existing = read_state(args.runtime_dir)
    if state_process_matches(existing):
        return summary(existing) | {"already_running": True}
    config = load_config(args.config)
    if config.listen.port:
        try:
            with socket.create_connection((config.listen.host, config.listen.port), timeout=0.5):
                raise RuntimeError(
                    f"Port {config.listen.port} is already occupied. Stop the existing foreground proxy "
                    "with Ctrl+C before starting this background instance; no process was terminated."
                )
        except (ConnectionRefusedError, TimeoutError):
            pass
    interpreter = Path(sys.executable)
    windowless = interpreter.with_name("pythonw.exe")
    if os.name == "nt" and windowless.is_file():
        interpreter = windowless
    instance = secrets.token_hex(24)
    command = [str(interpreter), str(ROOT / "run.py"), "--config", str(args.config),
               "--no-console", "--log-dir", str(args.log_dir),
               "--runtime-dir", str(args.runtime_dir), "--instance", instance]
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    child = subprocess.Popen(command, cwd=str(ROOT), stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env=env, creationflags=flags, start_new_session=os.name != "nt")
    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline:
        state = read_state(args.runtime_dir)
        if state_is_running(state) and state.get("instance") == instance:
            try:
                with socket.create_connection((state["host"], state["port"]), timeout=0.5):
                    return summary(state) | {"log_directory": str(args.log_dir)}
            except OSError:
                pass
        code = child.poll()
        if code is not None:
            raise RuntimeError(f"Background proxy exited with code {code}; inspect daily logs in {args.log_dir}")
        time.sleep(0.1)
    atomic_json(args.runtime_dir / f"stop-{instance}.json", {"instance": instance, "requested_utc": utc_now()})
    raise RuntimeError(f"Proxy did not become ready; a stop request was sent. Inspect {args.log_dir}")


def stop(args):
    state = read_state(args.runtime_dir)
    if not state_process_matches(state):
        return {"running": False, "stopped": True, "stale": state is not None}
    instance = state["instance"]
    atomic_json(args.runtime_dir / f"stop-{instance}.json", {"instance": instance, "requested_utc": utc_now()})
    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline:
        current = read_state(args.runtime_dir)
        if not state_process_matches(state):
            return {"running": False, "stopped": True, "pid": state["pid"]}
        if current and current.get("instance") != instance:
            return {"running": state_process_matches(current), "stopped": True, "instance_changed": True}
        time.sleep(0.1)
    raise RuntimeError("Proxy did not stop within the timeout; no unrelated process was terminated")


def status(args):
    state = read_state(args.runtime_dir)
    return summary(state) if state_process_matches(state) else {"running": False, "stale": state is not None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["start", "stop", "status"])
    parser.add_argument("--config", type=Path, default=ROOT / "config.json")
    parser.add_argument("--runtime-dir", type=Path, default=ROOT / ".runtime")
    parser.add_argument("--log-dir", type=Path, default=ROOT / "logs")
    parser.add_argument("--timeout", type=float, default=12)
    args = parser.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be positive")
    args.config = args.config.resolve()
    args.runtime_dir = args.runtime_dir.resolve()
    args.log_dir = args.log_dir.resolve()
    try:
        if args.command in ("start", "stop"):
            with startup_lock(args.runtime_dir, timeout=args.timeout):
                result = {"start": start, "stop": stop}[args.command](args)
        else:
            result = status(args)
        print(json.dumps(result, ensure_ascii=True))
    except (OSError, ValueError, RuntimeError) as exc:
        print(json.dumps({"running": False, "error": str(exc)}, ensure_ascii=True))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


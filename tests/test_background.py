"""Background manager integration tests with only synthetic local configuration.

The tests never read config.json or node credentials. Each daemon has a unique
test runtime directory, a random loopback port, and a direct-only route table.
"""
from __future__ import annotations

import asyncio
import contextlib
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import time
import subprocess
import sys
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
TESTS_ROOT = Path(__file__).resolve().parent
MANAGER = ROOT / "manage.py"
FLAGS = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
HK = timezone(timedelta(hours=8))


def unused_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


class BackgroundManagerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.assertTrue(MANAGER.is_file(), "manage.py must exist before these tests run")
        self.directory = TESTS_ROOT / (".tmp-background-" + uuid.uuid4().hex)
        self.directory.mkdir()
        self.runtime = self.directory / "runtime folder"
        self.logs = self.directory / "logs folder"
        self.config_path = self.directory / "config with spaces.json"
        self.port = unused_port()
        self.document = {
            "listen": {"host": "127.0.0.1", "port": self.port},
            "server": {
                "name": "background-fixture", "host": "127.0.0.1", "port": 9,
                "uuid": "11111111-1111-4111-8111-111111111111",
                "tls": {"server_name": "localhost", "ca_file": None},
            },
            "routing": {"default": "direct", "resolve_domains": False, "rules": []},
            "failover": {"health_check": {"enabled": False}},
            "timeouts": {"connect": 2, "headers": 2, "idle": 5},
            "limits": {"header_bytes": 65536, "max_connections": 10},
            "log_level": "INFO",
        }
        self.write_config()
        self.listeners = []
        self.handlers = set()
        self.writers = set()
        self.children = []

    def write_config(self):
        self.config_path.write_text(json.dumps(self.document), encoding="utf-8")

    async def control(self, command, *, expect=0, timeout=20):
        environment = os.environ.copy()
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        process = await asyncio.create_subprocess_exec(
            sys.executable, str(MANAGER), command,
            "--config", str(self.config_path),
            "--runtime-dir", str(self.runtime),
            "--log-dir", str(self.logs),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            cwd=str(ROOT), env=environment, creationflags=FLAGS,
        )
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout)
        except BaseException:
            if process.returncode is None:
                process.terminate()
                await process.wait()
            raise
        output, errors = stdout.decode("utf-8", errors="replace"), stderr.decode("utf-8", errors="replace")
        if expect is not None:
            self.assertEqual(process.returncode, expect, output + errors)
        self.assertNotIn("11111111-1111-4111-8111-111111111111", output + errors)
        try:
            document = json.loads(output)
        except json.JSONDecodeError:
            self.fail(f"Manager did not return JSON: {output!r}; stderr={errors!r}")
        return document, process.returncode

    def state(self):
        # Windows can momentarily deny opening a file while its heartbeat is
        # atomically replaced. Retry a bounded interval without accepting a
        # missing/malformed state as a running instance.
        for attempt in range(30):
            try:
                return json.loads((self.runtime / "state.json").read_text(encoding="utf-8-sig"))
            except (FileNotFoundError, PermissionError, json.JSONDecodeError):
                if attempt == 29:
                    raise
                time.sleep(0.01)

    async def asyncTearDown(self):
        # Only our unique runtime can be affected by this request. Never stop
        # the user's main proxy or kill a process by a bare PID.
        if self.runtime.exists():
            with contextlib.suppress(Exception):
                await self.control("stop", expect=None, timeout=15)
            state_path = self.runtime / "state.json"
            if state_path.exists():
                with contextlib.suppress(Exception):
                    state = self.state()
                    instance = state["instance"]
                    request = self.runtime / f"stop-{instance}.json"
                    request.write_text(json.dumps({"instance": instance}), encoding="utf-8")
                    async with asyncio.timeout(5):
                        while state_path.exists():
                            await asyncio.sleep(0.1)
        for writer in tuple(self.writers):
            writer.close()
        tasks = tuple(self.handlers)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for server in self.listeners:
            server.close()
        await asyncio.gather(*(server.wait_closed() for server in self.listeners))
        for process in self.children:
            if process.returncode is None:
                process.terminate()
                await process.wait()
        # The path is a newly created UUID directory beneath this test file.
        # Verify the final target before the recursive removal.
        resolved = self.directory.resolve()
        self.assertTrue(resolved.is_relative_to(TESTS_ROOT.resolve()))
        self.assertTrue(resolved.name.startswith(".tmp-background-"))
        shutil.rmtree(resolved)

    async def origin(self):
        async def handle(reader, writer):
            task = asyncio.current_task()
            self.handlers.add(task)
            self.writers.add(writer)
            try:
                header = await reader.readuntil(b"\r\n\r\n")
                self.assertTrue(header.startswith(b"GET /background HTTP/1.1"), header)
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nbackground-ok"
                )
                await writer.drain()
            except (OSError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()
                with contextlib.suppress(OSError, TimeoutError):
                    await asyncio.wait_for(writer.wait_closed(), 1)
                self.writers.discard(writer)
                self.handlers.discard(task)
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.listeners.append(server)
        return server.sockets[0].getsockname()[1]

    async def request(self, origin_port):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            writer.write(
                f"GET http://127.0.0.1:{origin_port}/background HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n".encode()
            )
            await writer.drain()
            return await asyncio.wait_for(reader.read(), 5)
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    async def test_background_serves_requests_logs_daily_and_stops(self):
        origin_port = await self.origin()
        started, _ = await self.control("start")
        self.assertTrue(started["running"])
        state = self.state()
        self.assertTrue(state["ready"])
        self.assertNotEqual(state["pid"], os.getpid())
        self.assertEqual(Path(state["config"]).resolve(), self.config_path.resolve())
        self.assertEqual(state["host"], "127.0.0.1")
        self.assertEqual(state["port"], self.port)
        status, _ = await self.control("status")
        self.assertTrue(status["running"])
        response = await self.request(origin_port)
        self.assertTrue(response.endswith(b"background-ok"), response)
        day = datetime.now(HK).strftime("%Y-%m-%d")
        daily = self.logs / f"proxy-{day}.log"
        async with asyncio.timeout(3):
            while not daily.exists() or "route=direct" not in daily.read_text(encoding="utf-8"):
                await asyncio.sleep(0.05)
        text = daily.read_text(encoding="utf-8")
        self.assertIn(f"127.0.0.1:{origin_port}", text)
        self.assertNotIn("11111111-1111-4111-8111-111111111111", text)
        stopped, _ = await self.control("stop")
        self.assertFalse(stopped["running"])
        self.assertFalse((self.runtime / "state.json").exists())
        status, _ = await self.control("status")
        self.assertFalse(status["running"])
        with self.assertRaises(OSError):
            await asyncio.wait_for(asyncio.open_connection("127.0.0.1", self.port), 2)

    async def test_client_resets_do_not_break_background_proxy_or_print_callback_trace(self):
        origin_port = await self.origin()
        await self.control("start")

        def reset_client():
            # A raw socket in a worker thread avoids introducing Proactor
            # callbacks in this test process while intentionally sending RST.
            with socket.create_connection(("127.0.0.1", self.port), timeout=3) as connection:
                connection.sendall(
                    f"CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n".encode()
                )
                header = bytearray()
                while b"\r\n\r\n" not in header:
                    chunk = connection.recv(4096)
                    if not chunk:
                        raise AssertionError("Proxy closed before establishing reset-test tunnel")
                    header.extend(chunk)
                self.assertTrue(header.startswith(b"HTTP/1.1 200"), header)
                linger = struct.pack("HH" if os.name == "nt" else "ii", 1, 0)
                connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)

        for _ in range(5):
            await asyncio.to_thread(reset_client)
            await asyncio.sleep(0.05)
        response = await self.request(origin_port)
        self.assertTrue(response.endswith(b"background-ok"), response)
        status, _ = await self.control("status")
        self.assertTrue(status["running"])
        day = datetime.now(HK).strftime("%Y-%m-%d")
        text = (self.logs / f"proxy-{day}.log").read_text(encoding="utf-8")
        self.assertNotIn("Exception in callback", text)
        self.assertNotIn("_ProactorBasePipeTransport", text)
        self.assertNotIn("Traceback (most recent call last)", text)
    async def test_duplicate_start_keeps_same_instance(self):
        await self.control("start")
        first = self.state()
        second_result, _ = await self.control("start")
        second = self.state()
        self.assertTrue(second_result["running"])
        self.assertTrue(second_result["already_running"])
        self.assertEqual(second["pid"], first["pid"])
        self.assertEqual(second["instance"], first["instance"])

    async def test_heartbeat_updates_while_process_runs(self):
        await self.control("start")
        first = self.state()["heartbeat_utc"]
        async with asyncio.timeout(4):
            while self.state()["heartbeat_utc"] == first:
                await asyncio.sleep(0.1)
        status, _ = await self.control("status")
        self.assertTrue(status["running"])

    async def test_wrong_instance_stop_request_is_ignored(self):
        await self.control("start")
        before = self.state()
        wrong_instance = uuid.uuid4().hex
        (self.runtime / f"stop-{before['instance']}.json").write_text(
            json.dumps({"instance": wrong_instance}), encoding="utf-8"
        )
        await asyncio.sleep(1.3)
        status, _ = await self.control("status")
        self.assertTrue(status["running"])
        self.assertEqual(self.state()["instance"], before["instance"])
        self.assertEqual(self.state()["pid"], before["pid"])

    async def test_stop_stale_state_does_not_kill_unrelated_process(self):
        child = await asyncio.create_subprocess_exec(
            sys.executable, "-c", "import time; time.sleep(30)",
            creationflags=FLAGS,
        )
        self.children.append(child)
        self.runtime.mkdir()
        stale = {
            "pid": child.pid, "instance": uuid.uuid4().hex,
            "config": str(self.config_path), "host": "127.0.0.1", "port": self.port,
            "started_utc": "2000-01-01T00:00:00+00:00",
            "heartbeat_utc": "2000-01-01T00:00:00+00:00", "ready": True,
        }
        (self.runtime / "state.json").write_text(json.dumps(stale), encoding="utf-8")
        result, _ = await self.control("stop")
        self.assertFalse(result["running"])
        self.assertTrue(result["stale"])
        self.assertIsNone(child.returncode)
        self.assertFalse((self.runtime / f"stop-{stale['instance']}.json").exists())

    async def test_occupied_unmanaged_port_is_not_replaced(self):
        async def occupied(reader, writer):
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
        listener = await asyncio.start_server(occupied, "127.0.0.1", self.port)
        self.listeners.append(listener)
        result, _ = await self.control("start", expect=2)
        self.assertFalse(result.get("running", False))
        self.assertIn("error", result)
        self.assertFalse((self.runtime / "state.json").exists())
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        writer.close()
        await writer.wait_closed()
        self.assertTrue(listener.is_serving())


    async def test_six_concurrent_starts_create_one_background_instance(self):
        results = await asyncio.gather(*(self.control("start") for _ in range(6)))
        records = [document for document, _returncode in results]
        self.assertTrue(all(record["running"] for record in records), records)
        self.assertEqual(len({record["pid"] for record in records}), 1, records)
        state = self.state()
        self.assertEqual({record["pid"] for record in records}, {state["pid"]})
        self.assertEqual(sum(not record.get("already_running", False) for record in records), 1)
        text = "\n".join(path.read_text(encoding="utf-8") for path in self.logs.glob("proxy-*.log"))
        self.assertEqual(text.count("Background proxy ready pid="), 1, text)
        origin_port = await self.origin()
        response = await self.request(origin_port)
        self.assertTrue(response.endswith(b"background-ok"), response)

    async def test_six_concurrent_stops_and_repeated_stop_are_idempotent(self):
        await self.control("start")
        results = await asyncio.gather(*(self.control("stop") for _ in range(6)))
        records = [document for document, _returncode in results]
        self.assertTrue(all(not record["running"] for record in records), records)
        self.assertFalse((self.runtime / "state.json").exists())
        again, _ = await self.control("stop")
        self.assertFalse(again["running"])
        status, _ = await self.control("status")
        self.assertFalse(status["running"])
        with self.assertRaises(OSError):
            await asyncio.wait_for(asyncio.open_connection("127.0.0.1", self.port), 2)

    async def test_stop_waits_for_startup_in_progress_then_stops_instance(self):
        # Delay configuration loading only after start has entered its command
        # lock. This creates a deterministic overlap without touching the real
        # application or assuming operating-system lock acquisition fairness.
        helper = self.directory / "delayed_start.py"
        marker = self.directory / "startup-holds-lock"
        release = self.directory / "release-startup"
        helper.write_text(
            "from pathlib import Path\n"
            "import sys, time\n"
            "root, marker, release = map(Path, sys.argv[1:4])\n"
            "arguments = sys.argv[4:]\n"
            "sys.path.insert(0, str(root))\n"
            "import manage\n"
            "original_load = manage.load_config\n"
            "def delayed_load(path):\n"
            "    marker.write_text('configuration load entered', encoding='utf-8')\n"
            "    deadline = time.monotonic() + 10\n"
            "    while not release.exists():\n"
            "        if time.monotonic() > deadline:\n"
            "            raise RuntimeError('Test did not release startup')\n"
            "        time.sleep(0.01)\n"
            "    return original_load(path)\n"
            "manage.load_config = delayed_load\n"
            "sys.argv = [str(root / 'manage.py'), *arguments]\n"
            "raise SystemExit(manage.main())\n",
            encoding="utf-8",
        )
        environment = os.environ.copy()
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        process = await asyncio.create_subprocess_exec(
            sys.executable, str(helper), str(ROOT), str(marker), str(release), "start",
            "--config", str(self.config_path), "--runtime-dir", str(self.runtime),
            "--log-dir", str(self.logs),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            cwd=str(ROOT), env=environment, creationflags=FLAGS,
        )
        self.children.append(process)
        stopping = None
        try:
            async with asyncio.timeout(5):
                while not marker.exists():
                    if process.returncode is not None:
                        stdout, stderr = await process.communicate()
                        self.fail(f"Delayed start exited early: {stdout!r}; {stderr!r}")
                    await asyncio.sleep(0.02)
            stopping = asyncio.create_task(self.control("stop"))
            await asyncio.sleep(0.3)
            self.assertFalse(stopping.done(), "Stop returned before the in-progress start completed")
            release.write_text("continue", encoding="utf-8")
            stdout, stderr = await asyncio.wait_for(process.communicate(), 15)
            self.assertEqual(process.returncode, 0, stdout.decode() + stderr.decode())
            start_result = json.loads(stdout.decode("utf-8"))
            self.assertTrue(start_result["running"], start_result)
            stop_result, _ = await asyncio.wait_for(stopping, 15)
            self.assertFalse(stop_result["running"], stop_result)
            status, _ = await self.control("status")
            self.assertFalse(status["running"])
            self.assertFalse((self.runtime / "state.json").exists())
            with self.assertRaises(OSError):
                await asyncio.wait_for(asyncio.open_connection("127.0.0.1", self.port), 2)
        finally:
            release.write_text("continue", encoding="utf-8")
            # Even a failed ordering assertion must let the owned start command
            # finish before teardown sends its final stop request.
            if process.returncode is None:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(process.communicate(), 12)
            if stopping is not None and not stopping.done():
                stopping.cancel()
                await asyncio.gather(stopping, return_exceptions=True)



if __name__ == "__main__":
    unittest.main()


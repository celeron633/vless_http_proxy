"""Hold N verified TLS 1.3 tunnels through a managed Python proxy + local Xray.

Handshakes have bounded concurrency, but ALL tunnels remain open at a barrier
before simultaneous echo rounds begin. Uses synthetic credentials exclusively.
Requires requirements-dev.txt and the test-only Xray download.
"""
from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import ssl
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from test_xray_interop import XrayInterop, XRAY
from vless_proxy.server import close_writer


async def benchmark(args) -> dict:
    fixture = XrayInterop
    folder = fixture.folder
    config = folder / "python-proxy.json"
    config.write_text(json.dumps({
        "listen": {"host": "127.0.0.1", "port": 0},
        "server": {"host": "127.0.0.1", "port": fixture.port,
                   "uuid": fixture.identifier, "tls": {"server_name": "localhost", "ca_file": str(fixture.cert)}},
        "routing": {"default": "proxy"},
        "limits": {"max_connections": args.connections, "header_bytes": 65536},
        "timeouts": {"connect": 30, "headers": 30, "idle": 120}, "log_level": "WARNING",
    }), encoding="utf-8")
    runtime = folder / "runtime"
    log_dir = ROOT / "interop/artifacts/concurrency-logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0

    async def control(action):
        result = await asyncio.to_thread(subprocess.run,
            [sys.executable, str(ROOT / "manage.py"), action, "--config", str(config),
             "--runtime-dir", str(runtime), "--log-dir", str(log_dir), "--timeout", "30"],
            capture_output=True, text=True, timeout=40, creationflags=flags)
        if result.returncode:
            raise RuntimeError(f"Manager {action} failed: {result.stdout} {result.stderr}")
        return json.loads(result.stdout)

    origin_tasks = set()
    active_origins = peak_origins = 0
    async def echo(reader, writer):
        nonlocal active_origins, peak_origins
        task = asyncio.current_task()
        origin_tasks.add(task)
        active_origins += 1
        peak_origins = max(peak_origins, active_origins)
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            active_origins -= 1
            await close_writer(writer)
            origin_tasks.discard(task)

    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.minimum_version = ssl.TLSVersion.TLSv1_3
    server_tls.load_cert_chain(fixture.cert, fixture.key)
    client_tls = ssl.create_default_context(cafile=str(fixture.cert))
    client_tls.minimum_version = ssl.TLSVersion.TLSv1_3
    origin = await asyncio.start_server(echo, "127.0.0.1", 0, ssl=server_tls, backlog=4096)
    origin_port = origin.sockets[0].getsockname()[1]
    writers = []
    gate = asyncio.Event()
    all_ready = asyncio.Event()
    established = completed = 0
    latency = []
    semaphore = asyncio.Semaphore(args.handshakes)
    started = time.perf_counter()
    try:
        state = await control("start")
        proxy_port = state["port"]
        async def client(index):
            nonlocal established, completed
            writer = None
            try:
                async with semaphore:
                    begin = time.perf_counter()
                    async with asyncio.timeout(60):
                        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
                        writers.append(writer)
                        writer.write(f"CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
                        await writer.drain()
                        header = await reader.readuntil(b"\r\n\r\n")
                        if not header.startswith(b"HTTP/1.1 200 "):
                            raise AssertionError(f"Tunnel {index}: {header[:60]!r}")
                        await writer.start_tls(client_tls, server_hostname="localhost", ssl_handshake_timeout=30)
                        # Verify real forwarding and let both Vision directions switch.
                        writer.write(b"ready")
                        await writer.drain()
                        if await reader.readexactly(5) != b"ready":
                            raise AssertionError("Warmup echo mismatch")
                    latency.append(time.perf_counter() - begin)
                    established += 1
                    if established == args.connections:
                        all_ready.set()
                await gate.wait()
                payload = index.to_bytes(4, "big") + os.urandom(args.bytes - 4)
                for _ in range(args.rounds):
                    writer.write(payload)
                    await writer.drain()
                    if await reader.readexactly(len(payload)) != payload:
                        raise AssertionError(f"Tunnel {index}: payload corrupted")
                completed += 1
            finally:
                await close_writer(writer)

        async with asyncio.timeout(args.timeout):
            async with asyncio.TaskGroup() as group:
                for index in range(args.connections):
                    group.create_task(client(index), name=f"benchmark-{index}")
                await all_ready.wait()
                if active_origins != args.connections:
                    raise AssertionError(f"Expected {args.connections} live origin connections, found {active_origins}")
                # Observe the limit while every allowed connection is held open.
                overflow_reader, overflow_writer = await asyncio.open_connection("127.0.0.1", proxy_port)
                try:
                    overflow = await asyncio.wait_for(overflow_reader.readuntil(b"\r\n\r\n"), 5)
                    if not overflow.startswith(b"HTTP/1.1 503 "):
                        raise AssertionError("Connection limit did not reject overflow")
                finally:
                    await close_writer(overflow_writer)
                ready_seconds = time.perf_counter() - started
                print(f"Holding {established} verified TLS 1.3 tunnels; starting simultaneous echo rounds.", flush=True)
                transfer_start = time.perf_counter()
                gate.set()
        elapsed = time.perf_counter() - transfer_start
        total_bytes = args.connections * args.bytes * args.rounds * 2
        return {
            "tested_at": datetime.now(timezone.utc).isoformat(),
            "python": platform.python_version(), "platform": platform.platform(),
            "xray_test_server": "26.11.9", "proxy_process": "managed run.py (production entrypoint)",
            "connections": args.connections, "handshake_concurrency": args.handshakes,
            "peak_simultaneous_origin_connections": peak_origins,
            "successful_tunnels": completed, "failed_tunnels": args.connections - completed,
            "bytes_per_tunnel_per_round": args.bytes, "rounds": args.rounds,
            "bidirectional_payload_bytes": total_bytes, "all_payloads_verified": True,
            "overflow_returns_503": True, "establishment_seconds": round(ready_seconds, 3),
            "echo_and_close_seconds": round(elapsed, 3),
            "aggregate_echo_mib_per_second": round(total_bytes / 1048576 / elapsed, 2),
            "handshake_median_seconds": round(statistics.median(latency), 3),
            "handshake_max_seconds": round(max(latency), 3),
            "scope": "Local loopback benchmark including Python client/origin, Python proxy and Xray server; not WAN throughput",
        }
    finally:
        try:
            await control("stop")
        finally:
            origin.close()
            tasks = list(origin_tasks)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await origin.wait_closed()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--connections", type=int, default=1024)
    parser.add_argument("--handshakes", type=int, default=64)
    parser.add_argument("--bytes", type=int, default=16384)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=180)
    args = parser.parse_args()
    if not 1 <= args.connections <= 10000 or not 1 <= args.handshakes <= args.connections:
        parser.error("Require 1 <= handshakes <= connections <= 10000")
    if not 4 <= args.bytes <= 65536 or not 1 <= args.rounds <= 100 or args.timeout <= 0:
        parser.error("Invalid bytes, rounds or timeout")
    if not XRAY.is_file():
        parser.error("Run python tools/download_xray.py first (test server only)")
    XrayInterop.setUpClass()
    try:
        with asyncio.Runner() as runner:
            report = runner.run(benchmark(args))
        path = ROOT / f"interop/concurrency-{args.connections}.json"
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
    finally:
        XrayInterop.tearDownClass()


if __name__ == "__main__":
    main()

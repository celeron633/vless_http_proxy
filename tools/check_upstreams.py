"""Check configured upstreams and routing without changing system proxy settings."""
from __future__ import annotations

import argparse
import asyncio
import contextlib
from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import ssl
import sys
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from vless_proxy.config import ListenConfig, load_config
from vless_proxy.server import ProxyServer, close_writer
from vless_proxy.upstreams import UpstreamPool
from vless_proxy import upstreams as upstream_module

TARGET_HOST = "www.cloudflare.com"
TARGET_PORT = 443


def safe_error(exc, nodes):
    text = str(exc)
    for node in nodes:
        text = text.replace(node.uuid, "<redacted>")
    return {"type": type(exc).__name__, "message": text[:300]}


async def fetch(proxy, proxy_port):
    writer = None
    try:
        async with asyncio.timeout(25):
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
            writer.write(f"CONNECT {TARGET_HOST}:443 HTTP/1.1\r\nHost: {TARGET_HOST}:443\r\n\r\n".encode())
            await writer.drain()
            connect_response = await reader.readuntil(b"\r\n\r\n")
            if not connect_response.startswith(b"HTTP/1.1 200"):
                raise OSError("Local proxy did not establish a CONNECT tunnel")
            await writer.start_tls(ssl.create_default_context(), server_hostname=TARGET_HOST,
                                   ssl_handshake_timeout=10)
            writer.write(f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {TARGET_HOST}\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n".encode())
            await writer.drain()
            header = await reader.readuntil(b"\r\n\r\n")
            status = int(header.split(b" ", 2)[1])
            body = bytearray()
            while len(body) < 65536:
                chunk = await reader.read(min(8192, 65536 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
            match = re.search(rb"(?:^|\n)loc=([A-Z]{2})(?:\r?\n|$)", bytes(body))
            return {"ok": status == 200, "http_status": status,
                    "exit_country": match.group(1).decode() if match else None,
                    "tls_verified": True, "selected_node": proxy.upstreams.nodes[proxy.upstreams.active_index].name}
    finally:
        await close_writer(writer)


async def run(config):
    nodes = config.servers or (config.server,)
    report = {"nodes": [], "route_checks": [], "failover_check": None}
    pool = UpstreamPool(config)
    # Force only the public diagnostic target through VLESS for node tests.
    # Normal destinations are still checked against the unchanged user rules.
    probe_routing = dict(config.routing)
    probe_routing["rules"] = [{"action": "proxy", "domains": [TARGET_HOST]},
                              *config.routing.get("rules", [])]
    report["diagnostic_target_forced_proxy"] = TARGET_HOST

    async def probe_node(index):
        start = time.monotonic()
        try:
            await pool.probe(index, force=True)
            record = {"name": nodes[index].name, "ok": True,
                      "probe_seconds": round(time.monotonic() - start, 3)}
            individual = replace(config, server=nodes[index], servers=(nodes[index],),
                                 listen=ListenConfig("127.0.0.1", 0), routing=probe_routing)
            proxy = ProxyServer(individual)
            try:
                listener = await proxy.start()
                record["https_check"] = await fetch(proxy, listener.sockets[0].getsockname()[1])
                record["ok"] = record["https_check"]["ok"]
            finally:
                await proxy.close()
        except (OSError, TimeoutError, ValueError) as exc:
            record = {"name": nodes[index].name, "ok": False,
                      "probe_seconds": round(time.monotonic() - start, 3),
                      "error": safe_error(exc, nodes)}
        return record

    report["nodes"] = list(await asyncio.gather(*(probe_node(i) for i in range(len(nodes)))))
    proxy = ProxyServer(replace(config, listen=ListenConfig("127.0.0.1", 0)))
    checks = {
        "localhost": "direct", "127.0.0.1": "direct", "::1": "direct",
        "192.168.10.20": "direct", "10.20.30.40": "direct",
        "172.16.0.1": "direct", "172.31.255.254": "direct",
        "shkp.com": "direct", "portal.shkp.com": "direct",
        "EXAMPLE.SHKP.COM.": "direct", "172.15.255.254": config.routing.get("default", "proxy"),
        "172.32.0.1": config.routing.get("default", "proxy"),
        "badshkp.com": config.routing.get("default", "proxy"),
        "shkp.com.example.net": config.routing.get("default", "proxy"),
        "example.com": config.routing.get("default", "proxy"),
    }
    for host, expected in checks.items():
        decision = await proxy.router.decide(host, 443)
        report["route_checks"].append({"host": host, "expected": expected,
                                      "actual": decision.action, "ok": decision.action == expected})
    if len(nodes) > 1:
        proxy = ProxyServer(replace(config, listen=ListenConfig("127.0.0.1", 0), routing=probe_routing))
        original_open = upstream_module.open_vless
        attempts = []
        async def primary_offline(node, *args, **kwargs):
            attempts.append(node.name)
            if node is nodes[0]:
                raise ConnectionRefusedError("Simulated primary outage for failover verification")
            return await original_open(node, *args, **kwargs)
        try:
            listener = await proxy.start()
            with patch("vless_proxy.upstreams.open_vless", side_effect=primary_offline):
                checked = await fetch(proxy, listener.sockets[0].getsockname()[1])
            checked["simulation"] = "primary connection refused; backup uses actual configured server"
            checked["attempted_nodes"] = attempts
            checked["ok"] = checked["ok"] and proxy.upstreams.active_index == 1
            report["failover_check"] = checked
        except (OSError, TimeoutError, ValueError) as exc:
            report["failover_check"] = {"ok": False, "error": safe_error(exc, nodes), "attempted_nodes": attempts}
        finally:
            await proxy.close()
    report["ok"] = (all(node["ok"] for node in report["nodes"])
                    and all(check["ok"] for check in report["route_checks"])
                    and (report["failover_check"] is None or report["failover_check"]["ok"]))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "config.json")
    args = parser.parse_args()
    config = load_config(args.config)
    report = asyncio.run(run(config))
    report["created_utc"] = datetime.now(timezone.utc).isoformat()
    directory = ROOT / "artifacts"
    directory.mkdir(exist_ok=True)
    output = directory / "connection-check-latest.json"
    output.write_text(json.dumps(report, ensure_ascii=True, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=True, indent=2))
    print(f"Report: {output}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())


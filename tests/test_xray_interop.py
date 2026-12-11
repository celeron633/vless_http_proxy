"""Real Xray server tests. XRAY_BINARY selects the downloaded test-only binary."""
from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
from uuid import uuid4

from vless_proxy.config import AppConfig, ListenConfig, TLSConfig, VlessConfig, FailoverConfig, HealthCheckConfig, load_config
from vless_proxy.server import ProxyServer, close_writer
from vless_proxy.tls_stream import TLSStream
from vless_proxy.vless import create_tls_context, open_vless
from vless_proxy.upstreams import UpstreamPool

ROOT = Path(__file__).resolve().parents[1]
XRAY = Path(os.environ.get("XRAY_BINARY", ROOT / "interop/vendor/xray-v26.11.9/xray.exe"))


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@unittest.skipUnless(XRAY.is_file(), "Download Xray with tools/download_xray.py to run interoperability tests")
class XrayInterop(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        cls.tmp = tempfile.TemporaryDirectory(prefix=".tests-xray-", dir=ROOT)
        cls.folder = Path(cls.tmp.name)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=2))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                               x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                .sign(key, hashes.SHA256()))
        cls.cert, cls.key = cls.folder / "cert.pem", cls.folder / "key.pem"
        cls.cert.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        cls.key.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        cls.identifier = str(uuid4())
        cls.plain_identifier = str(uuid4())
        cls.port = free_port()
        cls.tcp_port = free_port()
        cls.tls12_port = free_port()
        config = {"log": {"loglevel": "debug"}, "inbounds": [{
            "listen": "127.0.0.1", "port": cls.port, "protocol": "vless",
            "settings": {"decryption": "none", "clients": [
                {"id": cls.identifier, "flow": "xtls-rprx-vision"},
                {"id": cls.plain_identifier, "flow": ""}]},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {
                "minVersion": "1.3", "certificates": [{"certificateFile": str(cls.cert),
                                                       "keyFile": str(cls.key)}]}}}],
            "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [
                {"action": "allow", "ip": ["127.0.0.0/8", "::1/128"]}]}}]}
        config["inbounds"].extend([
            {"listen": "127.0.0.1", "port": cls.tcp_port, "protocol": "vless",
             "settings": {"decryption": "none", "clients": [{"id": cls.plain_identifier}]},
             "streamSettings": {"network": "tcp", "security": "none"}},
            {"listen": "127.0.0.1", "port": cls.tls12_port, "protocol": "vless",
             "settings": {"decryption": "none", "clients": [{"id": cls.plain_identifier}]},
             "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {
                 "minVersion": "1.2", "maxVersion": "1.2",
                 "certificates": [{"certificateFile": str(cls.cert), "keyFile": str(cls.key)}]}}},
        ])
        cls.config_path = cls.folder / "xray.json"
        cls.config_path.write_text(json.dumps(config))
        artifacts = ROOT / "interop/artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        cls.log = (artifacts / "xray-server.log").open("wb")
        cls.process = subprocess.Popen([str(XRAY), "run", "-c", str(cls.config_path)],
                                      stdout=cls.log, stderr=subprocess.STDOUT,
                                      creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        for _ in range(100):
            if cls.process.poll() is not None:
                raise RuntimeError("Xray server failed; see interop/artifacts/xray-server.log")
            try:
                with socket.create_connection(("127.0.0.1", cls.port), timeout=.1):
                    break
            except OSError:
                time.sleep(.05)
        else:
            cls.tearDownClass()
            raise RuntimeError("Xray server startup timed out")

    @classmethod
    def tearDownClass(cls):
        cls.process.terminate()
        cls.process.wait(timeout=10)
        cls.log.close()
        cls.tmp.cleanup()

    async def asyncSetUp(self):
        self.node = VlessConfig("127.0.0.1", self.port, self.identifier,
                                TLSConfig("localhost", str(self.cert)), "test")
        self.servers = []
        self.writers = []
        self.tasks = set()
        self.proxies = []

    async def asyncTearDown(self):
        for proxy in self.proxies:
            await proxy.close()
        for writer in self.writers:
            await close_writer(writer)
        for server in self.servers:
            server.close()
            await server.wait_closed()
        tasks = list(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def origin(self, *, tls=None, http=False):
        async def handle(reader, writer):
            self.tasks.add(asyncio.current_task())
            try:
                if http:
                    await reader.readuntil(b"\r\n\r\n")
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
                    await writer.drain()
                else:
                    while data := await reader.read(65536):
                        writer.write(data)
                        await writer.drain()
            except (OSError, asyncio.IncompleteReadError):
                pass
            finally:
                await close_writer(writer)
                self.tasks.discard(asyncio.current_task())
        context = None
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = context.maximum_version = tls
            context.load_cert_chain(self.cert, self.key)
        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=context)
        self.servers.append(server)
        return server.sockets[0].getsockname()[1]

    async def tunnel(self, port, node=None):
        node = node or self.node
        reader, writer = await open_vless(node, create_tls_context(node), "127.0.0.1", port, 3)
        self.writers.append(writer)
        return reader, writer

    async def test_plain_tcp_and_half_close(self):
        port = await self.origin()
        reader, writer = await self.tunnel(port)
        writer.write(b"hello vision")
        await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.readexactly(12), 5), b"hello vision")
        writer.write_eof()
        self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")

    async def tls_echo(self, version, node=None):
        port = await self.origin(tls=version)
        reader, writer = await self.tunnel(port, node)
        ctx = ssl.create_default_context(cafile=str(self.cert))
        ctx.minimum_version = ctx.maximum_version = version
        inner = TLSStream(reader, writer, ctx, "localhost")
        async with asyncio.timeout(20):
            await inner.handshake()
            payload = os.urandom(2 * 1024 * 1024)
            async def upload():
                for start in range(0, len(payload), 16384):
                    inner.write(payload[start:start + 16384])
                    await writer.drain()
            async with asyncio.TaskGroup() as group:
                group.create_task(upload())
                received = await inner.readexactly(len(payload))
            self.assertEqual(hashlib.sha256(received).digest(), hashlib.sha256(payload).digest())
            expected_direct = version == ssl.TLSVersion.TLSv1_3 and (node or self.node).vision
            self.assertEqual(writer.direct_read, expected_direct)
            self.assertEqual(writer.direct_write, expected_direct)

    async def test_tls13_bidirectional_direct_2mb(self):
        await self.tls_echo(ssl.TLSVersion.TLSv1_3)

    async def test_tls12_stays_outer_tls_2mb(self):
        await self.tls_echo(ssl.TLSVersion.TLSv1_2)

    async def test_non_vision_vless_tls(self):
        port = await self.origin()
        reader, writer = await self.tunnel(port, replace(self.node, uuid=self.plain_identifier, flow=""))
        writer.write(b"ordinary-vless")
        await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.readexactly(14), 5), b"ordinary-vless")

    def mode_config(self, *, vision, tls=True, port=None):
        filename = self.folder / "python-mode.json"
        filename.write_text(json.dumps({"listen": {"host": "127.0.0.1", "port": 0},
            "server": {"name": "mode-test", "host": "127.0.0.1",
                       "port": port or (self.port if tls else self.tcp_port),
                       "uuid": self.identifier if vision else self.plain_identifier,
                       "vision": vision,
                       "tls": {"server_name": "localhost", "ca_file": str(self.cert)} if tls else False},
            "routing": {"default": "proxy"}}))
        return load_config(filename)

    async def test_config_vision_true_tls13_2mb(self):
        await self.tls_echo(ssl.TLSVersion.TLSv1_3, self.mode_config(vision=True).server)

    async def test_config_vision_false_tls13_2mb(self):
        await self.tls_echo(ssl.TLSVersion.TLSv1_3, self.mode_config(vision=False).server)

    async def test_config_original_vless_outer_tls12(self):
        node = self.mode_config(vision=False, port=self.tls12_port).server
        await self.tls_echo(ssl.TLSVersion.TLSv1_3, node)

    async def test_config_original_vless_plain_tcp_2mb(self):
        node = self.mode_config(vision=False, tls=False).server
        self.assertIsNone(create_tls_context(node))
        await self.tls_echo(ssl.TLSVersion.TLSv1_3, node)
        reader, writer = await self.tunnel(await self.origin(), node)
        writer.write(b"half-close")
        await writer.drain()
        writer.write_eof()
        self.assertEqual(await asyncio.wait_for(reader.readexactly(10), 5), b"half-close")
        self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")

    async def test_original_vless_plain_tcp_http_proxy(self):
        config = self.mode_config(vision=False, tls=False)
        proxy = ProxyServer(config)
        self.proxies.append(proxy)
        listener = await proxy.start()
        origin = await self.origin(http=True)
        response = await self.request(listener.sockets[0].getsockname()[1],
            f"GET http://127.0.0.1:{origin}/ HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
        self.assertTrue(response.endswith(b"hello"))

    async def test_mixed_vision_and_plain_vless_failover(self):
        probe_port = await self.origin(tls=ssl.TLSVersion.TLSv1_3)
        echo_port = await self.origin()
        backup = self.mode_config(vision=False, tls=False).server
        primary = replace(self.node, name="offline-vision", port=free_port())
        config = AppConfig(ListenConfig(), primary, {"default": "proxy"}, servers=(primary, backup),
            failover=FailoverConfig(30, HealthCheckConfig(True, "localhost", probe_port, 2, 60, str(self.cert))))
        pool = UpstreamPool(config)
        async with asyncio.timeout(10):
            reader, writer = await pool.open("127.0.0.1", echo_port)
            self.writers.append(writer)
            writer.write(b"mixed-mode")
            await writer.drain()
            self.assertEqual(await reader.readexactly(10), b"mixed-mode")
        self.assertEqual(pool.active_index, 1)

    async def test_outer_tls_and_raw_tcp_fragmentation(self):
        # Split both TLS records and the later raw stream at arbitrary boundaries.
        async def forward(reader, writer):
            task = asyncio.current_task()
            self.tasks.add(task)
            remote_writer = None
            try:
                remote_reader, remote_writer = await asyncio.open_connection("127.0.0.1", self.port)
                async def pump(source, destination):
                    count = 0
                    while data := await source.read(65536):
                        start = 0
                        while start < len(data):
                            step = (1, 3, 19)[count] if count < 3 else (1021, 4093, 8191)[count % 3]
                            destination.write(data[start:start + step])
                            await destination.drain()
                            await asyncio.sleep(0)
                            start += step
                            count += 1
                    destination.write_eof()
                async with asyncio.TaskGroup() as group:
                    group.create_task(pump(reader, remote_writer))
                    group.create_task(pump(remote_reader, writer))
            finally:
                await close_writer(remote_writer)
                await close_writer(writer)
                self.tasks.discard(task)
        server = await asyncio.start_server(forward, "127.0.0.1", 0)
        self.servers.append(server)
        await self.tls_echo(ssl.TLSVersion.TLSv1_3,
                            replace(self.node, port=server.sockets[0].getsockname()[1]))

    async def proxy(self, routing=None, nodes=None):
        config = AppConfig(ListenConfig("127.0.0.1", 0), self.node,
                           routing or {"default": "proxy"}, servers=nodes or (self.node,))
        proxy = ProxyServer(config)
        self.proxies.append(proxy)
        listener = await proxy.start()
        return proxy, listener.sockets[0].getsockname()[1]

    async def request(self, port, request):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        self.writers.append(writer)
        writer.write(request)
        await writer.drain()
        return await asyncio.wait_for(reader.read(), 5)

    async def test_http_proxy_direct_block_pac(self):
        origin = await self.origin(http=True)
        for action in ("proxy", "direct", "block"):
            _, port = await self.proxy({"default": action})
            response = await self.request(port, f"GET http://127.0.0.1:{origin}/ HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
            self.assertIn(b"403 Forbidden" if action == "block" else b"200 OK", response)
            if action != "block":
                self.assertTrue(response.endswith(b"hello"))
        _, port = await self.proxy({"default": "direct"})
        response = await self.request(port, f"GET http://127.0.0.1:{port}/chatgpt.pac HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
        self.assertIn(b"FindProxyForURL", response)

    async def test_https_connect_concurrent(self):
        origin = await self.origin(tls=ssl.TLSVersion.TLSv1_3, http=True)
        _, port = await self.proxy()
        context = ssl.create_default_context(cafile=str(self.cert))
        async def fetch():
            async with asyncio.timeout(30):
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                self.writers.append(writer)
                writer.write(f"CONNECT 127.0.0.1:{origin} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
                await writer.drain()
                self.assertIn(b"200", await reader.readuntil(b"\r\n\r\n"))
                await writer.start_tls(context, server_hostname="localhost")
                writer.write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                await writer.drain()
                self.assertTrue((await reader.read()).endswith(b"hello"))
        await asyncio.gather(*(fetch() for _ in range(64)))

    async def test_probe_and_failover_wrong_uuid(self):
        origin = await self.origin(tls=ssl.TLSVersion.TLSv1_3)
        bad = replace(self.node, uuid=str(uuid4()), name="bad-uuid")
        config = AppConfig(ListenConfig(), bad, {"default": "proxy"}, servers=(bad, self.node),
                           failover=FailoverConfig(30, HealthCheckConfig(True, "localhost", origin, 2, 60, str(self.cert))))
        pool = UpstreamPool(config)
        async with asyncio.timeout(10):
            reader, writer = await pool.open("127.0.0.1", origin)
        self.writers.append(writer)
        self.assertEqual(pool.active_index, 1)

    async def test_certificate_and_hostname_validation(self):
        for tls in (TLSConfig("localhost"), TLSConfig("wrong.example", str(self.cert))):
            node = replace(self.node, tls=tls)
            with self.assertRaises(ssl.SSLCertVerificationError):
                await self.tunnel(80, node)


if __name__ == "__main__":
    unittest.main()

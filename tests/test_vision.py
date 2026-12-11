from __future__ import annotations

import asyncio
from dataclasses import replace
import json
from pathlib import Path
import ssl
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from vless_proxy.config import TLSConfig, VlessConfig, load_config
from vless_proxy.vless import VlessStream, encode_request
from vless_proxy.vision import Command, TLSInspector, TLSState, padding_frame

IDENTIFIER = "11111111-2222-4333-8444-555555555555"
NODE = VlessConfig("localhost", 443, IDENTIFIER, TLSConfig("localhost"))


class ProtocolTests(unittest.TestCase):
    def test_request_wire_layout(self):
        prefix = b"\x00" + UUID(IDENTIFIER).bytes + b"\x12\x0a\x10xtls-rprx-vision\x01\x01\xbb"
        # The flow is 16 bytes, protobuf adds 2 bytes; destination port precedes address.
        self.assertEqual(encode_request(IDENTIFIER, "1.2.3.4", 443), prefix + b"\x01\x01\x02\x03\x04")
        self.assertEqual(encode_request(IDENTIFIER, "example.com", 443), prefix + b"\x02\x0bexample.com")
        self.assertEqual(encode_request(IDENTIFIER, "::1", 443)[-17:], b"\x03" + bytes(15) + b"\x01")
        self.assertEqual(encode_request(IDENTIFIER, "localhost", 80, "")[17:21], b"\x00\x01\x00\x50")

    def test_invalid_requests(self):
        for port in (True, -1, 0, 65536, "443"):
            with self.assertRaises(ValueError):
                encode_request(IDENTIFIER, "localhost", port)
        with self.assertRaises(ValueError):
            encode_request(IDENTIFIER, "localhost", 443, "unsupported")

    def test_server_hello_fragmentation_and_extensions(self):
        state = TLSState()
        inspector = TLSInspector(state)
        body = b"\x03\x03" + bytes(32) + b"\x00\x13\x01\x00\x00\x06\x00\x2b\x00\x02\x03\x04"
        handshake = b"\x02" + len(body).to_bytes(3, "big") + body
        # Handshake fragmented across TLS records, then network chunks of one byte.
        records = b"".join(b"\x16\x03\x03" + len(p).to_bytes(2, "big") + p
                           for p in (handshake[:11], handshake[11:]))
        for byte in records:
            self.assertFalse(inspector.feed(bytes([byte])))
        self.assertTrue(state.tls13)
        self.assertFalse(inspector.feed(b"\x17\x03\x03\x00\x03ab"))
        self.assertTrue(inspector.feed(b"c"))

    def test_coalesced_application_records(self):
        inspector = TLSInspector(TLSState())
        record = b"\x17\x03\x03\x00\x03abc"
        self.assertTrue(inspector.feed(record * 3))
        self.assertFalse(inspector.feed(record + record[:2]))
        self.assertTrue(inspector.feed(record[2:]))

    def test_padding_bounds(self):
        for length in (0, 1, 899, 900, 4096):
            frame = padding_frame(bytes(length), Command.CONTINUE, UUID(IDENTIFIER).bytes, long=True)
            command, content, padding = struct.unpack_from("!BHH", frame, 16)
            self.assertEqual(content, length)
            self.assertEqual(len(frame), 21 + length + padding)
            self.assertLessEqual(padding, 1399)


class FakeTLS:
    def __init__(self, data):
        self.source = asyncio.StreamReader()
        self.source.feed_data(data)
        self.source.feed_eof()
        self.reader = asyncio.StreamReader()
        self.reader.feed_data(b"raw-after-direct")
        self.reader.feed_eof()
        self.writer = SimpleNamespace(transport=None)

    async def readexactly(self, size):
        return await self.source.readexactly(size)

    async def read(self, size):
        return await self.source.read(size)

    def take_pending(self):
        return b""


class DecoderTests(unittest.IsolatedAsyncioTestCase):
    async def test_multiple_frames_end_and_direct(self):
        for command in (Command.END, Command.DIRECT):
            data = (b"\x00\x03abc" + padding_frame(b"hello", Command.CONTINUE, UUID(IDENTIFIER).bytes)
                    + padding_frame(b"world", command))
            stream = VlessStream(FakeTLS(data), NODE)
            self.assertEqual(await stream.readexactly(10), b"helloworld")
            self.assertEqual(await stream.read(), b"raw-after-direct" if command == Command.DIRECT else b"")

    async def test_invalid_or_truncated_frame(self):
        prefix = b"\x00\x00" + UUID(IDENTIFIER).bytes
        for data in (b"\x01\x00", b"\x00\x00" + bytes(16),
                     prefix + b"\x03\x00\x00\x00\x00",
                     prefix + b"\x00", prefix + b"\x00\x00\x05\x00\x00",
                     prefix + b"\x00\x00\x00\x00\x05"):
            with self.subTest(data=data), self.assertRaises(OSError):
                await VlessStream(FakeTLS(data), NODE).read()

    async def test_response_and_padding_split_at_every_byte(self):
        wire = b"\x00\x00" + padding_frame(b"fragmented", Command.END, UUID(IDENTIFIER).bytes)
        fake = FakeTLS(b"")
        fake.source = asyncio.StreamReader()
        stream = VlessStream(fake, NODE)
        async def feed():
            for byte in wire:
                fake.source.feed_data(bytes([byte]))
                await asyncio.sleep(0)
            fake.source.feed_eof()
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(feed())
            self.assertEqual(await stream.readexactly(10), b"fragmented")


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="vless-config-")
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "config.json"
        self.node = {"host": "localhost", "uuid": IDENTIFIER, "tls": {"server_name": "localhost"}}

    def load(self, node=None, **extra):
        self.path.write_text(json.dumps({"server": node or self.node, **extra}), encoding="utf-8")
        return load_config(self.path)

    def test_original_structure_uuid_and_external_routing(self):
        (self.path.parent / "routing.json").write_text('{"default":"direct"}')
        config = self.load(routing_file="routing.json")
        self.assertEqual(config.server.uuid, IDENTIFIER)
        self.assertEqual(config.server.flow, "xtls-rprx-vision")
        self.assertEqual(config.limits.max_connections, 2048)
        self.assertEqual(config.routing["default"], "direct")
        self.assertNotIn(IDENTIFIER, repr(config))

    def test_reject_unsupported_and_malformed_settings(self):
        for key, value in (("uuid", "not-a-uuid"), ("network", "ws"), ("tls", False),
                           ("flow", "xtls-rprx-origin"), ("port", True), ("type", "trojan"),
                           ("client_fingerprint", "firefox"), ("udp", "true"), ("password", "secret")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.load(self.node | {key: value})

    def test_uuid_env(self):
        node = dict(self.node)
        node.pop("uuid")
        node["uuid_env"] = "VLESS_TEST_UUID"
        with patch.dict("os.environ", {"VLESS_TEST_UUID": IDENTIFIER}):
            self.assertEqual(self.load(node).server.uuid, IDENTIFIER)

    def test_clash_fields(self):
        node = {"name": "test", "type": "vless", "server": "localhost", "port": 443,
                "uuid": IDENTIFIER, "network": "tcp", "tls": True, "servername": "localhost",
                "udp": True, "flow": "xtls-rprx-vision", "client-fingerprint": "chrome"}
        self.assertEqual(self.load(node).server.fingerprint, "chrome")

    def test_vision_switch_and_legacy_flow(self):
        for changes, expected in (({}, True), ({"vision": True}, True), ({"vision": False}, False),
                                  ({"flow": ""}, False), ({"flow": "xtls-rprx-vision"}, True),
                                  ({"vision": False, "flow": ""}, False),
                                  ({"vision": True, "flow": "xtls-rprx-vision"}, True)):
            with self.subTest(changes=changes):
                node = self.load(self.node | changes).server
                self.assertEqual(node.vision, expected)
                self.assertEqual(node.flow, "xtls-rprx-vision" if expected else "")

    def test_reject_conflicting_or_non_boolean_vision(self):
        for changes in ({"vision": False, "flow": "xtls-rprx-vision"}, {"vision": True, "flow": ""},
                        {"vision": "false"}, {"vision": 0}, {"vision": None}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.load(self.node | changes)

    def test_original_vless_transport_selection(self):
        from vless_proxy.vless import create_tls_context
        for tls in (False, {"enabled": False}):
            node = self.load(self.node | {"vision": False, "tls": tls}).server
            self.assertFalse(node.tls.enabled)
            self.assertIsNone(create_tls_context(node))
        for tls in (True, {"enabled": True, "server_name": "localhost"}):
            node = self.load(self.node | {"vision": False, "tls": tls}).server
            self.assertTrue(node.tls.enabled)
            self.assertEqual(create_tls_context(node).minimum_version, ssl.TLSVersion.TLSv1_2)
        node = self.load(self.node | {"vision": True}).server
        self.assertEqual(create_tls_context(node).minimum_version, ssl.TLSVersion.TLSv1_3)
        for tls in (False, {"enabled": False}, {"enabled": "false"}, 0, "false"):
            with self.subTest(tls=tls), self.assertRaises(ValueError):
                self.load(self.node | {"vision": True, "tls": tls})

    def test_mixed_server_modes(self):
        document = {"servers": [self.node | {"name": "vision", "vision": True},
                                self.node | {"name": "original", "vision": False},
                                self.node | {"name": "plain", "vision": False, "tls": False}]}
        self.path.write_text(json.dumps(document), encoding="utf-8")
        nodes = load_config(self.path).servers
        self.assertEqual([(n.vision, n.tls.enabled) for n in nodes], [(True, True), (False, True), (False, False)])

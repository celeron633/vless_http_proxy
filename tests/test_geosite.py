from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vless_proxy.config import load_config
from vless_proxy.geosite import GeoSite, compile_domain_regex, expand_geosite
from vless_proxy.routing import Router
from vless_proxy.pac import generate_pac
from tools.update_geosite import update
from test_pac import NODE_EXISTS, evaluate, case, PROXY

ROOT = Path(__file__).resolve().parents[1]


def varint(value):
    data = bytearray()
    while value >= 128:
        data.append((value & 127) | 128)
        value >>= 7
    return bytes(data) + bytes([value])


def blob(number, value):
    if isinstance(value, str):
        value = value.encode()
    return varint(number * 8 + 2) + varint(len(value)) + value


def domain(kind, value, attrs=()):
    return b"\x08" + varint(kind) + blob(2, value) + b"".join(
        blob(3, blob(1, attr) + b"\x10\x01") for attr in attrs)


def fixture():
    entries = [domain(2, "example.com"), domain(3, "exact.cdn.test", ["ads", "telemetry"]),
               domain(0, "keyword"), domain(1, r"^dynamic-[a-z]+-\d+\.azure\.test$")]
    return blob(1, blob(1, "TEST") + b"".join(blob(2, entry) for entry in entries))


class GeoSiteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="vless-geosite-")
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.path = self.folder / "geosite.dat"
        self.path.write_bytes(fixture())
        self.routing = {"default": "direct", "geosite_file": "geosite.dat",
                        "rules": [{"action": "proxy", "geosite": ["test"]}]}

    def test_decode_all_types_and_attributes(self):
        database = GeoSite(fixture())
        self.assertEqual({d.kind for d in database.select("geosite:TEST")}, {0, 1, 2, 3})
        self.assertEqual(len(database.select("test@ads@telemetry")), 1)
        self.assertEqual(len(database.select("test@!ads")), 3)
        for group in ("missing", "test@", "test@ads@!telemetry"):
            with self.assertRaises(ValueError):
                database.select(group)

    def test_malformed_database(self):
        for wire in (b"", b"\x80", b"\x0a\xff", b"\x00", b"\x0b", b"\xff" * 11,
                     blob(1, b"\x08\x01"), blob(1, blob(1, b"\xff")), fixture() + fixture()):
            with self.subTest(wire=wire), self.assertRaises(ValueError):
                GeoSite(wire)

    def test_unknown_fields_are_skipped(self):
        database = GeoSite(fixture() + blob(99, "future metadata"))
        self.assertEqual(len(database.select("test")), 4)

    def test_expansion_preserves_input_and_rule_position(self):
        self.routing["rules"][0]["domains"] = ["manual.test"]
        original = json.loads(json.dumps(self.routing))
        expanded = expand_geosite(self.routing, self.folder)
        self.assertEqual(self.routing, original)
        self.assertNotIn("geosite_file", expanded)
        self.assertEqual(len(expanded["rules"]), 1)
        self.assertEqual(expanded["rules"][0]["domains"], ["manual.test", "exact.cdn.test"])

    def test_missing_file_or_group_never_becomes_direct(self):
        for change in ({"geosite_file": "missing.dat"}, {"geosite_file": None},
                       {"rules": [{"action": "proxy", "geosite": ["missing"]}]}):
            with patch("vless_proxy.geosite_update.download", side_effect=OSError("offline")), self.assertRaises(ValueError):
                Router(self.routing | change, base_dir=self.folder)

    def test_missing_database_downloads_latest_once_and_resolves_relative_path(self):
        checksum = hashlib.sha256(fixture()).hexdigest().encode()
        routing = self.routing | {"geosite_file": "nested/new.dat"}
        with patch("vless_proxy.geosite_update.download", side_effect=[
                b'{"tag_name":"latest-test"}', checksum, fixture()]) as download:
            config = Router(routing, base_dir=self.folder).config
        self.assertEqual(download.call_count, 3)
        self.assertTrue(download.call_args_list[0].args[0].endswith("/releases/latest"))
        self.assertIn("/download/latest-test/", download.call_args_list[1].args[0])
        target = self.folder / "nested/new.dat"
        self.assertEqual(target.read_bytes(), fixture())
        self.assertTrue(target.with_suffix(".dat.json").is_file())
        with patch("vless_proxy.geosite_update.download", side_effect=AssertionError("Unexpected network")):
            self.assertEqual(Router(routing, base_dir=self.folder).config, config)
            generate_pac(config, "127.0.0.1", 8099)

    def test_automatic_failure_leaves_no_database_or_partial_file(self):
        routing = self.routing | {"geosite_file": "missing.dat"}
        cases = ([b'{"tag_name":"test"}', b"0" * 64, fixture()], [OSError("offline")],
                 [b'{"tag_name":"test"}', b""])
        for replies in cases:
            with self.subTest(replies=replies), patch("vless_proxy.geosite_update.download", side_effect=replies):
                with self.assertRaisesRegex(ValueError, "Automatic GeoSite download failed"):
                    Router(routing, base_dir=self.folder)
            self.assertFalse((self.folder / "missing.dat").exists())
            self.assertFalse(list(self.folder.glob("*.tmp")))

    def test_all_configured_groups_validated_before_autoinstall(self):
        routing = self.routing | {"geosite_file": "missing.dat", "rules": [
            {"action": "proxy", "geosite": ["test"]},
            {"action": "block", "geosite": ["missing-group"]}]}
        checksum = hashlib.sha256(fixture()).hexdigest().encode()
        with patch("vless_proxy.geosite_update.download", side_effect=[
                b'{"tag_name":"test"}', checksum, fixture()]):
            with self.assertRaisesRegex(ValueError, "not found"):
                Router(routing, base_dir=self.folder)
        self.assertFalse((self.folder / "missing.dat").exists())

    def test_existing_corrupt_file_and_unused_list_never_trigger_download(self):
        self.path.write_bytes(b"bad database")
        with patch("vless_proxy.geosite_update.download", side_effect=AssertionError("Unexpected network")):
            with self.assertRaises(ValueError):
                Router(self.routing, base_dir=self.folder)
            Router({"default": "direct", "geosite_file": "missing.dat"}, base_dir=self.folder)

    def test_autoinstall_does_not_replace_another_startup_result(self):
        before = self.path.read_bytes()
        checksum = hashlib.sha256(fixture()).hexdigest().encode()
        with patch("vless_proxy.geosite_update.download", side_effect=[checksum, fixture()]):
            result = update(self.path, ["test"], "test", only_if_missing=True)
        self.assertFalse(result["installed"])
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(list(self.folder.glob("*.tmp")))

    def test_relative_paths_and_frozen_config(self):
        routes = self.folder / "routes"
        routes.mkdir()
        (routes / "geosite.dat").write_bytes(fixture())
        (routes / "routing.json").write_text(json.dumps(self.routing))
        config_path = self.folder / "config.json"
        config_path.write_text(json.dumps({"server": {"host": "localhost",
            "uuid": "11111111-2222-4333-8444-555555555555", "tls": {"server_name": "localhost"}},
            "routing_file": "routes/routing.json"}))
        config = load_config(config_path)
        (routes / "geosite.dat").write_bytes(b"bad database")
        router = Router(config.routing)
        self.assertEqual(asyncio.run(router.decide("sub.example.com", 443)).action, "proxy")
        self.assertIn("example.com", generate_pac(config.routing, "127.0.0.1", 8099))
        with self.assertRaises(ValueError):
            load_config(config_path)

    def test_unsupported_regex_is_explicit(self):
        for expression in (r"(?i)example", r"\p{L}+", r"(a+)+", r"(a)\1", "[", ""):
            with self.assertRaises(ValueError):
                compile_domain_regex(expression)

    def test_download_checksum_and_validation_before_replace(self):
        before = self.path.read_bytes()
        with patch("vless_proxy.geosite_update.download", side_effect=[b"0" * 64, fixture()]):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                update(self.path, ["test"], "test-release")
        self.assertEqual(self.path.read_bytes(), before)
        checksum = hashlib.sha256(fixture()).hexdigest().encode()
        with patch("vless_proxy.geosite_update.download", side_effect=[checksum, fixture()]):
            with self.assertRaisesRegex(ValueError, "not found"):
                update(self.path, ["missing"], "test-release")
        self.assertEqual(self.path.read_bytes(), before)
        with patch("vless_proxy.geosite_update.download", side_effect=[checksum, fixture()]):
            result = update(self.path, ["test"], "test-release")
        self.assertEqual(result["validated_groups"], {"test": 4})

    @unittest.skipUnless(NODE_EXISTS, "Node.js required for PAC execution")
    def test_python_pac_all_match_types_ports_and_boundaries(self):
        routing = expand_geosite(self.routing, self.folder)
        routing["rules"][0]["ports"] = [443]
        hosts = {"example.com": True, "sub.example.com": True, "badexample.com": False,
                 "example.com.evil.test": False, "exact.cdn.test": True, "sub.exact.cdn.test": False,
                 "a-keyword-b.test": True, "dynamic-abc-123.azure.test": True,
                 "dynamic-abc-123.azure.test.evil.test": False, "dynamic-abc-x.azure.test": False,
                 "127.0.0.1": False, "::ffff:127.0.0.1": False}
        cases = [case(host, port=port, explicit=True) for port in (80, 443) for host in hosts]
        actual = evaluate(generate_pac(routing, "127.0.0.1", 8099), cases)
        router = Router(routing)
        for item, answer in zip(cases, actual, strict=True):
            expected = hosts[item["host"]] and item["port"] == 443
            self.assertEqual(asyncio.run(router.decide(item["host"], item["port"])).action,
                             "proxy" if expected else "direct", item)
            self.assertEqual(answer, PROXY if expected else "DIRECT", item)

    @unittest.skipUnless(NODE_EXISTS, "Node.js required for PAC execution")
    def test_actual_openai_database_and_shipped_routes(self):
        config = load_config(ROOT / "config.example.json")
        router = Router(config.routing)
        database = GeoSite.load(ROOT / "rules/geosite.dat")
        positive = [entry.value for entry in database.select("openai") if entry.kind in (2, 3)]
        positive += ["sub." + entry.value for entry in database.select("openai") if entry.kind == 2]
        positive += ["chatgpt-async-webps-prod-westus-123.webpubsub.azure.com", "ws.chatgpt.com",
                     "challenges.cloudflare.com", "forwarder.workos.com", "files.oaiusercontent.com"]
        negative = ["chatgpt.com.evil.test", "badchatgpt.com", "other.azureedge.net", "example.com",
                    "chatgpt-async-webps-prod-us-x.webpubsub.azure.com", "localhost", "10.2.3.4"]
        cases = [case(host) for host in positive + negative]
        answers = evaluate(generate_pac(config.routing, "127.0.0.1", 8099), cases)
        for index, item in enumerate(cases):
            expected = index < len(positive)
            with self.subTest(host=item["host"]):
                self.assertEqual(asyncio.run(router.decide(item["host"], 443)).action,
                                 "proxy" if expected else "direct")
                self.assertEqual(answers[index], PROXY if expected else "DIRECT")

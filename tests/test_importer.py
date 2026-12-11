from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from tools.import_clash import import_config, read_nodes
from vless_proxy.config import load_config


@unittest.skipUnless(importlib.util.find_spec("yaml"), "Optional PyYAML importer dependency is not installed")
class ImportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="vless-import-")
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.source = self.folder / "nodes.yaml"
        self.source.write_text('''proxies:
  - name: test-vision
    type: vless
    server: server.example.com
    port: 443
    uuid: 11111111-2222-4333-8444-555555555555
    network: tcp
    tls: true
    servername: tls.example.com
    udp: true
    flow: xtls-rprx-vision
    client-fingerprint: chrome
''')

    def test_import_and_preserve_original_settings(self):
        output = self.folder / "config.json"
        import_config(self.source, output)
        config = load_config(output)
        self.assertEqual(config.server.flow, "xtls-rprx-vision")
        self.assertEqual(config.server.tls.server_name, "tls.example.com")
        self.assertTrue(config.server.udp)
        self.assertEqual(config.server.fingerprint, "chrome")
        doc = json.loads(output.read_text())
        doc.pop("routing_file")
        doc["routing"] = {"default": "block"}
        doc["listen"]["port"] = 8123
        output.write_text(json.dumps(doc))
        import_config(self.source, output, force=True)
        self.assertEqual(load_config(output).listen.port, 8123)
        self.assertEqual(load_config(output).routing["default"], "block")
        self.assertEqual(len(list((self.folder / "backups").glob("*.json"))), 1)
        with self.assertRaises(ValueError):
            import_config(self.source, output)

    def test_reject_unsupported_transport_and_unknown_name(self):
        with self.assertRaises(ValueError):
            read_nodes(self.source, "missing")
        self.source.write_text(self.source.read_text().replace("network: tcp", "network: ws"))
        with self.assertRaises(ValueError):
            read_nodes(self.source)

    def test_bad_uuid_does_not_replace_config(self):
        output = self.folder / "config.json"
        import_config(self.source, output)
        before = output.read_bytes()
        self.source.write_text(self.source.read_text().replace("11111111-2222-4333-8444-555555555555", "bad-uuid"))
        with self.assertRaises(ValueError):
            import_config(self.source, output, force=True)
        self.assertEqual(output.read_bytes(), before)
        self.assertFalse(list(self.folder.glob("*.importing")))

    def test_import_original_vless_with_and_without_tls(self):
        text = self.source.read_text().replace("    flow: xtls-rprx-vision\n", "")
        output = self.folder / "original.json"
        for tls in (True, False):
            self.source.write_text(text if tls else text.replace("tls: true", "tls: false"))
            import_config(self.source, output, force=True)
            config = load_config(output)
            self.assertFalse(config.server.vision)
            self.assertEqual(config.server.flow, "")
            self.assertEqual(config.server.tls.enabled, tls)
            document = json.loads(output.read_text())
            self.assertIs(document["server"]["vision"], False)
            self.assertNotIn("flow", document["server"])

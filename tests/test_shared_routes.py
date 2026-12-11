"""The shipped non-secret allowlist keeps company and unrelated traffic direct."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from vless_proxy.routing import Router


class SharedRouteTests(unittest.IsolatedAsyncioTestCase):
    async def test_current_shared_rules(self):
        document = json.loads((Path(__file__).parents[1] / "routing.json").read_text(encoding="utf-8-sig"))
        router = Router(document)
        expected = {
            "localhost": "direct", "127.0.0.1": "direct", "10.2.3.4": "direct",
            "192.168.1.20": "direct", "172.16.0.1": "direct", "172.31.255.254": "direct",
            "::1": "direct", "::ffff:10.1.2.3": "direct", "shkp.com": "direct",
            "portal.shkp.com": "direct", "deep.portal.shkp.com": "direct",
            "chatgpt.com": "proxy", "ws.chatgpt.com": "proxy", "ab.chatgpt.com": "proxy",
            "auth.openai.com": "proxy", "cdn.oaistatic.com": "proxy", "files.oaiusercontent.com": "proxy",
            "challenges.cloudflare.com": "proxy", "api2.cursor.sh": "proxy", "api3.cursor.sh": "proxy",
            "marketplace.cursorapi.com": "proxy", "cursor.com": "proxy", "accounts.spacexsi.com": "proxy",
            "example.com": "direct", "www.cloudflare.com": "direct", "chatgpt.com.evil.example": "direct",
            "badchatgpt.com": "direct", "shkp.com.evil.example": "direct", "badshkp.com": "direct",
        }
        self.assertEqual(router.default, "direct")
        with patch.object(router, "_lookup", side_effect=AssertionError("Unexpected route DNS query")):
            for host, action in expected.items():
                with self.subTest(host=host):
                    self.assertEqual((await router.decide(host, 443)).action, action)
        # Direct rules win even if an operator later adds an overly broad proxy entry.
        document["rules"].append({"action": "proxy", "domain_suffixes": ["shkp.com"], "cidrs": ["10.0.0.0/8"]})
        router = Router(document)
        for host in ("shkp.com", "portal.shkp.com", "10.2.3.4"):
            self.assertEqual((await router.decide(host, 443)).action, "direct")

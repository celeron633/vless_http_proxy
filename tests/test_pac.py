"""PAC decisions must agree with Python without browser DNS helpers."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import shutil
import subprocess
import unittest

from vless_proxy.pac import generate_pac
from vless_proxy.routing import Router, normalize_host

NODE = shutil.which("node") or str(Path("C:/Program Files/nodejs/node.exe"))
NODE_EXISTS = Path(NODE).is_file()
PROXY = "PROXY 127.0.0.1:8099"

_NODE_RUNNER = r'''
const fs = require("fs"), vm = require("vm");
const data = JSON.parse(fs.readFileSync(0, "utf8"));
const context = vm.createContext({
    dnsResolve: function() { throw new Error("Unexpected DNS"); },
    dnsResolveEx: function() { throw new Error("Unexpected DNS"); },
    isInNet: function() { throw new Error("Unexpected DNS-dependent helper"); }
});
vm.runInContext(data.script, context, {timeout: 2000});
const results = data.cases.map(function(item) {
    context.inputUrl = item.url;
    context.inputHost = item.host;
    return vm.runInContext("FindProxyForURL(inputUrl, inputHost)", context, {timeout: 1000});
});
process.stdout.write(JSON.stringify(results));
'''


def evaluate(script, cases):
    result = subprocess.run([NODE, "-e", _NODE_RUNNER],
                            input=json.dumps({"script": script, "cases": cases}),
                            text=True, capture_output=True, timeout=15, check=True)
    return json.loads(result.stdout)


def case(host, port=443, scheme="https", explicit=False):
    url_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return {"host": host, "port": port,
            "url": f"{scheme}://{url_host}" + (f":{port}" if explicit else "") + "/"}


class PACValidationTests(unittest.TestCase):
    def test_rejects_dns_dependent_rules(self):
        with self.assertRaisesRegex(ValueError, "resolve_domains=false"):
            generate_pac({"resolve_domains": True}, "127.0.0.1", 8099)

    def test_validates_routing_and_loopback_listener(self):
        for host in ["203.0.113.1", "proxy.example.com", "127.0.0.1; DIRECT", "localhost:8099"]:
            with self.subTest(host=host), self.assertRaises(ValueError):
                generate_pac({}, host, 8099)
        for port in [0, 65536, True, "8099"]:
            with self.subTest(port=port), self.assertRaises(ValueError):
                generate_pac({}, "127.0.0.1", port)
        with self.assertRaises(ValueError):
            generate_pac({"rules": [{"action": "proxy", "domain_suffixes": ["*.chatgpt.com"]}]}, "127.0.0.1", 8099)

    def test_generated_source_contains_no_direct_fallback(self):
        script = generate_pac({"default": "proxy"}, "::1", 8099)
        self.assertIn("PROXY [::1]:8099", script)
        self.assertNotIn("; DIRECT", script)
        self.assertNotIn("dnsResolve(", script)


@unittest.skipUnless(NODE_EXISTS, "Node.js is required to execute the generated PAC")
class PACParityTests(unittest.IsolatedAsyncioTestCase):
    async def assert_parity(self, routing, cases):
        script = generate_pac(routing, "127.0.0.1", 8099)
        actual = evaluate(script, cases)
        router = Router(routing)
        for item, answer in zip(cases, actual, strict=True):
            decision = await router.decide(item["host"], item["port"])
            expected = "DIRECT" if decision.action == "direct" else PROXY
            with self.subTest(host=item["host"], port=item["port"], action=decision.action):
                self.assertEqual(answer, expected)

    async def test_domains_company_boundaries_and_explicit_allowlist(self):
        routing = {"default": "direct", "resolve_domains": False, "rules": [
            {"action": "direct", "domains": ["localhost"], "domain_suffixes": ["shkp.com"],
             "cidrs": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128"]},
            {"action": "block", "domains": ["blocked.chatgpt.com"]},
            {"action": "proxy", "domain_suffixes": ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "cursor.sh", "cursor.com"]},
        ]}
        hosts = ["localhost", "127.0.0.1", "10.0.0.0", "10.255.255.255", "11.0.0.0",
                 "172.15.255.255", "172.16.0.0", "172.31.255.255", "172.32.0.0",
                 "192.168.0.0", "192.168.255.255", "192.169.0.0", "::1",
                 "shkp.com", "a.shkp.com", "SHKP.COM.", "badshkp.com", "shkp.com.evil",
                 "chatgpt.com", "CHATGPT.COM.", "ws.chatgpt.com", "blocked.chatgpt.com",
                 "evilchatgpt.com", "chatgpt.com.evil", "auth.openai.com", "cdn.oaistatic.com",
                 "files.oaiusercontent.com", "api2.cursor.sh", "cursor.com", "example.org"]
        hosts.extend(f"172.{octet}.1.2" for octet in range(16, 32))
        await self.assert_parity(routing, [case(host) for host in hosts])

    async def test_ipv6_cidr_exact_and_ipv4_mapped_addresses(self):
        routing = {"default": "proxy", "rules": [
            {"action": "direct", "domains": ["2001:db8::abcd"], "cidrs": ["fc00::/7", "::ffff:192.168.0.0/112", "10.1.2.3/24"]},
            {"action": "block", "cidrs": ["2001:db8:1234:5678::/65"]},
        ]}
        hosts = ["2001:db8::abcd", "[2001:0DB8:0000:0000:0000:0000:0000:ABCD]",
                 "fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe00::1", "::",
                 "::ffff:192.168.7.8", "::FFFF:C0A8:0708", "::ffff:10.1.2.4",
                 "::ffff:203.0.113.1", "2001:db8:1234:5678::1234", "2001:db8:1234:5678:8000::1",
                 "10.1.2.0", "10.1.2.255", "10.1.3.0", "192.168.7.8"]
        await self.assert_parity(routing, [case(host) for host in hosts])
        for network, hosts in [("0.0.0.0/0", ["203.0.113.1", "2001:db8::1"]),
                               ("::/0", ["203.0.113.1", "2001:db8::1", "::ffff:203.0.113.1"])]:
            await self.assert_parity({"default": "direct", "rules": [{"action": "proxy", "cidrs": [network]}]},
                                     [case(host) for host in hosts])

    async def test_ports_and_or_selectors_first_match(self):
        routing = {"default": "direct", "rules": [
            {"action": "direct", "domains": ["allowed.example"], "ports": [8443]},
            {"action": "proxy", "domains": ["allowed.example"], "cidrs": ["2001:db8::/32"], "ports": [443, 8443]},
            {"action": "block", "ports": [25]},
            {"action": "proxy", "domain_suffixes": ["service.example"], "ports": [80]},
        ]}
        cases = [case("allowed.example"), case("allowed.example", 80, "http"),
                 case("allowed.example", 8443, explicit=True), case("2001:db8::1", 8443, explicit=True),
                 case("other.example", 25, "http", True), case("service.example", 80, "ws"),
                 case("service.example", 443, "wss"), case("allowed.example", 443, "wss"),
                 case("service.example", 80, "http")]
        await self.assert_parity(routing, cases)

    async def test_idna_input_is_browser_ascii(self):
        routing = {"default": "direct", "rules": [{"action": "proxy", "domain_suffixes": ["例子.测试"]}]}
        host = normalize_host("例子.测试")
        await self.assert_parity(routing, [case(host), case("a." + host), case("bad" + host), case(host + ".evil")])

    async def test_proxy_listener_pac_requests_always_bypass(self):
        script = generate_pac({"default": "proxy"}, "127.0.0.1", 8099)
        cases = [case(host, port, "http", True) for host, port in
                 [("localhost", 8099), ("127.0.0.1", 8099), ("127.1.2.3", 8099),
                  ("::1", 8099), ("::ffff:127.0.0.1", 8099), ("127.0.0.1", 8098),
                  ("example.org", 8099)]]
        self.assertEqual(evaluate(script, cases), ["DIRECT"] * 5 + [PROXY] * 2)


if __name__ == "__main__":
    unittest.main()

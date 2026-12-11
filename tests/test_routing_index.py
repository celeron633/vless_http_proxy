from __future__ import annotations

import asyncio
from dataclasses import replace
import json
from pathlib import Path
import random
import unittest
from unittest.mock import AsyncMock, patch

from vless_proxy.config import ListenConfig, load_config
from vless_proxy.geosite import GeoSite
from vless_proxy.matchers import DomainSuffixIndex, KeywordIndex
from vless_proxy.routing import Router
from vless_proxy.server import ProxyServer, close_writer
from test_pac import NODE_EXISTS, evaluate, case, PROXY
from vless_proxy.pac import generate_pac

ROOT = Path(__file__).resolve().parents[1]


class IndexTests(unittest.TestCase):
    def test_suffix_trie_matches_linear_order_and_boundaries(self):
        suffixes = ("example.com", "deep.example.com", "other.test", "example.com")
        index = DomainSuffixIndex(suffixes)
        for host in ("example.com", "a.example.com", "deep.example.com", "a.deep.example.com",
                     "badexample.com", "example.com.evil.test", "other.test", "missing.test"):
            expected = next((suffix for suffix in suffixes if host == suffix or host.endswith("." + suffix)), None)
            self.assertEqual(index.match(host), expected)

    def test_keyword_failure_links_overlap_and_randomized_linear_parity(self):
        rng = random.Random(42)
        keywords = ("hers", "she", "he", "his", "aab", "ab") + tuple(
            "".join(rng.choice("abcd") for _ in range(rng.randrange(1, 8))) for _ in range(200))
        index = KeywordIndex(keywords)
        hosts = ["ushers.test", "his.test", "aaab.test", "none.test"] + [
            "".join(rng.choice("abcd") for _ in range(50)) + ".test" for _ in range(500)]
        for host in hosts:
            self.assertEqual(index.match(host), next((k for k in keywords if k in host), None), host)


class IndexedRoutingTests(unittest.IsolatedAsyncioTestCase):
    async def test_first_rule_priority_ports_and_regex_not_overridden_by_index(self):
        router = Router({"default": "direct", "rules": [
            {"action": "block", "domain_regexes": [r"^private\..+\.test$"]},
            {"action": "direct", "domains": ["a.example.test"], "ports": [80]},
            {"action": "proxy", "domain_suffixes": ["example.test"], "ports": [443]},
            {"action": "block", "domain_keywords": ["example"]}]})
        for host, port, expected in (("private.example.test", 443, "block"),
                                     ("a.example.test", 80, "direct"), ("a.example.test", 443, "proxy"),
                                     ("a.example.test", 25, "block"), ("other.test", 443, "direct")):
            self.assertEqual((await router.decide(host, port)).action, expected)

    async def test_lru_cache_normalization_port_isolation_and_eviction(self):
        router = Router({"route_cache_size": 2, "default": "direct", "rules": [
            {"action": "proxy", "domain_suffixes": ["example.test"], "ports": [443]}]})
        await router.decide("EXAMPLE.TEST.", 443)
        await router.decide("example.test", 80)
        with patch.object(router, "_decide_uncached", side_effect=AssertionError("Cache miss")):
            self.assertEqual((await router.decide("example.test", 443)).action, "proxy")
            self.assertEqual((await router.decide("example.test", 80)).action, "direct")
        await router.decide("other.test", 443)
        self.assertEqual(list(router._route_cache), [("example.test", 80), ("other.test", 443)])
        self.assertEqual(router.cache_hits, 2)
        self.assertEqual(router.cache_misses, 3)
        for value in (-1, True, 65537, "4096"):
            with self.assertRaises(ValueError):
                Router({"route_cache_size": value})

    async def test_dns_dependent_default_result_is_not_cached(self):
        router = Router({"resolve_domains": True, "dns_cache_ttl": 1, "default": "proxy", "rules": [
            {"action": "direct", "cidrs": ["10.0.0.0/8"]}]})
        router._lookup = AsyncMock(side_effect=[("203.0.113.1",), ("10.1.2.3",)])
        with patch("vless_proxy.routing.time.monotonic", return_value=100):
            self.assertEqual((await router.decide("example.test", 443)).action, "proxy")
        with patch("vless_proxy.routing.time.monotonic", return_value=102):
            self.assertEqual((await router.decide("example.test", 443)).host, "10.1.2.3")
        self.assertFalse(router._route_cache)
        self.assertEqual(router._lookup.await_count, 2)

    async def test_disabled_result_cache(self):
        router = Router({"route_cache_size": 0})
        with patch.object(router, "_decide_uncached", wraps=router._decide_uncached) as decide:
            await router.decide("example.test", 443)
            await router.decide("example.test", 443)
            self.assertEqual(decide.await_count, 2)
        self.assertFalse(router._route_cache)

    async def test_shipped_geosite_groups_preserve_all_previous_routes(self):
        previous = json.loads((ROOT / "tests/fixtures/routing-before-index.json").read_text(encoding="utf-8"))
        old = Router(previous, base_dir=ROOT)
        config = load_config(ROOT / "config.example.json")
        current = config.prepared_router
        hosts = {"localhost", "10.1.2.3", "example.com", "www.cloudflare.com", "js.stripe.com"}
        for rule in old.rules:
            hosts.update(rule.domains)
            for suffix in rule.suffixes:
                hosts.update((suffix, "sub." + suffix))
        for host in hosts:
            self.assertEqual((await current.decide(host, 443)).action, (await old.decide(host, 443)).action, host)
        for name in ("api.cursor.sh", "downloads.cursor-cdn.com", "grok.com", "support.intercom.com"):
            self.assertEqual((await current.decide(name, 443)).action, "proxy")

    async def test_startup_reads_once_and_requests_never_read_or_recompile(self):
        with patch.object(GeoSite, "load", wraps=GeoSite.load) as load:
            config = replace(load_config(ROOT / "config.example.json"), listen=ListenConfig("127.0.0.1", 0))
            proxy = ProxyServer(config)
            self.assertIs(proxy.router, config.prepared_router)
            await proxy.start()
            self.assertEqual(load.call_count, 1)
        port = proxy.server.sockets[0].getsockname()[1]
        try:
            with patch.object(GeoSite, "load", side_effect=AssertionError("Disk read")), \
                    patch.object(Path, "open", side_effect=AssertionError("File open")), \
                    patch.object(Path, "stat", side_effect=AssertionError("File stat")), \
                    patch("vless_proxy.server.generate_pac", side_effect=AssertionError("PAC recompile")), \
                    patch.object(Router, "__init__", side_effect=AssertionError("Router recompile")):
                for _ in range(3):
                    self.assertEqual((await proxy.router.decide("api2.cursor.sh", 443)).action, "proxy")
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    try:
                        writer.write(f"GET http://127.0.0.1:{port}/chatgpt.pac HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
                        await writer.drain()
                        response = await asyncio.wait_for(reader.read(), 5)
                        self.assertIn(b"200 OK", response)
                        self.assertIn(b"FindProxyForURL", response)
                    finally:
                        await close_writer(writer)
        finally:
            await proxy.close()
        modified = replace(config, routing={"default": "block"})
        self.assertIsNot(ProxyServer(modified).router, config.prepared_router)

    @unittest.skipUnless(NODE_EXISTS, "Node.js needed for PAC")
    async def test_pac_keyword_index_and_suffix_index_parity(self):
        router = Router({"default": "direct", "rules": [
            {"action": "block", "domain_suffixes": ["private.test"]},
            {"action": "proxy", "domain_keywords": ["hers", "she", "he", "his", "aaab"],
             "domain_suffixes": ["example.test"], "ports": [443]}]})
        hosts = ["ushers.test", "aaab.test", "his.test", "none.test", "example.test", "x.example.test",
                 "badexample.test", "example.test.evil.test", "she.private.test"]
        cases = [case(host, port=port, explicit=True) for port in (80, 443) for host in hosts]
        answers = evaluate(generate_pac(router, "127.0.0.1", 8099), cases)
        for item, answer in zip(cases, answers, strict=True):
            action = (await router.decide(item["host"], item["port"])).action
            self.assertEqual(answer, "DIRECT" if action == "direct" else PROXY, item)

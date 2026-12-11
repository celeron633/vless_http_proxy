"""Routing behavior checks; these tests never resolve external hostnames."""

import asyncio
import socket
import unittest
from unittest.mock import AsyncMock, patch

from vless_proxy.routing import Router, normalize_host


class HostTests(unittest.TestCase):
    def test_normalization(self):
        for value, expected in [
            ("Example.COM.", "example.com"),
            ("例子.测试", "xn--fsqu00a.xn--0zwm56d"),
            ("[2001:DB8::1]", "2001:db8::1"),
            ("::ffff:192.168.1.2", "192.168.1.2"),
            ("127.0.0.1", "127.0.0.1"),
        ]:
            with self.subTest(value=value):
                self.assertEqual(normalize_host(value), expected)

    def test_rejects_non_hosts(self):
        for value in ["", " ", "a\r\nb", "bad/path", "user@host", "*.example.com", "a..b", "bad_host", "-bad", "a." * 128, "fe80::1%eth0", "[host]", ":oops", True, None]:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    normalize_host(value)

    def test_rejects_numeric_forms_that_could_bypass_cidr_rules(self):
        for value in ["127.1", "2130706433", "0x7f000001", "0177.0.0.1", "１２７．１", "999.999.999.999"]:
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "canonical dotted-decimal"):
                    normalize_host(value)


class RouterTests(unittest.IsolatedAsyncioTestCase):
    async def test_order_suffix_boundary_and_default(self):
        router = Router({"rules": [
            {"action": "block", "domains": ["Private.Example.COM."]},
            {"action": "direct", "domain_suffixes": [".example.com"]},
        ]})
        self.assertEqual((await router.decide("private.example.com", 80)).action, "block")
        self.assertEqual((await router.decide("example.com", 80)).action, "direct")
        self.assertEqual((await router.decide("a.example.com", 443)).rule_index, 1)
        for value in ["badexample.com", "example.com.invalid"]:
            decision = await router.decide(value, 80)
            self.assertEqual(decision.action, "proxy")
            self.assertIsNone(decision.rule_index)

    async def test_domain_and_cidr_are_alternatives_with_port_constraint(self):
        router = Router({"rules": [{"action": "direct", "domains": ["internal.test"], "cidrs": ["10.0.0.0/8"], "ports": [443]}]})
        for host in ["internal.test", "10.2.3.4"]:
            self.assertEqual((await router.decide(host, 443)).action, "direct")
            self.assertEqual((await router.decide(host, 80)).action, "proxy")

    async def test_ports_only_rule(self):
        router = Router({"default": "direct", "rules": [{"action": "block", "ports": [25]}]})
        self.assertEqual((await router.decide("example.test", 25)).reason, "port:25")
        self.assertEqual((await router.decide("example.test", 443)).action, "direct")

    async def test_cidr_ipv4_ipv6_and_mapped_addresses(self):
        router = Router({"rules": [
            {"action": "direct", "cidrs": ["10.2.3.4/8", "fc00::/7", "::ffff:192.168.0.0/112"]}
        ]})
        for address in ["10.1.2.3", "fd12::34", "::ffff:192.168.5.6"]:
            self.assertEqual((await router.decide(address, 443)).action, "direct")
        for address in ["203.0.113.2", "2001:db8::1"]:
            self.assertEqual((await router.decide(address, 443)).action, "proxy")

    async def test_no_local_dns_by_default(self):
        router = Router({"rules": [{"action": "direct", "cidrs": ["10.0.0.0/8"]}]})
        router._lookup = AsyncMock(side_effect=AssertionError("must not resolve"))
        decision = await router.decide("internal.test", 443)
        self.assertEqual((decision.action, decision.host), ("proxy", "internal.test"))
        router._lookup.assert_not_awaited()

    async def test_cidr_dns_pins_matching_ip_and_caches(self):
        router = Router({"resolve_domains": True, "rules": [{"action": "direct", "cidrs": ["10.0.0.0/8"]}]})
        router._lookup = AsyncMock(return_value=("203.0.113.1", "10.2.3.4"))
        for _ in range(2):
            decision = await router.decide("internal.test", 443)
            self.assertEqual((decision.action, decision.host, decision.reason), ("direct", "10.2.3.4", "cidr:10.0.0.0/8"))
        router._lookup.assert_awaited_once_with("internal.test")

    async def test_proxy_cidr_dns_also_pins_address(self):
        router = Router({"default": "direct", "resolve_domains": True, "rules": [{"action": "proxy", "cidrs": ["203.0.113.0/24"]}]})
        router._lookup = AsyncMock(return_value=("203.0.113.8",))
        self.assertEqual((await router.decide("target.test", 443)).host, "203.0.113.8")

    async def test_domain_match_and_nonmatching_port_avoid_unnecessary_dns(self):
        router = Router({"resolve_domains": True, "rules": [
            {"action": "direct", "domains": ["target.test"], "cidrs": ["10.0.0.0/8"]},
            {"action": "block", "cidrs": ["192.168.0.0/16"], "ports": [25]},
        ]})
        router._lookup = AsyncMock(side_effect=AssertionError("must not resolve"))
        self.assertEqual((await router.decide("target.test", 443)).action, "direct")
        # A separate router isolates the nonmatching port case from the first rule.
        router = Router({"resolve_domains": True, "rules": [{"action": "block", "cidrs": ["192.168.0.0/16"], "ports": [25]}]})
        router._lookup = AsyncMock(side_effect=AssertionError("must not resolve"))
        self.assertEqual((await router.decide("other.test", 443)).action, "proxy")

    async def test_dns_failure_does_not_fall_back_to_direct(self):
        router = Router({"default": "direct", "resolve_domains": True, "rules": [{"action": "block", "cidrs": ["10.0.0.0/8"]}]})
        router._lookup = AsyncMock(side_effect=OSError("DNS failed"))
        with self.assertRaisesRegex(OSError, "DNS failed"):
            await router.decide("target.test", 443)

    async def test_dns_cache_expiration_and_lru_limit(self):
        router = Router({"resolve_domains": True, "dns_cache_ttl": 10, "dns_cache_size": 2, "rules": [{"action": "direct", "cidrs": ["10.0.0.0/8"]}]})
        router._lookup = AsyncMock(return_value=("10.0.0.1",))
        with patch("vless_proxy.routing.time.monotonic", return_value=100):
            await router.decide("a.test", 80)
            await router.decide("b.test", 80)
            await router.decide("a.test", 80)
            await router.decide("c.test", 80)
        self.assertEqual(list(router._dns_cache), ["a.test", "c.test"])
        self.assertEqual(router._lookup.await_count, 3)
        with patch("vless_proxy.routing.time.monotonic", return_value=111):
            await router.decide("a.test", 80)
        self.assertEqual(list(router._dns_cache), ["a.test"])
        self.assertEqual(router._lookup.await_count, 4)

    async def test_disabled_dns_cache(self):
        for option in [{"dns_cache_ttl": 0}, {"dns_cache_size": 0}]:
            router = Router({**option, "resolve_domains": True, "rules": [{"action": "direct", "cidrs": ["10.0.0.0/8"]}]})
            router._lookup = AsyncMock(return_value=("10.0.0.1",))
            await router.decide("a.test", 443)
            await router.decide("a.test", 443)
            self.assertEqual(router._lookup.await_count, 2)
            self.assertFalse(router._dns_cache)

    async def test_lookup_filters_deduplicates_and_preserves_order(self):
        router = Router({})
        records = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:10.1.2.3", 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 0, 0, 0)),
        ]
        loop = asyncio.get_running_loop()
        with patch.object(loop, "getaddrinfo", new=AsyncMock(return_value=records)):
            self.assertEqual(await router._lookup("target.test"), ("10.1.2.3", "2001:db8::1"))

    async def test_lookup_timeout_and_empty_result(self):
        router = Router({"dns_timeout": 0.01})
        loop = asyncio.get_running_loop()

        async def delay(*args, **kwargs):
            await asyncio.sleep(1)

        with patch.object(loop, "getaddrinfo", new=delay):
            with self.assertRaisesRegex(OSError, "timed out"):
                await router._lookup("target.test")
        with patch.object(loop, "getaddrinfo", new=AsyncMock(return_value=[])):
            with self.assertRaisesRegex(OSError, "no usable"):
                await router._lookup("target.test")

    async def test_port_validation(self):
        router = Router({})
        for port in [0, 65536, True, "443", None]:
            with self.subTest(port=port):
                with self.assertRaises(ValueError):
                    await router.decide("example.test", port)


class ValidationTests(unittest.TestCase):
    def test_invalid_configuration(self):
        configs = [
            None, [], {"unknown": 1}, {"default": "typo"}, {"default": []},
            {"resolve_domains": 1}, {"dns_timeout": 0}, {"dns_timeout": float("nan")},
            {"dns_timeout": True}, {"dns_timeout": 10 ** 1000}, {"dns_cache_ttl": -1},
            {"dns_cache_size": True}, {"dns_cache_size": -1}, {"rules": {}},
            {"rules": [None]}, {"rules": [{"action": "direct"}]},
            {"rules": [{"action": "typo", "domains": ["a.test"]}]},
            {"rules": [{"action": "direct", "domain": "a.test"}]},
            {"rules": [{"action": "direct", "domains": "a.test"}]},
            {"rules": [{"action": "direct", "domains": ["*.test"]}]},
            {"rules": [{"action": "direct", "domain_suffixes": ["127.0.0.1"]}]},
            {"rules": [{"action": "direct", "cidrs": ["bad"]}]},
            {"rules": [{"action": "direct", "cidrs": ["fe80::%eth0/64"]}]},
            {"rules": [{"action": "direct", "ports": [True]}]},
            {"rules": [{"action": "direct", "ports": [65536]}]},
        ]
        for config in configs:
            with self.subTest(config=config):
                with self.assertRaises(ValueError):
                    Router(config)


if __name__ == "__main__":
    unittest.main()

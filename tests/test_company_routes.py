"""Company bypass boundaries: 47 direct cases and 12 proxy cases.

These fixtures contain only the explicitly requested address/domain rules;
no production configuration, YAML subscription, or credentials are read.
"""

import unittest
from unittest.mock import patch

from vless_proxy.routing import Router


COMPANY_ROUTING = {
    "default": "proxy",
    "resolve_domains": False,
    "rules": [
        {
            "action": "direct",
            "domains": ["localhost"],
            "domain_suffixes": ["shkp.com"],
            "cidrs": [
                "127.0.0.0/8",
                "192.168.0.0/16",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "::1/128",
            ],
        }
    ],
}

DIRECT_DESTINATIONS = [
    "localhost",
    "LOCALHOST.",
    "127.0.0.1",
    "127.255.255.254",
    "10.0.0.1",
    "10.255.255.254",
    "192.168.0.1",
    "192.168.255.254",
    "shkp.com",
    "SHKP.COM.",
    "a.shkp.com",
    "a.b.shkp.com",
    "::1",
    "::ffff:10.1.2.3",
    "::ffff:172.31.1.2",
]
for _octet in range(16, 32):
    DIRECT_DESTINATIONS.extend(
        [f"172.{_octet}.0.1", f"172.{_octet}.255.254"]
    )

PROXY_DESTINATIONS = [
    "126.255.255.254",
    "128.0.0.1",
    "11.0.0.1",
    "192.167.255.254",
    "192.169.0.1",
    "172.15.255.254",
    "172.32.0.1",
    "shkp.com.evil",
    "badshkp.com",
    "notshkp.com",
    "a.badshkp.com",
    "example.org",
]


class CompanyRouteTests(unittest.IsolatedAsyncioTestCase):
    async def test_47_requested_company_destinations_are_direct(self):
        self.assertEqual(len(DIRECT_DESTINATIONS), 47)
        router = Router(COMPANY_ROUTING)
        with patch.object(
            router, "_lookup", side_effect=AssertionError("Unexpected route DNS query")
        ):
            for host in DIRECT_DESTINATIONS:
                with self.subTest(host=host):
                    decision = await router.decide(host, 443)
                    self.assertEqual(decision.action, "direct")
                    self.assertEqual(decision.rule_index, 0)

    async def test_12_outside_boundaries_remain_proxied(self):
        self.assertEqual(len(PROXY_DESTINATIONS), 12)
        router = Router(COMPANY_ROUTING)
        with patch.object(
            router, "_lookup", side_effect=AssertionError("Unexpected route DNS query")
        ):
            for host in PROXY_DESTINATIONS:
                with self.subTest(host=host):
                    decision = await router.decide(host, 443)
                    self.assertEqual(decision.action, "proxy")
                    self.assertIsNone(decision.rule_index)
                    self.assertEqual(decision.reason, "default")


if __name__ == "__main__":
    unittest.main()

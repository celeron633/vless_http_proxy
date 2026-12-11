"""Compare indexed routing with the previous linear scan, without network I/O."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import platform
import statistics
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from vless_proxy.routing import Router, RouteDecision, normalize_host


async def linear_decide(router, host, port):
    """Reference: the original ordered domain/suffix loop, DNS disabled."""
    host = normalize_host(host)
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    for index, rule in enumerate(router.rules):
        if rule.ports and port not in rule.ports:
            continue
        if host in rule.domains:
            return RouteDecision(rule.action, host, index, f"domain:{host}")
        if literal is None:
            for suffix in rule.suffixes:
                if host == suffix or host.endswith("." + suffix):
                    return RouteDecision(rule.action, host, index, f"domain_suffix:{suffix}")
            for keyword in rule.keywords:
                if keyword in host:
                    return RouteDecision(rule.action, host, index, f"domain_keyword:{keyword}")
            for pattern in rule.regexes:
                if pattern.search(host):
                    return RouteDecision(rule.action, host, index, f"domain_regex:{pattern.pattern}")
        if literal is not None:
            for network in rule.networks:
                if literal.version == network.version and literal in network:
                    return RouteDecision(rule.action, host, index, f"cidr:{network}")
        if rule.ports and not (rule.domains or rule.suffixes or rule.networks or rule.keywords or rule.regexes):
            return RouteDecision(rule.action, host, index, f"port:{port}")
    return RouteDecision(router.default, host, None, "default")


async def run():
    count = 10000
    document = {"default": "direct", "route_cache_size": 0, "rules": [
        {"action": "proxy", "domain_suffixes": [f"host{i}.example.test" for i in range(count)]}]}
    begin = time.perf_counter()
    indexed = Router(document)
    build_seconds = time.perf_counter() - begin
    cached = Router(document | {"route_cache_size": 4096})
    hosts = [f"sub.host{count - 1}.example.test", "not-matched.invalid"] * 1000
    for host in set(hosts):
        expected = await linear_decide(indexed, host, 443)
        assert await indexed.decide(host, 443) == expected
        assert await cached.decide(host, 443) == expected

    async def measure(function):
        samples = []
        for _ in range(3):
            start = time.perf_counter()
            for host in hosts:
                await function(host, 443)
            samples.append(time.perf_counter() - start)
        return statistics.median(samples)

    linear = await measure(lambda host, port: linear_decide(indexed, host, port))
    fast = await measure(indexed.decide)
    warm = await measure(cached.decide)
    return {"tested_at": datetime.now(timezone.utc).isoformat(), "python": platform.python_version(),
            "scenario": "Synthetic 10000 suffixes, alternating last-entry hit and miss; no DNS/network; median of 3 runs",
            "suffixes": count, "queries_per_run": len(hosts), "build_ms": round(build_seconds * 1000, 3),
            "linear_us_per_query": round(linear / len(hosts) * 1e6, 3),
            "trie_without_cache_us_per_query": round(fast / len(hosts) * 1e6, 3),
            "warm_lru_us_per_query": round(warm / len(hosts) * 1e6, 3),
            "uncached_speedup": round(linear / fast, 2), "all_decisions_equal": True,
            "note": "This measures routing lookup, not end-to-end proxy throughput or Xray performance."}


if __name__ == "__main__":
    report = asyncio.run(run())
    (ROOT / "interop/routing-benchmark.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))

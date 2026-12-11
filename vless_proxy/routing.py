"""Ordered domain/CIDR routing, with optional bounded asynchronous DNS caching.

Domain/suffix/CIDR selectors in one rule are alternatives; ports, when given,
constrain all of them. A ports-only rule is also permitted. CIDR-based decisions
return the matched IP as ``host`` so the eventual connection uses the address
that was evaluated, rather than performing a second independent DNS lookup.
"""

from __future__ import annotations

import asyncio
import ipaddress
import math
import re
import socket
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any
from pathlib import Path

from .geosite import compile_domain_regex, expand_geosite
from .matchers import DomainSuffixIndex, KeywordIndex

_ACTIONS = frozenset({"direct", "proxy", "block"})
_DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_NUMERIC_HOST = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*\Z")
_CONFIG_KEYS = frozenset(
    {"default", "resolve_domains", "dns_cache_ttl", "dns_cache_size", "dns_timeout", "rules", "route_cache_size"}
)
_RULE_KEYS = frozenset({"action", "domains", "domain_suffixes", "domain_keywords", "domain_regexes", "cidrs", "ports"})


def normalize_host(host: str) -> str:
    """Return a canonical IP or lower-case IDNA hostname.

    A trailing DNS root dot and brackets around IPv6 literals are accepted.
    IPv4-mapped IPv6 addresses become IPv4 addresses. Noncanonical numeric IPv4
    forms (for example ``127.1`` or ``0x7f000001``) are rejected so operating
    system interpretation cannot bypass literal CIDR routing. Scoped IPv6
    literals are rejected because scopes are local to a network interface.
    """
    if not isinstance(host, str) or not host:
        raise ValueError("host must be a non-empty string")
    if any(ord(char) <= 32 or ord(char) == 127 for char in host):
        raise ValueError("host must not contain whitespace or control characters")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
        if ":" not in host:
            raise ValueError("brackets are only valid around IPv6 addresses")
    if any(char in host for char in "/\\@?#%[]*"):
        raise ValueError("host contains an invalid character")
    host = host.removesuffix(".")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if ":" in host:
            raise ValueError("invalid IPv6 address") from None
    else:
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(address)
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("invalid IDNA hostname") from exc
    if len(ascii_host) > 253 or not ascii_host:
        raise ValueError("hostname must contain between 1 and 253 ASCII bytes")
    if any(not _DOMAIN_LABEL.fullmatch(label) for label in ascii_host.split(".")):
        raise ValueError("invalid hostname label")
    # IDNA maps certain non-ASCII digit/dot spellings to ordinary IP literals.
    try:
        return str(ipaddress.ip_address(ascii_host))
    except ValueError:
        if _NUMERIC_HOST.fullmatch(ascii_host):
            raise ValueError("IPv4 addresses must use canonical dotted-decimal notation") from None
        return ascii_host


@dataclass(frozen=True, slots=True)
class RouteDecision:
    action: str
    host: str
    rule_index: int | None
    reason: str


@dataclass(frozen=True, slots=True)
class _Rule:
    action: str
    domains: frozenset[str]
    suffixes: tuple[str, ...]
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    ports: frozenset[int]
    keywords: tuple[str, ...]
    regexes: tuple[re.Pattern, ...]
    suffix_index: DomainSuffixIndex
    keyword_index: KeywordIndex | None


def _check_keys(value: dict[str, Any], allowed: frozenset[str], where: str) -> None:
    unknown = value.keys() - allowed
    if unknown:
        names = ", ".join(sorted(map(repr, unknown)))
        raise ValueError(f"unknown {where} option(s): {names}")


def _number(value: Any, name: str, *, allow_zero: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number")
    try:
        result = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} must be a finite number") from exc
    if not math.isfinite(result) or result < 0 or (not allow_zero and result == 0):
        raise ValueError(f"{name} must be {'non-negative' if allow_zero else 'positive'} and finite")
    return result


def _string_list(value: Any, name: str) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError(f"{name} must be a list of strings")
    return value


def _network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    if "%" in value:
        raise ValueError("CIDRs must not contain IPv6 scope identifiers")
    network = ipaddress.ip_network(value, strict=False)
    if (
        isinstance(network, ipaddress.IPv6Network)
        and network.prefixlen >= 96
        and network.network_address.ipv4_mapped is not None
    ):
        return ipaddress.IPv4Network(
            (int(network.network_address.ipv4_mapped), network.prefixlen - 96), strict=False
        )
    return network


class Router:
    """Select the first matching route, otherwise use the configured default.

    ``resolve_domains`` defaults to false: proxy domain names stay unresolved
    locally and can be resolved by the VLESS server. When enabled, CIDR rules
    may trigger local DNS; failures are surfaced rather than silently selecting
    a potentially inappropriate fallback route.
    """

    def __init__(self, config: dict[str, Any], *, base_dir: Path | None = None):
        config = expand_geosite(config, base_dir)
        self.config = config
        if not isinstance(config, dict):
            raise ValueError("routing must be a JSON object")
        _check_keys(config, _CONFIG_KEYS, "routing")
        self.default = config.get("default", "proxy")
        if not isinstance(self.default, str) or self.default not in _ACTIONS:
            raise ValueError("routing.default must be direct, proxy, or block")
        self.resolve_domains = config.get("resolve_domains", False)
        if not isinstance(self.resolve_domains, bool):
            raise ValueError("routing.resolve_domains must be a boolean")
        self.dns_cache_ttl = _number(
            config.get("dns_cache_ttl", 60), "routing.dns_cache_ttl", allow_zero=True
        )
        self.dns_timeout = _number(config.get("dns_timeout", 5), "routing.dns_timeout")
        self.dns_cache_size = config.get("dns_cache_size", 256)
        if (
            isinstance(self.dns_cache_size, bool)
            or not isinstance(self.dns_cache_size, int)
            or not 0 <= self.dns_cache_size <= 65536
        ):
            raise ValueError("routing.dns_cache_size must be an integer between 0 and 65536")
        rules = config.get("rules", [])
        if not isinstance(rules, list):
            raise ValueError("routing.rules must be a list")
        self.rules = tuple(self._parse_rule(rule, index) for index, rule in enumerate(rules))
        self._dns_cache: OrderedDict[str, tuple[float, tuple[str, ...]]] = OrderedDict()
        self.route_cache_size = config.get("route_cache_size", 4096)
        if (isinstance(self.route_cache_size, bool) or not isinstance(self.route_cache_size, int)
                or not 0 <= self.route_cache_size <= 65536):
            raise ValueError("routing.route_cache_size must be an integer between 0 and 65536")
        self._route_cache: OrderedDict[tuple[str, int], RouteDecision] = OrderedDict()
        self.cache_hits = self.cache_misses = 0

    @staticmethod
    def _parse_rule(value: Any, index: int) -> _Rule:
        label = f"routing.rules[{index}]"
        if not isinstance(value, dict):
            raise ValueError(f"{label} must be an object")
        _check_keys(value, _RULE_KEYS, label)
        action = value.get("action")
        if not isinstance(action, str) or action not in _ACTIONS:
            raise ValueError(f"{label}.action must be direct, proxy, or block")
        try:
            domains = frozenset(
                normalize_host(item)
                for item in _string_list(value.get("domains", []), f"{label}.domains")
            )
            suffixes = tuple(
                normalize_host(item.removeprefix("."))
                for item in _string_list(value.get("domain_suffixes", []), f"{label}.domain_suffixes")
            )
            if any(_is_ip(suffix) for suffix in suffixes):
                raise ValueError("domain_suffixes must contain domain names, not IP addresses")
            networks = tuple(
                _network(item)
                for item in _string_list(value.get("cidrs", []), f"{label}.cidrs")
            )
        except ValueError as exc:
            raise ValueError(f"{label}: {exc}") from exc
        port_values = value.get("ports", [])
        keywords = tuple(_string_list(value.get("domain_keywords", []), f"{label}.domain_keywords"))
        if any(not word or not re.fullmatch(r"[a-z0-9_.-]+", word) for word in keywords):
            raise ValueError(f"{label}.domain_keywords must contain lowercase ASCII domain substrings")
        regexes = tuple(compile_domain_regex(pattern) for pattern in
                        _string_list(value.get("domain_regexes", []), f"{label}.domain_regexes"))
        if not isinstance(port_values, list) or any(
            isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535
            for port in port_values
        ):
            raise ValueError(f"{label}.ports must be a list of integers between 1 and 65535")
        if not (domains or suffixes or networks or port_values or keywords or regexes):
            raise ValueError(f"{label} must have a domain, suffix, CIDR, or port selector")
        return _Rule(action, domains, suffixes, networks, frozenset(port_values), keywords, regexes,
                     DomainSuffixIndex(suffixes), KeywordIndex(keywords) if keywords else None)

    async def decide(self, host: str, port: int) -> RouteDecision:
        host = normalize_host(host)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("port must be an integer between 1 and 65535")
        literal = _is_ip(host)
        # DNS-dependent results must never outlive the DNS cache TTL. Bypass
        # decision caching for these domains, including default/no-match results.
        cacheable = self.route_cache_size and (literal or not self.resolve_domains)
        key = (host, port)
        if cacheable and (cached := self._route_cache.get(key)) is not None:
            self._route_cache.move_to_end(key)
            self.cache_hits += 1
            return cached
        self.cache_misses += 1
        result = await self._decide_uncached(host, port, literal)
        if cacheable:
            self._route_cache[key] = result
            self._route_cache.move_to_end(key)
            if len(self._route_cache) > self.route_cache_size:
                self._route_cache.popitem(last=False)
        return result

    async def _decide_uncached(self, host: str, port: int, literal: bool) -> RouteDecision:
        resolved: tuple[str, ...] | None = (host,) if literal else None
        for index, rule in enumerate(self.rules):
            if rule.ports and port not in rule.ports:
                continue
            if host in rule.domains:
                return RouteDecision(rule.action, host, index, f"domain:{host}")
            if not literal:
                suffix = rule.suffix_index.match(host)
                if suffix is not None:
                    return RouteDecision(rule.action, host, index, f"domain_suffix:{suffix}")
            if not literal:
                keyword = rule.keyword_index.match(host) if rule.keyword_index else None
                if keyword is not None:
                    return RouteDecision(rule.action, host, index, f"domain_keyword:{keyword}")
                for pattern in rule.regexes:
                    if pattern.search(host):
                        return RouteDecision(rule.action, host, index, f"domain_regex:{pattern.pattern}")
            if rule.networks:
                if resolved is None and self.resolve_domains:
                    resolved = await self._resolve(host)
                for address in resolved or ():
                    ip = ipaddress.ip_address(address)
                    for network in rule.networks:
                        if ip.version == network.version and ip in network:
                            return RouteDecision(rule.action, address, index, f"cidr:{network}")
            if rule.ports and not (rule.domains or rule.suffixes or rule.networks or rule.keywords or rule.regexes):
                return RouteDecision(rule.action, host, index, f"port:{port}")
        return RouteDecision(self.default, host, None, "default")

    async def _resolve(self, host: str) -> tuple[str, ...]:
        now = time.monotonic()
        cached = self._dns_cache.get(host)
        if cached is not None:
            expires, addresses = cached
            if expires > now:
                self._dns_cache.move_to_end(host)
                return addresses
            del self._dns_cache[host]
        addresses = await self._lookup(host)
        if self.dns_cache_ttl and self.dns_cache_size:
            now = time.monotonic()
            # Remove expired entries before evicting otherwise useful LRU items.
            for key in [key for key, entry in self._dns_cache.items() if entry[0] <= now]:
                del self._dns_cache[key]
            self._dns_cache[host] = (now + self.dns_cache_ttl, addresses)
            self._dns_cache.move_to_end(host)
            while len(self._dns_cache) > self.dns_cache_size:
                self._dns_cache.popitem(last=False)
        return addresses

    async def _lookup(self, host: str) -> tuple[str, ...]:
        try:
            async with asyncio.timeout(self.dns_timeout):
                records = await asyncio.get_running_loop().getaddrinfo(
                    host, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
                )
        except TimeoutError as exc:
            raise OSError(f"DNS resolution timed out for {host}") from exc
        addresses: dict[str, None] = {}
        for family, _type, _proto, _name, sockaddr in records:
            if family in (socket.AF_INET, socket.AF_INET6):
                try:
                    address = normalize_host(sockaddr[0])
                    ipaddress.ip_address(address)
                except (ValueError, IndexError, TypeError) as exc:
                    raise OSError(f"invalid DNS address for {host}") from exc
                addresses[address] = None
        if not addresses:
            raise OSError(f"DNS returned no usable addresses for {host}")
        return tuple(addresses)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

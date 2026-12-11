"""Compile validated, DNS-free routing into an ES5-compatible Chrome PAC.

The browser supplies ASCII/IDNA hosts. CIDRs apply to literal IP addresses only,
exactly as Router(resolve_domains=False). Blocked URLs reach the local proxy so
its HTTP 403 enforces the block; the PAC never adds a DIRECT fallback.
"""
from __future__ import annotations

import ipaddress
import json

from .routing import Router, normalize_host


# Deliberately avoid browser-specific DNS helpers and modern JS syntax. Chrome
# can call FindProxyForURL with HTTPS paths removed; only authority is needed.
_SCRIPT = r'''
function _tpIPv4(host) {
    var parts = host.split("."), out = [], i, part;
    if (parts.length !== 4) return null;
    for (i = 0; i < 4; i++) {
        part = parts[i];
        if (!/^(0|[1-9][0-9]{0,2})$/.test(part) || Number(part) > 255) return null;
        out.push(Number(part));
    }
    return out;
}
function _tpIP(host) {
    var v4, halves, left, right, groups, fill, out, i, n, embedded;
    if (host.indexOf(":") === -1) return _tpIPv4(host);
    if (host.indexOf("%") !== -1) return null;
    if (host.indexOf(".") !== -1) {
        n = host.lastIndexOf(":");
        embedded = _tpIPv4(host.slice(n + 1));
        if (!embedded) return null;
        host = host.slice(0, n + 1) + ((embedded[0] << 8) | embedded[1]).toString(16)
            + ":" + ((embedded[2] << 8) | embedded[3]).toString(16);
    }
    halves = host.split("::");
    if (halves.length > 2) return null;
    left = halves[0] ? halves[0].split(":") : [];
    right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
    fill = 8 - left.length - right.length;
    if ((halves.length === 1 && fill !== 0) || (halves.length === 2 && fill < 1)) return null;
    groups = left.slice(0);
    if (halves.length === 2) while (fill-- > 0) groups.push("0");
    groups = groups.concat(right);
    if (groups.length !== 8) return null;
    out = [];
    for (i = 0; i < groups.length; i++) {
        if (!/^[0-9a-f]{1,4}$/i.test(groups[i])) return null;
        n = parseInt(groups[i], 16);
        out.push(n >> 8, n & 255);
    }
    // Match Python's normalization of IPv4-mapped IPv6 into plain IPv4.
    if (out.slice(0, 10).join(",") === "0,0,0,0,0,0,0,0,0,0" && out[10] === 255 && out[11] === 255)
        return out.slice(12);
    return out;
}
function _tpEqual(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
}
function _tpInNet(address, network) {
    if (!address || address.length !== network[0].length) return false;
    var whole = Math.floor(network[1] / 8), rest = network[1] % 8, i;
    for (i = 0; i < whole; i++) if (address[i] !== network[0][i]) return false;
    return !rest || (address[whole] >> (8 - rest)) === (network[0][whole] >> (8 - rest));
}
function _tpPort(url) {
    var match = /^([a-z][a-z0-9+.-]*):\/\/([^\/?#]*)/i.exec(url), authority, end, candidate, scheme;
    if (!match) return 0;
    scheme = match[1].toLowerCase();
    authority = match[2].slice(match[2].lastIndexOf("@") + 1);
    if (authority.charAt(0) === "[") {
        end = authority.indexOf("]");
        candidate = end !== -1 && authority.charAt(end + 1) === ":" ? authority.slice(end + 2) : "";
    } else {
        end = authority.lastIndexOf(":");
        candidate = end !== -1 ? authority.slice(end + 1) : "";
    }
    if (/^[0-9]+$/.test(candidate) && Number(candidate) >= 1 && Number(candidate) <= 65535)
        return Number(candidate);
    if (scheme === "https" || scheme === "wss") return 443;
    if (scheme === "http" || scheme === "ws") return 80;
    if (scheme === "ftp") return 21;
    return 0;
}
function _tpSuffix(tree, host) {
    var labels = host.split("."), node = tree, i;
    for (i = labels.length - 1; i >= 0; i--) {
        if (!Object.prototype.hasOwnProperty.call(node, labels[i])) return false;
        node = node[labels[i]];
        if (Object.prototype.hasOwnProperty.call(node, "")) return true;
    }
    return false;
}
function _tpKeyword(index, host) {
    if (!index) return false;
    var state = 0, i, ch, next;
    for (i = 0; i < host.length; i++) {
        ch = host.charAt(i);
        while (state && !Object.prototype.hasOwnProperty.call(index.edges[state], ch)) state = index.failure[state];
        next = index.edges[state][ch];
        state = typeof next === "number" ? next : 0;
        if (index.output[state] !== null) return true;
    }
    return false;
}
function FindProxyForURL(url, host) {
    var address, port, i, j, rule, matched, loopback, key;
    host = host.toLowerCase();
    if (host.charAt(0) === "[" && host.charAt(host.length - 1) === "]") host = host.slice(1, -1);
    if (host.charAt(host.length - 1) === ".") host = host.slice(0, -1);
    address = _tpIP(host);
    port = _tpPort(url);
    loopback = host === "localhost" || (address && address.length === 4 && address[0] === 127)
        || (address && address.length === 16 && address.slice(0, 15).join(",") === "0,0,0,0,0,0,0,0,0,0,0,0,0,0,0" && address[15] === 1);
    // The local PAC URL is fetched directly, even for a default-proxy policy.
    if (port === _tpProxyPort && loopback) return "DIRECT";
    key = address ? "ip:" + address.join(",") : "domain:" + host;
    for (i = 0; i < _tpRules.length; i++) {
        rule = _tpRules[i];
        if (rule.ports.length && rule.ports.indexOf(port) === -1) continue;
        matched = Object.prototype.hasOwnProperty.call(rule.full, key);
        if (!address && !matched) matched = _tpSuffix(rule.suffixTree, host);
        for (j = 0; j < rule.networks.length && !matched; j++) matched = _tpInNet(address, rule.networks[j]);
        if (!address) {
            if (!matched) matched = _tpKeyword(rule.keywordIndex, host);
            for (j = 0; j < rule.regexes.length && !matched; j++) matched = rule.regexes[j].test(host);
        }
        if (!rule.hasNames && !rule.networks.length && rule.ports.length) matched = true;
        if (matched) return rule.action === "direct" ? "DIRECT" : _tpProxy;
    }
    return _tpDefault === "direct" ? "DIRECT" : _tpProxy;
}
'''


def generate_pac(routing: dict | Router, host: str, port: int) -> str:
    """Return a credential-free PAC compiled from the same validated rules.

    DNS-dependent routing is rejected instead of silently disagreeing with the
    Python proxy. ``host`` must identify its loopback listener, not an upstream.
    """
    router = routing if isinstance(routing, Router) else Router(routing)
    if router.resolve_domains:
        raise ValueError("Chrome PAC requires routing.resolve_domains=false; CIDRs match literal IPs only")
    host = normalize_host(host)
    if host != "localhost" and not ipaddress.ip_address(host).is_loopback:
        raise ValueError("PAC proxy host must be localhost or a loopback IP")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("PAC proxy port must be an integer between 1 and 65535")
    endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    def full_key(domain):
        try:
            return "ip:" + ",".join(map(str, ipaddress.ip_address(domain).packed))
        except ValueError:
            return "domain:" + domain

    rules = [{
        "action": rule.action,
        "full": {full_key(domain): True for domain in sorted(rule.domains)},
        "suffixTree": rule.suffix_index.root,
        "hasNames": bool(rule.domains or rule.suffixes or rule.keywords or rule.regexes),
        "networks": [[list(network.network_address.packed), network.prefixlen] for network in rule.networks],
        "ports": sorted(rule.ports),
        "keywordIndex": ({"edges": rule.keyword_index.edges, "failure": rule.keyword_index.failure,
                          "output": rule.keyword_index.output} if rule.keyword_index else None),
        "regexes": [pattern.pattern for pattern in rule.regexes],
    } for rule in router.rules]
    return ("// Generated from routing JSON; edit that JSON, not this PAC.\n"
            + "var _tpRules = " + json.dumps(rules, ensure_ascii=True, separators=(",", ":")) + ";\n"
            + "for (var _ri=0; _ri<_tpRules.length; _ri++) { for (var _rj=0; _rj<_tpRules[_ri].regexes.length; _rj++) "
              "_tpRules[_ri].regexes[_rj]=new RegExp(_tpRules[_ri].regexes[_rj]); }\n"
            + "var _tpDefault = " + json.dumps(router.default) + ";\n"
            + "var _tpProxy = " + json.dumps("PROXY " + endpoint) + ";\n"
            + "var _tpProxyPort = " + str(port) + ";\n" + _SCRIPT)

"""Strict VLESS configuration with optional Vision/TLS and ordered upstreams."""
from __future__ import annotations

import ipaddress
import json
import math
import os
import re
from uuid import UUID
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .routing import Router, normalize_host


def object_value(value: Any, name: str, allowed: set[str]) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"Unknown {name} setting(s): {', '.join(sorted(unknown))}")
    return value


def integer(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}")
    return value


def duration(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive number")
    try:
        value = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} must be a positive finite number") from exc
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive finite number")
    return value


def ca_path(value: Any, parent: Path, name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a filename or null")
    result = Path(value).expanduser()
    if not result.is_absolute():
        result = parent / result
    result = result.resolve()
    if not result.is_file():
        raise ValueError(f"{name} does not exist")
    return str(result)


@dataclass(frozen=True, slots=True)
class ListenConfig:
    host: str = "127.0.0.1"
    port: int = 8099


@dataclass(frozen=True, slots=True)
class TLSConfig:
    server_name: str
    ca_file: str | None = None
    alpn: tuple[str, ...] = ()
    enabled: bool = True


@dataclass(frozen=True, slots=True)
class VlessConfig:
    host: str
    port: int
    uuid: str = field(repr=False)
    tls: TLSConfig
    name: str = ""
    flow: str = "xtls-rprx-vision"
    fingerprint: str = "python"
    udp: bool = False

    @property
    def vision(self) -> bool:
        """One canonical flow value also serves legacy Python callers."""
        return self.flow == "xtls-rprx-vision"


@dataclass(frozen=True, slots=True)
class HealthCheckConfig:
    enabled: bool = True
    host: str = "www.cloudflare.com"
    port: int = 443
    timeout: float = 8.0
    interval: float = 60.0
    ca_file: str | None = None


@dataclass(frozen=True, slots=True)
class FailoverConfig:
    cooldown: float = 30.0
    health_check: HealthCheckConfig = field(default_factory=HealthCheckConfig)


@dataclass(frozen=True, slots=True)
class Timeouts:
    connect: float = 15.0
    headers: float = 15.0
    idle: float = 300.0


@dataclass(frozen=True, slots=True)
class Limits:
    header_bytes: int = 65536
    max_connections: int = 2048


@dataclass(frozen=True, slots=True)
class AppConfig:
    listen: ListenConfig
    server: VlessConfig
    routing: dict
    timeouts: Timeouts = field(default_factory=Timeouts)
    limits: Limits = field(default_factory=Limits)
    log_level: str = "INFO"
    servers: tuple[VlessConfig, ...] = ()
    failover: FailoverConfig = field(default_factory=FailoverConfig)
    routing_file: str | None = None
    prepared_router: Router | None = field(default=None, repr=False, compare=False)


def parse_server(value: Any, parent: Path, index: int) -> VlessConfig:
    label = f"servers[{index}]"
    remote = object_value(value, label, {
        "name", "host", "server", "port", "uuid", "uuid_env", "tls", "type",
        "network", "flow", "vision", "servername", "client-fingerprint", "client_fingerprint", "udp", "alpn",
    })
    if remote.get("type", "vless") != "vless":
        raise ValueError("Only VLESS nodes are supported")
    if remote.get("network", "tcp") not in ("tcp", "raw"):
        raise ValueError("Only TCP transport is supported")
    if "host" in remote and "server" in remote:
        raise ValueError("Use only one of host or server")
    host = normalize_host(remote.get("host", remote.get("server", "")))
    port = integer(remote.get("port", 443), f"{label}.port", 1, 65535)
    name = remote.get("name", f"server-{index + 1}")
    if not isinstance(name, str) or not name or len(name) > 200 or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError(f"{label}.name must be a non-empty label without control characters")
    if ("uuid" in remote) == ("uuid_env" in remote):
        raise ValueError(f"Set exactly one of {label}.uuid or {label}.uuid_env")
    if "uuid_env" in remote:
        env_name = remote["uuid_env"]
        if not isinstance(env_name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", env_name):
            raise ValueError(f"{label}.uuid_env must be an environment variable name")
        identifier = os.environ.get(env_name)
    else:
        identifier = remote["uuid"]
    try:
        identifier = str(UUID(identifier))
    except (ValueError, TypeError, AttributeError):
        raise ValueError(f"{label}.uuid must be a valid UUID (value omitted)") from None
    flow = remote.get("flow", "xtls-rprx-vision")
    if flow not in ("", "xtls-rprx-vision"):
        raise ValueError("Supported flow values: empty string or xtls-rprx-vision")
    if "vision" in remote:
        if not isinstance(remote["vision"], bool):
            raise ValueError(f"{label}.vision must be a boolean")
        selected_flow = "xtls-rprx-vision" if remote["vision"] else ""
        if "flow" in remote and flow != selected_flow:
            raise ValueError(f"{label}.vision conflicts with flow; use one setting or make them agree")
        flow = selected_flow
    if "client_fingerprint" in remote and "client-fingerprint" in remote:
        raise ValueError("Set only one client_fingerprint spelling")
    fingerprint = remote.get("client_fingerprint", remote.get("client-fingerprint", "python"))
    if fingerprint not in ("python", "chrome"):
        raise ValueError("client-fingerprint supports python or chrome (compatibility hint only)")
    udp = remote.get("udp", False)
    if not isinstance(udp, bool):
        raise ValueError("udp must be a boolean; the HTTP listener only forwards TCP")
    tls_value = remote.get("tls", True)
    if isinstance(tls_value, bool):
        tls_value = {"enabled": tls_value, "server_name": remote.get("servername", host), "alpn": remote.get("alpn", [])}
    elif not isinstance(tls_value, dict):
        raise ValueError("tls must be a boolean or settings object")
    tls = object_value(tls_value, f"{label}.tls", {"enabled", "server_name", "ca_file", "alpn"})
    tls_enabled = tls.get("enabled", True)
    if not isinstance(tls_enabled, bool):
        raise ValueError(f"{label}.tls.enabled must be a boolean")
    if flow and not tls_enabled:
        raise ValueError("Vision requires TLS; set vision=false (or flow='') for plain VLESS/TCP")
    name_value = tls.get("server_name")
    if name_value is not None and (not isinstance(name_value, str) or not name_value):
        raise ValueError(f"{label}.tls.server_name must be a hostname or null")
    server_name = normalize_host(name_value if name_value is not None else host)
    protocols = tls.get("alpn", [])
    if not isinstance(protocols, list) or any(
        not isinstance(p, str) or not 1 <= len(p) <= 255 or not p.isascii()
        or any(ord(c) < 33 or ord(c) == 127 for c in p) for p in protocols
    ):
        raise ValueError(f"{label}.tls.alpn must be an array of non-empty ASCII protocol names")
    return VlessConfig(host, port, identifier, TLSConfig(
        server_name, ca_path(tls.get("ca_file"), parent, f"{label}.tls.ca_file"), tuple(protocols), tls_enabled
    ), name, flow, fingerprint, udp)


def load_config(path: str | Path) -> AppConfig:
    config_path = Path(path).expanduser().resolve()
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON at line {exc.lineno}, column {exc.colno}") from exc
    root = object_value(raw, "root", {
        "listen", "server", "servers", "failover", "routing", "routing_file", "timeouts", "limits", "log_level"
    })
    listen = object_value(root.get("listen", {}), "listen", {"host", "port"})
    listen_host = normalize_host(listen.get("host", "127.0.0.1"))
    if listen_host != "localhost":
        try:
            local = ipaddress.ip_address(listen_host)
        except ValueError as exc:
            raise ValueError("listen.host must be localhost or a loopback IP") from exc
        if not local.is_loopback:
            raise ValueError("listen.host must be a loopback address; this is a local proxy")
    listen_config = ListenConfig(listen_host, integer(listen.get("port", 8099), "listen.port", 0, 65535))
    if ("server" in root) == ("servers" in root):
        raise ValueError("Set exactly one of server or servers")
    values = root["servers"] if "servers" in root else [root["server"]]
    if not isinstance(values, list) or not 1 <= len(values) <= 16:
        raise ValueError("servers must contain between 1 and 16 server objects")
    servers = tuple(parse_server(value, config_path.parent, index) for index, value in enumerate(values))
    if len({server.name for server in servers}) != len(servers):
        raise ValueError("Server names must be unique")
    failover = object_value(root.get("failover", {}), "failover", {"cooldown", "health_check"})
    health = object_value(failover.get("health_check", {}), "failover.health_check", {
        "enabled", "host", "port", "timeout", "interval", "ca_file"
    })
    enabled = health.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError("failover.health_check.enabled must be a boolean")
    health_config = HealthCheckConfig(
        enabled=enabled,
        host=normalize_host(health.get("host", "www.cloudflare.com")),
        port=integer(health.get("port", 443), "failover.health_check.port", 1, 65535),
        timeout=duration(health.get("timeout", 8), "failover.health_check.timeout"),
        interval=duration(health.get("interval", 60), "failover.health_check.interval"),
        ca_file=ca_path(health.get("ca_file"), config_path.parent, "failover.health_check.ca_file"),
    )
    routing_file = None
    if "routing_file" in root:
        if "routing" in root:
            raise ValueError("Set only one of routing or routing_file")
        filename = root["routing_file"]
        if not isinstance(filename, str) or not filename.strip():
            raise ValueError("routing_file must be a non-empty filename")
        route_path = Path(filename).expanduser()
        if not route_path.is_absolute():
            route_path = config_path.parent / route_path
        route_path = route_path.resolve()
        try:
            routing = json.loads(route_path.read_text(encoding="utf-8-sig"))
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Invalid routing_file JSON at line {exc.lineno}, column {exc.colno}"
            ) from exc
        except (OSError, UnicodeError) as exc:
            raise ValueError(f"Cannot read routing_file: {route_path}") from exc
        routing_file = str(route_path)
    else:
        routing = root.get("routing", {})
    # Resolve external lists relative to the routing file (or inline config).
    # Store the expanded snapshot so HTTP routing and PAC cannot disagree if
    # geosite.dat is updated while this process is running.
    prepared_router = Router(routing, base_dir=Path(routing_file).parent if routing_file else config_path.parent)
    routing = prepared_router.config
    timeouts = object_value(root.get("timeouts", {}), "timeouts", {"connect", "headers", "idle"})
    limits = object_value(root.get("limits", {}), "limits", {"header_bytes", "max_connections"})
    level = root.get("log_level", "INFO")
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR"):
        raise ValueError("log_level must be DEBUG, INFO, WARNING, or ERROR")
    return AppConfig(
        listen=listen_config, server=servers[0], servers=servers, routing=routing,
        failover=FailoverConfig(duration(failover.get("cooldown", 30), "failover.cooldown"), health_config),
        timeouts=Timeouts(**{k: duration(timeouts.get(k, v), f"timeouts.{k}")
                             for k, v in {"connect": 15, "headers": 15, "idle": 300}.items()}),
        limits=Limits(
            integer(limits.get("header_bytes", 65536), "limits.header_bytes", 1024, 1048576),
            integer(limits.get("max_connections", 2048), "limits.max_connections", 1, 10000),
        ),
        log_level=level, routing_file=routing_file, prepared_router=prepared_router,
    )


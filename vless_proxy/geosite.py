"""Read V2Ray/Xray GeoSiteList protobuf data using only the standard library.

The official compiled dlc.dat already resolves source includes, attributes and
affiliations. No Go compiler, protobuf package, or Xray executable is needed.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import logging

MAX_BYTES = 64 * 1024 * 1024
KINDS = {0: "domain_keywords", 1: "domain_regexes", 2: "domain_suffixes", 3: "domains"}


def _varint(data: memoryview, offset: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 70, 7):
        if offset >= len(data):
            raise ValueError("Truncated GeoSite protobuf varint")
        byte = data[offset]
        offset += 1
        if shift == 63 and byte > 1:
            raise ValueError("Overflow in GeoSite protobuf varint")
        value |= (byte & 127) << shift
        if byte < 128:
            return value, offset
    raise ValueError("Invalid GeoSite protobuf varint")


def fields(data: bytes | memoryview):
    data = memoryview(data)
    offset = 0
    while offset < len(data):
        tag, offset = _varint(data, offset)
        number, wire = tag >> 3, tag & 7
        if not 1 <= number < 2 ** 29:
            raise ValueError("Invalid GeoSite protobuf field number")
        if wire == 0:
            value, offset = _varint(data, offset)
        elif wire in (1, 2, 5):
            if wire == 2:
                size, offset = _varint(data, offset)
            else:
                size = 8 if wire == 1 else 4
            end = offset + size
            if end > len(data):
                raise ValueError("Truncated GeoSite protobuf field")
            value, offset = data[offset:end], end
        else:
            raise ValueError("Unsupported GeoSite protobuf wire type")
        yield number, wire, value


def _text(value: memoryview) -> str:
    try:
        return bytes(value).decode("utf-8")
    except UnicodeError as exc:
        raise ValueError("Invalid UTF-8 in GeoSite database") from exc


@dataclass(frozen=True, slots=True)
class Domain:
    kind: int
    value: str
    attributes: frozenset[str]


class GeoSite:
    def __init__(self, data: bytes):
        if not data or len(data) > MAX_BYTES:
            raise ValueError("GeoSite database must contain 1 byte to 64 MiB")
        self.groups: dict[str, memoryview] = {}
        for number, wire, site in fields(data):
            if number != 1:
                continue
            if wire != 2:
                raise ValueError("Invalid GeoSiteList entry")
            name = None
            for field, kind, value in fields(site):
                if field == 1:
                    if kind != 2:
                        raise ValueError("Invalid GeoSite group name")
                    name = _text(value).lower()
            if not name or name in self.groups:
                raise ValueError("Missing or duplicate GeoSite group name")
            self.groups[name] = site
        if not self.groups:
            raise ValueError("No groups found in GeoSite database")
        self._decoded: dict[str, tuple[Domain, ...]] = {}

    @classmethod
    def load(cls, path: Path) -> GeoSite:
        with path.open("rb") as stream:
            return cls(stream.read(MAX_BYTES + 1))

    def select(self, reference: str) -> tuple[Domain, ...]:
        if not isinstance(reference, str):
            raise ValueError("geosite entries must be strings")
        name, *attributes = reference.removeprefix("geosite:").lower().split("@")
        if not name or any(not attr or not re.fullmatch(r"!?[a-z0-9_-]+", attr) for attr in attributes):
            raise ValueError("Invalid geosite group/attribute reference")
        if name not in self.groups:
            raise ValueError(f"GeoSite group not found: {name}")
        if name not in self._decoded:
            entries = []
            for number, wire, encoded in fields(self.groups[name]):
                if number != 2:
                    continue
                if wire != 2:
                    raise ValueError("Invalid GeoSite domain entry")
                domain_type, text, attrs = 0, None, set()
                for field, kind, value in fields(encoded):
                    if field == 1:
                        if kind != 0:
                            raise ValueError("Invalid GeoSite domain type")
                        domain_type = value
                    elif field == 2:
                        if kind != 2:
                            raise ValueError("Invalid GeoSite domain value")
                        text = _text(value)
                    elif field == 3:
                        if kind != 2:
                            raise ValueError("Invalid GeoSite domain attribute")
                        for attr_field, attr_kind, attr_value in fields(value):
                            if attr_field == 1:
                                if attr_kind != 2:
                                    raise ValueError("Invalid GeoSite attribute key")
                                attrs.add(_text(attr_value).lower())
                if domain_type not in KINDS or not text:
                    raise ValueError("Unknown GeoSite domain type or empty value")
                entries.append(Domain(domain_type, text, frozenset(attrs)))
            self._decoded[name] = tuple(entries)
        selected = tuple(entry for entry in self._decoded[name] if all(
            attr[1:] not in entry.attributes if attr.startswith("!") else attr in entry.attributes
            for attr in attributes))
        if not selected:
            raise ValueError(f"GeoSite selection is empty: {reference}")
        return selected


def expand_geosite(config: dict, base_dir: Path | None = None) -> dict:
    """Freeze lists into ordinary rules once at config load, also used by PAC."""
    if not isinstance(config, dict):
        raise ValueError("routing must be a JSON object")
    rules = config.get("rules", [])
    if not isinstance(rules, list):
        raise ValueError("routing.rules must be a list")
    filename = config.get("geosite_file")
    if "geosite_file" in config and (not isinstance(filename, str) or not filename):
        raise ValueError("routing.geosite_file must be a filename")
    database = None
    expanded = []
    requested = []
    for rule in rules:
        if isinstance(rule, dict) and "geosite" in rule:
            refs = rule["geosite"]
            if not isinstance(refs, list) or not refs or any(not isinstance(ref, str) for ref in refs):
                raise ValueError("rule.geosite must be a non-empty list of group names")
            requested.extend(refs)
    for rule in rules:
        if not isinstance(rule, dict) or "geosite" not in rule:
            expanded.append(rule)
            continue
        refs = rule["geosite"]
        if not isinstance(refs, list) or not refs or any(not isinstance(ref, str) for ref in refs):
            raise ValueError("rule.geosite must be a non-empty list of group names")
        if not filename:
            raise ValueError("routing.geosite_file is required for geosite rules")
        if database is None:
            path = Path(filename).expanduser()
            if not path.is_absolute():
                path = (base_dir or Path.cwd()) / path
            try:
                try:
                    database = GeoSite.load(path)
                except FileNotFoundError:
                    from .geosite_update import update
                    logger = logging.getLogger("vless_proxy")
                    logger.warning("GeoSite file missing: %s; downloading latest GitHub release", path)
                    try:
                        update(path, list(dict.fromkeys(requested)), only_if_missing=True)
                    except (OSError, ValueError) as exc:
                        raise ValueError(f"Automatic GeoSite download failed for {path}: {exc}") from exc
                    database = GeoSite.load(path)
                    logger.info("GeoSite database available: %s", path)
            except OSError as exc:
                raise ValueError(f"Cannot read geosite_file: {path}") from exc
        item = {key: value for key, value in rule.items() if key != "geosite"}
        for reference in refs:
            for entry in database.select(reference):
                key = KINDS[entry.kind]
                existing = item.get(key, [])
                if not isinstance(existing, list) or any(not isinstance(v, str) for v in existing):
                    raise ValueError(f"{key} must be a list of strings")
                # Never mutate the caller's original routing lists.
                if item.get(key) is rule.get(key) or key not in item:
                    item[key] = list(existing)
                item[key].append(entry.value)
        for key in KINDS.values():
            if key in item:
                item[key] = list(dict.fromkeys(item[key]))
        expanded.append(item)
    result = {key: value for key, value in config.items() if key != "geosite_file"}
    result["rules"] = expanded
    return result


def compile_domain_regex(pattern: str) -> re.Pattern:
    """Accept a conservative ASCII regex subset shared by Go, Python and ES5.

    Unsupported RE2 constructs fail explicitly instead of silently producing a
    different PAC policy. Quantified groups are rejected to avoid nested-repeat
    backtracking in Python/JavaScript (the source engine RE2 does not backtrack).
    """
    if not pattern or len(pattern) > 1024 or not pattern.isascii() or any(ord(c) < 32 for c in pattern):
        raise ValueError("Domain regex must contain 1–1024 printable ASCII characters")
    if re.search(r"\(\?(?!:)|\)[*+{?]|\\[^dDsSwW.\-+*?^$|()\[\]{}\\/]", pattern):
        raise ValueError(f"Domain regex is outside the portable Python/PAC subset: {pattern}")
    try:
        return re.compile(pattern, re.ASCII)
    except re.error as exc:
        raise ValueError(f"Invalid domain regex: {pattern}") from exc

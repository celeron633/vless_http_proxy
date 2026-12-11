"""Download and verify the official v2fly dlc.dat; atomically update local rules."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
from urllib.request import Request, urlopen

from .geosite import GeoSite, MAX_BYTES, KINDS

REPO = "v2fly/domain-list-community"


def download(url: str, limit: int) -> bytes:
    with urlopen(Request(url, headers={"User-Agent": "python-vless-geosite"}), timeout=45) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("GeoSite download exceeds size limit")
    return data


def update(output: Path, groups: list[str], tag: str | None = None, *, only_if_missing: bool = False) -> dict:
    if tag is None:
        release = json.loads(download(f"https://api.github.com/repos/{REPO}/releases/latest", 1024 * 1024))
        if not isinstance(release, dict):
            raise ValueError("Invalid GitHub release response")
        tag = release.get("tag_name")
    if not isinstance(tag, str) or not re.fullmatch(r"[a-zA-Z0-9._-]+", tag):
        raise ValueError("Invalid release tag")
    base = f"https://github.com/{REPO}/releases/download/{tag}"
    parts = download(base + "/dlc.dat.sha256sum", 4096).decode("ascii").split()
    checksum = parts[0].lower() if parts else ""
    if not re.fullmatch(r"[0-9a-f]{64}", checksum):
        raise ValueError("Invalid GeoSite checksum file")
    data = download(base + "/dlc.dat", MAX_BYTES)
    if hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError("GeoSite SHA-256 mismatch; existing database was not changed")
    from .routing import Router

    database = GeoSite(data)
    counts = {}
    for group in groups:
        entries = database.select(group)
        rule = {"action": "proxy"}
        for entry in entries:
            rule.setdefault(KINDS[entry.kind], []).append(entry.value)
        Router({"rules": [rule]})
        counts[group] = len(entries)
    metadata = {"repository": REPO, "release": tag, "sha256": checksum,
                "downloaded_at": datetime.now(timezone.utc).isoformat(), "bytes": len(data),
                "available_groups": len(database.groups), "validated_groups": counts,
                "source": base + "/dlc.dat"}
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(f".{output.name}.{secrets.token_hex(8)}.tmp")
    try:
        temporary.write_bytes(data)
        if only_if_missing:
            try:
                # Publish the fully verified file atomically without replacing
                # a database another concurrent startup has already installed.
                os.link(temporary, output)
            except FileExistsError:
                return metadata | {"installed": False}
        else:
            temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    output.with_suffix(output.suffix + ".json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    return metadata


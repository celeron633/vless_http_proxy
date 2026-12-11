"""Import VLESS TCP/TLS nodes into the original Trojan-style JSON structure."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from vless_proxy.config import load_config


def read_nodes(path: Path, name: str | None = None) -> list[dict]:
    try:
        import yaml
    except ImportError:
        raise ValueError("Install requirements-import.txt to import YAML; runtime needs no packages") from None
    if path.stat().st_size > 5 * 1024 * 1024:
        raise ValueError("YAML exceeds 5 MiB")
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except yaml.YAMLError:
        raise ValueError("Invalid YAML (credential-containing source omitted)") from None
    items = document.get("proxies", [document]) if isinstance(document, dict) else document
    if not isinstance(items, list):
        raise ValueError("Expected Clash proxies, a list of nodes, or one node")
    nodes = []
    for item in items:
        if not isinstance(item, dict) or item.get("type") != "vless":
            continue
        if name is not None and item.get("name") != name:
            continue
        if (item.get("network", "tcp") not in ("tcp", "raw") or not isinstance(item.get("tls", False), bool)
                or item.get("reality-opts") or item.get("ws-opts") or item.get("grpc-opts")):
            raise ValueError("Selected node requires unsupported transport; only TCP with optional TLS is supported")
        if item.get("skip-cert-verify", False):
            raise ValueError("Certificate verification cannot be disabled")
        if item.get("encryption", "none") != "none" or item.get("packet-encoding") not in (None, "xudp"):
            raise ValueError("Unsupported VLESS encryption or packet encoding")
        flow = item.get("flow", "")
        if flow not in ("", "xtls-rprx-vision"):
            raise ValueError("Unsupported VLESS flow")
        nodes.append({"name": item.get("name", f"node-{len(nodes) + 1}"),
                      "host": item.get("server"), "port": item.get("port", 443),
                      "uuid": item.get("uuid"), "vision": flow == "xtls-rprx-vision",
                      "tls": {"server_name": item.get("servername") or item.get("sni") or item.get("server"),
                              "ca_file": None, "alpn": item.get("alpn", [])} if item.get("tls", False) else False,
                      "client_fingerprint": item.get("client-fingerprint", "python"),
                      "udp": item.get("udp", False)})
    if not 1 <= len(nodes) <= 16:
        raise ValueError("Expected 1–16 matching VLESS nodes; narrow selection with --name")
    return nodes


def import_config(source: Path, output: Path, *, name=None, force=False) -> int:
    nodes = read_nodes(source, name)
    document = {"listen": {"host": "127.0.0.1", "port": 8099},
                "routing_file": str(ROOT / "routing.json")}
    if output.exists():
        if not force:
            raise ValueError("Output exists; --force backs up and replaces only node settings")
        document = json.loads(output.read_text(encoding="utf-8-sig"))
    document.pop("server", None)
    document.pop("servers", None)
    document["server" if len(nodes) == 1 else "servers"] = nodes[0] if len(nodes) == 1 else nodes
    temporary = output.with_name(f".{output.name}.{secrets.token_hex(8)}.importing")
    try:
        temporary.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        load_config(temporary)
        if output.exists():
            backups = output.parent / "backups"
            backups.mkdir(exist_ok=True)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            shutil.copy2(output, backups / f"config-{stamp}.json")
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    return len(nodes)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("yaml_file", type=Path)
    parser.add_argument("--name", help="Exact node name")
    parser.add_argument("--output", type=Path, default=ROOT / "config.json")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    try:
        count = import_config(args.yaml_file, args.output.resolve(), name=args.name, force=args.force)
        print(f"Imported {count} node(s); UUIDs omitted. Chrome fingerprint is a hint only; HTTP ingress is TCP-only.")
        return 0
    except (ValueError, OSError) as exc:
        print(f"Import failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

"""Download and verify the official v2fly dlc.dat; atomically update local rules."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from vless_proxy.geosite_update import update

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "rules/geosite.dat")
    parser.add_argument("--groups", nargs="+", default=["openai", "cursor", "xai", "intercom"], help="Validate selected groups before replacing the database")
    parser.add_argument("--tag", help="Pin a release; default is latest")
    args = parser.parse_args()
    try:
        print(json.dumps(update(args.output.resolve(), args.groups, args.tag), indent=2))
        print("Restart the proxy and reload browser PAC to apply the new snapshot.")
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"GeoSite update failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

"""Download a pinned, SHA-256 verified Windows Xray TEST SERVER (not a runtime dependency)."""
from __future__ import annotations

import hashlib
from pathlib import Path
from urllib.request import urlopen, Request
from zipfile import ZipFile

VERSION = "v26.11.9"
SHA256 = "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d"
URL = f"https://github.com/XTLS/Xray-core/releases/download/{VERSION}/Xray-windows-64.zip"
ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    vendor = ROOT / "interop/vendor"
    vendor.mkdir(parents=True, exist_ok=True)
    archive = vendor / "Xray-windows-64.zip"
    if not archive.is_file() or hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256:
        temporary = archive.with_suffix(".downloading")
        try:
            with urlopen(Request(URL, headers={"User-Agent": "python-vless-interop"}), timeout=60) as response:
                with temporary.open("wb") as output:
                    while chunk := response.read(1024 * 1024):
                        output.write(chunk)
            if hashlib.sha256(temporary.read_bytes()).hexdigest() != SHA256:
                raise ValueError("Xray archive SHA-256 mismatch")
            temporary.replace(archive)
        finally:
            temporary.unlink(missing_ok=True)
    destination = vendor / f"xray-{VERSION}"
    destination.mkdir(exist_ok=True)
    with ZipFile(archive) as bundle:
        for name in ("xray.exe", "LICENSE"):
            (destination / name).write_bytes(bundle.read(name))
    print(f"Verified test server: {destination / 'xray.exe'}")


if __name__ == "__main__":
    main()

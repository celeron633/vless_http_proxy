"""Open ChatGPT in a dedicated Chrome profile using the local generated PAC."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from urllib.request import ProxyHandler, build_opener

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vless_proxy.config import load_config
from vless_proxy.pac import generate_pac


def find_chrome(explicit: str | Path | None = None) -> Path:
    if explicit is not None:
        candidate = Path(explicit).expanduser().resolve()
        if not candidate.is_file():
            raise FileNotFoundError("Chrome executable does not exist; check --chrome-path")
        return candidate
    for variable in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
        base = os.environ.get(variable)
        if base:
            candidate = Path(base) / "Google" / "Chrome" / "Application" / "chrome.exe"
            if candidate.is_file():
                return candidate.resolve()
    raise FileNotFoundError("Google Chrome was not found; provide --chrome-path")


def ensure_proxy(config_path: Path) -> dict:
    completed = subprocess.run(
        [sys.executable, str(ROOT / "manage.py"), "start", "--config", str(config_path)],
        cwd=str(ROOT), capture_output=True, text=True, timeout=30,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    try:
        state = json.loads(completed.stdout)
    except (json.JSONDecodeError, TypeError) as exc:
        raise RuntimeError("Proxy manager did not return a valid status") from exc
    if completed.returncode or not isinstance(state, dict) or state.get("running") is not True:
        message = state.get("error") if isinstance(state, dict) else None
        raise RuntimeError(message or "Could not start the local proxy")
    if state.get("responsive") is False:
        raise RuntimeError("The existing proxy is not responding; inspect status-proxy.cmd and daily logs")
    return state


def pac_address(config, state: dict) -> str:
    host, port = state.get("host"), state.get("port")
    if not isinstance(host, str) or isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise RuntimeError("Proxy manager returned an invalid listener")
    if host != "localhost":
        try:
            if not ipaddress.ip_address(host).is_loopback:
                raise ValueError
        except ValueError as exc:
            raise RuntimeError("Proxy listener must use a loopback address") from exc
    if (config.listen.host != "localhost" and host != config.listen.host) or (config.listen.port and port != config.listen.port):
        raise RuntimeError("A proxy with different listener settings is running; stop it before using this config")
    authority = "[" + host + "]" if ":" in host else host
    return "http://" + authority + ":" + str(port) + "/chatgpt.pac"


def verify_pac(url: str) -> bytes:
    # PAC retrieval must never follow inherited HTTP_PROXY / HTTPS_PROXY.
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(url, timeout=5) as response:
            if response.status != 200 or response.geturl() != url:
                raise RuntimeError("Local PAC endpoint did not return HTTP 200 at its expected address")
            content_type = response.headers.get_content_type()
            if content_type not in ("application/x-ns-proxy-autoconfig", "application/x-javascript-config"):
                raise RuntimeError("Local endpoint did not return a PAC content type")
            body = response.read(1048577)
    except OSError as exc:
        raise RuntimeError("Cannot load the local PAC; restart the proxy to load the latest version") from exc
    if len(body) > 1048576 or not re.search(rb"function\s+FindProxyForURL\s*\(", body):
        raise RuntimeError("Local endpoint did not return a valid PAC script")
    return body


def save_pac(body: bytes) -> None:
    destination = ROOT / "chatgpt.pac"
    temporary = destination.with_name(destination.name + "." + secrets.token_hex(8) + ".tmp")
    try:
        temporary.write_bytes(body)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def browser_command(chrome_path: Path, profile_dir: Path, pac_url: str) -> list[str]:
    return [
        str(chrome_path),
        "--user-data-dir=" + str(profile_dir),
        "--proxy-pac-url=" + pac_url,
        "--no-first-run",
        "--no-default-browser-check",
        "--new-window",
        "https://chatgpt.com/",
    ]


def launch(config_path: Path, chrome_path: str | Path | None = None,
           profile_dir: Path | None = None, *, prepare_only: bool = False) -> list[str]:
    config_path = Path(config_path).expanduser().resolve()
    config = load_config(config_path)
    chrome = find_chrome(chrome_path)
    profile_dir = Path(profile_dir or ROOT / "chrome-profile").expanduser().resolve()
    state = ensure_proxy(config_path)
    pac_url = pac_address(config, state)
    body = verify_pac(pac_url)
    expected = generate_pac(config.routing, state["host"], state["port"]).encode("utf-8")
    if body != expected:
        raise RuntimeError("Routing settings differ from the running proxy. Run stop-proxy.cmd, then start-proxy.cmd, and reopen this launcher")
    save_pac(body)
    command = browser_command(chrome, profile_dir, pac_url)
    if not prepare_only:
        subprocess.Popen(command, cwd=str(ROOT), stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return command


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "config.json")
    parser.add_argument("--chrome-path", type=Path)
    parser.add_argument("--profile-dir", type=Path, default=ROOT / "chrome-profile")
    parser.add_argument("--prepare-only", action="store_true", help="Prepare proxy/PAC and print Chrome arguments without opening a browser")
    args = parser.parse_args(argv)
    try:
        command = launch(args.config, args.chrome_path, args.profile_dir, prepare_only=args.prepare_only)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print("ChatGPT browser was not opened: " + str(exc), file=sys.stderr)
        return 2
    if args.prepare_only:
        print(json.dumps({"prepared": True, "chrome_arguments": command}, ensure_ascii=True))
    else:
        print("Opened ChatGPT in its dedicated Chrome profile using the local PAC.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

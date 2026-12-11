from __future__ import annotations

import argparse
import asyncio
import logging
import os
from pathlib import Path
import sys

from .config import load_config
from .logging_setup import configure_logging
from .runtime import ManagedRuntime
from .server import ProxyServer

ROOT = Path(__file__).resolve().parents[1]
LOG = logging.getLogger("vless_proxy")


async def serve(config, runtime=None) -> None:
    proxy = ProxyServer(config)
    try:
        listener = await proxy.start()
        if runtime is not None:
            runtime.publish([sock.getsockname() for sock in listener.sockets])
            LOG.info("Background proxy ready pid=%s", os.getpid())
            await runtime.wait_for_stop()
            LOG.info("Graceful stop requested")
        else:
            await listener.serve_forever()
    finally:
        await proxy.close()
        # Keep the owned state until the Runner and its executor have exited;
        # another start must not confuse "shutting down" with "already stopped".
        LOG.info("Proxy stopped")


def main() -> int:
    parser = argparse.ArgumentParser(description="Local HTTP proxy with direct / VLESS TCP/TLS routing and optional Vision (Python 3.11+)")
    parser.add_argument("--config", default="config.json", help="JSON configuration file")
    parser.add_argument("--check", action="store_true", help="Validate config/TLS without connecting to nodes; downloads missing GeoSite data")
    parser.add_argument("--log-dir", type=Path, default=ROOT / "logs", help="Daily Hong Kong date log directory")
    parser.add_argument("--no-console", action="store_true", help="Write operational logs only to daily files")
    parser.add_argument("--runtime-dir", type=Path, default=ROOT / ".runtime", help=argparse.SUPPRESS)
    parser.add_argument("--instance", help=argparse.SUPPRESS)
    args = parser.parse_args()
    runtime = None
    try:
        configure_logging(args.log_dir, console=not args.no_console)
        def uncaught(exc_type, exc_value, traceback):
            LOG.critical("Uncaught exception", exc_info=(exc_type, exc_value, traceback))
        sys.excepthook = uncaught
        config = load_config(args.config)
        logging.getLogger().setLevel(config.log_level)
        if args.check:
            from .upstreams import UpstreamPool
            UpstreamPool(config)
            LOG.info("Configuration and TLS trust settings are valid")
            if sys.stdout is not None:
                print("Configuration and TLS trust settings are valid.")
            return 0
        if args.instance:
            runtime = ManagedRuntime(args.runtime_dir, args.instance, args.config)
        LOG.info("Starting HTTP/VLESS proxy; daily log timezone=Asia/Hong_Kong")
        # Use Windows' default IOCP/Proactor loop; SelectSelector is limited
        # to 512 sockets, and each tunnel needs at least two of those.
        with asyncio.Runner() as runner:
            runner.run(serve(config, runtime))
    except KeyboardInterrupt:
        LOG.info("Stopped by Ctrl+C")
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        LOG.error("Configuration/startup error: %s", exc)
        if not args.no_console and sys.stderr is not None:
            print(f"Configuration/startup error: {exc}", file=sys.stderr)
        return 2
    except Exception:
        LOG.exception("Unexpected proxy failure")
        return 2
    finally:
        if runtime is not None:
            runtime.cleanup()
        logging.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


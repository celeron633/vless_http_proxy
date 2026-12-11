"""Async HTTP proxy lifecycle, routing, connection limits, and byte relay."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import time
from http import HTTPStatus

from .config import AppConfig
from .http import HTTPError, forward_body, read_request
from .routing import Router
from .pac import generate_pac
from .upstreams import UpstreamPool

LOG = logging.getLogger("vless_proxy")


async def close_writer(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    writer.close()
    try:
        async with asyncio.timeout(2):
            await writer.wait_closed()
    except (OSError, TimeoutError):
        writer.transport.abort()


async def send_error(writer: asyncio.StreamWriter, status: int, message: str) -> None:
    phrase = HTTPStatus(status).phrase
    body = f"{status} {phrase}\n{message}\n".encode("utf-8")
    writer.write((f"HTTP/1.1 {status} {phrase}\r\nContent-Type: text/plain; charset=utf-8\r\n"
                  f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode("ascii") + body)
    await writer.drain()


class Activity:
    def __init__(self, timeout: float):
        self.timeout = timeout
        self.last = time.monotonic()

    def touch(self) -> None:
        self.last = time.monotonic()

    async def watch(self) -> None:
        while True:
            remaining = self.timeout - (time.monotonic() - self.last)
            if remaining <= 0:
                raise TimeoutError("Proxy connection idle timeout")
            await asyncio.sleep(remaining)


class ProxyServer:
    def __init__(self, config: AppConfig):
        self.config = config
        prepared = config.prepared_router
        self.router = prepared if prepared is not None and prepared.config is config.routing else Router(config.routing)
        self.upstreams = UpstreamPool(config)
        self.tls = self.upstreams.contexts[0]
        self.server: asyncio.AbstractServer | None = None
        self._tasks: set[asyncio.Task] = set()
        self._closing = False
        self._pac: dict[tuple[str, int], bytes] = {}

    async def start(self) -> asyncio.AbstractServer:
        if self.server is not None:
            raise RuntimeError("Proxy server has already started")
        self.server = await asyncio.start_server(
            self._accept, self.config.listen.host, self.config.listen.port,
            limit=self.config.limits.header_bytes,
            backlog=min(self.config.limits.max_connections, 4096),
            start_serving=False,
        )
        for sock in self.server.sockets or ():
            address = sock.getsockname()
            try:
                self._pac[address[:2]] = generate_pac(self.router, address[0], address[1]).encode("utf-8")
            except ValueError as exc:
                LOG.warning("PAC unavailable: %s", exc)
            LOG.info("HTTP proxy listening on %s", sock.getsockname())
        LOG.info("Routing ready: %s rules, %s exact domains, %s suffixes, decision cache=%s",
                 len(self.router.rules), sum(len(r.domains) for r in self.router.rules),
                 sum(len(r.suffixes) for r in self.router.rules), self.router.route_cache_size)
        await self.server.start_serving()
        return self.server

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._closing:
            writer.close()
            return
        if len(self._tasks) >= self.config.limits.max_connections:
            writer.write(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            writer.close()
            return
        task = asyncio.create_task(self._handle(reader, writer), name="http-proxy-client")
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def close(self) -> None:
        self._closing = True
        if self.server is not None:
            self.server.close()
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if self.server is not None:
            await self.server.wait_closed()

    def _is_self(self, host: str, port: int) -> bool:
        if host != "localhost":
            try:
                if not ipaddress.ip_address(host).is_loopback:
                    return False
            except ValueError:
                return False
        return any(sock.getsockname()[1] == port for sock in (self.server.sockets or ()))

    async def _serve_pac(self, request, writer) -> None:
        if request.method not in ("GET", "HEAD"):
            raise HTTPError(405, "PAC endpoint supports GET and HEAD only")
        if request.chunked or request.content_length not in (None, 0):
            raise HTTPError(400, "PAC request must not have a body")
        address = writer.get_extra_info("sockname")
        body = self._pac.get(address[:2])
        if body is None:
            raise HTTPError(503, "Routing settings cannot be represented by a browser PAC")
        header = ("HTTP/1.1 200 OK\r\n"
                  "Content-Type: application/x-ns-proxy-autoconfig\r\n"
                  "Cache-Control: no-store, max-age=0\r\n"
                  "X-Content-Type-Options: nosniff\r\n"
                  f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n")
        writer.write(header.encode("ascii"))
        if request.method == "GET":
            writer.write(body)
        await writer.drain()
        LOG.info("Browser PAC served from shared routing rules")

    async def _relay(self, client_reader, client_writer, remote_reader, remote_writer, request,
                     activity: Activity) -> None:
        async def pump(reader, writer):
            while data := await reader.read(65536):
                activity.touch()
                writer.write(data)
                await writer.drain()
                activity.touch()

        async def upload():
            if request.is_connect:
                await pump(client_reader, remote_writer)
                if remote_writer.can_write_eof():
                    remote_writer.write_eof()
                    await remote_writer.drain()
            else:
                await forward_body(client_reader, remote_writer, request, activity.touch)

        async with asyncio.TaskGroup() as group:
            sending = group.create_task(upload(), name="proxy-upload")
            receiving = group.create_task(pump(remote_reader, client_writer), name="proxy-download")
            idle = group.create_task(activity.watch(), name="proxy-idle-watch")
            await receiving
            sending.cancel()
            idle.cancel()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        remote_writer = None
        committed = False
        peer = writer.get_extra_info("peername")
        try:
            request = await read_request(reader, self.config.limits.header_bytes, self.config.timeouts.headers)
            if (not request.is_connect and self._is_self(request.host, request.port)
                    and request.path.partition("?")[0] == "/chatgpt.pac"):
                await self._serve_pac(request, writer)
                committed = True
                return
            decision = await self.router.decide(request.host, request.port)
            LOG.info("%s %s %s:%s route=%s rule=%s", peer, request.method, request.host,
                     request.port, decision.action, decision.rule_index)
            if decision.action == "block":
                raise HTTPError(403, "Destination blocked by routing rule")
            if self._is_self(decision.host, request.port):
                raise HTTPError(403, "Proxy cannot connect to its own listener")
            if decision.action == "direct":
                async with asyncio.timeout(self.config.timeouts.connect):
                    remote_reader, remote_writer = await asyncio.open_connection(decision.host, request.port)
                    peer_address = remote_writer.get_extra_info("peername")
                    if peer_address and self._is_self(peer_address[0], peer_address[1]):
                        raise HTTPError(403, "Proxy cannot connect to its own listener")
            else:
                remote_reader, remote_writer = await self.upstreams.open(decision.host, request.port)
            activity = Activity(self.config.timeouts.idle)
            if request.is_connect:
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                committed = True
            else:
                remote_writer.write(request.upstream_header)
                await remote_writer.drain()
                # From here, an upstream response may be streaming concurrently.
                committed = True
            await self._relay(reader, writer, remote_reader, remote_writer, request, activity)
        except asyncio.CancelledError:
            raise
        except HTTPError as exc:
            if not committed:
                with contextlib.suppress(OSError):
                    await send_error(writer, exc.status, exc.message)
            LOG.warning("%s HTTP request rejected: %s", peer, exc.message)
        except TimeoutError:
            if not committed:
                with contextlib.suppress(OSError):
                    await send_error(writer, 504, "Connection or request timed out")
            LOG.warning("%s proxy timeout", peer)
        except (OSError, ValueError) as exc:
            if not committed:
                with contextlib.suppress(OSError):
                    await send_error(writer, 502, "Unable to establish the requested connection")
            LOG.warning("%s connection failed: %s", peer, exc)
        except ExceptionGroup as exc:
            # TaskGroup already cancels and joins the other relay tasks.
            LOG.debug("%s relay ended: %s", peer, exc)
        except Exception:
            LOG.exception("%s unexpected proxy error", peer)
            if not committed:
                with contextlib.suppress(OSError):
                    await send_error(writer, 500, "Internal proxy error")
        finally:
            try:
                await close_writer(remote_writer)
            finally:
                await close_writer(writer)

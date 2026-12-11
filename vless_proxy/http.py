"""HTTP/1.x inbound parsing and single-request forwarding.

CONNECT remains an opaque TCP tunnel. Ordinary HTTP requests are framed so
pipelined requests cannot bypass routing through the first request's channel.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .routing import normalize_host

TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
HOP_HEADERS = {b"connection", b"proxy-connection", b"proxy-authorization", b"proxy-authenticate",
               b"keep-alive", b"te", b"trailer", b"upgrade"}


class HTTPError(Exception):
    def __init__(self, status: int, message: str):
        self.status = status
        self.message = message
        super().__init__(message)


@dataclass(frozen=True)
class Request:
    method: str
    host: str
    port: int
    upstream_header: bytes
    content_length: int | None = None
    chunked: bool = False
    path: str = "/"

    @property
    def is_connect(self) -> bool:
        return self.method == "CONNECT"


def authority(value: str, default_port: int | None = None) -> tuple[str, int]:
    if not value or any(c.isspace() for c in value) or any(c in value for c in "/?#@\\"):
        raise HTTPError(400, "Invalid target authority")
    try:
        parsed = urlsplit("//" + value)
        host = parsed.hostname
        port = parsed.port
        if not host or (port is None and (default_port is None or value.endswith(":"))):
            raise ValueError("Missing host or port")
        host = normalize_host(host)
        port = port if port is not None else default_port
        if port is None or not 1 <= port <= 65535:
            raise ValueError("Invalid port")
    except (ValueError, UnicodeError) as exc:
        raise HTTPError(400, "Invalid target authority") from exc
    return host, port


def format_authority(host: str, port: int, default_port: int = 80) -> str:
    host = f"[{host}]" if ":" in host else host
    return host if port == default_port else f"{host}:{port}"


def parse_request(data: bytes) -> Request:
    if not data.endswith(b"\r\n\r\n"):
        raise HTTPError(400, "Incomplete HTTP headers")
    lines = data[:-4].split(b"\r\n")
    parts = lines[0].split(b" ")
    if len(parts) != 3 or not TOKEN.fullmatch(parts[0]):
        raise HTTPError(400, "Invalid request line")
    method_b, target_b, version = parts
    if version not in (b"HTTP/1.0", b"HTTP/1.1"):
        raise HTTPError(505, "Only HTTP/1.0 and HTTP/1.1 inbound are supported")
    try:
        method, target = method_b.decode("ascii"), target_b.decode("ascii")
    except UnicodeError as exc:
        raise HTTPError(400, "Request target must use ASCII / IDNA encoding") from exc
    if any(ord(c) < 33 or ord(c) == 127 for c in target):
        raise HTTPError(400, "Invalid request target")
    headers: list[tuple[bytes, bytes]] = []
    values: dict[bytes, list[bytes]] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        if not sep or not TOKEN.fullmatch(name):
            raise HTTPError(400, "Invalid HTTP header")
        value = value.strip(b" \t")
        if any((c < 32 and c != 9) or c == 127 for c in value):
            raise HTTPError(400, "Invalid HTTP header value")
        headers.append((name, value))
        values.setdefault(name.lower(), []).append(value)
    if len(values.get(b"host", [])) > 1:
        raise HTTPError(400, "Duplicate Host header")
    if len(values.get(b"content-length", [])) > 1:
        raise HTTPError(400, "Duplicate Content-Length header")
    lengths, transfers = values.get(b"content-length", []), values.get(b"transfer-encoding", [])
    if lengths and transfers:
        raise HTTPError(400, "Content-Length and Transfer-Encoding cannot be combined")
    content_length = None
    if lengths:
        if not re.fullmatch(rb"[0-9]{1,19}", lengths[0]):
            raise HTTPError(400, "Invalid Content-Length")
        content_length = int(lengths[0])
    chunked = bool(transfers)
    if chunked and (version != b"HTTP/1.1" or len(transfers) != 1 or transfers[0].lower() != b"chunked"):
        raise HTTPError(501, "Only chunked Transfer-Encoding is supported")
    if method == "CONNECT":
        if chunked or content_length not in (None, 0):
            raise HTTPError(400, "CONNECT request must not have an HTTP body")
        host, port = authority(target)
        return Request(method, host, port, b"")

    try:
        url = urlsplit(target)
    except ValueError as exc:
        raise HTTPError(400, "Invalid absolute URI") from exc
    if url.scheme:
        if url.scheme.lower() != "http":
            raise HTTPError(400, "Use CONNECT for HTTPS or secure WebSocket destinations")
        if url.fragment:
            raise HTTPError(400, "URI fragments must not be sent to a proxy")
        host, port = authority(url.netloc, 80)
        path = url.path or "/"
        if url.query:
            path += "?" + url.query
    else:
        if not target.startswith("/") or target.startswith("//") or "#" in target:
            raise HTTPError(400, "Use an absolute HTTP URI or origin-form path")
        if not values.get(b"host"):
            raise HTTPError(400, "Missing Host header")
        try:
            host, port = authority(values[b"host"][0].decode("ascii"), 80)
        except UnicodeError as exc:
            raise HTTPError(400, "Host must use ASCII / IDNA encoding") from exc
        path = target
    # Plain HTTP Upgrade is deliberately not tunnelled; WSS works via CONNECT.
    if b"upgrade" in values:
        raise HTTPError(501, "Plain HTTP Upgrade is unsupported; use CONNECT")
    connection_tokens = set()
    for connection in values.get(b"connection", []):
        for token in connection.split(b","):
            token = token.strip().lower()
            if not TOKEN.fullmatch(token):
                raise HTTPError(400, "Invalid Connection header")
            connection_tokens.add(token)
    if connection_tokens & {b"content-length", b"transfer-encoding", b"host", b"expect"}:
        raise HTTPError(400, "Connection header cannot remove message framing")
    if b"expect" in values and [value.lower() for value in values[b"expect"]] != [b"100-continue"]:
        raise HTTPError(417, "Only Expect: 100-continue is supported")
    rewritten = [method_b + b" " + path.encode("ascii") + b" HTTP/1.1",
                 b"Host: " + format_authority(host, port).encode("ascii")]
    for name, value in headers:
        if name.lower() not in HOP_HEADERS | connection_tokens | {b"host"}:
            rewritten.append(name + b": " + value)
    rewritten.append(b"Connection: close")
    return Request(method, host, port, b"\r\n".join(rewritten) + b"\r\n\r\n", content_length, chunked, path)


async def read_request(reader: asyncio.StreamReader, header_bytes: int, timeout: float) -> Request:
    try:
        async with asyncio.timeout(timeout):
            data = await reader.readuntil(b"\r\n\r\n")
    except asyncio.LimitOverrunError as exc:
        raise HTTPError(431, "Request headers are too large") from exc
    except asyncio.IncompleteReadError as exc:
        raise HTTPError(400, "Incomplete HTTP headers") from exc
    if len(data) > header_bytes:
        raise HTTPError(431, "Request headers are too large")
    return parse_request(data)


async def forward_body(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                       request: Request, touch) -> None:
    async def copy_exact(size: int) -> None:
        while size:
            data = await reader.read(min(size, 65536))
            if not data:
                raise HTTPError(400, "Incomplete HTTP body")
            size -= len(data)
            writer.write(data)
            await writer.drain()
            touch()

    if not request.chunked:
        await copy_exact(request.content_length or 0)
        return
    while True:
        try:
            line = await reader.readuntil(b"\r\n")
        except (asyncio.LimitOverrunError, asyncio.IncompleteReadError) as exc:
            raise HTTPError(400, "Invalid chunk header") from exc
        if len(line) > 8192 or any(c < 32 or c == 127 for c in line[:-2]):
            raise HTTPError(400, "Invalid chunk header")
        size_text = line[:-2].split(b";", 1)[0]
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", size_text):
            raise HTTPError(400, "Invalid chunk size")
        size = int(size_text, 16)
        # Send canonical chunk framing and omit extensions / trailers.
        writer.write(f"{size:x}\r\n".encode("ascii"))
        await writer.drain()
        touch()
        if size == 0:
            trailer_bytes = 0
            while True:
                try:
                    trailer = await reader.readuntil(b"\r\n")
                except (asyncio.LimitOverrunError, asyncio.IncompleteReadError) as exc:
                    raise HTTPError(400, "Invalid chunk trailer") from exc
                trailer_bytes += len(trailer)
                if trailer_bytes > 65536:
                    raise HTTPError(431, "Chunk trailers are too large")
                if trailer == b"\r\n":
                    break
                name, sep, value = trailer[:-2].partition(b":")
                if (not sep or not TOKEN.fullmatch(name)
                        or any((c < 32 and c != 9) or c == 127 for c in value)):
                    raise HTTPError(400, "Invalid chunk trailer")
            writer.write(b"\r\n")
            await writer.drain()
            touch()
            return
        await copy_exact(size)
        try:
            ending = await reader.readexactly(2)
        except asyncio.IncompleteReadError as exc:
            raise HTTPError(400, "Incomplete chunk") from exc
        if ending != b"\r\n":
            raise HTTPError(400, "Invalid chunk delimiter")
        writer.write(b"\r\n")
        await writer.drain()

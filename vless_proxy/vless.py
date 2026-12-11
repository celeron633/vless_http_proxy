"""Pure Python VLESS/TCP, VLESS/TLS and XTLS Vision; no native helper."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import ssl
import struct
from dataclasses import dataclass
from uuid import UUID

from .config import VlessConfig
from .routing import normalize_host
from .tls_stream import TLSStream
from .vision import Command, TLSInspector, TLSState, padding_frame

LOG = logging.getLogger("vless_proxy")


def encode_request(identifier: str, host: str, port: int, flow: str = "xtls-rprx-vision") -> bytes:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("Target port must be between 1 and 65535")
    if flow not in ("", "xtls-rprx-vision"):
        raise ValueError("Unsupported VLESS flow")
    host = normalize_host(host)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        name = host.encode("ascii")
        encoded = b"\x02" + bytes([len(name)]) + name
    else:
        encoded = (b"\x01" if address.version == 4 else b"\x03") + address.packed
    addons = b"\x0a" + bytes([len(flow)]) + flow.encode("ascii") if flow else b""
    return b"\x00" + UUID(identifier).bytes + bytes([len(addons)]) + addons + b"\x01" + struct.pack("!H", port) + encoded


def create_tls_context(config: VlessConfig) -> ssl.SSLContext | None:
    if not config.tls.enabled:
        if config.flow:
            raise ValueError("Vision requires TLS")
        return None
    context = ssl.create_default_context(cafile=config.tls.ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_3 if config.flow else ssl.TLSVersion.TLSv1_2
    if config.tls.alpn:
        context.set_alpn_protocols(list(config.tls.alpn))
    if config.fingerprint == "chrome":
        LOG.warning("Node %s requests chrome fingerprint: Python ssl uses OpenSSL ClientHello, NOT Chrome/uTLS", config.name)
    return context


@dataclass(slots=True)
class PlainStream:
    """Unencrypted TCP transport for explicitly configured original VLESS."""
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter

    def write(self, data: bytes) -> None:
        self.writer.write(data)

    async def read(self, size: int = 65536) -> bytes:
        return await self.reader.read(size)

    async def readexactly(self, size: int) -> bytes:
        return await self.reader.readexactly(size)


class VlessStream:
    """Single-reader/single-writer stream with bounded incremental reads.

    write()/drain() and close()/wait_closed() match the HTTP relay's stream
    interface. There is no receive background task or unbounded decoded queue.
    """
    def __init__(self, tls: TLSStream | PlainStream, config: VlessConfig):
        self.tls = tls
        self.transport = tls.writer.transport
        self.identifier = UUID(config.uuid).bytes
        self.vision = config.vision
        self.response = False
        self.read_mode = "padding" if self.vision else "tls"
        self.write_mode = self.read_mode
        self.first_read = self.first_write = True
        self.state = TLSState()
        self.upload = TLSInspector(self.state)
        self.download = TLSInspector(self.state)
        self.packets = 0
        self.buffer = bytearray()
        self.direct_read = self.direct_write = False

    def write(self, data: bytes) -> None:
        if self.is_closing():
            raise ConnectionError("VLESS stream is closed")
        if not data:
            return
        if self.write_mode == "raw":
            self.tls.writer.write(data)
            return
        if self.write_mode == "tls":
            self.tls.write(data)
            return
        # A boundary can span multiple writes or multiple TLS records.
        boundary = self.upload.feed(data)
        self.packets += 1
        command = Command.CONTINUE
        if boundary and self.state.server_hello:
            command = Command.DIRECT if self.state.tls13 else Command.END
        elif not self.upload.valid or (self.packets >= 8 and not self.state.is_tls):
            command = Command.END
        for offset in range(0, len(data), 4096):
            part = data[offset:offset + 4096]
            last = offset + len(part) == len(data)
            frame = padding_frame(part, command if last else Command.CONTINUE,
                                  self.identifier if self.first_write else b"",
                                  long=self.state.is_tls)
            self.first_write = False
            self.tls.write(frame)
        if command == Command.DIRECT:
            self.write_mode = "raw"
            self.direct_write = True
            LOG.debug("Vision uplink switched to raw TCP")
        elif command == Command.END:
            self.write_mode = "tls"

    async def drain(self) -> None:
        await self.tls.writer.drain()

    async def _response(self) -> None:
        header = await self.tls.readexactly(2)
        if header[0] != 0:
            raise OSError("Invalid VLESS response version")
        await self.tls.readexactly(header[1])
        self.response = True

    async def read(self, size: int = 65536) -> bytes:
        if size < 0:
            chunks = []
            while part := await self.read(65536):
                chunks.append(part)
            return b"".join(chunks)
        if size == 0:
            return b""
        try:
            if not self.response:
                await self._response()
            while not self.buffer:
                if self.read_mode == "raw":
                    return await self.tls.reader.read(size)
                if self.read_mode == "tls":
                    return await self.tls.read(size)
                if self.first_read:
                    marker = await self.tls.readexactly(16)
                    if marker != self.identifier:
                        raise OSError("Invalid Vision response UUID marker")
                    self.first_read = False
                try:
                    header = await self.tls.readexactly(5)
                except asyncio.IncompleteReadError as exc:
                    if not exc.partial:
                        return b""
                    raise
                command, content, padding = struct.unpack("!BHH", header)
                if command not in (0, 1, 2):
                    raise OSError("Invalid Vision padding command")
                body = await self.tls.readexactly(content)
                await self.tls.readexactly(padding)
                self.download.feed(body)
                self.buffer.extend(body)
                if command == Command.END:
                    self.read_mode = "tls"
                elif command == Command.DIRECT:
                    self.read_mode = "raw"
                    self.direct_read = True
                    self.buffer.extend(self.tls.take_pending())
                    LOG.debug("Vision downlink switched to raw TCP")
            result = bytes(self.buffer[:size])
            del self.buffer[:size]
            return result
        except asyncio.IncompleteReadError as exc:
            raise OSError("Truncated VLESS/Vision response") from exc

    async def readexactly(self, size: int) -> bytes:
        result = bytearray()
        while len(result) < size:
            part = await self.read(size - len(result))
            if not part:
                raise asyncio.IncompleteReadError(bytes(result), size)
            result.extend(part)
        return bytes(result)

    def close(self) -> None:
        # Never unwrap or send outer close_notify after either DIRECT switch.
        self.tls.writer.close()

    async def wait_closed(self) -> None:
        await self.tls.writer.wait_closed()

    def is_closing(self) -> bool:
        return self.tls.writer.is_closing()

    def can_write_eof(self) -> bool:
        return True

    def write_eof(self) -> None:
        self.tls.writer.write_eof()

    def get_extra_info(self, name, default=None):
        return self.tls.writer.get_extra_info(name, default)


async def open_vless(config: VlessConfig, context: ssl.SSLContext | None, host: str,
                     port: int, timeout: float) -> tuple[VlessStream, VlessStream]:
    header = encode_request(config.uuid, host, port, config.flow)
    if config.flow and not config.tls.enabled:
        raise ValueError("Vision requires TLS")
    if config.tls.enabled != (context is not None):
        raise ValueError("TLS context does not match the configured transport")
    writer = None
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(config.host, config.port)
            if context is not None:
                tls = TLSStream(reader, writer, context, config.tls.server_name)
                await tls.handshake()
                if config.vision and tls.ssl.version() != "TLSv1.3":
                    raise OSError("Vision requires outer TLS 1.3")
            else:
                tls = PlainStream(reader, writer)
            stream = VlessStream(tls, config)
            if config.vision:
                # Hide the fixed VLESS header length even for server-first TCP.
                # The UUID marker is sent once per direction, on this empty block.
                header += padding_frame(b"", Command.CONTINUE, stream.identifier, long=True)
                stream.first_write = False
            tls.write(header)
            await writer.drain()
            return stream, stream
    except BaseException:
        if writer is not None:
            writer.close()
        raise

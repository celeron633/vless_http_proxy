"""TLS over ordinary asyncio streams, with explicit record boundaries.

MemoryBIO is essential here: asyncio's SSL transport cannot hand a Vision
connection back to raw TCP without losing read-ahead or sending close_notify.
Only one coroutine may read; writes may run concurrently with that reader.
"""
from __future__ import annotations

import asyncio
import ssl


class TLSStream:
    def __init__(self, reader, writer, context: ssl.SSLContext, server_name: str):
        self.reader, self.writer = reader, writer
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.ssl = context.wrap_bio(self.incoming, self.outgoing,
                                    server_side=False, server_hostname=server_name)
        self.buffer = bytearray()

    def flush(self) -> None:
        while self.outgoing.pending:
            self.writer.write(self.outgoing.read())

    async def feed_record(self) -> bool:
        try:
            header = await self.reader.readexactly(5)
        except asyncio.IncompleteReadError as exc:
            if exc.partial:
                raise OSError("Truncated outer TLS record header") from exc
            return False
        size = int.from_bytes(header[3:5], "big")
        if size > 18432 or header[0] not in (20, 21, 22, 23) or header[1] != 3:
            raise OSError("Invalid outer TLS record")
        try:
            body = await self.reader.readexactly(size)
        except asyncio.IncompleteReadError as exc:
            raise OSError("Truncated outer TLS record body") from exc
        self.incoming.write(header + body)
        return True

    async def handshake(self) -> None:
        while True:
            try:
                self.ssl.do_handshake()
                self.flush()
                await self.writer.drain()
                return
            except ssl.SSLWantReadError:
                self.flush()
                await self.writer.drain()
                if not await self.feed_record():
                    raise OSError("EOF during TLS handshake")

    def write(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            count = self.ssl.write(view)
            view = view[count:]
            self.flush()

    async def read(self, size: int = 65536) -> bytes:
        if self.buffer:
            result = bytes(self.buffer[:size])
            del self.buffer[:size]
            return result
        while True:
            try:
                result = self.ssl.read(size)
                self.flush()
                return result
            except ssl.SSLZeroReturnError:
                return b""
            except ssl.SSLWantReadError:
                self.flush()
                await self.writer.drain()
                if not await self.feed_record():
                    return b""

    async def readexactly(self, size: int) -> bytes:
        result = bytearray()
        while len(result) < size:
            part = await self.read(size - len(result))
            if not part:
                raise asyncio.IncompleteReadError(bytes(result), size)
            result.extend(part)
        return bytes(result)

    def take_pending(self) -> bytes:
        """Extract plaintext after the DIRECT frame; never feed raw TCP to SSL."""
        result = bytes(self.buffer)
        self.buffer.clear()
        while self.ssl.pending():
            result += self.ssl.read(self.ssl.pending())
        if self.incoming.pending:
            raise OSError("Unexpected unread outer TLS data at Vision DIRECT boundary")
        return result

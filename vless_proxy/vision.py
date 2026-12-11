"""VLESS Vision framing and incremental inner TLS inspection (pure Python).

Wire reference: XTLS/Xray-core proxy/proxy.go. Each direction independently
transitions from PADDED to TLS or RAW after command 1 or 2 respectively.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
import secrets
import struct


class Command(IntEnum):
    CONTINUE = 0
    END = 1
    DIRECT = 2


@dataclass(slots=True)
class TLSState:
    is_tls: bool = False
    server_hello: bool = False
    tls13: bool = False


@dataclass(slots=True)
class TLSInspector:
    state: TLSState
    buffer: bytearray = field(default_factory=bytearray)
    handshake: bytearray = field(default_factory=bytearray)
    valid: bool = True
    last_type: int = 0

    def feed(self, data: bytes) -> bool:
        """Return true only at a complete application-data record boundary."""
        if not self.valid:
            return False
        self.buffer.extend(data)
        while len(self.buffer) >= 5:
            kind, major, minor, size = struct.unpack_from("!BBBH", self.buffer)
            if kind not in (20, 21, 22, 23) or major != 3 or minor > 3 or size > 18432:
                self.valid = False
                self.buffer.clear()
                return False
            if len(self.buffer) < 5 + size:
                break
            record = bytes(self.buffer[5:5 + size])
            del self.buffer[:5 + size]
            self.last_type = kind
            if kind == 22 and not self.state.server_hello:
                self.handshake.extend(record)
                self._handshakes()
        return not self.buffer and self.last_type == 23

    def _handshakes(self) -> None:
        while len(self.handshake) >= 4:
            kind = self.handshake[0]
            size = int.from_bytes(self.handshake[1:4], "big")
            if size > 65536:
                self.valid = False
                self.handshake.clear()
                return
            if len(self.handshake) < size + 4:
                return
            body = bytes(self.handshake[4:size + 4])
            del self.handshake[:size + 4]
            if kind == 1:
                self.state.is_tls = True
            elif kind == 2:
                self._server_hello(body)

    def _server_hello(self, body: bytes) -> None:
        if len(body) < 38:
            return
        cursor = 35 + body[34]
        if len(body) < cursor + 3:
            return
        cipher = int.from_bytes(body[cursor:cursor + 2], "big")
        cursor += 3
        self.state.is_tls = self.state.server_hello = True
        if len(body) < cursor + 2:
            return
        end = cursor + 2 + int.from_bytes(body[cursor:cursor + 2], "big")
        cursor += 2
        if end != len(body):
            return
        while cursor + 4 <= end:
            kind, size = struct.unpack_from("!HH", body, cursor)
            cursor += 4
            if cursor + size > end:
                return
            if kind == 43 and body[cursor:cursor + size] == b"\x03\x04":
                self.state.tls13 = cipher in (0x1301, 0x1302, 0x1303, 0x1304)
            cursor += size


def padding_frame(data: bytes, command: Command, identifier: bytes = b"", *, long: bool = False) -> bytes:
    if len(data) > 16384:
        raise ValueError("Vision frame content too large")
    padding = max(0, 900 + secrets.randbelow(500) - len(data)) if long and len(data) < 900 else secrets.randbelow(256)
    return identifier + struct.pack("!BHH", command, len(data), padding) + data + bytes(padding)

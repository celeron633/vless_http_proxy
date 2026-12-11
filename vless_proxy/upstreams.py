"""Primary/backup selection, verified end-to-end probes, and failure cooldown.

Selection happens before user payload is sent. Existing TCP streams are never
migrated or replayed. Probe success is cached and concurrent probes coalesced.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
import logging
import ssl
import time

from .config import AppConfig
from .vless import create_tls_context, open_vless
from .tls_stream import TLSStream

LOG = logging.getLogger("vless_proxy")


@dataclass
class UpstreamState:
    healthy_until: float = 0.0
    failed_until: float = 0.0


async def _close(writer):
    if writer is None:
        return
    writer.close()
    try:
        async with asyncio.timeout(2):
            await writer.wait_closed()
    except (OSError, TimeoutError):
        writer.transport.abort()


class UpstreamPool:
    def __init__(self, config: AppConfig):
        self.config = config
        self.nodes = config.servers or (config.server,)
        self.contexts = tuple(create_tls_context(node) for node in self.nodes)
        for node in self.nodes:
            LOG.info("Upstream %s mode=%s transport=%s", node.name,
                     "VLESS Vision" if node.vision else "original VLESS",
                     "TLS" if node.tls.enabled else "plain TCP")
        self.states = [UpstreamState() for _ in self.nodes]
        self._locks = [asyncio.Lock() for _ in self.nodes]
        self.active_index = 0
        self._probe_context = None
        if len(self.nodes) > 1 and config.failover.health_check.enabled:
            self._probe_context = self._origin_context()

    def _origin_context(self):
        context = ssl.create_default_context(cafile=self.config.failover.health_check.ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context

    def _failed(self, index):
        self.states[index].healthy_until = 0
        self.states[index].failed_until = time.monotonic() + self.config.failover.cooldown

    async def _health_check(self, index: int) -> None:
        health = self.config.failover.health_check
        writer = None
        try:
            async with asyncio.timeout(health.timeout):
                reader, writer = await open_vless(
                    self.nodes[index], self.contexts[index], health.host, health.port, health.timeout
                )
                # This nested TLS handshake verifies actual authenticated
                # forwarding through VLESS, not just the node's outer TLS.
                inner = TLSStream(reader, writer, self._probe_context or self._origin_context(), health.host)
                await inner.handshake()
        finally:
            await _close(writer)

    async def probe(self, index: int, force: bool = False) -> None:
        if not 0 <= index < len(self.nodes):
            raise ValueError("Invalid upstream index")
        async with self._locks[index]:
            state = self.states[index]
            now = time.monotonic()
            if not force:
                if state.failed_until > now:
                    raise OSError("Upstream is in failure cooldown")
                if state.healthy_until > now:
                    return
            try:
                await self._health_check(index)
            except (OSError, TimeoutError) as exc:
                self._failed(index)
                LOG.warning("Upstream %s probe failed (%s)", self.nodes[index].name, type(exc).__name__)
                raise OSError(f"Upstream health check failed ({type(exc).__name__})") from exc
            state.failed_until = 0
            state.healthy_until = time.monotonic() + self.config.failover.health_check.interval

    async def open(self, host: str, port: int):
        order = [self.active_index] + [i for i in range(len(self.nodes)) if i != self.active_index]
        attempted = []
        for index in order:
            node, state = self.nodes[index], self.states[index]
            if state.failed_until > time.monotonic():
                continue
            attempted.append(node.name)
            try:
                if len(self.nodes) > 1 and self.config.failover.health_check.enabled:
                    await self.probe(index)
                # Each node owns its own deadline: a stalled primary cannot
                # consume the backup's connection budget.
                async with asyncio.timeout(self.config.timeouts.connect):
                    result = await open_vless(node, self.contexts[index], host, port, self.config.timeouts.connect)
            except (OSError, TimeoutError) as exc:
                self._failed(index)
                LOG.warning("Upstream %s unavailable (%s), trying another node", node.name, type(exc).__name__)
                continue
            previous = self.active_index
            self.active_index = index
            if previous != index:
                LOG.info("Active VLESS upstream switched to %s", node.name)
            return result
        labels = ", ".join(attempted) if attempted else "all nodes in cooldown"
        raise OSError(f"No usable VLESS upstream ({labels})")


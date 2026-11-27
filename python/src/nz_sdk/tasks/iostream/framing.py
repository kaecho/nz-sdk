"""Shared IOStream framing, attach handshake, keepalive, serialized writes, and graceful close."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Protocol

import grpc

from ..._proto import nezha_pb2

logger = logging.getLogger(__name__)

ATTACH_MAGIC = b"\xff\x05\xff\x05"
DEFAULT_KEEPALIVE_INTERVAL = 30.0


def build_attach_frame(stream_id: str) -> bytes:
    """Build mandatory first IOStream frame: ``FF 05 FF 05 || UTF-8(stream_id)``."""
    return ATTACH_MAGIC + stream_id.encode("utf-8")


def parse_ci_json(raw: str | bytes) -> dict[str, Any]:
    """Parse a JSON object, returning a dict with normalized keys alongside raw values."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else raw
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("expected JSON object")
    return parsed


def get_ci_field(mapping: dict[str, Any], *candidates: str, default: Any = None) -> Any:
    """Case-insensitive and underscore-insensitive field lookup for legacy Go JSON structs."""
    normalized = {
        str(k).lower().replace("_", ""): v for k, v in mapping.items()
    }
    for name in candidates:
        key = name.lower().replace("_", "")
        if key in normalized:
            return normalized[key]
    return default


class RawIOStreamCall(Protocol):
    """Minimal subset of ``grpc.aio.StreamStreamCall`` used by ``IOStreamSession``."""

    async def read(self) -> Any: ...

    async def write(self, request: Any) -> None: ...

    async def done_writing(self) -> None: ...

    def cancel(self) -> bool: ...


class IOStreamSession:
    """Serialized, keepalive-capable wrapper around a ``NezhaService.IOStream`` bidi stream."""

    def __init__(
        self,
        call: RawIOStreamCall,
        *,
        keepalive_interval: float = DEFAULT_KEEPALIVE_INTERVAL,
    ) -> None:
        self._call = call
        self._keepalive_interval = keepalive_interval
        self._send_lock = asyncio.Lock()
        self._closed_send = False
        self._keepalive_task: asyncio.Task[None] | None = None

    async def attach(self, stream_id: str) -> None:
        """Send the mandatory ``FF 05 FF 05 || UTF-8(stream_id)`` handshake frame."""
        await self.send(build_attach_frame(stream_id))

    def start_keepalive(self) -> None:
        """Start periodic 30s empty ``IOStreamData{data: b''}`` heartbeat."""
        if self._keepalive_interval <= 0:
            return
        if self._keepalive_task is not None and not self._keepalive_task.done():
            return
        loop = asyncio.get_running_loop()
        self._keepalive_task = loop.create_task(self._keepalive_loop())

    async def stop_keepalive(self) -> None:
        """Cancel and await the keepalive task."""
        task = self._keepalive_task
        self._keepalive_task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    async def _keepalive_loop(self) -> None:
        try:
            while True:
                await asyncio.sleep(self._keepalive_interval)
                async with self._send_lock:
                    if self._closed_send:
                        return
                    await self._call.write(nezha_pb2.IOStreamData(data=b""))
        except asyncio.CancelledError:
            return
        except Exception as exc:
            logger.debug("IOStream keepalive stopped: %s", exc)

    async def send(self, data: bytes) -> None:
        """Serialize-send a single ``IOStreamData`` frame."""
        async with self._send_lock:
            if self._closed_send:
                raise RuntimeError("cannot send after CloseSend")
            await self._call.write(nezha_pb2.IOStreamData(data=data))

    async def recv_raw(self) -> bytes | None:
        """Read the next frame (may be empty ``b''``); return ``None`` on EOF/error."""
        try:
            msg = await self._call.read()
        except (grpc.aio.AioRpcError, StopAsyncIteration, asyncio.CancelledError):
            return None
        if msg is grpc.aio.EOF or msg is None:
            return None
        return bytes(msg.data)

    async def recv_non_empty(self) -> bytes | None:
        """Read next non-empty payload frame, silently skipping empty keepalive frames."""
        while True:
            frame = await self.recv_raw()
            if frame is None:
                return None
            if len(frame) == 0:
                continue
            return frame

    async def close_send(self, *, grace: float = 2.0) -> None:
        """Stop keepalive, wait for any in-flight send, and invoke gRPC ``CloseSend``."""
        await self.stop_keepalive()
        try:
            await asyncio.wait_for(self._send_lock.acquire(), timeout=grace)
        except asyncio.TimeoutError:
            return
        try:
            if not self._closed_send:
                self._closed_send = True
                try:
                    await self._call.done_writing()
                except Exception:
                    pass
        finally:
            self._send_lock.release()

    async def drain_recv(self, *, timeout: float = 5.0) -> None:
        """Drain incoming frames until peer EOF or timeout."""

        async def _drain() -> None:
            while True:
                frame = await self.recv_raw()
                if frame is None:
                    return

        try:
            await asyncio.wait_for(_drain(), timeout=timeout)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            pass

    async def close_send_and_drain(
        self,
        *,
        drain: bool = True,
        drain_timeout: float = 5.0,
        grace: float = 2.0,
    ) -> None:
        """Follow exact graceful shutdown order: stop keepalive -> CloseSend -> drain -> cancel."""
        await self.close_send(grace=grace)
        if drain:
            await self.drain_recv(timeout=drain_timeout)
        try:
            self._call.cancel()
        except Exception:
            pass

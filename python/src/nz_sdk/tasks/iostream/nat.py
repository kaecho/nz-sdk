"""NAT tunnel over IOStream: TaskTypeNAT (9)."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable

from ...config import AgentConfig
from ...types import TaskRequest
from ..probes import _split_host_port
from .framing import IOStreamSession, RawIOStreamCall, get_ci_field, parse_ci_json

logger = logging.getLogger(__name__)

NAT_READ_BUF_SIZE = 10_240
NAT_HALF_CLOSE_DRAIN_TIMEOUT = 30.0
NAT_DIAL_TIMEOUT = 10.0

OpenIOStreamFn = Callable[[], Awaitable[RawIOStreamCall]]


class _UDPClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, queue: asyncio.Queue[bytes | None]) -> None:
        self._queue = queue

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self._queue.put_nowait(data)

    def error_received(self, exc: Exception) -> None:
        self._queue.put_nowait(None)

    def connection_lost(self, exc: Exception | None) -> None:
        self._queue.put_nowait(None)


async def _run_udp_relay(session: IOStreamSession, host: str, port: int) -> None:
    loop = asyncio.get_running_loop()
    rx_queue: asyncio.Queue[bytes | None] = asyncio.Queue()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _UDPClientProtocol(rx_queue),
        remote_addr=(host, port),
    )

    async def _udp_to_stream() -> None:
        while True:
            pkt = await rx_queue.get()
            if pkt is None:
                return
            await session.send(pkt)

    async def _stream_to_udp() -> None:
        while True:
            frame = await session.recv_non_empty()
            if frame is None:
                return
            transport.sendto(frame)

    t1 = asyncio.create_task(_udp_to_stream())
    t2 = asyncio.create_task(_stream_to_udp())
    try:
        _done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for p in pending:
            p.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    finally:
        transport.close()


async def handle_nat(
    task: TaskRequest,
    config: AgentConfig,
    open_iostream: OpenIOStreamFn,
    *,
    half_close_drain_timeout: float = NAT_HALF_CLOSE_DRAIN_TIMEOUT,
) -> None:
    """Handle ``TaskTypeNAT`` (9): bidirectional TCP (or ``udp://``) relay with half-close drain."""
    if config.disable_nat:
        return

    try:
        obj = parse_ci_json(task.data)
    except Exception as exc:
        logger.debug("NAT invalid JSON: %s", exc)
        return

    stream_id = str(get_ci_field(obj, "StreamID", "stream_id", "streamId", default="") or "")
    raw_host = str(get_ci_field(obj, "Host", "host", default="") or "").strip()
    if not stream_id or not raw_host:
        return

    call = await open_iostream()
    session = IOStreamSession(call)
    try:
        await session.attach(stream_id)
    except Exception:
        await session.close_send_and_drain(drain=False)
        return

    # Optional explicit udp:// prefix support; default is standard TCP host:port per SPEC §6.3
    is_udp = raw_host.lower().startswith("udp://")
    target = raw_host[6:] if is_udp else raw_host
    try:
        host, port = _split_host_port(target)
    except ValueError as exc:
        logger.debug("NAT invalid host %r: %s", raw_host, exc)
        await session.close_send_and_drain(drain=False)
        return

    if is_udp:
        try:
            session.start_keepalive()
            await _run_udp_relay(session, host, port)
        finally:
            await session.close_send_and_drain(drain=False)
        return

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=NAT_DIAL_TIMEOUT,
        )
    except Exception as exc:
        logger.debug("NAT TCP dial %s:%d failed: %s", host, port, exc)
        await session.close_send_and_drain(drain=False)
        return

    session.start_keepalive()

    async def _stream_to_tcp() -> None:
        try:
            while True:
                frame = await session.recv_non_empty()
                if frame is None:
                    return
                writer.write(frame)
                await writer.drain()
        except (OSError, asyncio.CancelledError):
            return
        finally:
            if writer.can_write_eof():
                try:
                    writer.write_eof()
                except OSError:
                    pass

    async def _tcp_to_stream() -> None:
        try:
            while True:
                chunk = await reader.read(NAT_READ_BUF_SIZE)
                if not chunk:
                    # Upstream nat_half_close.go:75 sends b"EOF" right before CloseSend()
                    await session.stop_keepalive()
                    try:
                        await session.send(b"EOF")
                    except Exception:
                        pass
                    await session.close_send()
                    return
                await session.send(chunk)
        except OSError as exc:
            await session.stop_keepalive()
            try:
                await session.send(str(exc).encode("utf-8"))
            except Exception:
                pass
            await session.close_send()
        except asyncio.CancelledError:
            raise

    t_s2t = asyncio.create_task(_stream_to_tcp())
    t_t2s = asyncio.create_task(_tcp_to_stream())
    try:
        done, pending = await asyncio.wait(
            {t_s2t, t_t2s},
            return_when=asyncio.FIRST_COMPLETED,
        )
        if t_t2s in done and t_s2t in pending:
            # Half-close drain: wait up to 30s for remote receive side to finish
            try:
                await asyncio.wait_for(t_s2t, timeout=half_close_drain_timeout)
            except asyncio.TimeoutError:
                t_s2t.cancel()
                await asyncio.gather(t_s2t, return_exceptions=True)
        elif t_s2t in done and t_t2s in pending:
            # Remote stream closed; wait briefly for TCP peer response/EOF then cancel
            try:
                await asyncio.wait_for(t_t2s, timeout=half_close_drain_timeout)
            except asyncio.TimeoutError:
                t_t2s.cancel()
                await asyncio.gather(t_t2s, return_exceptions=True)
    except asyncio.CancelledError:
        t_s2t.cancel()
        t_t2s.cancel()
        await asyncio.gather(t_s2t, t_t2s, return_exceptions=True)
        raise
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except OSError:
            pass
        await session.close_send_and_drain(drain=False)

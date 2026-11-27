"""Service probe task handlers: HTTPGet (1), ICMPPing (2), TCPPing (3)."""

from __future__ import annotations

import asyncio
import os
import re
import socket
import struct
import sys
import time
from urllib.parse import urlparse

import httpx

from .._x509 import format_go_utc_time, parse_der_certificate
from ..config import AgentConfig
from ..types import TaskRequest, TaskResponse

DISABLED_QUERY_MESSAGE = "This server has disabled query sending"

_HTTP_HEADERS = {
    "User-Agent": "nezha-agent/1.0",
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/webp,image/apng,*/*;q=0.8"
    ),
    "Accept-Language": "en,zh-CN;q=0.9,zh;q=0.8",
}

_PING_RTT_LINUX_RE = re.compile(r"=\s*[0-9.]+/([0-9.]+)/[0-9.]+")
_PING_RTT_WIN_RE = re.compile(r"Average\s*=\s*([0-9.]+)\s*ms", re.IGNORECASE)
_PING_SINGLE_TIME_RE = re.compile(r"time[=<]\s*([0-9.]+)\s*ms", re.IGNORECASE)


def _split_host_port(target: str) -> tuple[str, int]:
    target = target.strip()
    if target.startswith("["):
        end = target.find("]")
        if end == -1 or end + 1 >= len(target) or target[end + 1] != ":":
            raise ValueError(f"invalid host:port target: {target!r}")
        host = target[1:end]
        port_str = target[end + 2 :]
    else:
        if ":" not in target:
            raise ValueError(f"invalid host:port target: {target!r}")
        host, port_str = target.rsplit(":", 1)
    if not host:
        raise ValueError(f"empty host in target: {target!r}")
    port = int(port_str, 10)
    if not (1 <= port <= 65535):
        raise ValueError(f"port out of range: {port}")
    return host, port


async def handle_http_get(task: TaskRequest, config: AgentConfig) -> TaskResponse:
    """Handle ``TaskTypeHTTPGet`` (1): GET with redirects disabled, delay in ms, Go NotAfter."""
    if config.disable_send_query:
        return TaskResponse(
            id=task.id,
            type=task.type,
            successful=False,
            data=DISABLED_QUERY_MESSAGE,
        )

    url = task.data.strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return TaskResponse(
            id=task.id,
            type=task.type,
            successful=False,
            data="invalid URL: only http and https schemes are supported",
        )

    start_ns = time.perf_counter_ns()
    try:
        # verify=False matches upstream nezhahq/agent so expired/self-signed certs
        # can still have their Issuer|NotAfter inspected by the dashboard.
        async with (
            httpx.AsyncClient(
                verify=False,
                follow_redirects=False,
                timeout=httpx.Timeout(30.0),
                headers=_HTTP_HEADERS,
            ) as client,
            client.stream("GET", url) as resp,
        ):
            # Extract peer certificate DER BEFORE draining body (httpcore may close
            # the TLS connection as soon as the response body finishes reading).
            cert_der: bytes | None = None
            if parsed.scheme == "https":
                net_stream = resp.extensions.get("network_stream")
                ssl_obj = (
                    net_stream.get_extra_info("ssl_object")
                    if net_stream is not None
                    else None
                )
                if ssl_obj is not None:
                    try:
                        cert_der = ssl_obj.getpeercert(binary_form=True)
                    except (ValueError, OSError):
                        cert_der = None

            # Read and discard body completely before measuring completion
            async for _ in resp.aiter_bytes():
                pass

            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0

            if resp.status_code < 200 or resp.status_code > 399:
                return TaskResponse(
                    id=task.id,
                    type=task.type,
                    delay=elapsed_ms,
                    successful=False,
                    data=f"\n应用错误: {resp.status_code}",
                )

            cert_data = ""
            if cert_der:
                cert_info = parse_der_certificate(cert_der)
                if cert_info.not_after is not None:
                    cert_data = (
                        f"{cert_info.issuer_cn}|"
                        f"{format_go_utc_time(cert_info.not_after)}"
                    )

            return TaskResponse(
                id=task.id,
                type=task.type,
                delay=elapsed_ms,
                successful=True,
                data=cert_data,
            )
    except Exception as exc:
        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return TaskResponse(
            id=task.id,
            type=task.type,
            delay=elapsed_ms,
            successful=False,
            data=str(exc),
        )


def _icmp_checksum(payload: bytes) -> int:
    if len(payload) % 2:
        payload += b"\x00"
    total = 0
    for i in range(0, len(payload), 2):
        total += (payload[i] << 8) + payload[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def _build_icmp_echo(ident: int, seq: int, payload: bytes = b"nezha-ping") -> bytes:
    header = struct.pack("!BBHHH", 8, 0, 0, ident & 0xFFFF, seq & 0xFFFF)
    csum = _icmp_checksum(header + payload)
    return struct.pack("!BBHHH", 8, 0, csum, ident & 0xFFFF, seq & 0xFFFF) + payload


def _icmp_socket_ping_sync(ip: str, count: int = 5, timeout: float = 20.0) -> list[float]:
    """Send ICMP echo requests via DGRAM or RAW socket; raises OSError if unprivileged."""
    sock_type = socket.SOCK_DGRAM
    try:
        sock = socket.socket(socket.AF_INET, sock_type, socket.IPPROTO_ICMP)
    except OSError:
        sock_type = socket.SOCK_RAW
        sock = socket.socket(socket.AF_INET, sock_type, socket.IPPROTO_ICMP)

    rtts_ms: list[float] = []
    ident = os.getpid() & 0xFFFF
    deadline = time.monotonic() + timeout
    try:
        for seq in range(1, count + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            per_pkt_timeout = min(4.0, remaining)
            sock.settimeout(per_pkt_timeout)
            packet = _build_icmp_echo(ident, seq)
            t0 = time.perf_counter_ns()
            sock.sendto(packet, (ip, 0))
            while True:
                rem = min(per_pkt_timeout, deadline - time.monotonic())
                if rem <= 0:
                    break
                sock.settimeout(rem)
                try:
                    data, _ = sock.recvfrom(1024)
                except TimeoutError:
                    break
                t1 = time.perf_counter_ns()
                offset = 0
                if sock_type == socket.SOCK_RAW:
                    ihl = (data[0] & 0x0F) * 4
                    offset = ihl
                if len(data) < offset + 8:
                    continue
                icmp_type, _code, _csum, recv_id, recv_seq = struct.unpack(
                    "!BBHHH", data[offset : offset + 8]
                )
                if icmp_type == 0 and recv_seq == seq and (
                    sock_type == socket.SOCK_DGRAM or recv_id == ident
                ):
                    rtts_ms.append((t1 - t0) / 1_000_000.0)
                    break
    finally:
        sock.close()
    return rtts_ms


def _parse_os_ping_avg_ms(output: str) -> float | None:
    m = _PING_RTT_LINUX_RE.search(output)
    if m:
        return float(m.group(1))
    m = _PING_RTT_WIN_RE.search(output)
    if m:
        return float(m.group(1))
    times = [float(x) for x in _PING_SINGLE_TIME_RE.findall(output)]
    if times:
        return sum(times) / len(times)
    return None


async def _os_ping_fallback(target_ip: str, timeout: float = 20.0) -> float | None:
    if sys.platform == "win32":
        args = ["ping", "-n", "5", "-w", "4000", target_ip]
    else:
        args = ["ping", "-c", "5", "-W", "4", target_ip]
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return None
    text = stdout.decode("utf-8", errors="replace")
    return _parse_os_ping_avg_ms(text)


async def handle_icmp_ping(task: TaskRequest, config: AgentConfig) -> TaskResponse:
    """Handle ``TaskTypeICMPPing`` (2): 5 ICMP echoes, 20s timeout, ms delay."""
    if config.disable_send_query:
        return TaskResponse(
            id=task.id,
            type=task.type,
            successful=False,
            data=DISABLED_QUERY_MESSAGE,
        )

    host = task.data.strip()
    if not host:
        return TaskResponse(id=task.id, type=task.type, successful=False, data="empty target host")

    try:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        if not infos:
            return TaskResponse(
                id=task.id, type=task.type, successful=False, data=f"failed to resolve host: {host}"
            )
        # Prefer IPv4 for ICMP socket path when available
        ipv4_infos = [i for i in infos if i[0] == socket.AF_INET]
        target_ip = str((ipv4_infos[0] if ipv4_infos else infos[0])[4][0])
    except OSError as exc:
        return TaskResponse(id=task.id, type=task.type, successful=False, data=str(exc))

    try:
        if ":" not in target_ip:
            try:
                rtts = await asyncio.to_thread(_icmp_socket_ping_sync, target_ip, 5, 20.0)
                if not rtts:
                    return TaskResponse(
                        id=task.id,
                        type=task.type,
                        successful=False,
                        data="pockets recv 0",
                    )
                return TaskResponse(
                    id=task.id,
                    type=task.type,
                    delay=sum(rtts) / len(rtts),
                    successful=True,
                )
            except (PermissionError, OSError):
                # Fall through to unprivileged OS ping command
                pass

        avg_ms = await _os_ping_fallback(target_ip, timeout=20.0)
        if avg_ms is None:
            return TaskResponse(
                id=task.id,
                type=task.type,
                successful=False,
                data="pockets recv 0",
            )
        return TaskResponse(
            id=task.id,
            type=task.type,
            delay=avg_ms,
            successful=True,
        )
    except Exception as exc:
        return TaskResponse(id=task.id, type=task.type, successful=False, data=str(exc))


async def handle_tcp_ping(task: TaskRequest, config: AgentConfig) -> TaskResponse:
    """Handle ``TaskTypeTCPPing`` (3): TCP connect with 10s timeout, ms delay."""
    if config.disable_send_query:
        return TaskResponse(
            id=task.id,
            type=task.type,
            successful=False,
            data=DISABLED_QUERY_MESSAGE,
        )

    try:
        host, port = _split_host_port(task.data)
    except ValueError as exc:
        return TaskResponse(id=task.id, type=task.type, successful=False, data=str(exc))

    start_ns = time.perf_counter_ns()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=10.0,
        )
        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        return TaskResponse(
            id=task.id,
            type=task.type,
            delay=elapsed_ms,
            successful=True,
        )
    except Exception as exc:
        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return TaskResponse(
            id=task.id,
            type=task.type,
            delay=elapsed_ms,
            successful=False,
            data=str(exc),
        )

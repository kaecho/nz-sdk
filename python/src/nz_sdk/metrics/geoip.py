"""Dual-stack IPv4/IPv6 public IP discovery with 64 KiB cap and backoff fallback."""

from __future__ import annotations

import errno
import ipaddress
import time
from collections.abc import Sequence

import httpx

from ..config import AgentConfig
from ..types import GeoIPInfo

DEFAULT_IP_APIS: tuple[str, ...] = (
    "https://blog.cloudflare.com/cdn-cgi/trace",
    "https://developers.cloudflare.com/cdn-cgi/trace",
    "https://hostinger.com/cdn-cgi/trace",
    "https://ahrefs.com/cdn-cgi/trace",
)

IP_FETCH_USER_AGENT = "nezha-agent/1.0"
IP_FETCH_MAX_BYTES = 65_536  # 64 KiB
IP_FETCH_TOTAL_TIMEOUT = 20.0
IP_FETCH_CONNECT_TIMEOUT = 5.0


def parse_ip_response(body: str, *, family: int) -> str:
    """Parse IP from trace (`ip=...`) or plain body and validate strict IPv4/IPv6."""
    candidate = ""
    if "ip=" in body:
        for line in body.splitlines():
            stripped = line.strip()
            if stripped.startswith("ip="):
                candidate = stripped[3:].strip()
                break
    else:
        candidate = body.strip()

    if not candidate or "%" in candidate:
        return ""

    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError:
        return ""

    if family == 4:
        if isinstance(parsed, ipaddress.IPv4Address):
            return str(parsed)
        return ""
    if family == 6:
        if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is None:
            return str(parsed)
        return ""
    return ""


def _is_no_route_error(exc: BaseException) -> bool:
    cur: BaseException | None = exc
    while cur is not None:
        if isinstance(cur, OSError) and cur.errno in (
            errno.ENETUNREACH,
            errno.EHOSTUNREACH,
            errno.EADDRNOTAVAIL,
            errno.EAFNOSUPPORT,
        ):
            return True
        if "no route to host" in str(cur).lower() or "network is unreachable" in str(cur).lower():
            return True
        cur = cur.__cause__ or cur.__context__
    return False


async def fetch_public_ip(
    endpoints: Sequence[str],
    *,
    family: int,
    timeout: float = IP_FETCH_TOTAL_TIMEOUT,
    connect_timeout: float = IP_FETCH_CONNECT_TIMEOUT,
) -> str:
    """Sequentially probe *endpoints* over forced IPv4 (4) or IPv6 (6)."""
    local_addr = "0.0.0.0" if family == 4 else "::"
    try:
        transport = httpx.AsyncHTTPTransport(local_address=local_addr)
    except Exception:
        return ""

    client_timeout = httpx.Timeout(timeout, connect=connect_timeout)
    headers = {"User-Agent": IP_FETCH_USER_AGENT}

    async with httpx.AsyncClient(
        transport=transport,
        timeout=client_timeout,
        headers=headers,
        follow_redirects=True,
    ) as client:
        for url in endpoints:
            try:
                async with client.stream("GET", url) as resp:
                    if resp.status_code < 200 or resp.status_code >= 400:
                        continue
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in resp.aiter_bytes():
                        if not chunk:
                            continue
                        remaining = IP_FETCH_MAX_BYTES - total
                        if remaining <= 0:
                            break
                        chunks.append(chunk[:remaining])
                        total += min(len(chunk), remaining)
                        if total >= IP_FETCH_MAX_BYTES:
                            break
                    text = b"".join(chunks).decode("utf-8", errors="replace")
                    ip = parse_ip_response(text, family=family)
                    if ip:
                        return ip
            except Exception as exc:
                if _is_no_route_error(exc):
                    return ""
                continue
    return ""


def select_primary_ip(ipv4: str, ipv6: str, use6: bool) -> str:
    """Match upstream primary IP selection rule for skip-when-unchanged."""
    if ipv6 and (use6 or not ipv4):
        return ipv6
    return ipv4


class GeoIPFetcher:
    """Dual-stack public IP fetcher with upstream failure backoff fallback."""

    def __init__(self) -> None:
        self.consecutive_failures: int = 0
        self.failed_started_at: float | None = None
        self.latest_retry_at: float | None = None

    def in_backoff_window(self, now: float | None = None) -> bool:
        """Return True if consecutive failures > 2 and still within backoff window."""
        if (
            self.consecutive_failures <= 2
            or self.failed_started_at is None
            or self.latest_retry_at is None
        ):
            return False
        ts = time.monotonic() if now is None else now
        backoff_until = self.latest_retry_at + 2.0 * max(
            0.0, self.latest_retry_at - self.failed_started_at
        )
        return ts < backoff_until

    def record_failure(self, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        self.consecutive_failures += 1
        if self.failed_started_at is None:
            self.failed_started_at = ts
        self.latest_retry_at = ts

    def record_success(self) -> None:
        self.consecutive_failures = 0
        self.failed_started_at = None
        self.latest_retry_at = None

    async def fetch(self, config: AgentConfig) -> GeoIPInfo | None:
        """Fetch public IPv4/IPv6, returning ``None`` on first 2 failures and empty fallback on >2."""
        now = time.monotonic()
        if self.in_backoff_window(now):
            return GeoIPInfo(ipv4="", ipv6="", use6=False)

        endpoints = list(config.custom_ip_api) if config.custom_ip_api else list(DEFAULT_IP_APIS)
        ipv4 = await fetch_public_ip(endpoints, family=4)
        ipv6 = await fetch_public_ip(endpoints, family=6)

        if not ipv4 and not ipv6:
            self.record_failure(now)
            if self.consecutive_failures > 2:
                return GeoIPInfo(ipv4="", ipv6="", use6=False)
            return None

        self.record_success()
        return GeoIPInfo(
            ipv4=ipv4,
            ipv6=ipv6,
            use6=bool(config.use_ipv6_country_code),
        )

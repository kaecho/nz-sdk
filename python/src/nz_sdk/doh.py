"""RFC 8484 binary DNS-over-HTTPS (DoH) wire codec and sticky-winner parallel resolver."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import socket
import ssl
import struct
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from urllib.parse import urlparse

import httpx

from .hpke import pick_ech_config

logger = logging.getLogger(__name__)

DEFAULT_DOH_SERVERS: tuple[str, ...] = (
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
    "https://223.5.5.5/dns-query",
    "https://1.12.12.12/dns-query",
)

QTYPE_A = 1
QTYPE_AAAA = 28
QTYPE_HTTPS = 65
QCLASS_IN = 1

RCODE_NOERROR = 0
RCODE_NXDOMAIN = 3

DOH_CONTENT_TYPE = "application/dns-message"
DOH_DEFAULT_TIMEOUT = 5.0
DOH_HEDGE_DELAY = 0.25
DOH_MIN_TTL = 30
DOH_MAX_TTL = 3600
DOH_DEFAULT_TTL = 60
DOH_MAX_CACHE_ENTRIES = 256
_MAX_DNS_POINTER_HOPS = 16


class DoHResolutionError(OSError):
    """Raised when DoH resolution fails and system DNS fallback is disabled or fails."""


@dataclass
class HTTPSRecord:
    """Parsed DNS HTTPS (TYPE 65) resource record (forward-compatible ECH hook)."""

    priority: int
    target: str
    alpn: list[str] = field(default_factory=list)
    ech: bytes | None = None
    ipv4_hints: list[str] = field(default_factory=list)
    ipv6_hints: list[str] = field(default_factory=list)
    ttl: int = DOH_DEFAULT_TTL


@dataclass
class DNSAnswer:
    """Parsed RFC 1035 DNS wire response."""

    rcode: int
    ips: list[str] = field(default_factory=list)
    min_ttl: int | None = None
    https_records: list[HTTPSRecord] = field(default_factory=list)


def is_ip_literal(host: str) -> bool:
    """Return True if *host* (with optional IPv6 brackets) is an IPv4 or IPv6 literal."""
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def should_bypass_doh(hostname: str) -> bool:
    """Return True if *hostname* MUST bypass DoH (IP literals, localhost, *.local)."""
    cleaned = hostname.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if is_ip_literal(cleaned):
        return True
    norm = cleaned.rstrip(".").lower()
    return norm == "localhost" or norm.endswith(".localhost") or norm.endswith(".local")


def encode_dns_query(hostname: str, qtype: int) -> bytes:
    """Encode an RFC 1035 / RFC 8484 binary DNS query packet (ID=0, RD=1)."""
    stripped = hostname.strip().rstrip(".")
    if not stripped:
        raise ValueError("hostname must be non-empty")
    try:
        ascii_name = stripped.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid IDNA hostname {hostname!r}: {exc}") from exc

    qname_parts: list[bytes] = []
    wire_len = 1  # trailing 0x00 root label
    for label in ascii_name.split("."):
        encoded = label.encode("ascii")
        if not (1 <= len(encoded) <= 63):
            raise ValueError(f"invalid DNS label length in {hostname!r}")
        wire_len += 1 + len(encoded)
        if wire_len > 255:
            raise ValueError(f"DNS QNAME exceeds 255 bytes: {hostname!r}")
        qname_parts.append(bytes([len(encoded)]) + encoded)
    qname = b"".join(qname_parts) + b"\x00"

    # Header: ID=0x0000, Flags=0x0100 (RD=1), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    header = struct.pack("!HHHHHH", 0, 0x0100, 1, 0, 0, 0)
    question = qname + struct.pack("!HH", qtype, QCLASS_IN)
    return header + question


def decode_dns_name(
    packet: bytes,
    offset: int,
    *,
    max_hops: int = _MAX_DNS_POINTER_HOPS,
) -> tuple[str, int]:
    """Decode an RFC 1035 domain name with strict pointer-loop and bounds protection."""
    labels: list[str] = []
    pos = offset
    next_offset: int | None = None
    hops = 0
    seen_pointers: set[int] = set()
    pkt_len = len(packet)

    while True:
        if pos >= pkt_len:
            raise ValueError("DNS name truncated")
        length = packet[pos]
        if length == 0:
            if next_offset is None:
                next_offset = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= pkt_len:
                raise ValueError("DNS compression pointer truncated")
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if ptr >= pkt_len:
                raise ValueError("DNS compression pointer out of bounds")
            if ptr in seen_pointers:
                raise ValueError("cyclic DNS compression pointer")
            seen_pointers.add(ptr)
            hops += 1
            if hops > max_hops:
                raise ValueError("DNS compression pointer exceeded max hops")
            if next_offset is None:
                next_offset = pos + 2
            pos = ptr
        elif (length & 0xC0) != 0:
            raise ValueError(f"invalid DNS label type bits: 0x{length:02x}")
        else:
            pos += 1
            end = pos + length
            if end > pkt_len:
                raise ValueError("DNS label extends past end of packet")
            labels.append(packet[pos:end].decode("ascii", errors="replace"))
            pos = end

    return ".".join(labels), next_offset


def _parse_https_rdata(packet: bytes, rdata_start: int, rdlength: int, ttl: int) -> HTTPSRecord | None:
    rdata_end = rdata_start + rdlength
    if rdlength < 3 or rdata_end > len(packet):
        return None
    priority = struct.unpack("!H", packet[rdata_start : rdata_start + 2])[0]
    target, pos = decode_dns_name(packet, rdata_start + 2)
    if pos > rdata_end:
        return None

    alpn: list[str] = []
    ech: bytes | None = None
    ipv4_hints: list[str] = []
    ipv6_hints: list[str] = []

    while pos + 4 <= rdata_end:
        key, val_len = struct.unpack("!HH", packet[pos : pos + 4])
        pos += 4
        if pos + val_len > rdata_end:
            break
        val = packet[pos : pos + val_len]
        pos += val_len

        if key == 1:  # alpn
            apos = 0
            while apos < len(val):
                alen = val[apos]
                apos += 1
                if apos + alen > len(val):
                    break
                alpn.append(val[apos : apos + alen].decode("ascii", errors="replace"))
                apos += alen
        elif key == 4 and len(val) % 4 == 0:  # ipv4hint
            for i in range(0, len(val), 4):
                ipv4_hints.append(str(ipaddress.IPv4Address(val[i : i + 4])))
        elif key == 5:  # ech
            ech = bytes(val)
        elif key == 6 and len(val) % 16 == 0:  # ipv6hint
            for i in range(0, len(val), 16):
                ipv6_hints.append(str(ipaddress.IPv6Address(val[i : i + 16])))

    return HTTPSRecord(
        priority=priority,
        target=target,
        alpn=alpn,
        ech=ech,
        ipv4_hints=ipv4_hints,
        ipv6_hints=ipv6_hints,
        ttl=ttl,
    )


def decode_dns_response(packet: bytes, *, expected_qtype: int | None = None) -> DNSAnswer:
    """Decode an RFC 1035/8484 DNS wire response packet."""
    if len(packet) < 12:
        raise ValueError("DNS response shorter than 12-byte header")
    _txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if (flags & 0x8000) == 0:
        raise ValueError("DNS message is not a response (QR=0)")
    rcode = flags & 0x000F

    pos = 12
    for _ in range(qdcount):
        _, pos = decode_dns_name(packet, pos)
        if pos + 4 > len(packet):
            raise ValueError("DNS question section truncated")
        pos += 4

    ips: list[str] = []
    https_records: list[HTTPSRecord] = []
    min_ttl: int | None = None

    for _ in range(ancount):
        _, pos = decode_dns_name(packet, pos)
        if pos + 10 > len(packet):
            raise ValueError("DNS answer header truncated")
        rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", packet[pos : pos + 10])
        pos += 10
        if pos + rdlength > len(packet):
            raise ValueError("DNS answer RDATA truncated")
        rdata = packet[pos : pos + rdlength]

        matched = False
        if rtype == QTYPE_A and rdlength == 4 and (expected_qtype in (None, QTYPE_A)):
            ips.append(str(ipaddress.IPv4Address(rdata)))
            matched = True
        elif rtype == QTYPE_AAAA and rdlength == 16 and (expected_qtype in (None, QTYPE_AAAA)):
            ips.append(str(ipaddress.IPv6Address(rdata)))
            matched = True
        elif rtype == QTYPE_HTTPS and (expected_qtype in (None, QTYPE_HTTPS)):
            rec = _parse_https_rdata(packet, pos, rdlength, ttl)
            if rec is not None:
                https_records.append(rec)
                matched = True

        if matched:
            min_ttl = ttl if min_ttl is None else min(min_ttl, ttl)

        pos += rdlength

    return DNSAnswer(rcode=rcode, ips=ips, min_ttl=min_ttl, https_records=https_records)


def build_verify_ssl_context(root_certificates: bytes | None = None) -> ssl.SSLContext:
    """Create a TLS >= 1.2 SSLContext honoring ``root_certificates``, ``SSL_CERT_FILE``, and OS CAs."""
    if root_certificates is not None:
        ctx = ssl.create_default_context(cadata=root_certificates.decode("ascii"))
    else:
        ctx = ssl.create_default_context()
        # Fallback to certifi only if the OS store + SSL_CERT_FILE loaded zero CA certs
        try:
            if ctx.cert_store_stats().get("x509_ca", 0) == 0:
                import certifi

                ctx.load_verify_locations(cafile=certifi.where())
        except Exception:
            pass
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def load_effective_root_certificates(root_certificates: bytes | None = None) -> bytes | None:
    """Return explicit *root_certificates* or PEM bytes from ``SSL_CERT_FILE`` if set."""
    if root_certificates is not None:
        return root_certificates
    ssl_cert_file = os.environ.get("SSL_CERT_FILE")
    if ssl_cert_file and os.path.isfile(ssl_cert_file):
        try:
            with open(ssl_cert_file, "rb") as fh:
                return fh.read()
        except OSError:
            pass
    return None


class DoHResolver:
    """RFC 8484 binary DoH resolver with sticky-winner parallel race, TTL cache, and bypass."""

    def __init__(
        self,
        servers: Sequence[str] = DEFAULT_DOH_SERVERS,
        *,
        fallback_system_dns: bool = True,
        timeout: float = DOH_DEFAULT_TIMEOUT,
        hedge_delay: float = DOH_HEDGE_DELAY,
        root_certificates: bytes | None = None,
        max_cache_entries: int = DOH_MAX_CACHE_ENTRIES,
    ) -> None:
        self._servers: list[str] = list(servers) if servers else list(DEFAULT_DOH_SERVERS)
        self._fallback_system_dns = fallback_system_dns
        self._timeout = timeout
        self._hedge_delay = hedge_delay
        self._root_certificates = root_certificates
        self._max_cache_entries = max_cache_entries
        self._sticky_server: str | None = None
        # key: normalized host -> (ips, expires_monotonic)
        self._cache: dict[str, tuple[list[str], float]] = {}
        # key: normalized host -> (https_records, expires_monotonic)
        self._https_cache: dict[str, tuple[list[HTTPSRecord], float]] = {}
        # key: normalized host -> (ech_config_list_bytes, expires_monotonic) from retry_configs
        self._ech_override_cache: dict[str, tuple[bytes, float]] = {}

        for url in self._servers:
            host = urlparse(url).hostname or ""
            if host and not is_ip_literal(host):
                logger.debug(
                    "Custom DoH server %s uses a hostname; bootstrapping it relies on system DNS",
                    url,
                )

    @property
    def servers(self) -> list[str]:
        return list(self._servers)

    @property
    def sticky_server(self) -> str | None:
        return self._sticky_server

    def invalidate(self, hostname: str) -> None:
        """Remove *hostname* from IP and HTTPS/ECH TTL caches (e.g. after TCP dial failure)."""
        key = hostname.strip().rstrip(".").lower()
        self._cache.pop(key, None)
        self._https_cache.pop(key, None)
        self._ech_override_cache.pop(key, None)

    def clear_cache(self) -> None:
        self._cache.clear()
        self._https_cache.clear()
        self._ech_override_cache.clear()

    def update_ech_config_cache(
        self,
        hostname: str,
        ech_config_list: bytes,
        *,
        ttl: int = DOH_DEFAULT_TTL,
    ) -> None:
        """Store freshly authenticated ``retry_configs`` for *hostname* in memory."""
        key = hostname.strip().rstrip(".").lower()
        effective_ttl = max(DOH_MIN_TTL, min(DOH_MAX_TTL, ttl))
        self._ech_override_cache[key] = (bytes(ech_config_list), time.monotonic() + effective_ttl)

    def _get_cached(self, key: str) -> list[str] | None:
        entry = self._cache.get(key)
        if entry is None:
            return None
        ips, expires_at = entry
        if time.monotonic() >= expires_at:
            self._cache.pop(key, None)
            return None
        return list(ips)

    def _put_cached(self, key: str, ips: list[str], ttl: int | None) -> None:
        now = time.monotonic()
        effective_ttl = DOH_DEFAULT_TTL if ttl is None else max(DOH_MIN_TTL, min(DOH_MAX_TTL, ttl))
        if len(self._cache) >= self._max_cache_entries:
            expired = [k for k, (_, exp) in self._cache.items() if exp <= now]
            for k in expired:
                self._cache.pop(k, None)
            while len(self._cache) >= self._max_cache_entries:
                oldest_key = next(iter(self._cache))
                self._cache.pop(oldest_key, None)
        self._cache[key] = (list(ips), now + effective_ttl)

    async def _post_dns_query(
        self,
        client: httpx.AsyncClient,
        server_url: str,
        wire_query: bytes,
        qtype: int,
    ) -> tuple[str, DNSAnswer]:
        resp = await client.post(
            server_url,
            content=wire_query,
            headers={
                "Content-Type": DOH_CONTENT_TYPE,
                "Accept": DOH_CONTENT_TYPE,
            },
        )
        if resp.status_code != 200:
            raise DoHResolutionError(f"DoH {server_url} returned HTTP {resp.status_code}")
        ans = decode_dns_response(resp.content, expected_qtype=qtype)
        return server_url, ans

    def _has_usable_records(self, ans: DNSAnswer, qtype: int) -> bool:
        if ans.rcode != RCODE_NOERROR:
            return False
        if qtype == QTYPE_HTTPS:
            return len(ans.https_records) > 0
        return len(ans.ips) > 0

    async def _query_qtype(self, hostname: str, qtype: int) -> DNSAnswer | None:
        wire_query = encode_dns_query(hostname, qtype)
        ssl_ctx = build_verify_ssl_context(self._root_certificates)
        timeout = httpx.Timeout(self._timeout)

        async with httpx.AsyncClient(verify=ssl_ctx, timeout=timeout, follow_redirects=False) as client:
            servers = list(self._servers)
            sticky = self._sticky_server
            ordered_others = [s for s in servers if s != sticky]

            tasks: set[asyncio.Task[tuple[str, DNSAnswer]]] = set()
            fallback_answer: DNSAnswer | None = None

            try:
                if sticky is not None and sticky in servers:
                    sticky_task = asyncio.create_task(
                        self._post_dns_query(client, sticky, wire_query, qtype)
                    )
                    tasks.add(sticky_task)

                    done, _ = await asyncio.wait(tasks, timeout=self._hedge_delay)
                    if sticky_task in done:
                        tasks.discard(sticky_task)
                        try:
                            srv, ans = sticky_task.result()
                            if self._has_usable_records(ans, qtype):
                                self._sticky_server = srv
                                return ans
                            fallback_answer = ans
                        except Exception as exc:
                            logger.debug("Sticky DoH resolver %s failed: %s", sticky, exc)
                    # Launch remaining resolvers in parallel (either hedge timeout or sticky had no usable answer)
                    for srv in ordered_others:
                        tasks.add(
                            asyncio.create_task(
                                self._post_dns_query(client, srv, wire_query, qtype)
                            )
                        )
                else:
                    for srv in servers:
                        tasks.add(
                            asyncio.create_task(
                                self._post_dns_query(client, srv, wire_query, qtype)
                            )
                        )

                while tasks:
                    done, tasks = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    for finished in done:
                        try:
                            srv, ans = finished.result()
                        except Exception as exc:
                            logger.debug("DoH resolver error: %s", exc)
                            continue
                        if self._has_usable_records(ans, qtype):
                            self._sticky_server = srv
                            return ans
                        # Remember empty/NXDOMAIN response while waiting for other resolvers
                        if fallback_answer is None:
                            fallback_answer = ans

                return fallback_answer
            finally:
                for pending in tasks:
                    if not pending.done():
                        pending.cancel()
                if tasks:
                    await asyncio.gather(*tasks, return_exceptions=True)

    async def _resolve_system_dns(self, hostname: str) -> list[str]:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        v4: list[str] = []
        v6: list[str] = []
        for family, _socktype, _proto, _canon, sockaddr in infos:
            ip = str(sockaddr[0])
            if family == socket.AF_INET:
                if ip not in v4:
                    v4.append(ip)
            elif family == socket.AF_INET6 and ip not in v6:
                v6.append(ip)
        return v4 + v6

    async def resolve(self, hostname: str) -> list[str]:
        """Resolve *hostname* to an ordered list of IP strings (IPv4 first, then IPv6)."""
        cleaned = hostname.strip()
        if cleaned.startswith("[") and cleaned.endswith("]"):
            cleaned = cleaned[1:-1]

        if is_ip_literal(cleaned):
            return [str(ipaddress.ip_address(cleaned))]

        if should_bypass_doh(cleaned):
            bypass_ips = await self._resolve_system_dns(cleaned)
            if not bypass_ips:
                raise DoHResolutionError(f"system DNS returned no addresses for {cleaned!r}")
            return bypass_ips

        cache_key = cleaned.rstrip(".").lower()
        cached = self._get_cached(cache_key)
        if cached:
            return cached

        ans_v4, ans_v6 = await asyncio.gather(
            self._query_qtype(cleaned, QTYPE_A),
            self._query_qtype(cleaned, QTYPE_AAAA),
        )

        ips: list[str] = []
        ttls: list[int] = []
        for ans in (ans_v4, ans_v6):
            if ans is not None and ans.rcode == RCODE_NOERROR:
                for ip in ans.ips:
                    if ip not in ips:
                        ips.append(ip)
                if ans.min_ttl is not None:
                    ttls.append(ans.min_ttl)

        if ips:
            min_ttl = min(ttls) if ttls else None
            self._put_cached(cache_key, ips, min_ttl)
            return ips

        if self._fallback_system_dns:
            logger.warning(
                "DoH resolution failed for %s; falling back to system DNS",
                cleaned,
            )
            try:
                sys_ips = await self._resolve_system_dns(cleaned)
            except OSError as exc:
                raise DoHResolutionError(
                    f"DoH and system DNS resolution failed for {cleaned!r}: {exc}"
                ) from exc
            if sys_ips:
                return sys_ips

        raise DoHResolutionError(f"DoH resolution failed for {cleaned!r}")

    async def resolve_https_record(self, hostname: str) -> list[HTTPSRecord]:
        """Resolve and cache DNS HTTPS (TYPE 65) records via RFC 8484."""
        cleaned = hostname.strip().rstrip(".")
        if should_bypass_doh(cleaned):
            return []
        key = cleaned.lower()
        now = time.monotonic()
        cached = self._https_cache.get(key)
        if cached is not None:
            recs, expires_at = cached
            if now < expires_at:
                return list(recs)
            self._https_cache.pop(key, None)

        ans = await self._query_qtype(cleaned, QTYPE_HTTPS)
        if ans is not None and ans.rcode == RCODE_NOERROR:
            recs = list(ans.https_records)
            ttl = (
                DOH_DEFAULT_TTL
                if ans.min_ttl is None
                else max(DOH_MIN_TTL, min(DOH_MAX_TTL, ans.min_ttl))
            )
            if len(self._https_cache) >= self._max_cache_entries:
                oldest = next(iter(self._https_cache))
                self._https_cache.pop(oldest, None)
            self._https_cache[key] = (recs, time.monotonic() + ttl)
            return list(recs)
        return []

    async def resolve_ech_config(self, hostname: str) -> bytes | None:
        """Resolve and cache the first supported RFC 9849 ``ECHConfigList`` for *hostname*."""
        cleaned = hostname.strip().rstrip(".")
        if should_bypass_doh(cleaned):
            return None
        key = cleaned.lower()
        now = time.monotonic()
        override = self._ech_override_cache.get(key)
        if override is not None:
            raw_override, expires_at = override
            if now < expires_at:
                return raw_override
            self._ech_override_cache.pop(key, None)

        records = await self.resolve_https_record(cleaned)
        for rec in records:
            if not rec.ech:
                continue
            try:
                if pick_ech_config(rec.ech) is not None:
                    return rec.ech
            except ValueError:
                continue
        return None

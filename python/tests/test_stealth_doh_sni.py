"""Comprehensive tests for RFC 8484 DoH, Hidden SNI, Loopback TLS Bridge, and Stealth Config."""

from __future__ import annotations

import asyncio
import http.server
import ipaddress
import json
import logging
import ssl
import struct
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import grpc
import pytest
import yaml

from nz_sdk import (
    DEFAULT_DOH_SERVERS,
    STEALTH_CONFIG_KEYS,
    UPSTREAM_CONFIG_KEYS,
    AgentConfig,
    CertificateHostnameMismatchError,
    ConfigValidationError,
    DoHResolutionError,
    DoHResolver,
    HostInfo,
    NezhaClient,
    TaskRequest,
    TaskType,
    generate_uuid,
    load_config,
    save_config,
    should_bypass_doh,
    verify_cert_hostname,
)
from nz_sdk.cli import build_parser, resolve_cli_config
from nz_sdk.doh import (
    DOH_CONTENT_TYPE,
    QTYPE_A,
    QTYPE_AAAA,
    QTYPE_HTTPS,
    RCODE_NOERROR,
    RCODE_NXDOMAIN,
    decode_dns_name,
    decode_dns_response,
    encode_dns_query,
)
from nz_sdk.tasks.config_ops import ConfigReloadManager

from .conftest import (
    MockNezhaServicer,
    generate_ca_and_leaf_cert,
    start_mock_server,
)

# ---------------------------------------------------------------------------
# Helpers: Raw TLS ClientHello SNI Parser & Sniffer Proxy + Mock DoH Server
# ---------------------------------------------------------------------------


def parse_client_hello_sni(data: bytes) -> tuple[bool, str | None]:
    """Parse raw TLS record + ClientHello bytes and return ``(has_sni_ext, sni_value)``."""
    if len(data) < 5 or data[0] != 0x16:  # TLS Handshake record
        raise ValueError("not a TLS handshake record")
    rec_len = struct.unpack("!H", data[3:5])[0]
    hs = data[5 : 5 + rec_len]
    if len(hs) < 4 or hs[0] != 0x01:  # ClientHello
        raise ValueError("not a TLS ClientHello")
    pos = 4  # skip handshake type(1) + length(3)
    pos += 2 + 32  # legacy_version + random
    sid_len = hs[pos]
    pos += 1 + sid_len
    cs_len = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2 + cs_len
    comp_len = hs[pos]
    pos += 1 + comp_len
    if pos + 2 > len(hs):
        return False, None
    ext_total = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2
    ext_end = pos + ext_total
    while pos + 4 <= ext_end and pos + 4 <= len(hs):
        ext_type, ext_len = struct.unpack("!HH", hs[pos : pos + 4])
        pos += 4
        ext_body = hs[pos : pos + ext_len]
        pos += ext_len
        if ext_type == 0x0000:  # server_name extension
            if len(ext_body) < 5:
                return True, ""
            name_type = ext_body[2]
            name_len = struct.unpack("!H", ext_body[3:5])[0]
            if name_type == 0x00:
                return True, ext_body[5 : 5 + name_len].decode("ascii", errors="replace")
            return True, ""
    return False, None


@dataclass
class SniffedClientHello:
    has_sni_ext: bool
    sni_value: str | None


class ClientHelloSnifferProxy:
    """Transparent TCP proxy that captures raw ClientHello SNI before forwarding to a TLS server."""

    def __init__(
        self,
        upstream_host: str,
        upstream_port: int,
        *,
        reject_missing_sni: bool = False,
    ) -> None:
        self._upstream_host = upstream_host
        self._upstream_port = upstream_port
        self._reject_missing_sni = reject_missing_sni
        self.captured: list[SniffedClientHello] = []
        self._server: asyncio.Server | None = None
        self.port: int = 0

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        assert self._server.sockets
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self.port

    async def _pipe(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                chunk = await reader.read(65_536)
                if not chunk:
                    if writer.can_write_eof():
                        try:
                            writer.write_eof()
                        except OSError:
                            pass
                    return
                writer.write(chunk)
                await writer.drain()
        except (OSError, asyncio.CancelledError):
            return

    async def _handle(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        up_writer: asyncio.StreamWriter | None = None
        try:
            header = await client_reader.readexactly(5)
            rec_len = struct.unpack("!H", header[3:5])[0]
            body = await client_reader.readexactly(rec_len)
            first_record = header + body
            has_sni, sni_val = parse_client_hello_sni(first_record)
            self.captured.append(SniffedClientHello(has_sni_ext=has_sni, sni_value=sni_val))

            if self._reject_missing_sni and not has_sni:
                # Send TLS fatal alert: unrecognized_name (112 = 0x70)
                client_writer.write(b"\x15\x03\x03\x00\x02\x02\x70")
                await client_writer.drain()
                return

            up_reader, up_writer = await asyncio.open_connection(
                self._upstream_host, self._upstream_port
            )
            up_writer.write(first_record)
            await up_writer.drain()

            await asyncio.gather(
                self._pipe(client_reader, up_writer),
                self._pipe(up_reader, client_writer),
            )
        except Exception:
            pass
        finally:
            client_writer.close()
            if up_writer is not None:
                up_writer.close()

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


def _build_dns_response(
    query: bytes,
    *,
    a_records: list[tuple[str, int]] = (),  # type: ignore[assignment]
    aaaa_records: list[tuple[str, int]] = (),  # type: ignore[assignment]
    cname: str | None = None,
    https_alpn: list[str] | None = None,
    https_ech: bytes | None = None,
    rcode: int = RCODE_NOERROR,
) -> bytes:
    """Build a valid RFC 1035/8484 DNS response using compression pointers to the question name."""
    txid, qflags, qdcount, _, _, _ = struct.unpack("!HHHHHH", query[:12])
    assert qdcount == 1
    _qname, q_end = decode_dns_name(query, 12)
    qtype, qclass = struct.unpack("!HH", query[q_end : q_end + 4])
    question = query[12 : q_end + 4]

    answers: list[bytes] = []
    # Pointer to offset 12 (the QNAME in Question section): 0xC00C
    name_ptr = b"\xc0\x0c"

    if cname is not None:
        cname_wire = b"".join(
            bytes([len(lbl)]) + lbl.encode("ascii") for lbl in cname.rstrip(".").split(".")
        ) + b"\x00"
        answers.append(
            name_ptr + struct.pack("!HHIH", 5, qclass, 120, len(cname_wire)) + cname_wire
        )

    if qtype == QTYPE_A:
        for ip_str, ttl in a_records:
            rdata = ipaddress.IPv4Address(ip_str).packed
            answers.append(name_ptr + struct.pack("!HHIH", QTYPE_A, qclass, ttl, 4) + rdata)
    elif qtype == QTYPE_AAAA:
        for ip_str, ttl in aaaa_records:
            rdata = ipaddress.IPv6Address(ip_str).packed
            answers.append(name_ptr + struct.pack("!HHIH", QTYPE_AAAA, qclass, ttl, 16) + rdata)
    elif qtype == QTYPE_HTTPS and (https_alpn is not None or https_ech is not None):
        params = bytearray()
        if https_alpn is not None:
            alpn_wire = b"".join(bytes([len(a)]) + a.encode("ascii") for a in https_alpn)
            params += struct.pack("!HH", 1, len(alpn_wire)) + alpn_wire
        if https_ech is not None:
            params += struct.pack("!HH", 5, len(https_ech)) + https_ech
        rdata = struct.pack("!H", 1) + b"\x00" + bytes(params)
        answers.append(
            name_ptr + struct.pack("!HHIH", QTYPE_HTTPS, qclass, 300, len(rdata)) + rdata
        )

    resp_flags = 0x8180 | (rcode & 0x0F) | (qflags & 0x0100)
    header = struct.pack("!HHHHHH", txid, resp_flags, 1, len(answers), 0, 0)
    return header + question + b"".join(answers)


class MockDoHServer:
    """In-process HTTPS RFC 8484 DoH server with configurable answers, delays, and status codes."""

    def __init__(
        self,
        records_a: dict[str, list[tuple[str, int]]] | None = None,
        records_aaaa: dict[str, list[tuple[str, int]]] | None = None,
        *,
        status_code: int = 200,
        delay_seconds: float = 0.0,
        rcode: int = RCODE_NOERROR,
    ) -> None:
        self.records_a = {k.lower(): v for k, v in (records_a or {}).items()}
        self.records_aaaa = {k.lower(): v for k, v in (records_aaaa or {}).items()}
        self.status_code = status_code
        self.delay_seconds = delay_seconds
        self.rcode = rcode
        self.hits: list[tuple[str, int]] = []
        self.ca_pem, self._leaf_pem, self._leaf_key = generate_ca_and_leaf_cert(
            common_name="127.0.0.1",
            dns_sans=(),
            ip_sans=("127.0.0.1",),
            ca_cn="Mock DoH Test CA",
        )
        self._tmpdir = tempfile.TemporaryDirectory()
        self._httpd: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def start(self) -> str:
        parent = self
        cert_file = Path(self._tmpdir.name) / "doh.crt"
        key_file = Path(self._tmpdir.name) / "doh.key"
        cert_file.write_bytes(self._leaf_pem)
        key_file.write_bytes(self._leaf_key)

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                if parent.delay_seconds > 0:
                    time.sleep(parent.delay_seconds)
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                ctype = self.headers.get("Content-Type", "")
                if self.path != "/dns-query" or DOH_CONTENT_TYPE not in ctype:
                    self.send_response(415)
                    self.end_headers()
                    return
                qname, q_end = decode_dns_name(body, 12)
                qtype = struct.unpack("!H", body[q_end : q_end + 2])[0]
                parent.hits.append((qname.lower(), qtype))

                if parent.status_code != 200:
                    self.send_response(parent.status_code)
                    self.end_headers()
                    return

                resp = _build_dns_response(
                    body,
                    a_records=parent.records_a.get(qname.lower(), []),
                    aaaa_records=parent.records_aaaa.get(qname.lower(), []),
                    rcode=parent.rcode,
                )
                self.send_response(200)
                self.send_header("Content-Type", DOH_CONTENT_TYPE)
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, format: str, *args: object) -> None:
                pass

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert_file), str(key_file))
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        self._httpd = httpd
        port = httpd.server_address[1]
        self.url = f"https://127.0.0.1:{port}/dns-query"
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.url

    def close(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        self._tmpdir.cleanup()


# ---------------------------------------------------------------------------
# 1. RFC 8484 Wire Codec & DoH Resolver Tests
# ---------------------------------------------------------------------------


def test_rfc8484_dns_wire_codec_and_compression_safety() -> None:
    # Query packet header: ID=0x0000, Flags=0x0100 (RD=1), QDCOUNT=1
    q_a = encode_dns_query("real.panel.test", QTYPE_A)
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", q_a[:12])
    assert (txid, flags, qd, an, ns, ar) == (0, 0x0100, 1, 0, 0, 0)
    qname, q_end = decode_dns_name(q_a, 12)
    assert qname == "real.panel.test"
    assert struct.unpack("!HH", q_a[q_end : q_end + 4]) == (QTYPE_A, 1)

    # Response with CNAME + compression pointer + A record
    r_a = _build_dns_response(q_a, cname="alias.panel.test", a_records=[("198.51.100.7", 120)])
    ans_a = decode_dns_response(r_a, expected_qtype=QTYPE_A)
    assert ans_a.rcode == RCODE_NOERROR
    assert ans_a.ips == ["198.51.100.7"]
    assert ans_a.min_ttl == 120

    # AAAA record
    q_aaaa = encode_dns_query("real.panel.test", QTYPE_AAAA)
    r_aaaa = _build_dns_response(q_aaaa, aaaa_records=[("2001:db8::42", 90)])
    ans_aaaa = decode_dns_response(r_aaaa, expected_qtype=QTYPE_AAAA)
    assert ans_aaaa.ips == ["2001:db8::42"]
    assert ans_aaaa.min_ttl == 90

    # HTTPS (TYPE 65) record with alpn + ech bytes
    q_https = encode_dns_query("real.panel.test", QTYPE_HTTPS)
    r_https = _build_dns_response(q_https, https_alpn=["h2", "http/1.1"], https_ech=b"\xfe\x0d\x00\x04test")
    ans_https = decode_dns_response(r_https, expected_qtype=QTYPE_HTTPS)
    assert len(ans_https.https_records) == 1
    rec = ans_https.https_records[0]
    assert rec.priority == 1
    assert rec.alpn == ["h2", "http/1.1"]
    assert rec.ech == b"\xfe\x0d\x00\x04test"

    # Reject QR=0, truncated header, cyclic compression pointer
    with pytest.raises(ValueError, match="QR=0"):
        decode_dns_response(q_a)
    with pytest.raises(ValueError, match="shorter"):
        decode_dns_response(b"\x00" * 6)
    cyclic_pkt = struct.pack("!HHHHHH", 0, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c" + b"\x00\x01\x00\x01"
    with pytest.raises(ValueError, match="cyclic"):
        decode_dns_response(cyclic_pkt)


@pytest.mark.asyncio
async def test_doh_resolver_mock_https_cache_bypass_race_and_fallback(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    doh_good = MockDoHServer(
        records_a={"real.panel.test": [("127.0.0.1", 60)]},
        records_aaaa={"real.panel.test": [("::1", 60)]},
    )
    doh_bad = MockDoHServer(status_code=500)
    doh_nx = MockDoHServer(rcode=RCODE_NXDOMAIN)
    good_url = doh_good.start()
    bad_url = doh_bad.start()
    nx_url = doh_nx.start()
    combined_ca = doh_good.ca_pem + b"\n" + doh_bad.ca_pem + b"\n" + doh_nx.ca_pem

    try:
        # 1. Bypass rules
        assert should_bypass_doh("127.0.0.1")
        assert should_bypass_doh("::1")
        assert should_bypass_doh("[::1]")
        assert should_bypass_doh("localhost")
        assert should_bypass_doh("localhost.")
        assert should_bypass_doh("sub.localhost")
        assert should_bypass_doh("printer.local")
        assert not should_bypass_doh("real.panel.test")

        # 2. Racing bad(500) + nxdomain + good(200) resolves via DoH with ZERO system DNS calls, IPv4 before IPv6
        resolver = DoHResolver(
            [bad_url, nx_url, good_url],
            fallback_system_dns=False,
            root_certificates=combined_ca,
        )
        sys_dns_calls = 0

        async def _forbidden_sys_dns(host: str) -> list[str]:
            nonlocal sys_dns_calls
            sys_dns_calls += 1
            raise AssertionError(f"System DNS must not be called for {host}")

        monkeypatch.setattr(resolver, "_resolve_system_dns", _forbidden_sys_dns)

        # IP literals bypass DoH completely (0 hits)
        assert await resolver.resolve("127.0.0.1") == ["127.0.0.1"]
        assert await resolver.resolve("::1") == ["::1"]
        assert len(doh_good.hits) == 0

        ips = await resolver.resolve("real.panel.test")
        assert ips == ["127.0.0.1", "::1"]
        assert sys_dns_calls == 0
        assert resolver.sticky_server == good_url
        hits_after_first = len(doh_good.hits)
        assert hits_after_first >= 2

        # 3. TTL cache serves without re-querying; invalidate() forces fresh query
        assert await resolver.resolve("real.panel.test") == ["127.0.0.1", "::1"]
        assert len(doh_good.hits) == hits_after_first
        resolver.invalidate("real.panel.test")
        assert await resolver.resolve("real.panel.test") == ["127.0.0.1", "::1"]
        assert len(doh_good.hits) > hits_after_first

        # 4. When all DoH resolvers fail:
        #    a. fallback_system_dns=False -> raises DoHResolutionError without touching system DNS
        strict_res = DoHResolver(
            [bad_url],
            fallback_system_dns=False,
            root_certificates=combined_ca,
        )
        monkeypatch.setattr(strict_res, "_resolve_system_dns", _forbidden_sys_dns)
        with pytest.raises(DoHResolutionError):
            await strict_res.resolve("no-answer.panel.test")
        assert sys_dns_calls == 0

        #    b. fallback_system_dns=True -> logs WARNING and falls back to system DNS
        fb_res = DoHResolver(
            [bad_url],
            fallback_system_dns=True,
            root_certificates=combined_ca,
        )

        async def _mock_sys_dns(host: str) -> list[str]:
            nonlocal sys_dns_calls
            sys_dns_calls += 1
            return ["192.0.2.99"]

        monkeypatch.setattr(fb_res, "_resolve_system_dns", _mock_sys_dns)
        with caplog.at_level(logging.WARNING, logger="nz_sdk.doh"):
            assert await fb_res.resolve("intranet.corp") == ["192.0.2.99"]
        assert sys_dns_calls == 1
        assert any("falling back to system DNS" in rec.message for rec in caplog.records)
    finally:
        doh_good.close()
        doh_bad.close()
        doh_nx.close()


# ---------------------------------------------------------------------------
# 2. RFC 6125 Certificate Hostname & Wildcard Verification Tests
# ---------------------------------------------------------------------------


def test_verify_cert_hostname_rfc6125_and_wildcards() -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    _ca, wc_leaf_pem, _k = generate_ca_and_leaf_cert(
        common_name="ignored.other.test",
        dns_sans=("*.panel.test",),
    )
    wc_der = x509.load_pem_x509_certificate(wc_leaf_pem).public_bytes(serialization.Encoding.DER)

    verify_cert_hostname(wc_der, "api.panel.test")
    with pytest.raises(CertificateHostnameMismatchError):
        verify_cert_hostname(wc_der, "a.b.panel.test")
    with pytest.raises(CertificateHostnameMismatchError):
        verify_cert_hostname(wc_der, "panel.test")
    # CN fallback MUST NOT happen when DNS SANs are present
    with pytest.raises(CertificateHostnameMismatchError):
        verify_cert_hostname(wc_der, "ignored.other.test")

    # IP SAN matches IP only, rejects DNS
    _ca2, ip_leaf_pem, _k2 = generate_ca_and_leaf_cert(
        common_name="127.0.0.1",
        dns_sans=(),
        ip_sans=("127.0.0.1",),
    )
    ip_der = x509.load_pem_x509_certificate(ip_leaf_pem).public_bytes(serialization.Encoding.DER)
    verify_cert_hostname(ip_der, "127.0.0.1")
    with pytest.raises(CertificateHostnameMismatchError):
        verify_cert_hostname(ip_der, "127.0.0.2")


# ---------------------------------------------------------------------------
# 3. Raw ClientHello Inspection, Decoy SNI, Strict X.509 & SNI Fallback Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_hidden_sni_decoy_sni_real_sni_and_authority_via_raw_sniffer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "stealth-secret"
    uid = generate_uuid()
    ca_pem, leaf_pem, leaf_key = generate_ca_and_leaf_cert(
        common_name="real.panel.test",
        dns_sans=("real.panel.test",),
    )
    servicer = MockNezhaServicer(expected_secret=secret, expected_uuid=uid)
    grpc_srv, grpc_addr = await start_mock_server(
        servicer, tls_cert_pem=leaf_pem, tls_key_pem=leaf_key
    )
    grpc_port = int(grpc_addr.rsplit(":", 1)[1])

    sniffer = ClientHelloSnifferProxy("127.0.0.1", grpc_port)
    sniffer_port = await sniffer.start()

    doh_srv = MockDoHServer(records_a={"real.panel.test": [("127.0.0.1", 60)]})
    doh_url = doh_srv.start()
    combined_ca = ca_pem + b"\n" + doh_srv.ca_pem
    host_info = HostInfo(platform="linux", version="v2.4.0")

    recorded_channels: list[tuple[str, dict[str, object]]] = []
    orig_insecure_channel = grpc.aio.insecure_channel

    def _spy_insecure_channel(
        target: str,
        options: list[tuple[str, object]] | None = None,
        **kwargs: object,
    ) -> grpc.aio.Channel:
        recorded_channels.append((target, dict(options or [])))
        return orig_insecure_channel(target, options=options, **kwargs)

    monkeypatch.setattr("nz_sdk.client.grpc.aio.insecure_channel", _spy_insecure_channel)

    try:
        # Mode A (default): hide_sni=True, sni="" -> 0x0000 SNI extension ABSENT, :authority preserved!
        c_hide = await NezhaClient.connect(
            f"real.panel.test:{sniffer_port}",
            client_secret=secret,
            client_uuid=uid,
            tls=True,
            insecure_tls=False,
            root_certificates=combined_ca,
            doh=True,
            doh_servers=[doh_url],
            doh_fallback_system_dns=False,
            hide_sni=True,
            sni="",
        )
        try:
            boot = await c_hide.report_system_info2(host_info, timeout=5.0)
            assert boot == 1700000000
            assert c_hide.bridge is not None
            assert recorded_channels[-1][0] == f"127.0.0.1:{c_hide.bridge.port}"
            assert (
                recorded_channels[-1][1].get("grpc.default_authority")
                == f"real.panel.test:{sniffer_port}"
            )
        finally:
            await c_hide.close()

        assert sniffer.captured[-1].has_sni_ext is False
        assert sniffer.captured[-1].sni_value is None
        assert len(doh_srv.hits) >= 1

        # Mode B: decoy sni="decoy.example" -> SNI="decoy.example", :authority="real.panel.test:<port>", verified against real.panel.test!
        c_decoy = await NezhaClient.connect(
            f"real.panel.test:{sniffer_port}",
            client_secret=secret,
            client_uuid=uid,
            tls=True,
            insecure_tls=False,
            root_certificates=combined_ca,
            doh=True,
            doh_servers=[doh_url],
            doh_fallback_system_dns=False,
            hide_sni=True,
            sni="decoy.example",
        )
        try:
            assert await c_decoy.report_system_info2(host_info, timeout=5.0) == 1700000000
            assert (
                recorded_channels[-1][1].get("grpc.default_authority")
                == f"real.panel.test:{sniffer_port}"
            )
        finally:
            await c_decoy.close()

        assert sniffer.captured[-1].has_sni_ext is True
        assert sniffer.captured[-1].sni_value == "decoy.example"

        # Mode C: hide_sni=False, sni="" -> SNI="real.panel.test"
        c_real = await NezhaClient.connect(
            f"real.panel.test:{sniffer_port}",
            client_secret=secret,
            client_uuid=uid,
            tls=True,
            insecure_tls=False,
            root_certificates=combined_ca,
            doh=True,
            doh_servers=[doh_url],
            doh_fallback_system_dns=False,
            hide_sni=False,
            sni="",
        )
        try:
            assert await c_real.report_system_info2(host_info, timeout=5.0) == 1700000000
        finally:
            await c_real.close()

        assert sniffer.captured[-1].has_sni_ext is True
        assert sniffer.captured[-1].sni_value == "real.panel.test"
    finally:
        doh_srv.close()
        await sniffer.close()
        await grpc_srv.stop(grace=1.0)


@pytest.mark.asyncio
async def test_strict_x509_rejections_and_insecure_tls_with_hidden_sni() -> None:
    secret = "x509-secret"
    uid = generate_uuid()
    host_info = HostInfo(platform="linux", version="v2.4.0")

    # Trusted CA signing a cert for WRONG hostname ("other.panel.test")
    ca_pem, wrong_leaf_pem, wrong_leaf_key = generate_ca_and_leaf_cert(
        common_name="other.panel.test",
        dns_sans=("other.panel.test",),
    )
    servicer = MockNezhaServicer(expected_secret=secret, expected_uuid=uid)
    grpc_srv, grpc_addr = await start_mock_server(
        servicer, tls_cert_pem=wrong_leaf_pem, tls_key_pem=wrong_leaf_key
    )
    grpc_port = int(grpc_addr.rsplit(":", 1)[1])

    sniffer = ClientHelloSnifferProxy("127.0.0.1", grpc_port)
    sniffer_port = await sniffer.start()
    doh_srv = MockDoHServer(records_a={"real.panel.test": [("127.0.0.1", 60)]})
    doh_url = doh_srv.start()

    try:
        # 1. Wrong SAN under trusted CA + hide_sni=True, insecure_tls=False -> REJECTED before any RPC
        c_wrong = await NezhaClient.connect(
            f"real.panel.test:{sniffer_port}",
            client_secret=secret,
            client_uuid=uid,
            tls=True,
            insecure_tls=False,
            root_certificates=ca_pem + b"\n" + doh_srv.ca_pem,
            doh=True,
            doh_servers=[doh_url],
            doh_fallback_system_dns=False,
            hide_sni=True,
        )
        try:
            with pytest.raises(grpc.aio.AioRpcError):
                await c_wrong.report_system_info2(host_info, timeout=2.0)
        finally:
            await c_wrong.close()
        assert len(servicer.hosts) == 0

        # 2. Untrusted CA + hide_sni=True, insecure_tls=False, EVEN WITH sni_fallback=True -> REJECTED & NO SNI LEAK!
        untrusted_ca, _, _ = generate_ca_and_leaf_cert(common_name="other-ca.test")
        sniffer.captured.clear()
        c_untrusted = await NezhaClient.connect(
            f"real.panel.test:{sniffer_port}",
            client_secret=secret,
            client_uuid=uid,
            tls=True,
            insecure_tls=False,
            root_certificates=untrusted_ca + b"\n" + doh_srv.ca_pem,
            doh=True,
            doh_servers=[doh_url],
            doh_fallback_system_dns=False,
            hide_sni=True,
            sni_fallback=True,
        )
        try:
            with pytest.raises(grpc.aio.AioRpcError):
                await c_untrusted.report_system_info2(host_info, timeout=2.0)
        finally:
            await c_untrusted.close()
        assert len(servicer.hosts) == 0
        # Untrusted CA must NEVER trigger SNI fallback!
        assert sniffer.captured and all(not c.has_sni_ext for c in sniffer.captured)

        # 3. insecure_tls=True with hide_sni=True -> SUCCEEDS against self-signed/mismatched cert with 0x0000 absent
        sniffer.captured.clear()
        c_insec = await NezhaClient.connect(
            f"real.panel.test:{sniffer_port}",
            client_secret=secret,
            client_uuid=uid,
            tls=True,
            insecure_tls=True,
            root_certificates=doh_srv.ca_pem,
            doh=True,
            doh_servers=[doh_url],
            doh_fallback_system_dns=False,
            hide_sni=True,
        )
        try:
            assert await c_insec.report_system_info2(host_info, timeout=5.0) == 1700000000
        finally:
            await c_insec.close()
        assert sniffer.captured[-1].has_sni_ext is False
        assert len(servicer.hosts) == 1
    finally:
        doh_srv.close()
        await sniffer.close()
        await grpc_srv.stop(grace=1.0)


@pytest.mark.asyncio
async def test_sni_fallback_fail_closed_by_default_and_opt_in_retry() -> None:
    secret = "fallback-secret"
    uid = generate_uuid()
    ca_pem, leaf_pem, leaf_key = generate_ca_and_leaf_cert(
        common_name="real.panel.test",
        dns_sans=("real.panel.test",),
    )
    servicer = MockNezhaServicer(expected_secret=secret, expected_uuid=uid)
    grpc_srv, grpc_addr = await start_mock_server(
        servicer, tls_cert_pem=leaf_pem, tls_key_pem=leaf_key
    )
    grpc_port = int(grpc_addr.rsplit(":", 1)[1])

    # Proxy rejects SNI-less ClientHello with TLS fatal unrecognized_name alert (0x70)
    strict_sni_proxy = ClientHelloSnifferProxy(
        "127.0.0.1", grpc_port, reject_missing_sni=True
    )
    proxy_port = await strict_sni_proxy.start()
    doh_srv = MockDoHServer(records_a={"real.panel.test": [("127.0.0.1", 60)]})
    doh_url = doh_srv.start()
    combined_ca = ca_pem + b"\n" + doh_srv.ca_pem
    host_info = HostInfo(platform="linux", version="v2.4.0")

    try:
        # 1. Default sni_fallback=False -> FAILS CLOSED (never leaks real SNI!)
        c_closed = await NezhaClient.connect(
            f"real.panel.test:{proxy_port}",
            client_secret=secret,
            client_uuid=uid,
            tls=True,
            insecure_tls=False,
            root_certificates=combined_ca,
            doh=True,
            doh_servers=[doh_url],
            doh_fallback_system_dns=False,
            hide_sni=True,
            sni_fallback=False,
        )
        try:
            with pytest.raises(grpc.aio.AioRpcError):
                await c_closed.report_system_info2(host_info, timeout=2.0)
        finally:
            await c_closed.close()

        assert len(servicer.hosts) == 0
        assert strict_sni_proxy.captured
        assert all(not c.has_sni_ext for c in strict_sni_proxy.captured)

        # 2. Opt-in sni_fallback=True -> first attempt omits SNI, gets alert, retries with real SNI & SUCCEEDS!
        strict_sni_proxy.captured.clear()
        c_opt_in = await NezhaClient.connect(
            f"real.panel.test:{proxy_port}",
            client_secret=secret,
            client_uuid=uid,
            tls=True,
            insecure_tls=False,
            root_certificates=combined_ca,
            doh=True,
            doh_servers=[doh_url],
            doh_fallback_system_dns=False,
            hide_sni=True,
            sni_fallback=True,
        )
        try:
            assert await c_opt_in.report_system_info2(host_info, timeout=5.0) == 1700000000
        finally:
            await c_opt_in.close()

        assert len(strict_sni_proxy.captured) >= 2
        assert strict_sni_proxy.captured[0].has_sni_ext is False
        assert strict_sni_proxy.captured[1].has_sni_ext is True
        assert strict_sni_proxy.captured[1].sni_value == "real.panel.test"
    finally:
        doh_srv.close()
        await strict_sni_proxy.close()
        await grpc_srv.stop(grace=1.0)


# ---------------------------------------------------------------------------
# 4. Config, Env Overlay, CLI Flags, YAML Save & Upstream Isolation Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_stealth_config_defaults_env_cli_and_upstream_isolation(tmp_path: Path) -> None:
    uid = generate_uuid()
    cfg = AgentConfig(server="panel.example.com:443", client_secret="sec", uuid=uid)
    cfg.validate()
    assert cfg.doh is True
    assert cfg.doh_servers == list(DEFAULT_DOH_SERVERS)
    assert cfg.doh_fallback_system_dns is True
    assert cfg.hide_sni is True
    assert cfg.sni == ""
    assert cfg.sni_fallback is False

    # Validation rejects http:// DoH and invalid SNI (IP, port, scheme)
    for bad_kwargs in (
        {"doh_servers": ["http://1.1.1.1/dns-query"]},
        {"sni": "1.2.3.4"},
        {"sni": "https://decoy.example"},
        {"sni": "decoy.example:443"},
        {"sni": "bad host"},
    ):
        bad_cfg = AgentConfig(
            server="panel.example.com:443", client_secret="sec", uuid=uid, **bad_kwargs
        )
        with pytest.raises(ConfigValidationError):
            bad_cfg.validate()

    # NZ_* env overlay
    env_cfg = AgentConfig.from_env(
        env={
            "NZ_SERVER": "panel.example.com:443",
            "NZ_CLIENT_SECRET": "sec",
            "NZ_UUID": uid,
            "NZ_DOH": "false",
            "NZ_DOH_SERVERS": "https://1.1.1.1/dns-query,https://223.5.5.5/dns-query",
            "NZ_DOH_FALLBACK_SYSTEM_DNS": "false",
            "NZ_HIDE_SNI": "false",
            "NZ_SNI": "front.example.com",
            "NZ_SNI_FALLBACK": "true",
        }
    )
    assert env_cfg.doh is False
    assert env_cfg.doh_servers == ["https://1.1.1.1/dns-query", "https://223.5.5.5/dns-query"]
    assert env_cfg.doh_fallback_system_dns is False
    assert env_cfg.hide_sni is False
    assert env_cfg.sni == "front.example.com"
    assert env_cfg.sni_fallback is True

    # CLI flags
    parser = build_parser()
    args = parser.parse_args(
        [
            "--server",
            "panel.example.com:443",
            "--secret",
            "sec",
            "--uuid",
            uid,
            "--no-doh",
            "--doh-server",
            "https://8.8.8.8/dns-query",
            "--no-doh-fallback",
            "--no-hide-sni",
            "--sni",
            "cdn.example.net",
            "--sni-fallback",
        ]
    )
    cli_cfg = resolve_cli_config(args)
    assert cli_cfg.doh is False
    assert cli_cfg.doh_servers == ["https://8.8.8.8/dns-query"]
    assert cli_cfg.doh_fallback_system_dns is False
    assert cli_cfg.hide_sni is False
    assert cli_cfg.sni == "cdn.example.net"
    assert cli_cfg.sni_fallback is True

    # Upstream isolation: to_upstream_dict() and ReportConfig contain ZERO stealth keys
    upstream = cli_cfg.to_upstream_dict()
    assert set(upstream.keys()) == set(UPSTREAM_CONFIG_KEYS)
    assert not (set(upstream.keys()) & set(STEALTH_CONFIG_KEYS))

    # Local save_config(): default stealth omits stealth keys; custom stealth preserves them
    default_yaml = tmp_path / "default.yml"
    save_config(cfg, default_yaml)
    saved_default = yaml.safe_load(default_yaml.read_text(encoding="utf-8"))
    assert not (set(saved_default.keys()) & set(STEALTH_CONFIG_KEYS))

    custom_yaml = tmp_path / "custom.yml"
    save_config(cli_cfg, custom_yaml)
    saved_custom = yaml.safe_load(custom_yaml.read_text(encoding="utf-8"))
    assert saved_custom["sni"] == "cdn.example.net"
    assert saved_custom["sni_fallback"] is True
    assert saved_custom["doh_fallback_system_dns"] is False
    reloaded_custom = load_config(custom_yaml, env={})
    assert reloaded_custom.sni == "cdn.example.net"
    assert reloaded_custom.sni_fallback is True

    # ApplyConfig preserves all 6 stealth fields AND ReportConfig never leaks them
    active = cli_cfg.clone()
    active.reload_delay = 0.05

    async def _noop_save(_c: AgentConfig) -> None:
        pass

    async def _swap(new_c: AgentConfig) -> None:
        nonlocal active
        active = new_c

    mgr = ConfigReloadManager(lambda: active, _noop_save, _swap)
    rep = await mgr.handle_report_config(TaskRequest(id=1, type=TaskType.REPORT_CONFIG))
    assert rep.successful is True
    rep_dict = json.loads(rep.data)
    assert not (set(rep_dict.keys()) & set(STEALTH_CONFIG_KEYS))

    # Even if remote ApplyConfig attempts to overwrite stealth fields, they are ignored & preserved!
    ap = await mgr.handle_apply_config(
        TaskRequest(
            id=2,
            type=TaskType.APPLY_CONFIG,
            data=json.dumps({"report_delay": 2, "hide_sni": True, "sni": "evil.override"}),
        )
    )
    assert ap.successful is True
    await asyncio.sleep(0.12)
    assert active.report_delay == 2
    assert active.hide_sni is False
    assert active.sni == "cdn.example.net"
    assert active.sni_fallback is True
    assert active.doh_fallback_system_dns is False


@pytest.mark.asyncio
async def test_plaintext_doh_channel_resolves_domain_and_sets_authority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "plain-doh"
    uid = generate_uuid()
    servicer = MockNezhaServicer(expected_secret=secret, expected_uuid=uid)
    grpc_srv, grpc_addr = await start_mock_server(servicer)
    grpc_port = int(grpc_addr.rsplit(":", 1)[1])

    doh_srv = MockDoHServer(records_a={"plain.panel.test": [("127.0.0.1", 60)]})
    doh_url = doh_srv.start()

    recorded: list[tuple[str, dict[str, object]]] = []
    orig_insecure = grpc.aio.insecure_channel

    def _spy(
        target: str,
        options: list[tuple[str, object]] | None = None,
        **kwargs: object,
    ) -> grpc.aio.Channel:
        recorded.append((target, dict(options or [])))
        return orig_insecure(target, options=options, **kwargs)

    monkeypatch.setattr("nz_sdk.client.grpc.aio.insecure_channel", _spy)

    try:
        client = await NezhaClient.connect(
            f"plain.panel.test:{grpc_port}",
            client_secret=secret,
            client_uuid=uid,
            tls=False,
            doh=True,
            doh_servers=[doh_url],
            doh_fallback_system_dns=False,
            root_certificates=doh_srv.ca_pem,
        )
        try:
            assert client.bridge is None
            assert await client.report_system_info2(HostInfo(platform="linux"), timeout=5.0) == 1700000000
        finally:
            await client.close()

        assert len(doh_srv.hits) >= 1
        assert recorded[-1][0] == f"127.0.0.1:{grpc_port}"
        assert recorded[-1][1].get("grpc.default_authority") == f"plain.panel.test:{grpc_port}"
    finally:
        doh_srv.close()
        await grpc_srv.stop(grace=1.0)

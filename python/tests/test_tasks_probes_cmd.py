"""Tests for probes (HTTPGet, ICMPPing, TCPPing), Command, Keepalive, and Upgrade."""

from __future__ import annotations

import asyncio
import datetime
import http.server
import re
import ssl
import tempfile
import threading
import time
from pathlib import Path

import pytest

from nz_sdk.config import AgentConfig, generate_uuid
from nz_sdk.tasks.command import handle_command
from nz_sdk.tasks.probes import (
    DISABLED_QUERY_MESSAGE,
    handle_http_get,
    handle_icmp_ping,
    handle_tcp_ping,
)
from nz_sdk.types import TaskRequest, TaskType

from .conftest import generate_self_signed_cert


class _ProbeHTTPHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/ok":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/error")
            self.end_headers()
        elif self.path == "/error":
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"boom")
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.mark.asyncio
async def test_http_get_plain_redirect_error_and_https_go_not_after() -> None:
    cfg = AgentConfig(server="127.0.0.1:8008", client_secret="sec", uuid=generate_uuid())

    # Plain HTTP server
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHTTPHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    try:
        # 200 OK
        r_ok = await handle_http_get(
            TaskRequest(id=1, type=TaskType.HTTP_GET, data=f"http://127.0.0.1:{port}/ok"),
            cfg,
        )
        assert r_ok.successful is True
        assert r_ok.delay >= 0.0

        # 302 redirect MUST NOT be followed (if followed it would hit /error 500 -> unsuccessful)
        r_redir = await handle_http_get(
            TaskRequest(id=2, type=TaskType.HTTP_GET, data=f"http://127.0.0.1:{port}/redirect"),
            cfg,
        )
        assert r_redir.successful is True

        # 500 server error
        r_err = await handle_http_get(
            TaskRequest(id=3, type=TaskType.HTTP_GET, data=f"http://127.0.0.1:{port}/error"),
            cfg,
        )
        assert r_err.successful is False
        assert "500" in r_err.data

        # Non-http scheme rejected
        r_bad = await handle_http_get(
            TaskRequest(id=4, type=TaskType.HTTP_GET, data="ftp://example.com/file"),
            cfg,
        )
        assert r_bad.successful is False
        assert "http and https" in r_bad.data
    finally:
        httpd.shutdown()
        httpd.server_close()

    # HTTPS server with known Issuer CN & exact UTC NotAfter
    expected_expiry = datetime.datetime(2028, 6, 15, 14, 30, 45, tzinfo=datetime.timezone.utc)
    cert_pem, key_pem, _ = generate_self_signed_cert(
        common_name="127.0.0.1",
        issuer_cn="Test Root Issuer",
        not_after=expected_expiry,
    )
    with tempfile.TemporaryDirectory() as td:
        cert_file = Path(td) / "cert.pem"
        key_file = Path(td) / "key.pem"
        cert_file.write_bytes(cert_pem)
        key_file.write_bytes(key_pem)

        httpsd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHTTPHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert_file), str(key_file))
        httpsd.socket = ctx.wrap_socket(httpsd.socket, server_side=True)
        tls_port = httpsd.server_address[1]
        t2 = threading.Thread(target=httpsd.serve_forever, daemon=True)
        t2.start()
        try:
            r_tls = await handle_http_get(
                TaskRequest(
                    id=5,
                    type=TaskType.HTTP_GET,
                    data=f"https://127.0.0.1:{tls_port}/ok",
                ),
                cfg,
            )
            assert r_tls.successful is True
            assert r_tls.delay >= 0.0
            assert r_tls.data == "Test Root Issuer|2028-06-15 14:30:45 +0000 UTC"
            assert re.match(
                r"^[^|]+\|\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \+0000 UTC$",
                r_tls.data,
            )
        finally:
            httpsd.shutdown()
            httpsd.server_close()


@pytest.mark.asyncio
async def test_tcp_ping_open_and_closed_and_query_gate() -> None:
    cfg = AgentConfig(server="127.0.0.1:8008", client_secret="sec", uuid=generate_uuid())

    async def _noop(_r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.close()
        await w.wait_closed()

    srv = await asyncio.start_server(_noop, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        res_ok = await handle_tcp_ping(
            TaskRequest(id=10, type=TaskType.TCP_PING, data=f"127.0.0.1:{port}"),
            cfg,
        )
        assert res_ok.successful is True
        assert res_ok.delay >= 0.0
    finally:
        srv.close()
        await srv.wait_closed()

    # Closed port fails
    res_fail = await handle_tcp_ping(
        TaskRequest(id=11, type=TaskType.TCP_PING, data=f"127.0.0.1:{port}"),
        cfg,
    )
    assert res_fail.successful is False

    # disable_send_query blocks all 3 probes with exact upstream message
    cfg.disable_send_query = True
    for ttype, data in (
        (TaskType.HTTP_GET, "http://127.0.0.1:80/"),
        (TaskType.ICMP_PING, "127.0.0.1"),
        (TaskType.TCP_PING, "127.0.0.1:80"),
    ):
        handler = {
            TaskType.HTTP_GET: handle_http_get,
            TaskType.ICMP_PING: handle_icmp_ping,
            TaskType.TCP_PING: handle_tcp_ping,
        }[ttype]
        r = await handler(TaskRequest(id=12, type=ttype, data=data), cfg)
        assert r.successful is False
        assert r.data == DISABLED_QUERY_MESSAGE


@pytest.mark.asyncio
async def test_command_delay_seconds_timeout_and_gate() -> None:
    cfg = AgentConfig(server="127.0.0.1:8008", client_secret="sec", uuid=generate_uuid())

    t0 = time.monotonic()
    res = await handle_command(
        TaskRequest(id=20, type=TaskType.COMMAND, data="sleep 0.25 && echo hello-nz"),
        cfg,
    )
    elapsed = time.monotonic() - t0
    assert res.successful is True
    assert "hello-nz" in res.data
    # Verify delay is in SECONDS (not milliseconds!)
    assert 0.15 <= res.delay <= elapsed + 1.0
    assert res.delay < 5.0

    # Non-zero exit
    res_bad = await handle_command(
        TaskRequest(id=21, type=TaskType.COMMAND, data="echo oops && exit 3"),
        cfg,
    )
    assert res_bad.successful is False
    assert "oops" in res_bad.data
    assert "3" in res_bad.data

    # Timeout kills process group
    res_to = await handle_command(
        TaskRequest(id=22, type=TaskType.COMMAND, data="sleep 10"),
        cfg,
        timeout=0.2,
    )
    assert res_to.successful is False
    assert "任务执行超时" in res_to.data

    # Gate disable_command_execute
    cfg.disable_command_execute = True
    res_gated = await handle_command(
        TaskRequest(id=23, type=TaskType.COMMAND, data="echo nope"),
        cfg,
    )
    assert res_gated.successful is False
    assert "禁止命令执行" in res_gated.data

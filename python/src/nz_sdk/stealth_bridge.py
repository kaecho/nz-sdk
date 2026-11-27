"""In-process loopback TLS bridge for Hidden SNI, decoy SNI, DoH-IP dialing, and strict real-host X.509 verification."""

from __future__ import annotations

import asyncio
import logging
import socket
import ssl
from collections.abc import Callable, Sequence

from ._x509 import CertificateHostnameMismatchError, verify_cert_hostname
from .doh import build_verify_ssl_context, is_ip_literal

logger = logging.getLogger(__name__)

BRIDGE_CONNECT_TIMEOUT = 10.0
_PIPE_CHUNK_SIZE = 65_536


def _set_tcp_nodelay(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass


def _is_sni_fallback_eligible_error(exc: BaseException) -> bool:
    """Return True ONLY for handshake alert/EOF or post-handshake hostname mismatch.

    NEVER returns True for untrusted/expired/self-signed CA chain errors.
    """
    if isinstance(exc, CertificateHostnameMismatchError):
        return True
    if isinstance(exc, ssl.SSLCertVerificationError):
        # Untrusted/expired/self-signed CA error — never downgrade SNI!
        return False
    return isinstance(
        exc,
        (
            ssl.SSLError,
            EOFError,
            ConnectionResetError,
            ConnectionAbortedError,
            BrokenPipeError,
        ),
    )


def _close_writer_silent(writer: asyncio.StreamWriter) -> None:
    try:
        writer.close()
    except Exception:
        pass


class LoopbackTLSBridge:
    """Binds ``127.0.0.1:0`` and proxies h2c gRPC traffic over outbound TLS >= 1.2 (ALPN ``h2``).

    Guarantees:
    - When ``hide_sni=True`` and ``sni=""``: passes ``server_hostname=""`` (NEVER ``None``!)
      so CPython ``asyncio`` / OpenSSL omits TLS extension ``0x0000`` completely.
    - When ``sni`` is non-empty: sends decoy SNI ``sni``.
    - When ``insecure_tls=False``: verifies CA chain AND RFC 6125 SAN/CN against ``real_host``
      BEFORE forwarding a single HTTP/2 byte.
    - Opt-in ``sni_fallback=True`` retries with ``real_host`` SNI ONLY on handshake alert/EOF
      or hostname mismatch (never on untrusted CA or explicit decoy ``sni``).
    """

    def __init__(
        self,
        real_host: str,
        remote_port: int,
        resolved_ips: Sequence[str],
        *,
        hide_sni: bool = True,
        sni: str = "",
        sni_fallback: bool = False,
        insecure_tls: bool = False,
        root_certificates: bytes | None = None,
        connect_timeout: float = BRIDGE_CONNECT_TIMEOUT,
        on_connect_failed: Callable[[], None] | None = None,
    ) -> None:
        self._real_host = real_host.strip("[]")
        self._remote_port = int(remote_port)
        self._resolved_ips = list(resolved_ips) if resolved_ips else [self._real_host]
        self._hide_sni = bool(hide_sni)
        self._sni = sni.strip()
        self._sni_fallback = bool(sni_fallback)
        self._insecure_tls = bool(insecure_tls)
        self._root_certificates = root_certificates
        self._connect_timeout = connect_timeout
        self._on_connect_failed = on_connect_failed

        self._server: asyncio.Server | None = None
        self._port: int = 0
        self._active_tasks: set[asyncio.Task[None]] = set()
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._closed = False

    @property
    def port(self) -> int:
        return self._port

    @property
    def target(self) -> str:
        return f"127.0.0.1:{self._port}"

    def _effective_wire_sni(self) -> str:
        if self._sni:
            return self._sni
        if self._hide_sni or is_ip_literal(self._real_host):
            # CRITICAL: empty string "", NEVER None, so asyncio omits extension 0x0000!
            return ""
        return self._real_host

    def _build_ssl_context(self) -> ssl.SSLContext:
        if self._insecure_tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        else:
            ctx = build_verify_ssl_context(self._root_certificates)
            ctx.check_hostname = False  # Verified post-handshake against real_host
            ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(["h2"])
        return ctx

    async def start(self) -> int:
        """Start the loopback TCP listener and return the bound ephemeral port."""
        if self._server is not None:
            return self._port
        self._server = await asyncio.start_server(
            self._on_local_connection,
            host="127.0.0.1",
            port=0,
        )
        assert self._server.sockets
        self._port = int(self._server.sockets[0].getsockname()[1])
        return self._port

    def _on_local_connection(
        self,
        local_reader: asyncio.StreamReader,
        local_writer: asyncio.StreamWriter,
    ) -> None:
        task = asyncio.create_task(self._handle_client(local_reader, local_writer))
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)

    async def _dial_once(
        self,
        ip: str,
        wire_sni: str,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        ctx = self._build_ssl_context()
        # CRITICAL: server_hostname must be "" (never None!) when omitting SNI
        remote_reader, remote_writer = await asyncio.wait_for(
            asyncio.open_connection(
                ip,
                self._remote_port,
                ssl=ctx,
                server_hostname=wire_sni,
            ),
            timeout=self._connect_timeout,
        )
        _set_tcp_nodelay(remote_writer)

        if not self._insecure_tls:
            ssl_obj = remote_writer.get_extra_info("ssl_object")
            der = ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
            try:
                verify_cert_hostname(der or b"", self._real_host)
            except Exception:
                _close_writer_silent(remote_writer)
                try:
                    await remote_writer.wait_closed()
                except Exception:
                    pass
                raise

        return remote_reader, remote_writer

    async def _dial_outbound(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        wire_sni = self._effective_wire_sni()
        can_sni_fallback = (
            self._hide_sni
            and not self._sni
            and not is_ip_literal(self._real_host)
        )
        last_exc: Exception | None = None

        for ip in self._resolved_ips:
            try:
                return await self._dial_once(ip, wire_sni)
            except Exception as exc:
                last_exc = exc
                if can_sni_fallback and _is_sni_fallback_eligible_error(exc):
                    if self._sni_fallback:
                        logger.warning(
                            "SNI-hidden TLS handshake failed for %s; retrying with real SNI "
                            "because sni_fallback=true (%s)",
                            self._real_host,
                            exc,
                        )
                        try:
                            return await self._dial_once(ip, self._real_host)
                        except Exception as fb_exc:
                            last_exc = fb_exc
                            continue
                    logger.error(
                        "TLS handshake or certificate hostname check failed for %s with "
                        "hide_sni=true (the server or CDN proxy likely requires SNI, e.g. "
                        "Cloudflare / multi-vhost Nginx). Options: (1) configure a default TLS "
                        "cert on the server, (2) set a fronting decoy --sni <domain>, "
                        "(3) opt out with --no-hide-sni / hide_sni: false, or (4) enable "
                        "--sni-fallback / sni_fallback: true to retry with real SNI on "
                        "handshake failure. Underlying error: %s",
                        self._real_host,
                        exc,
                    )
                    # Fail closed immediately on strict-SNI mismatch/alert when fallback is off
                    raise
                if isinstance(exc, ssl.SSLCertVerificationError):
                    # Untrusted/expired CA error — fail immediately
                    raise

        if self._on_connect_failed is not None:
            try:
                self._on_connect_failed()
            except Exception:
                pass
        assert last_exc is not None
        raise last_exc

    async def _pipe(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            while True:
                chunk = await reader.read(_PIPE_CHUNK_SIZE)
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

    async def _handle_client(
        self,
        local_reader: asyncio.StreamReader,
        local_writer: asyncio.StreamWriter,
    ) -> None:
        self._active_writers.add(local_writer)
        remote_writer: asyncio.StreamWriter | None = None
        try:
            peer = local_writer.get_extra_info("peername")
            if not peer or peer[0] != "127.0.0.1":
                return
            _set_tcp_nodelay(local_writer)

            try:
                remote_reader, remote_writer = await self._dial_outbound()
            except Exception as exc:
                logger.debug(
                    "LoopbackTLSBridge outbound dial to %s:%d failed: %s",
                    self._real_host,
                    self._remote_port,
                    exc,
                )
                return

            self._active_writers.add(remote_writer)
            t_up = asyncio.create_task(self._pipe(local_reader, remote_writer))
            t_down = asyncio.create_task(self._pipe(remote_reader, local_writer))
            try:
                await asyncio.gather(t_up, t_down)
            except asyncio.CancelledError:
                t_up.cancel()
                t_down.cancel()
                await asyncio.gather(t_up, t_down, return_exceptions=True)
                raise
        finally:
            self._active_writers.discard(local_writer)
            _close_writer_silent(local_writer)
            if remote_writer is not None:
                self._active_writers.discard(remote_writer)
                _close_writer_silent(remote_writer)

    async def close(self) -> None:
        """Close the loopback listener and tear down all active sockets/tasks cleanly."""
        if self._closed:
            return
        self._closed = True

        server = self._server
        self._server = None
        if server is not None:
            server.close()

        for writer in list(self._active_writers):
            _close_writer_silent(writer)
        self._active_writers.clear()

        tasks = list(self._active_tasks)
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._active_tasks.clear()

        if server is not None:
            try:
                await asyncio.wait_for(server.wait_closed(), timeout=2.0)
            except (asyncio.TimeoutError, OSError):
                pass

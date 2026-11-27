"""In-process loopback TLS bridge for TLS 1.3 ECH, Hidden SNI, decoy SNI, and DoH-IP dialing."""

from __future__ import annotations

import asyncio
import logging
import socket
import ssl
from collections.abc import Callable, Sequence

from ._x509 import CertificateHostnameMismatchError, verify_cert_hostname
from .doh import build_verify_ssl_context, is_ip_literal
from .hpke import pick_ech_config
from .tls13_ech import (
    ECHRejectedError,
    TLS13CertificateError,
    TLS13ECHConnection,
    TLS13Error,
    TLS13HostnameMismatchError,
    open_tls13_ech_connection,
)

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
    """Return True ONLY for handshake alert/EOF or stdlib omitted-SNI hostname mismatch.

    NEVER returns True for CA chain errors or TLS 1.3 ECH hostname mismatches.
    """
    if isinstance(exc, CertificateHostnameMismatchError):
        return True
    if isinstance(
        exc,
        (
            ssl.SSLCertVerificationError,
            TLS13CertificateError,
            TLS13HostnameMismatchError,
        ),
    ):
        # Untrusted/expired/self-signed CA error or ECH cert mismatch — never downgrade SNI!
        return False
    return isinstance(
        exc,
        (
            ssl.SSLError,
            ECHRejectedError,
            TLS13Error,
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
    """Binds ``127.0.0.1:0`` and proxies h2c gRPC traffic over TLS 1.3 ECH or stdlib TLS >= 1.2.

    Follows the Smart Stealth Priority Chain from ``docs/ECH_SPEC.md §3.2``:
    1. Explicit ``ech_config_bytes`` (or DoH-discovered ECH config when ``ech=True`` and ``sni=""``)
       -> Self-contained RFC 8446 TLS 1.3 + RFC 9849 ECH client (with 1-shot ``retry_configs``).
    2. Explicit decoy ``sni`` -> Stdlib TLS bridge with ``server_hostname=sni``.
    3. ``hide_sni=True`` -> Stdlib TLS bridge with ``server_hostname=""`` (extension ``0x0000`` absent).
    4. ``hide_sni=False`` -> Stdlib TLS bridge with ``server_hostname=real_host``.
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
        ech_config_bytes: bytes | None = None,
        insecure_tls: bool = False,
        root_certificates: bytes | None = None,
        connect_timeout: float = BRIDGE_CONNECT_TIMEOUT,
        on_connect_failed: Callable[[], None] | None = None,
        on_ech_retry_configs: Callable[[bytes], None] | None = None,
    ) -> None:
        self._real_host = real_host.strip("[]")
        self._remote_port = int(remote_port)
        self._resolved_ips = list(resolved_ips) if resolved_ips else [self._real_host]
        self._hide_sni = bool(hide_sni)
        self._sni = sni.strip()
        self._sni_fallback = bool(sni_fallback)
        self._ech_config_bytes = ech_config_bytes
        self._insecure_tls = bool(insecure_tls)
        self._root_certificates = root_certificates
        self._connect_timeout = connect_timeout
        self._on_connect_failed = on_connect_failed
        self._on_ech_retry_configs = on_ech_retry_configs

        self._server: asyncio.Server | None = None
        self._port: int = 0
        self._active_tasks: set[asyncio.Task[None]] = set()
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._active_ech_conns: set[TLS13ECHConnection] = set()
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

    async def _dial_once_stdlib(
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

    async def _dial_ech_ip(
        self,
        ip: str,
        ech_bytes: bytes,
    ) -> TLS13ECHConnection:
        try:
            return await open_tls13_ech_connection(
                ip,
                self._remote_port,
                real_host=self._real_host,
                ech_config_list=ech_bytes,
                alpn_protocols=("h2",),
                insecure_tls=self._insecure_tls,
                root_certificates=self._root_certificates,
                timeout=self._connect_timeout,
            )
        except ECHRejectedError as exc:
            retry_cfg = exc.retry_configs
            if retry_cfg is not None:
                try:
                    valid_retry = pick_ech_config(retry_cfg) is not None
                except ValueError:
                    valid_retry = False
                if valid_retry:
                    logger.info(
                        "ECH rejected for %s; retrying once with authenticated retry_configs",
                        self._real_host,
                    )
                    self._ech_config_bytes = retry_cfg
                    if self._on_ech_retry_configs is not None:
                        try:
                            self._on_ech_retry_configs(retry_cfg)
                        except Exception:
                            pass
                    return await open_tls13_ech_connection(
                        ip,
                        self._remote_port,
                        real_host=self._real_host,
                        ech_config_list=retry_cfg,
                        alpn_protocols=("h2",),
                        insecure_tls=self._insecure_tls,
                        root_certificates=self._root_certificates,
                        timeout=self._connect_timeout,
                    )
            raise

    async def _dial_outbound(
        self,
    ) -> TLS13ECHConnection | tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        # ECH path (Priority 1 explicit ech_config OR Priority 3 DoH HTTPS ECH)
        if self._ech_config_bytes is not None:
            last_ech_exc: Exception | None = None
            for ip in self._resolved_ips:
                try:
                    return await self._dial_ech_ip(ip, self._ech_config_bytes)
                except (TLS13CertificateError, TLS13HostnameMismatchError):
                    # CA trust / expiry / signature / ECH hostname mismatch — NEVER downgrade SNI
                    raise
                except Exception as exc:
                    last_ech_exc = exc
                    if _is_sni_fallback_eligible_error(exc):
                        if self._sni_fallback and not is_ip_literal(self._real_host):
                            logger.warning(
                                "TLS 1.3 ECH failed for %s; falling back to standard TLS with "
                                "real SNI because sni_fallback=true (%s)",
                                self._real_host,
                                exc,
                            )
                            return await self._dial_once_stdlib(ip, self._real_host)
                        logger.error(
                            "TLS 1.3 ECH handshake failed for %s (fail-closed because "
                            "sni_fallback=false). Options: use --no-ech to disable ECH, or "
                            "--sni-fallback to allow falling back to cleartext SNI. Error: %s",
                            self._real_host,
                            exc,
                        )
                        raise
            if self._on_connect_failed is not None:
                try:
                    self._on_connect_failed()
                except Exception:
                    pass
            assert last_ech_exc is not None
            raise last_ech_exc

        # Stdlib TLS path (Priority 2 decoy SNI, Priority 4 hidden SNI, Priority 5 real SNI)
        wire_sni = self._effective_wire_sni()
        can_sni_fallback = (
            self._hide_sni
            and not self._sni
            and not is_ip_literal(self._real_host)
        )
        last_exc: Exception | None = None

        for ip in self._resolved_ips:
            try:
                return await self._dial_once_stdlib(ip, wire_sni)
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
                            return await self._dial_once_stdlib(ip, self._real_host)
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
                    raise
                if isinstance(exc, ssl.SSLCertVerificationError):
                    raise

        if self._on_connect_failed is not None:
            try:
                self._on_connect_failed()
            except Exception:
                pass
        assert last_exc is not None
        raise last_exc

    async def _pipe_streams(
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

    async def _pipe_local_to_ech(
        self,
        local_reader: asyncio.StreamReader,
        ech_conn: TLS13ECHConnection,
    ) -> None:
        try:
            while True:
                chunk = await local_reader.read(_PIPE_CHUNK_SIZE)
                if not chunk:
                    return
                await ech_conn.write(chunk)
        except (OSError, asyncio.CancelledError):
            return

    async def _pipe_ech_to_local(
        self,
        ech_conn: TLS13ECHConnection,
        local_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            while True:
                chunk = await ech_conn.read(_PIPE_CHUNK_SIZE)
                if not chunk:
                    if local_writer.can_write_eof():
                        try:
                            local_writer.write_eof()
                        except OSError:
                            pass
                    return
                local_writer.write(chunk)
                await local_writer.drain()
        except (OSError, asyncio.CancelledError):
            return

    async def _handle_client(
        self,
        local_reader: asyncio.StreamReader,
        local_writer: asyncio.StreamWriter,
    ) -> None:
        self._active_writers.add(local_writer)
        remote_writer: asyncio.StreamWriter | None = None
        ech_conn: TLS13ECHConnection | None = None
        try:
            peer = local_writer.get_extra_info("peername")
            if not peer or peer[0] != "127.0.0.1":
                return
            _set_tcp_nodelay(local_writer)

            try:
                outbound = await self._dial_outbound()
            except Exception as exc:
                logger.debug(
                    "LoopbackTLSBridge outbound dial to %s:%d failed: %s",
                    self._real_host,
                    self._remote_port,
                    exc,
                )
                return

            if isinstance(outbound, TLS13ECHConnection):
                ech_conn = outbound
                self._active_ech_conns.add(ech_conn)
                t_up = asyncio.create_task(self._pipe_local_to_ech(local_reader, ech_conn))
                t_down = asyncio.create_task(self._pipe_ech_to_local(ech_conn, local_writer))
                try:
                    _done, pending = await asyncio.wait(
                        {t_up, t_down},
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for p in pending:
                        p.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)
                except asyncio.CancelledError:
                    t_up.cancel()
                    t_down.cancel()
                    await asyncio.gather(t_up, t_down, return_exceptions=True)
                    raise
            else:
                remote_reader, remote_writer = outbound
                self._active_writers.add(remote_writer)
                t_up = asyncio.create_task(self._pipe_streams(local_reader, remote_writer))
                t_down = asyncio.create_task(self._pipe_streams(remote_reader, local_writer))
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
            if ech_conn is not None:
                self._active_ech_conns.discard(ech_conn)
                try:
                    await ech_conn.close()
                except Exception:
                    pass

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

        for ech_conn in list(self._active_ech_conns):
            try:
                await ech_conn.close()
            except Exception:
                pass
        self._active_ech_conns.clear()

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

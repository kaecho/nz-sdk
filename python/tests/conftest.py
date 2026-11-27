"""Shared pytest fixtures including an in-process mock gRPC proto.NezhaService server."""

from __future__ import annotations

import asyncio
import datetime
from dataclasses import dataclass, field
from typing import Any

import grpc
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from nz_sdk._proto import nezha_pb2, nezha_pb2_grpc


def generate_self_signed_cert(
    *,
    common_name: str = "localhost",
    issuer_cn: str = "Nezha Test CA",
    dns_sans: tuple[str, ...] = ("localhost",),
    ip_sans: tuple[str, ...] = ("127.0.0.1",),
    not_after: datetime.datetime | None = None,
) -> tuple[bytes, bytes, datetime.datetime]:
    """Generate a self-signed PEM certificate + private key for TLS/HTTPS tests."""
    import ipaddress

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    expires = (
        not_after.astimezone(datetime.timezone.utc).replace(microsecond=0)
        if not_after is not None
        else now + datetime.timedelta(days=365)
    )

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])

    san_entries: list[x509.GeneralName] = [x509.DNSName(d) for d in dns_sans]
    for ip_str in ip_sans:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(expires)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    )
    if san_entries:
        builder = builder.add_extension(x509.SubjectAlternativeName(san_entries), critical=False)

    cert = builder.sign(private_key=key, algorithm=hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return cert_pem, key_pem, expires


def generate_ca_and_leaf_cert(
    *,
    common_name: str = "real.panel.test",
    dns_sans: tuple[str, ...] = ("real.panel.test",),
    ip_sans: tuple[str, ...] = (),
    ca_cn: str = "Nezha Stealth Test CA",
) -> tuple[bytes, bytes, bytes]:
    """Generate an OpenSSL 3.5 VERIFY_X509_STRICT-compliant CA cert + signed leaf cert/key.

    Includes SubjectKeyIdentifier, AuthorityKeyIdentifier, BasicConstraints, and KeyUsage.
    Returns ``(ca_cert_pem, leaf_cert_pem, leaf_key_pem)``.
    """
    import ipaddress

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ca_cn)])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ca_ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    leaf_ski = x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key())
    san_entries: list[x509.GeneralName] = [x509.DNSName(d) for d in dns_sans]
    for ip_str in ip_sans:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))

    builder = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(leaf_ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
    )
    if san_entries:
        builder = builder.add_extension(x509.SubjectAlternativeName(san_entries), critical=False)

    leaf_cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
    return (
        ca_cert.public_bytes(serialization.Encoding.PEM),
        leaf_cert.public_bytes(serialization.Encoding.PEM),
        leaf_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )


@dataclass
class RecordedIOStream:
    metadata: dict[str, str]
    incoming_frames: list[bytes] = field(default_factory=list)
    outgoing_queue: asyncio.Queue[bytes | None] = field(default_factory=asyncio.Queue)
    first_frame_event: asyncio.Event = field(default_factory=asyncio.Event)
    closed_event: asyncio.Event = field(default_factory=asyncio.Event)


class MockNezhaServicer(nezha_pb2_grpc.NezhaServiceServicer):
    """In-process mock gRPC ``proto.NezhaService`` recording all 6 RPCs and metadata."""

    def __init__(
        self,
        *,
        expected_secret: str | None = None,
        expected_uuid: str | None = None,
        dashboard_boot_time: int = 1700000000,
        country_code: str = "US",
    ) -> None:
        self.expected_secret = expected_secret
        self.expected_uuid = expected_uuid
        self.dashboard_boot_time = dashboard_boot_time
        self.country_code = country_code

        self.reject_auth_count: int = 0
        self.abort_state_after: int | None = None
        self.abort_task_immediately: bool = False

        self.rpc_metadata: list[tuple[str, dict[str, str]]] = []
        self.hosts: list[nezha_pb2.Host] = []
        self.legacy_hosts: list[nezha_pb2.Host] = []
        self.states: list[nezha_pb2.State] = []
        self.geoips: list[nezha_pb2.GeoIP] = []
        self.task_results: list[nezha_pb2.TaskResult] = []
        self.iostreams: list[RecordedIOStream] = []

        self.task_queue: asyncio.Queue[nezha_pb2.Task | None] = asyncio.Queue()
        self.host_event = asyncio.Event()
        self.state_event = asyncio.Event()
        self.geoip_event = asyncio.Event()
        self.task_result_event = asyncio.Event()
        self.iostream_event = asyncio.Event()
        self.task_stream_ready = asyncio.Event()

        # Optional custom IOStream coroutine handler: (RecordedIOStream, context) -> None
        self.iostream_handler: Any = None

    def _extract_and_check_auth(self, rpc_name: str, context: grpc.aio.ServicerContext) -> dict[str, str]:
        raw = context.invocation_metadata() or ()
        md = {str(k): str(v) for k, v in raw}
        self.rpc_metadata.append((rpc_name, md))

        if self.reject_auth_count > 0:
            self.reject_auth_count -= 1
            return {}

        if self.expected_secret is not None and (
            md.get("client-secret") != self.expected_secret
            or md.get("client_secret") != self.expected_secret
        ):
            return {}
        if self.expected_uuid is not None and (
            md.get("client-uuid") != self.expected_uuid
            or md.get("client_uuid") != self.expected_uuid
        ):
            return {}
        return md

    async def _require_auth(self, rpc_name: str, context: grpc.aio.ServicerContext) -> dict[str, str]:
        md = self._extract_and_check_auth(rpc_name, context)
        if not md:
            await context.abort(grpc.StatusCode.UNAUTHENTICATED, "invalid credentials")
        return md

    async def ReportSystemInfo2(
        self,
        request: nezha_pb2.Host,
        context: grpc.aio.ServicerContext,
    ) -> nezha_pb2.Uint64Receipt:
        await self._require_auth("ReportSystemInfo2", context)
        self.hosts.append(request)
        self.host_event.set()
        return nezha_pb2.Uint64Receipt(data=self.dashboard_boot_time)

    async def ReportSystemInfo(
        self,
        request: nezha_pb2.Host,
        context: grpc.aio.ServicerContext,
    ) -> nezha_pb2.Receipt:
        await self._require_auth("ReportSystemInfo", context)
        self.legacy_hosts.append(request)
        return nezha_pb2.Receipt(proced=True)

    async def ReportGeoIP(
        self,
        request: nezha_pb2.GeoIP,
        context: grpc.aio.ServicerContext,
    ) -> nezha_pb2.GeoIP:
        await self._require_auth("ReportGeoIP", context)
        self.geoips.append(request)
        self.geoip_event.set()
        return nezha_pb2.GeoIP(
            country_code=self.country_code,
            dashboard_boot_time=self.dashboard_boot_time,
        )

    async def ReportSystemState(
        self,
        request_iterator: Any,
        context: grpc.aio.ServicerContext,
    ) -> Any:
        await self._require_auth("ReportSystemState", context)
        count = 0
        async for state in request_iterator:
            self.states.append(state)
            self.state_event.set()
            count += 1
            if self.abort_state_after is not None and count >= self.abort_state_after:
                self.abort_state_after = None
                await context.abort(grpc.StatusCode.ABORTED, "state stream superseded")
                return
            yield nezha_pb2.Receipt(proced=True)

    async def RequestTask(
        self,
        request_iterator: Any,
        context: grpc.aio.ServicerContext,
    ) -> Any:
        await self._require_auth("RequestTask", context)
        if self.abort_task_immediately:
            self.abort_task_immediately = False
            await context.abort(grpc.StatusCode.UNAVAILABLE, "task stream dropped")
            return

        self.task_stream_ready.set()

        async def _consume_results() -> None:
            try:
                async for res in request_iterator:
                    self.task_results.append(res)
                    self.task_result_event.set()
            except Exception:
                pass

        consumer = asyncio.create_task(_consume_results())
        try:
            while not context.cancelled():
                try:
                    task = await asyncio.wait_for(self.task_queue.get(), timeout=0.1)
                except asyncio.TimeoutError:
                    if consumer.done():
                        break
                    continue
                if task is None:
                    break
                yield task
        finally:
            if not consumer.done():
                consumer.cancel()
                await asyncio.gather(consumer, return_exceptions=True)

    async def IOStream(
        self,
        request_iterator: Any,
        context: grpc.aio.ServicerContext,
    ) -> Any:
        md = await self._require_auth("IOStream", context)
        rec = RecordedIOStream(metadata=md)
        self.iostreams.append(rec)
        self.iostream_event.set()

        async def _reader() -> None:
            try:
                async for frame in request_iterator:
                    data = bytes(frame.data)
                    rec.incoming_frames.append(data)
                    if not rec.first_frame_event.is_set():
                        rec.first_frame_event.set()
            except Exception:
                pass
            finally:
                rec.closed_event.set()

        reader_task = asyncio.create_task(_reader())
        handler_task: asyncio.Task[Any] | None = None
        if self.iostream_handler is not None:
            handler_task = asyncio.create_task(self.iostream_handler(rec))

        try:
            while True:
                item = await rec.outgoing_queue.get()
                if item is None:
                    break
                yield nezha_pb2.IOStreamData(data=item)
            await reader_task
        finally:
            if handler_task is not None and not handler_task.done():
                handler_task.cancel()
                await asyncio.gather(handler_task, return_exceptions=True)
            if not reader_task.done():
                reader_task.cancel()
                await asyncio.gather(reader_task, return_exceptions=True)


async def start_mock_server(
    servicer: MockNezhaServicer,
    *,
    tls_cert_pem: bytes | None = None,
    tls_key_pem: bytes | None = None,
) -> tuple[grpc.aio.Server, str]:
    """Start an ephemeral-port local gRPC server and return ``(server, '127.0.0.1:<port>')``."""
    server = grpc.aio.server()
    nezha_pb2_grpc.add_NezhaServiceServicer_to_server(servicer, server)
    if tls_cert_pem is not None and tls_key_pem is not None:
        creds = grpc.ssl_server_credentials([(tls_key_pem, tls_cert_pem)])
        port = server.add_secure_port("127.0.0.1:0", creds)
    else:
        port = server.add_insecure_port("127.0.0.1:0")
    await server.start()
    return server, f"127.0.0.1:{port}"

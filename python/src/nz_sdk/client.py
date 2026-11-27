"""Low-level async gRPC client for proto.NezhaService with 4-header auth and TLS."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import ssl
from typing import Any

import grpc

from ._proto import nezha_pb2, nezha_pb2_grpc
from ._x509 import parse_der_certificate
from .tasks.probes import _split_host_port
from .types import (
    GeoIPInfo,
    HostInfo,
    HostState,
    TaskRequest,
    TaskResponse,
    sanitize_float,
)

logger = logging.getLogger(__name__)

DEFAULT_RPC_TIMEOUT = 10.0
_MAX_MESSAGE_BYTES = 4 * 1024 * 1024  # 4 MiB standard gRPC limit


def build_auth_metadata(client_secret: str, client_uuid: str) -> tuple[tuple[str, str], ...]:
    """Build mandatory 4-header gRPC auth metadata (hyphenated + underscored)."""
    return (
        ("client-secret", client_secret),
        ("client-uuid", client_uuid),
        ("client_secret", client_secret),
        ("client_uuid", client_uuid),
    )


def host_info_to_proto(info: HostInfo) -> nezha_pb2.Host:
    return nezha_pb2.Host(
        platform=info.platform,
        platform_version=info.platform_version,
        cpu=list(info.cpu),
        mem_total=max(0, int(info.mem_total)),
        disk_total=max(0, int(info.disk_total)),
        swap_total=max(0, int(info.swap_total)),
        arch=info.arch,
        virtualization=info.virtualization,
        boot_time=max(0, int(info.boot_time)),
        version=info.version,
        gpu=list(info.gpu),
    )


def host_state_to_proto(state: HostState) -> nezha_pb2.State:
    temps = [
        nezha_pb2.State_SensorTemperature(
            name=t.name,
            temperature=sanitize_float(t.temperature),
        )
        for t in state.temperatures
    ]
    gpus = [
        nezha_pb2.State_GPU(
            utilization=sanitize_float(g.utilization),
            memory_used=max(0, int(g.memory_used)),
            memory_total=max(0, int(g.memory_total)),
        )
        for g in state.gpus
    ]
    # Keep dual `gpu` populated alongside `gpus` for backward compatibility
    gpu_utils = (
        [sanitize_float(v) for v in state.gpu]
        if state.gpu
        else [sanitize_float(g.utilization) for g in state.gpus]
    )
    return nezha_pb2.State(
        cpu=sanitize_float(state.cpu),
        mem_used=max(0, int(state.mem_used)),
        swap_used=max(0, int(state.swap_used)),
        disk_used=max(0, int(state.disk_used)),
        net_in_transfer=max(0, int(state.net_in_transfer)),
        net_out_transfer=max(0, int(state.net_out_transfer)),
        net_in_speed=max(0, int(state.net_in_speed)),
        net_out_speed=max(0, int(state.net_out_speed)),
        uptime=max(0, int(state.uptime)),
        load1=sanitize_float(state.load1),
        load5=sanitize_float(state.load5),
        load15=sanitize_float(state.load15),
        tcp_conn_count=max(0, int(state.tcp_conn_count)),
        udp_conn_count=max(0, int(state.udp_conn_count)),
        process_count=max(0, int(state.process_count)),
        temperatures=temps,
        gpu=gpu_utils,
        gpus=gpus,
    )


def geoip_to_proto(geoip: GeoIPInfo) -> nezha_pb2.GeoIP:
    return nezha_pb2.GeoIP(
        use6=bool(geoip.use6),
        ip=nezha_pb2.IP(ipv4=geoip.ipv4, ipv6=geoip.ipv6),
    )


def task_response_to_proto(resp: TaskResponse) -> nezha_pb2.TaskResult:
    return nezha_pb2.TaskResult(
        id=int(resp.id),
        type=int(resp.type),
        delay=float(sanitize_float(resp.delay)),
        data=resp.data,
        successful=bool(resp.successful),
    )


def proto_to_task_request(pb: nezha_pb2.Task) -> TaskRequest:
    return TaskRequest(id=int(pb.id), type=int(pb.type), data=str(pb.data))


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


async def _fetch_insecure_peer_tls_info(
    server: str,
    timeout: float = 5.0,
) -> tuple[bytes | None, str | None]:
    """Fetch peer certificate PEM chain and matching target override name for ``insecure_tls``."""
    try:
        host, port = _split_host_port(server)
    except ValueError:
        return None, None

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    server_hostname = None if _is_ip_literal(host) else host
    writer: asyncio.StreamWriter | None = None
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, server_hostname=server_hostname),
            timeout=timeout,
        )
        assert writer is not None
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj is None:
            return None, None

        pem_parts: list[str] = []
        leaf_der = ssl_obj.getpeercert(binary_form=True)
        get_chain = getattr(ssl_obj, "get_unverified_chain", None)
        if callable(get_chain):
            try:
                chain = get_chain() or []
                for cert in chain:
                    der = cert.public_bytes(encoding=ssl._ssl.ENCODING_PEM)  # type: ignore[attr-defined]
                    if isinstance(der, bytes):
                        pem_parts.append(der.decode("ascii"))
            except Exception:
                pem_parts = []
        if not pem_parts and leaf_der:
            pem_parts.append(ssl.DER_cert_to_PEM_cert(leaf_der))

        override: str | None = None
        if leaf_der:
            parsed = parse_der_certificate(leaf_der)
            # Determine if host already matches a SAN or CN; if not, pick an override
            matches = (
                host in parsed.dns_sans
                or host in parsed.ip_sans
                or (not parsed.dns_sans and not parsed.ip_sans and host == parsed.subject_cn)
            )
            if not matches:
                if parsed.dns_sans:
                    override = parsed.dns_sans[0]
                elif parsed.ip_sans:
                    override = parsed.ip_sans[0]
                elif parsed.subject_cn:
                    override = parsed.subject_cn

        pem_bytes = "\n".join(pem_parts).encode("ascii") if pem_parts else None
        return pem_bytes, override
    except Exception as exc:
        logger.debug("Peer certificate probe for insecure_tls failed: %s", exc)
        return None, None
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def create_grpc_channel(
    server: str,
    *,
    tls: bool = False,
    insecure_tls: bool = False,
    root_certificates: bytes | None = None,
) -> grpc.aio.Channel:
    """Create a ``grpc.aio.Channel`` supporting plaintext, verified TLS, and ``insecure_tls``."""
    options: list[tuple[str, Any]] = [
        ("grpc.max_receive_message_length", _MAX_MESSAGE_BYTES),
        ("grpc.max_send_message_length", _MAX_MESSAGE_BYTES),
        ("grpc.keepalive_permit_without_calls", 1),
    ]

    if not tls:
        return grpc.aio.insecure_channel(server, options=options)

    if insecure_tls:
        logger.warning(
            "SECURITY WARNING: insecure_tls=True disables TLS certificate verification for %s",
            server,
        )
        pem_bytes = root_certificates
        override_name: str | None = None
        if pem_bytes is None:
            pem_bytes, override_name = await _fetch_insecure_peer_tls_info(server)
        if override_name:
            options.append(("grpc.ssl_target_name_override", override_name))
        creds = grpc.ssl_channel_credentials(root_certificates=pem_bytes)
        return grpc.aio.secure_channel(server, creds, options=options)

    creds = grpc.ssl_channel_credentials(root_certificates=root_certificates)
    return grpc.aio.secure_channel(server, creds, options=options)


class NezhaClient:
    """Low-level async gRPC client wrapping all 6 ``proto.NezhaService`` RPCs."""

    def __init__(
        self,
        channel: grpc.aio.Channel,
        *,
        client_secret: str,
        client_uuid: str,
    ) -> None:
        self._channel = channel
        self._stub = nezha_pb2_grpc.NezhaServiceStub(channel)
        self._metadata = build_auth_metadata(client_secret, client_uuid)

    @property
    def metadata(self) -> tuple[tuple[str, str], ...]:
        return self._metadata

    @classmethod
    async def connect(
        cls,
        server: str,
        *,
        client_secret: str,
        client_uuid: str,
        tls: bool = False,
        insecure_tls: bool = False,
        root_certificates: bytes | None = None,
    ) -> NezhaClient:
        channel = await create_grpc_channel(
            server,
            tls=tls,
            insecure_tls=insecure_tls,
            root_certificates=root_certificates,
        )
        return cls(channel, client_secret=client_secret, client_uuid=client_uuid)

    async def report_system_info2(
        self,
        host: HostInfo,
        *,
        timeout: float = DEFAULT_RPC_TIMEOUT,
    ) -> int:
        """Unary ``ReportSystemInfo2(Host) -> Uint64Receipt`` returning ``dashboard_boot_time``."""
        resp = await self._stub.ReportSystemInfo2(
            host_info_to_proto(host),
            metadata=self._metadata,
            timeout=timeout,
        )
        return int(resp.data)

    async def report_system_info(
        self,
        host: HostInfo,
        *,
        timeout: float = DEFAULT_RPC_TIMEOUT,
    ) -> bool:
        """Legacy unary ``ReportSystemInfo(Host) -> Receipt``."""
        resp = await self._stub.ReportSystemInfo(
            host_info_to_proto(host),
            metadata=self._metadata,
            timeout=timeout,
        )
        return bool(resp.proced)

    async def report_geoip(
        self,
        geoip: GeoIPInfo,
        *,
        timeout: float = DEFAULT_RPC_TIMEOUT,
    ) -> GeoIPInfo:
        """Unary ``ReportGeoIP(GeoIP) -> GeoIP``."""
        resp = await self._stub.ReportGeoIP(
            geoip_to_proto(geoip),
            metadata=self._metadata,
            timeout=timeout,
        )
        return GeoIPInfo(
            ipv4=geoip.ipv4,
            ipv6=geoip.ipv6,
            use6=geoip.use6,
            country_code=str(resp.country_code),
            dashboard_boot_time=int(resp.dashboard_boot_time),
        )

    def open_report_system_state(self) -> Any:
        """Open bidirectional ``ReportSystemState`` stream with auth metadata."""
        return self._stub.ReportSystemState(metadata=self._metadata)

    def open_request_task(self) -> Any:
        """Open bidirectional ``RequestTask`` stream with auth metadata."""
        return self._stub.RequestTask(metadata=self._metadata)

    def open_iostream(self) -> Any:
        """Open bidirectional ``IOStream`` stream with auth metadata."""
        return self._stub.IOStream(metadata=self._metadata)

    async def close(self, grace: float | None = 2.0) -> None:
        await self._channel.close(grace=grace)

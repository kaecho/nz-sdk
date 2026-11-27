"""Low-level async gRPC client for proto.NezhaService with 4-header auth, DoH, and Hidden SNI."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Sequence
from typing import Any

import grpc

from ._proto import nezha_pb2, nezha_pb2_grpc
from .doh import (
    DEFAULT_DOH_SERVERS,
    DoHResolver,
    is_ip_literal,
    load_effective_root_certificates,
    should_bypass_doh,
)
from .hpke import decode_ech_config_base64
from .stealth_bridge import LoopbackTLSBridge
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


def _format_host_port(host: str, port: int) -> str:
    clean = host.strip("[]")
    if ":" in clean:
        return f"[{clean}]:{port}"
    return f"{clean}:{port}"


async def create_grpc_channel(
    server: str,
    *,
    tls: bool = False,
    insecure_tls: bool = False,
    root_certificates: bytes | None = None,
    doh: bool = True,
    doh_servers: Sequence[str] = DEFAULT_DOH_SERVERS,
    doh_fallback_system_dns: bool = True,
    ech: bool = True,
    ech_config: str = "",
    hide_sni: bool = True,
    sni: str = "",
    sni_fallback: bool = False,
    doh_resolver: DoHResolver | None = None,
) -> tuple[grpc.aio.Channel, LoopbackTLSBridge | None]:
    """Create a ``grpc.aio.Channel`` and optional ``LoopbackTLSBridge`` per ``ECH_SPEC.md §3.2``."""
    options: list[tuple[str, Any]] = [
        ("grpc.max_receive_message_length", _MAX_MESSAGE_BYTES),
        ("grpc.max_send_message_length", _MAX_MESSAGE_BYTES),
        ("grpc.keepalive_permit_without_calls", 1),
    ]

    host, port = _split_host_port(server)
    real_authority = _format_host_port(host, port)
    resolver = doh_resolver or DoHResolver(
        doh_servers,
        fallback_system_dns=doh_fallback_system_dns,
        root_certificates=root_certificates,
    )

    if not tls:
        if doh and not should_bypass_doh(host):
            ips = await resolver.resolve(host)
            target = _format_host_port(ips[0], port)
            options.append(("grpc.default_authority", real_authority))
            return grpc.aio.insecure_channel(target, options=options), None
        return grpc.aio.insecure_channel(server, options=options), None

    # Smart Stealth Priority Chain (docs/ECH_SPEC.md §3.2):
    # 1. Explicit ech_config -> TLS 1.3 ECH
    # 2. Explicit decoy sni -> Stdlib TLS bridge with decoy SNI
    # 3. Default ech=True + DoH HTTPS (TYPE 65) ECHConfigList -> TLS 1.3 ECH
    # 4. hide_sni=True -> Stdlib TLS bridge with omitted SNI
    # 5. hide_sni=False -> Stdlib TLS (direct or bridge)
    cleaned_ech_cfg = ech_config.strip()
    cleaned_sni = sni.strip()
    ech_bytes: bytes | None = None
    resolved_ips: list[str]

    if cleaned_ech_cfg:
        ech_bytes = decode_ech_config_base64(cleaned_ech_cfg)
        if doh and not should_bypass_doh(host):
            resolved_ips = await resolver.resolve(host)
        else:
            resolved_ips = [host]
    elif cleaned_sni:
        if doh and not should_bypass_doh(host):
            resolved_ips = await resolver.resolve(host)
        else:
            resolved_ips = [host]
    elif ech and doh and not should_bypass_doh(host):
        resolved_ips, ech_bytes = await asyncio.gather(
            resolver.resolve(host),
            resolver.resolve_ech_config(host),
        )
    elif doh and not should_bypass_doh(host):
        resolved_ips = await resolver.resolve(host)
    else:
        resolved_ips = [host]

    use_bridge = (
        ech_bytes is not None
        or bool(hide_sni)
        or bool(cleaned_sni)
        or bool(doh)
        or bool(insecure_tls)
        or is_ip_literal(host)
    )

    if not use_bridge:
        effective_certs = load_effective_root_certificates(root_certificates)
        creds = grpc.ssl_channel_credentials(root_certificates=effective_certs)
        return grpc.aio.secure_channel(server, creds, options=options), None

    if insecure_tls:
        logger.warning(
            "SECURITY WARNING: insecure_tls=True disables TLS certificate verification for %s",
            server,
        )

    bridge = LoopbackTLSBridge(
        real_host=host,
        remote_port=port,
        resolved_ips=resolved_ips,
        hide_sni=hide_sni,
        sni=cleaned_sni,
        sni_fallback=sni_fallback,
        ech_config_bytes=ech_bytes,
        insecure_tls=insecure_tls,
        root_certificates=root_certificates,
        on_connect_failed=lambda: resolver.invalidate(host),
        on_ech_retry_configs=lambda rc: resolver.update_ech_config_cache(host, rc),
    )
    await bridge.start()
    options.append(("grpc.default_authority", real_authority))
    channel = grpc.aio.insecure_channel(bridge.target, options=options)
    return channel, bridge


class NezhaClient:
    """Low-level async gRPC client wrapping all 6 ``proto.NezhaService`` RPCs."""

    def __init__(
        self,
        channel: grpc.aio.Channel,
        *,
        client_secret: str,
        client_uuid: str,
        bridge: LoopbackTLSBridge | None = None,
    ) -> None:
        self._channel = channel
        self._bridge = bridge
        self._stub = nezha_pb2_grpc.NezhaServiceStub(channel)
        self._metadata = build_auth_metadata(client_secret, client_uuid)

    @property
    def metadata(self) -> tuple[tuple[str, str], ...]:
        return self._metadata

    @property
    def bridge(self) -> LoopbackTLSBridge | None:
        return self._bridge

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
        doh: bool = True,
        doh_servers: Sequence[str] = DEFAULT_DOH_SERVERS,
        doh_fallback_system_dns: bool = True,
        ech: bool = True,
        ech_config: str = "",
        hide_sni: bool = True,
        sni: str = "",
        sni_fallback: bool = False,
        doh_resolver: DoHResolver | None = None,
    ) -> NezhaClient:
        channel, bridge = await create_grpc_channel(
            server,
            tls=tls,
            insecure_tls=insecure_tls,
            root_certificates=root_certificates,
            doh=doh,
            doh_servers=doh_servers,
            doh_fallback_system_dns=doh_fallback_system_dns,
            ech=ech,
            ech_config=ech_config,
            hide_sni=hide_sni,
            sni=sni,
            sni_fallback=sni_fallback,
            doh_resolver=doh_resolver,
        )
        return cls(
            channel,
            client_secret=client_secret,
            client_uuid=client_uuid,
            bridge=bridge,
        )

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
        try:
            await self._channel.close(grace=grace)
        finally:
            if self._bridge is not None:
                await self._bridge.close()

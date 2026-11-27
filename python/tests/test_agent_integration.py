"""Full end-to-end NezhaAgent integration tests against local mock gRPC NezhaService."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path

import grpc
import pytest

from nz_sdk import (
    AgentConfig,
    GeoIPInfo,
    GPUStat,
    HostInfo,
    HostState,
    NezhaAgent,
    NezhaClient,
    SyncNezhaAgent,
    TaskRequest,
    TaskResponse,
    TaskType,
    generate_uuid,
)
from nz_sdk._proto import nezha_pb2
from nz_sdk.tasks.iostream import build_attach_frame, encode_nztc, encode_nztd, encode_nzto

from .conftest import (
    MockNezhaServicer,
    RecordedIOStream,
    generate_self_signed_cert,
    start_mock_server,
)


class FakeCollector:
    """Deterministic SystemCollector for fast, offline integration tests."""

    def __init__(self, *, gpu_enabled: bool = True, ip: str = "198.51.100.10") -> None:
        self.gpu_enabled = gpu_enabled
        self.ip = ip
        self.host_calls = 0
        self.state_calls = 0
        self.geoip_calls = 0

    async def collect_host(self, config: AgentConfig) -> HostInfo:
        self.host_calls += 1
        return HostInfo(
            platform="linux",
            platform_version="6.8",
            cpu=["Test CPU 4 Physical Core"],
            mem_total=16 * 1024**3,
            disk_total=100 * 1024**3,
            swap_total=4 * 1024**3,
            arch="x86_64",
            virtualization="",
            boot_time=1700000000,
            version=config.agent_version,
            gpu=["Mock RTX 4090"] if self.gpu_enabled else [],
        )

    async def collect_state(self, config: AgentConfig) -> HostState:
        self.state_calls += 1
        gpus = [GPUStat(utilization=33.5, memory_used=4096, memory_total=24576)] if self.gpu_enabled else []
        return HostState(
            cpu=12.5,
            mem_used=4 * 1024**3,
            swap_used=0,
            disk_used=20 * 1024**3,
            net_in_transfer=1000,
            net_out_transfer=2000,
            net_in_speed=100,
            net_out_speed=200,
            uptime=3600,
            load1=0.5,
            load5=0.4,
            load15=0.3,
            tcp_conn_count=10,
            udp_conn_count=2,
            process_count=50,
            gpu=[33.5] if self.gpu_enabled else [],
            gpus=gpus,
        )

    async def collect_geoip(self, config: AgentConfig) -> GeoIPInfo | None:
        self.geoip_calls += 1
        return GeoIPInfo(ipv4=self.ip, ipv6="", use6=config.use_ipv6_country_code)


@pytest.mark.asyncio
async def test_e2e_auth_headers_all_rpcs_telemetry_geoip_and_tasks(tmp_path: Path) -> None:
    secret = "test-secret-abc"
    uid = generate_uuid()
    servicer = MockNezhaServicer(
        expected_secret=secret,
        expected_uuid=uid,
        dashboard_boot_time=1700000000,
        country_code="JP",
    )

    # Prepare file for IOStream FsTransfer download end-to-end
    dl_file = tmp_path / "sample.bin"
    dl_file.write_bytes(b"xyz")

    async def _io_handler(rec: RecordedIOStream) -> None:
        await rec.first_frame_event.wait()
        # Close server side once client finishes sending
        await rec.closed_event.wait()
        await rec.outgoing_queue.put(None)

    servicer.iostream_handler = _io_handler

    server, addr = await start_mock_server(servicer)
    collector = FakeCollector()
    connected_boots: list[int] = []
    reported_geoips: list[GeoIPInfo] = []
    client_connected_event = asyncio.Event()
    client_geoip_event = asyncio.Event()

    def _on_connected(bt: int) -> None:
        connected_boots.append(bt)
        client_connected_event.set()

    def _on_geoip(g: GeoIPInfo) -> None:
        reported_geoips.append(g)
        client_geoip_event.set()

    cfg = AgentConfig(
        server=addr,
        client_secret=secret,
        uuid=uid,
        report_delay=1,
        reconnect_delay=0.2,
    )

    try:
        # Also verify legacy ReportSystemInfo RPC sends all 4 headers
        raw_client = await NezhaClient.connect(addr, client_secret=secret, client_uuid=uid)
        try:
            assert await raw_client.report_system_info(await collector.collect_host(cfg)) is True
        finally:
            await raw_client.close()

        async with NezhaAgent(
            cfg,
            collector=collector,
            on_connected=_on_connected,
            on_geoip_reported=_on_geoip,
            host_report_interval=0.5,
        ) as agent:
            await asyncio.wait_for(servicer.host_event.wait(), timeout=5.0)
            await asyncio.wait_for(client_connected_event.wait(), timeout=5.0)
            await asyncio.wait_for(servicer.state_event.wait(), timeout=5.0)
            await asyncio.wait_for(servicer.geoip_event.wait(), timeout=5.0)
            await asyncio.wait_for(client_geoip_event.wait(), timeout=5.0)
            await asyncio.wait_for(servicer.task_stream_ready.wait(), timeout=5.0)

            assert agent.connected is True
            assert agent.dashboard_boot_time == 1700000000
            assert agent.country_code == "JP"
            assert connected_boots == [1700000000]
            assert reported_geoips and reported_geoips[0].country_code == "JP"

            # Verify dual State.gpu & State.gpus populated
            st = servicer.states[0]
            assert list(st.gpu) == [33.5]
            assert len(st.gpus) == 1
            assert st.gpus[0].utilization == 33.5
            assert st.gpus[0].memory_used == 4096
            assert st.gpus[0].memory_total == 24576

            # Verify dashboard_boot_time change triggers fresh ReportGeoIP even with unchanged IP!
            initial_geo_count = len(servicer.geoips)
            servicer.dashboard_boot_time = 1800000000
            servicer.geoip_event.clear()
            await asyncio.wait_for(servicer.geoip_event.wait(), timeout=5.0)
            assert len(servicer.geoips) > initial_geo_count

            # Dispatch Keepalive (7), Command (4), ReportConfig (12), MCP FsRead (17), and IOStream FsTransfer (20)
            await servicer.task_queue.put(nezha_pb2.Task(id=101, type=TaskType.KEEPALIVE, data=""))
            await servicer.task_queue.put(
                nezha_pb2.Task(id=102, type=TaskType.COMMAND, data="echo e2e-ok")
            )
            await servicer.task_queue.put(
                nezha_pb2.Task(id=103, type=TaskType.REPORT_CONFIG, data="")
            )
            await servicer.task_queue.put(
                nezha_pb2.Task(
                    id=104,
                    type=TaskType.FS_READ,
                    data=json.dumps({"path": str(dl_file)}),
                )
            )
            await servicer.task_queue.put(
                nezha_pb2.Task(
                    id=105,
                    type=TaskType.FS_TRANSFER,
                    data=json.dumps(
                        {"stream_id": "e2e-dl-1", "op": "download", "path": str(dl_file)}
                    ),
                )
            )

            for _ in range(100):
                if (
                    len(servicer.task_results) >= 4
                    and len(servicer.iostreams) >= 1
                    and servicer.iostreams[0].closed_event.is_set()
                ):
                    break
                await asyncio.sleep(0.05)

            results_by_id = {r.id: r for r in servicer.task_results}
            assert results_by_id[101].type == TaskType.KEEPALIVE
            assert results_by_id[101].successful is False
            assert results_by_id[102].successful is True
            assert "e2e-ok" in results_by_id[102].data
            assert results_by_id[103].successful is True
            assert json.loads(results_by_id[103].data)["uuid"] == uid
            assert results_by_id[104].successful is True
            assert json.loads(results_by_id[104].data)["content"] == "xyz"

            # Verify IOStream FsTransfer frames end-to-end
            io_rec = servicer.iostreams[0]
            import hashlib

            assert io_rec.incoming_frames[0] == build_attach_frame("e2e-dl-1")
            assert io_rec.incoming_frames[1] == encode_nztd(3)
            assert io_rec.incoming_frames[2] == encode_nztc(b"xyz")
            assert io_rec.incoming_frames[3] == encode_nzto(3, hashlib.sha256(b"xyz").digest())

        # Assert EVERY RPC recorded carried all 4 auth metadata headers
        seen_rpcs = {name for name, _ in servicer.rpc_metadata}
        assert seen_rpcs == {
            "ReportSystemInfo",
            "ReportSystemInfo2",
            "ReportSystemState",
            "RequestTask",
            "ReportGeoIP",
            "IOStream",
        }
        for rpc_name, md in servicer.rpc_metadata:
            assert md.get("client-secret") == secret, f"missing client-secret on {rpc_name}"
            assert md.get("client-uuid") == uid, f"missing client-uuid on {rpc_name}"
            assert md.get("client_secret") == secret, f"missing client_secret on {rpc_name}"
            assert md.get("client_uuid") == uid, f"missing client_uuid on {rpc_name}"
    finally:
        await server.stop(grace=1.0)


@pytest.mark.asyncio
async def test_unauthenticated_retry_and_stream_abort_reconnect() -> None:
    secret = "retry-secret"
    uid = generate_uuid()
    servicer = MockNezhaServicer(expected_secret=secret, expected_uuid=uid)
    servicer.reject_auth_count = 1  # Reject first ReportSystemInfo2 with UNAUTHENTICATED
    servicer.abort_state_after = 1  # Then abort first ReportSystemState to force reconnect

    server, addr = await start_mock_server(servicer)
    collector = FakeCollector(gpu_enabled=False)
    disconnected_events: list[Exception | None] = []

    cfg = AgentConfig(
        server=addr,
        client_secret=secret,
        uuid=uid,
        report_delay=1,
        reconnect_delay=0.15,
    )
    try:
        async with NezhaAgent(
            cfg,
            collector=collector,
            on_disconnected=lambda exc: disconnected_events.append(exc),
        ):
            # Should recover from UNAUTHENTICATED AND recover from aborted state stream -> >=2 ReportSystemInfo2 calls
            for _ in range(100):
                if len(servicer.hosts) >= 2 and len(servicer.states) >= 2:
                    break
                await asyncio.sleep(0.05)

            assert len(servicer.hosts) >= 2
            assert len(servicer.states) >= 2
            assert len(disconnected_events) >= 2
    finally:
        await server.stop(grace=1.0)


@pytest.mark.asyncio
async def test_tls_verified_fails_and_insecure_tls_succeeds_against_self_signed() -> None:
    secret = "tls-secret"
    uid = generate_uuid()
    cert_pem, key_pem, _ = generate_self_signed_cert(
        common_name="selfsigned.local",
        dns_sans=("selfsigned.local",),
        ip_sans=(),
    )
    servicer = MockNezhaServicer(expected_secret=secret, expected_uuid=uid)
    server, addr = await start_mock_server(servicer, tls_cert_pem=cert_pem, tls_key_pem=key_pem)
    collector = FakeCollector(gpu_enabled=False)

    try:
        # 1. tls=True, insecure_tls=False MUST fail handshake against self-signed cert
        bad_client = await NezhaClient.connect(
            addr,
            client_secret=secret,
            client_uuid=uid,
            tls=True,
            insecure_tls=False,
        )
        try:
            with pytest.raises(grpc.aio.AioRpcError):
                await bad_client.report_system_info2(
                    await collector.collect_host(AgentConfig(server=addr, client_secret=secret, uuid=uid)),
                    timeout=3.0,
                )
        finally:
            await bad_client.close()

        # 2. tls=True, insecure_tls=True MUST succeed even with mismatched SAN/CN
        cfg_insecure = AgentConfig(
            server=addr,
            client_secret=secret,
            uuid=uid,
            tls=True,
            insecure_tls=True,
            report_delay=1,
            reconnect_delay=0.2,
        )
        tls_connected = asyncio.Event()
        async with NezhaAgent(
            cfg_insecure,
            collector=collector,
            on_connected=lambda _bt: tls_connected.set(),
        ) as agent:
            await asyncio.wait_for(tls_connected.wait(), timeout=5.0)
            assert agent.connected is True
            assert len(servicer.hosts) >= 1
    finally:
        await server.stop(grace=1.0)


@pytest.mark.asyncio
async def test_custom_task_handler_and_sync_agent_and_cli() -> None:
    secret = "hook-secret"
    uid = generate_uuid()
    servicer = MockNezhaServicer(expected_secret=secret, expected_uuid=uid)
    server, addr = await start_mock_server(servicer)
    collector = FakeCollector(gpu_enabled=False)

    async def custom_upgrade(req: TaskRequest) -> TaskResponse:
        return TaskResponse(id=req.id, type=req.type, successful=True, data="custom-upgrade-ok")

    cfg = AgentConfig(
        server=addr,
        client_secret=secret,
        uuid=uid,
        report_delay=1,
        reconnect_delay=0.2,
    )
    try:
        async with NezhaAgent(
            cfg,
            collector=collector,
            task_handlers={TaskType.UPGRADE: custom_upgrade},
        ):
            await asyncio.wait_for(servicer.task_stream_ready.wait(), timeout=5.0)
            await servicer.task_queue.put(nezha_pb2.Task(id=501, type=TaskType.UPGRADE, data=""))
            await asyncio.wait_for(servicer.task_result_event.wait(), timeout=5.0)
            assert servicer.task_results[0].id == 501
            assert servicer.task_results[0].successful is True
            assert servicer.task_results[0].data == "custom-upgrade-ok"

        # Verify SyncNezhaAgent wrapper connects & stops cleanly from a worker thread
        servicer.host_event.clear()

        def _run_sync_ctx() -> bool:
            with SyncNezhaAgent(cfg, collector=collector) as sync_agent:
                import time

                for _ in range(50):
                    if sync_agent.connected:
                        return True
                    time.sleep(0.05)
                return sync_agent.connected

        connected = await asyncio.to_thread(_run_sync_ctx)
        assert connected is True
    finally:
        await server.stop(grace=1.0)

    # Verify CLI `python -m nz_sdk --version`
    proc = subprocess.run(
        [sys.executable, "-m", "nz_sdk", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "nz-sdk" in proc.stdout

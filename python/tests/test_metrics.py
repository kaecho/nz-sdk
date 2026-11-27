"""Tests for Host/State metrics collectors, disk, NIC, GPU parsers, circuit breaker, and GeoIP."""

from __future__ import annotations

import math
from types import SimpleNamespace
from typing import Any

import pytest

from nz_sdk.config import AgentConfig, generate_uuid
from nz_sdk.metrics import (
    GeoIPFetcher,
    NetworkSpeedTracker,
    ProbeCircuitBreaker,
    PsutilCollector,
    collect_disk_usage,
    is_nic_selected,
    parse_df_pk_output,
    parse_intel_gpu_top_output,
    parse_ip_response,
    parse_nvidia_smi_xml,
    parse_rocm_smi_json,
    select_primary_ip,
    sub_checked_uint64,
)


def test_circuit_breaker_3_attempts() -> None:
    cb = ProbeCircuitBreaker(max_attempts=3)
    assert not cb.is_tripped("gpu")
    cb.record_failure("gpu")
    cb.record_failure("gpu")
    assert not cb.is_tripped("gpu")
    cb.record_failure("gpu")
    assert cb.is_tripped("gpu")
    cb.record_success("gpu")
    assert not cb.is_tripped("gpu")


def test_nic_exclusions_allowlist_and_checked_speed() -> None:
    assert not is_nic_selected("lo", {})
    assert not is_nic_selected("docker0", {})
    assert not is_nic_selected("veth123", {})
    assert not is_nic_selected("br-abc", {})
    assert not is_nic_selected("tailscale0", {})
    assert not is_nic_selected("Meta", {})
    assert is_nic_selected("eth0", {})
    assert is_nic_selected("enp3s0", {})

    # Allowlist overrides exclusion list and restricts to allowed NICs
    allow = {"docker0": True, "eth0": True}
    assert is_nic_selected("docker0", allow)
    assert is_nic_selected("eth0", allow)
    assert not is_nic_selected("enp3s0", allow)

    assert sub_checked_uint64(500, 100) == 400
    assert sub_checked_uint64(100, 500) == 0

    tracker = NetworkSpeedTracker()
    s1 = tracker.update_from_counters({"eth0": (1000, 2000), "lo": (9999, 9999)}, {}, now=10.0)
    assert s1.net_in_transfer == 1000
    assert s1.net_out_transfer == 2000
    assert s1.net_in_speed == 0

    s2 = tracker.update_from_counters({"eth0": (5000, 4000), "lo": (99999, 99999)}, {}, now=12.0)
    assert s2.net_in_transfer == 5000
    assert s2.net_out_transfer == 4000
    assert s2.net_in_speed == 2000
    assert s2.net_out_speed == 1000

    # Counter wrap produces 0 speed instead of negative/huge number
    s3 = tracker.update_from_counters({"eth0": (100, 100)}, {}, now=14.0)
    assert s3.net_in_speed == 0
    assert s3.net_out_speed == 0


def test_disk_allowlist_dedup_and_df_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    sample_df = (
        "Filesystem     1024-blocks      Used Available Capacity Mounted on\n"
        "/dev/vda1         10485760   4194304   6291456      40% /\n"
    )
    assert parse_df_pk_output(sample_df) == (10485760 * 1024, 4194304 * 1024)

    fake_parts = [
        SimpleNamespace(device="/dev/sda1", mountpoint="/", fstype="ext4"),
        SimpleNamespace(device="/dev/sda1", mountpoint="/dup", fstype="ext4"),
        SimpleNamespace(device="/dev/sdb1", mountpoint="/var/lib/kubelet/pods", fstype="ext4"),
        SimpleNamespace(device="tmpfs", mountpoint="/run", fstype="tmpfs"),
    ]
    monkeypatch.setattr("nz_sdk.metrics.disk.psutil.disk_partitions", lambda all=False: fake_parts)
    monkeypatch.setattr(
        "nz_sdk.metrics.disk.psutil.disk_usage",
        lambda mp: SimpleNamespace(total=1000, used=400) if mp == "/" else SimpleNamespace(total=5000, used=2000),
    )
    total, used = collect_disk_usage()
    assert (total, used) == (1000, 400)

    # Allowlist bypasses default discovery
    t2, u2 = collect_disk_usage(["/custom"])
    assert (t2, u2) == (5000, 2000)

    # Linux df fallback when partition discovery returns empty
    monkeypatch.setattr("nz_sdk.metrics.disk.psutil.disk_partitions", lambda all=False: [])
    monkeypatch.setattr("nz_sdk.metrics.disk._linux_df_fallback", lambda: (2048, 512))
    monkeypatch.setattr("nz_sdk.metrics.disk.sys.platform", "linux")
    assert collect_disk_usage() == (2048, 512)


def test_gpu_parsers_nvidia_rocm_intel() -> None:
    nvidia_xml = """<?xml version="1.0" ?>
    <nvidia_smi_log>
      <gpu id="0000:01:00.0">
        <product_name>NVIDIA GeForce RTX 4090</product_name>
        <utilization><gpu_util>42 %</gpu_util></utilization>
        <fb_memory_usage><total>24564 MiB</total><used>8192 MiB</used></fb_memory_usage>
      </gpu>
    </nvidia_smi_log>"""
    models, stats = parse_nvidia_smi_xml(nvidia_xml)
    assert models == ["NVIDIA GeForce RTX 4090"]
    assert len(stats) == 1
    assert stats[0].utilization == 42.0
    assert stats[0].memory_used == 8192
    assert stats[0].memory_total == 24564

    rocm_json = '{"card0": {"Card series": "AMD Radeon RX 7900 XTX", "GPU use (%)": "65"}}'
    r_models, r_stats = parse_rocm_smi_json(rocm_json)
    assert r_models == ["AMD Radeon RX 7900 XTX"]
    assert r_stats[0].utilization == 65.0

    intel_out = (
        "Freq MHz      IRQ RC6     RCS/0           BCS/0           VCS/0\n"
        "req  act       /s   %    %  se  wa       %  se  wa       %  se  wa\n"
        " 300  300       5  95  1.0   0   0     0.0   0   0     0.0   0   0\n"
        " 900  850      40  10 37.5   0   0     5.0   0   0    12.0   0   0\n"
    )
    i_models, i_stats = parse_intel_gpu_top_output(intel_out)
    assert i_models == ["Intel GPU"]
    assert i_stats[0].utilization == 37.5


def test_geoip_parsing_and_backoff_fallback() -> None:
    trace_v4 = "fl=12f\nh=blog.cloudflare.com\nip=203.0.113.42\nts=1700000000\n"
    assert parse_ip_response(trace_v4, family=4) == "203.0.113.42"
    assert parse_ip_response(trace_v4, family=6) == ""

    trace_v6 = "ip=2001:db8::1\n"
    assert parse_ip_response(trace_v6, family=6) == "2001:db8::1"
    assert parse_ip_response(trace_v6, family=4) == ""
    # Reject IPv4-mapped IPv6 and zoned IPv6
    assert parse_ip_response("::ffff:192.0.2.1", family=6) == ""
    assert parse_ip_response("fe80::1%eth0", family=6) == ""

    assert select_primary_ip("1.2.3.4", "2001:db8::1", False) == "1.2.3.4"
    assert select_primary_ip("1.2.3.4", "2001:db8::1", True) == "2001:db8::1"
    assert select_primary_ip("", "2001:db8::1", False) == "2001:db8::1"

    fetcher = GeoIPFetcher()
    fetcher.record_failure(now=100.0)
    fetcher.record_failure(now=110.0)
    assert not fetcher.in_backoff_window(now=115.0)
    fetcher.record_failure(now=120.0)
    # Backoff window: latest_retry_at + 2 * (120 - 100) = 160.0
    assert fetcher.in_backoff_window(now=150.0)
    assert not fetcher.in_backoff_window(now=165.0)


@pytest.mark.asyncio
async def test_geoip_fetcher_transient_failures_then_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = AgentConfig(server="127.0.0.1:8008", client_secret="sec", uuid=generate_uuid())
    calls = 0

    async def _always_empty(_endpoints: object, *, family: int, **_kwargs: object) -> str:
        nonlocal calls
        calls += 1
        return ""

    now_val = 100.0
    monkeypatch.setattr("nz_sdk.metrics.geoip.fetch_public_ip", _always_empty)
    monkeypatch.setattr("nz_sdk.metrics.geoip.time.monotonic", lambda: now_val)

    fetcher = GeoIPFetcher()
    # Failure #1 and #2 must return None (skip ReportGeoIP on transient blips)
    assert await fetcher.fetch(cfg) is None
    assert fetcher.consecutive_failures == 1
    now_val = 110.0
    assert await fetcher.fetch(cfg) is None
    assert fetcher.consecutive_failures == 2

    # Failure #3 (> 2) returns empty peer-IP fallback
    now_val = 120.0
    fallback = await fetcher.fetch(cfg)
    assert fallback is not None
    assert fallback.ipv4 == ""
    assert fallback.ipv6 == ""
    assert fallback.use6 is False
    assert fetcher.consecutive_failures == 3

    # Subsequent call inside backoff window returns empty fallback without probing endpoints
    calls_before = calls
    now_val = 135.0
    backoff_res = await fetcher.fetch(cfg)
    assert backoff_res is not None
    assert backoff_res.ipv4 == ""
    assert backoff_res.ipv6 == ""
    assert backoff_res.use6 is False
    assert calls == calls_before


@pytest.mark.asyncio
async def test_psutil_collector_host_and_state() -> None:
    cfg = AgentConfig(
        server="127.0.0.1:8008",
        client_secret="sec",
        uuid=generate_uuid(),
        temperature=True,
    )
    collector = PsutilCollector()
    host = await collector.collect_host(cfg)
    assert host.platform
    assert host.arch
    assert host.mem_total > 0
    assert host.boot_time > 0
    assert host.version == "v2.4.0"
    assert len(host.cpu) >= 1

    state = await collector.collect_state(cfg)
    assert math.isfinite(state.cpu)
    assert math.isfinite(state.load1)
    assert state.mem_used >= 0
    assert state.uptime >= 0
    assert state.process_count > 0

    # Verify skip flags zero out counts
    cfg_skip = cfg.clone()
    cfg_skip.skip_connection_count = True
    cfg_skip.skip_procs_count = True
    state_skip = await collector.collect_state(cfg_skip)
    assert state_skip.tcp_conn_count == 0
    assert state_skip.udp_conn_count == 0
    assert state_skip.process_count == 0

    await collector.close()


def test_temperature_filtering_and_sorting(monkeypatch: pytest.MonkeyPatch) -> None:
    from nz_sdk.metrics.collector import _collect_temperatures_sync

    fake_temps: dict[str, list[Any]] = {
        "zeta": [SimpleNamespace(label="core0", current=55.5)],
        "alpha": [
            SimpleNamespace(label="PMU tcal", current=40.0),
            SimpleNamespace(label="noname", current=41.0),
            SimpleNamespace(label="zero", current=0.0),
            SimpleNamespace(label="neg", current=-5.0),
            SimpleNamespace(label="pkg", current=48.0),
        ],
    }
    monkeypatch.setattr("nz_sdk.metrics.collector.psutil.sensors_temperatures", lambda fahrenheit=False: fake_temps)
    temps = _collect_temperatures_sync()
    assert [(t.name, t.temperature) for t in temps] == [
        ("alpha_pkg", 48.0),
        ("zeta_core0", 55.5),
    ]

"""Default psutil-based SystemCollector implementing all upstream Host/State/GeoIP rules."""

from __future__ import annotations

import asyncio
import logging
import os
import platform
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import psutil

from ..config import AgentConfig
from ..types import (
    GeoIPInfo,
    GPUStat,
    HostInfo,
    HostState,
    SensorTemperature,
    sanitize_float,
)
from .circuit_breaker import ProbeCircuitBreaker
from .disk import collect_disk_usage
from .geoip import GeoIPFetcher
from .gpu import GPUCollector
from .nic import NetworkSpeedTracker

logger = logging.getLogger(__name__)

_INT64_MAX = (1 << 63) - 1
_IGNORED_TEMP_SENSORS = frozenset({"PMU tcal", "noname"})


def _detect_platform() -> tuple[str, str]:
    sys_name = platform.system().lower()
    if sys_name == "linux":
        os_release = Path("/etc/os-release")
        if os_release.is_file():
            info: dict[str, str] = {}
            try:
                for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    info[k.strip()] = v.strip().strip('"').strip("'")
            except OSError:
                pass
            distro = info.get("ID", "linux").lower()
            ver = info.get("VERSION_ID", platform.release())
            return distro, ver
        return "linux", platform.release()
    if sys_name == "darwin":
        mac_ver = platform.mac_ver()[0]
        return "darwin", mac_ver or platform.release()
    if sys_name == "windows":
        return "windows", platform.version()
    return sys_name, platform.release()


def _detect_virtualization() -> tuple[str, str]:
    """Return ``(virtualization_system, virtualization_role)`` (role is 'guest', 'host', or '')."""
    if not sys.platform.startswith("linux"):
        return "", ""

    # Check containers first
    if Path("/.dockerenv").exists():
        return "docker", "guest"
    if Path("/run/.containerenv").exists():
        return "podman", "guest"
    if Path("/proc/vz").exists() and not Path("/proc/bc").exists():
        return "openvz", "guest"

    try:
        cgroup = Path("/proc/1/cgroup").read_text(encoding="utf-8", errors="replace").lower()
        if "docker" in cgroup:
            return "docker", "guest"
        if "kubepods" in cgroup:
            return "docker", "guest"
        if "lxc" in cgroup:
            return "lxc", "guest"
    except OSError:
        pass

    # DMI / sysfs checks
    dmi_texts: list[str] = []
    for p in (
        "/sys/class/dmi/id/product_name",
        "/sys/class/dmi/id/sys_vendor",
        "/sys/class/dmi/id/bios_vendor",
    ):
        try:
            dmi_texts.append(Path(p).read_text(encoding="utf-8", errors="replace").strip().lower())
        except OSError:
            pass
    combined = " ".join(dmi_texts)
    for needle, virt in (
        ("kvm", "kvm"),
        ("qemu", "kvm"),
        ("vmware", "vmware"),
        ("virtualbox", "vbox"),
        ("vbox", "vbox"),
        ("xen", "xen"),
        ("hyper-v", "hyperv"),
        ("microsoft corporation", "hyperv"),
        ("bhyve", "bhyve"),
        ("parallels", "parallels"),
        ("amazon ec2", "kvm"),
        ("google compute engine", "kvm"),
    ):
        if needle in combined:
            return virt, "guest"

    try:
        proc = subprocess.run(
            ["systemd-detect-virt"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        out = proc.stdout.strip().lower()
        if proc.returncode == 0 and out and out != "none":
            return out, "guest"
    except (OSError, subprocess.SubprocessError):
        pass

    return "", ""


def _collect_cpu_models(is_guest: bool) -> list[str]:
    core_kind = "Virtual" if is_guest else "Physical"
    counts: Counter[str] = Counter()

    if sys.platform.startswith("linux"):
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.is_file():
            try:
                for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
                    if ":" not in line:
                        continue
                    key, val = line.split(":", 1)
                    if key.strip().lower() in ("model name", "hardware", "cpu model"):
                        model = val.strip()
                        if model:
                            counts[model] += 1
            except OSError:
                pass

    if not counts:
        model = platform.processor() or platform.machine() or "Unknown CPU"
        logical = psutil.cpu_count(logical=True) or 1
        counts[model] = logical

    return [f"{model} {cnt} {core_kind} Core" for model, cnt in counts.items()]


def _count_proc_net_sockets(paths: tuple[str, ...]) -> int:
    total = 0
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                # First line is header
                lines = sum(1 for _ in fh)
                if lines > 1:
                    total += lines - 1
        except OSError:
            pass
    return total


def _collect_conn_counts() -> tuple[int, int]:
    try:
        tcp = len(psutil.net_connections(kind="tcp"))
        udp = len(psutil.net_connections(kind="udp"))
        return tcp, udp
    except (psutil.AccessDenied, PermissionError, OSError):
        if sys.platform.startswith("linux"):
            tcp = _count_proc_net_sockets(("/proc/net/tcp", "/proc/net/tcp6"))
            udp = _count_proc_net_sockets(("/proc/net/udp", "/proc/net/udp6"))
            return tcp, udp
        return 0, 0


def _collect_temperatures_sync() -> list[SensorTemperature]:
    if not hasattr(psutil, "sensors_temperatures"):
        return []
    raw = psutil.sensors_temperatures(fahrenheit=False)
    if not raw:
        return []
    results: list[SensorTemperature] = []
    for chip, entries in raw.items():
        for idx, entry in enumerate(entries):
            label = (entry.label or "").strip()
            name = f"{chip}_{label}" if label else (chip if idx == 0 else f"{chip}_{idx}")
            if name in _IGNORED_TEMP_SENSORS or label in _IGNORED_TEMP_SENSORS:
                continue
            temp = sanitize_float(entry.current)
            if temp <= 0.0:
                continue
            results.append(SensorTemperature(name=name, temperature=temp))
    results.sort(key=lambda item: item.name)
    return results


class PsutilCollector:
    """Default ``SystemCollector`` backed by ``psutil`` and OS probes."""

    def __init__(self) -> None:
        self._breaker = ProbeCircuitBreaker(max_attempts=3)
        self._nic_tracker = NetworkSpeedTracker()
        self._gpu_collector = GPUCollector()
        self._geoip_fetcher = GeoIPFetcher()
        self._boot_time: int = 0
        self._cached_temps: list[SensorTemperature] = []
        self._temp_refresh_task: asyncio.Task[None] | None = None
        # Prime psutil CPU percent baseline so the first State has a meaningful delta
        try:
            psutil.cpu_percent(interval=None)
        except OSError:
            pass

    @property
    def circuit_breaker(self) -> ProbeCircuitBreaker:
        return self._breaker

    @property
    def geoip_fetcher(self) -> GeoIPFetcher:
        return self._geoip_fetcher

    async def collect_host(self, config: AgentConfig) -> HostInfo:
        """Collect static/slow-changing Host info (proto ``Host``)."""
        plat, plat_ver = await asyncio.to_thread(_detect_platform)
        virt, role = await asyncio.to_thread(_detect_virtualization)
        is_guest = role == "guest"

        cpu_list: list[str] = []
        if not self._breaker.is_tripped("host_cpu"):
            try:
                cpu_list = await asyncio.to_thread(_collect_cpu_models, is_guest)
                self._breaker.record_success("host_cpu")
            except Exception as exc:
                self._breaker.record_failure("host_cpu")
                logger.debug("host CPU probe failed: %s", exc)

        mem_total = 0
        try:
            mem_total = int(psutil.virtual_memory().total)
        except OSError:
            pass

        swap_total = 0
        try:
            swap_total = int(psutil.swap_memory().total)
        except OSError:
            pass

        disk_total, _ = await asyncio.to_thread(
            collect_disk_usage, config.hard_drive_partition_allowlist
        )

        try:
            self._boot_time = int(psutil.boot_time())
        except OSError:
            pass

        gpu_models: list[str] = []
        if config.gpu and not self._breaker.is_tripped("host_gpu"):
            try:
                gpu_models, _ = await self._gpu_collector.collect()
                self._breaker.record_success("host_gpu")
            except Exception as exc:
                self._breaker.record_failure("host_gpu")
                logger.debug("host GPU probe failed: %s", exc)

        return HostInfo(
            platform=plat,
            platform_version=plat_ver,
            cpu=cpu_list,
            mem_total=max(0, mem_total),
            disk_total=max(0, disk_total),
            swap_total=max(0, swap_total),
            arch=platform.machine() or "",
            virtualization=virt if is_guest else "",
            boot_time=max(0, self._boot_time),
            version=config.agent_version or "v2.4.0",
            gpu=gpu_models,
        )

    async def _refresh_temperatures(self) -> None:
        if self._breaker.is_tripped("state_temp"):
            return
        try:
            temps = await asyncio.to_thread(_collect_temperatures_sync)
            self._cached_temps = temps
            self._breaker.record_success("state_temp")
        except Exception as exc:
            self._breaker.record_failure("state_temp")
            logger.debug("temperature probe failed: %s", exc)

    def _trigger_async_temperature_update(self) -> None:
        if self._breaker.is_tripped("state_temp"):
            return
        if self._temp_refresh_task is not None and not self._temp_refresh_task.done():
            return
        loop = asyncio.get_running_loop()
        self._temp_refresh_task = loop.create_task(self._refresh_temperatures())

    async def collect_state(self, config: AgentConfig) -> HostState:
        """Collect periodic State telemetry (proto ``State``)."""
        # 1. Track NIC speed & cumulative transfer
        net_snap = await asyncio.to_thread(self._nic_tracker.track, config.nic_allowlist)

        # 2. CPU utilization
        cpu_pct = 0.0
        if not self._breaker.is_tripped("state_cpu"):
            try:
                cpu_pct = sanitize_float(psutil.cpu_percent(interval=None))
                self._breaker.record_success("state_cpu")
            except Exception as exc:
                self._breaker.record_failure("state_cpu")
                logger.debug("state CPU probe failed: %s", exc)

        # 3. Memory & swap
        mem_used = 0
        try:
            vm = psutil.virtual_memory()
            used_val = int(vm.used)
            if sys.platform.startswith("linux") and used_val > _INT64_MAX:
                used_val = max(0, int(vm.total) - int(vm.free))
            mem_used = max(0, used_val)
        except OSError:
            pass

        swap_used = 0
        try:
            sm = psutil.swap_memory()
            if os.name == "posix" and sys.platform != "darwin":
                swap_used = max(0, int(sm.total) - int(sm.free))
            else:
                swap_used = max(0, int(sm.used))
        except OSError:
            pass

        # 4. Disk used
        _, disk_used = await asyncio.to_thread(
            collect_disk_usage, config.hard_drive_partition_allowlist
        )

        # 5. Uptime from cached boot_time
        if self._boot_time <= 0:
            try:
                self._boot_time = int(psutil.boot_time())
            except OSError:
                self._boot_time = 0
        uptime = max(0, int(time.time() - self._boot_time)) if self._boot_time > 0 else 0

        # 6. Load averages
        load1 = load5 = load15 = 0.0
        if not self._breaker.is_tripped("state_load"):
            try:
                if hasattr(os, "getloadavg"):
                    l1, l5, l15 = os.getloadavg()
                    load1 = sanitize_float(l1)
                    load5 = sanitize_float(l5)
                    load15 = sanitize_float(l15)
                self._breaker.record_success("state_load")
            except OSError as exc:
                self._breaker.record_failure("state_load")
                logger.debug("load probe failed: %s", exc)

        # 7. TCP/UDP connection counts
        tcp_conns = udp_conns = 0
        if not config.skip_connection_count:
            tcp_conns, udp_conns = await asyncio.to_thread(_collect_conn_counts)

        # 8. Process count
        proc_count = 0
        if not config.skip_procs_count:
            try:
                proc_count = len(psutil.pids())
            except OSError:
                proc_count = 0

        # 9. Async temperatures (non-blocking cache update)
        temps: list[SensorTemperature] = []
        if config.temperature:
            self._trigger_async_temperature_update()
            temps = list(self._cached_temps)

        # 10. GPU dual fields (`gpu` + `gpus` MiB)
        gpu_utils: list[float] = []
        gpu_stats: list[GPUStat] = []
        if config.gpu and not self._breaker.is_tripped("state_gpu"):
            try:
                _, gpu_stats = await self._gpu_collector.collect()
                gpu_utils = [sanitize_float(g.utilization) for g in gpu_stats]
                self._breaker.record_success("state_gpu")
            except Exception as exc:
                self._breaker.record_failure("state_gpu")
                logger.debug("state GPU probe failed: %s", exc)

        return HostState(
            cpu=cpu_pct,
            mem_used=mem_used,
            swap_used=swap_used,
            disk_used=max(0, disk_used),
            net_in_transfer=net_snap.net_in_transfer,
            net_out_transfer=net_snap.net_out_transfer,
            net_in_speed=net_snap.net_in_speed,
            net_out_speed=net_snap.net_out_speed,
            uptime=uptime,
            load1=load1,
            load5=load5,
            load15=load15,
            tcp_conn_count=max(0, tcp_conns),
            udp_conn_count=max(0, udp_conns),
            process_count=max(0, proc_count),
            temperatures=temps,
            gpu=gpu_utils,
            gpus=gpu_stats,
        )

    async def collect_geoip(self, config: AgentConfig) -> GeoIPInfo | None:
        """Fetch public IPv4/IPv6 info for ``ReportGeoIP``."""
        return await self._geoip_fetcher.fetch(config)

    async def close(self) -> None:
        """Cancel any background temperature refresh task."""
        if self._temp_refresh_task is not None and not self._temp_refresh_task.done():
            self._temp_refresh_task.cancel()
            try:
                await self._temp_refresh_task
            except asyncio.CancelledError:
                pass
            self._temp_refresh_task = None

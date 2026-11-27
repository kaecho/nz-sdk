"""Public domain data models, enums, and protocol interfaces for nz-sdk."""

from __future__ import annotations

import math
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import IntEnum
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from .config import AgentConfig


class TaskType(IntEnum):
    """Nezha agent task types matching upstream ``model/task.go``."""

    HTTP_GET = 1
    ICMP_PING = 2
    TCP_PING = 3
    COMMAND = 4
    TERMINAL = 5
    UPGRADE = 6
    KEEPALIVE = 7
    TERMINAL_GRPC = 8
    NAT = 9
    REPORT_HOST_INFO_DEPRECATED = 10
    FM = 11
    REPORT_CONFIG = 12
    APPLY_CONFIG = 13
    SERVER_TRANSFER_APPLY = 14
    EXEC = 15
    FS_LIST = 16
    FS_READ = 17
    FS_WRITE = 18
    FS_DELETE = 19
    FS_TRANSFER = 20


# Aliases matching upstream Go naming conventions
TaskTypeHTTPGet = TaskType.HTTP_GET
TaskTypeICMPPing = TaskType.ICMP_PING
TaskTypeTCPPing = TaskType.TCP_PING
TaskTypeCommand = TaskType.COMMAND
TaskTypeTerminal = TaskType.TERMINAL
TaskTypeUpgrade = TaskType.UPGRADE
TaskTypeKeepalive = TaskType.KEEPALIVE
TaskTypeTerminalGRPC = TaskType.TERMINAL_GRPC
TaskTypeNAT = TaskType.NAT
TaskTypeReportHostInfoDeprecated = TaskType.REPORT_HOST_INFO_DEPRECATED
TaskTypeFM = TaskType.FM
TaskTypeReportConfig = TaskType.REPORT_CONFIG
TaskTypeApplyConfig = TaskType.APPLY_CONFIG
TaskTypeServerTransferApply = TaskType.SERVER_TRANSFER_APPLY
TaskTypeExec = TaskType.EXEC
TaskTypeFsList = TaskType.FS_LIST
TaskTypeFsRead = TaskType.FS_READ
TaskTypeFsWrite = TaskType.FS_WRITE
TaskTypeFsDelete = TaskType.FS_DELETE
TaskTypeFsTransfer = TaskType.FS_TRANSFER


def sanitize_float(value: float) -> float:
    """Guarantee a finite float value (never NaN or +/-Inf)."""
    try:
        f = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(f):
        return 0.0
    return f


@dataclass
class GPUStat:
    """Per-GPU utilization and memory statistics (memory in MiB)."""

    utilization: float = 0.0
    memory_used: int = 0
    memory_total: int = 0


@dataclass
class SensorTemperature:
    """Hardware sensor temperature reading in degrees Celsius."""

    name: str
    temperature: float


@dataclass
class HostInfo:
    """Static and slow-changing host information (proto ``Host``)."""

    platform: str = ""
    platform_version: str = ""
    cpu: list[str] = field(default_factory=list)
    mem_total: int = 0
    disk_total: int = 0
    swap_total: int = 0
    arch: str = ""
    virtualization: str = ""
    boot_time: int = 0
    version: str = "v2.4.0"
    gpu: list[str] = field(default_factory=list)


@dataclass
class HostState:
    """Periodic host telemetry snapshot (proto ``State``)."""

    cpu: float = 0.0
    mem_used: int = 0
    swap_used: int = 0
    disk_used: int = 0
    net_in_transfer: int = 0
    net_out_transfer: int = 0
    net_in_speed: int = 0
    net_out_speed: int = 0
    uptime: int = 0
    load1: float = 0.0
    load5: float = 0.0
    load15: float = 0.0
    tcp_conn_count: int = 0
    udp_conn_count: int = 0
    process_count: int = 0
    temperatures: list[SensorTemperature] = field(default_factory=list)
    gpu: list[float] = field(default_factory=list)
    gpus: list[GPUStat] = field(default_factory=list)


@dataclass
class GeoIPInfo:
    """Public IP addresses and server-resolved GeoIP metadata."""

    ipv4: str = ""
    ipv6: str = ""
    use6: bool = False
    country_code: str = ""
    dashboard_boot_time: int = 0


@dataclass
class TaskRequest:
    """Incoming task dispatched over ``RequestTask``."""

    id: int
    type: int
    data: str = ""

    @property
    def task_type(self) -> TaskType | None:
        try:
            return TaskType(self.type)
        except ValueError:
            return None


@dataclass
class TaskResponse:
    """Outgoing task result sent over ``RequestTask``."""

    id: int
    type: int
    delay: float = 0.0
    data: str = ""
    successful: bool = False


TaskHandler = Callable[[TaskRequest], Awaitable[TaskResponse | None] | TaskResponse | None]


class SystemCollector(Protocol):
    """Protocol for pluggable host/state/GeoIP collectors."""

    async def collect_host(self, config: AgentConfig) -> HostInfo: ...

    async def collect_state(self, config: AgentConfig) -> HostState: ...

    async def collect_geoip(self, config: AgentConfig) -> GeoIPInfo | None: ...

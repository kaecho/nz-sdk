"""Task dispatcher and handlers for all 20 Nezha agent TaskTypes."""

from __future__ import annotations

import inspect
import logging
from collections.abc import Awaitable, Callable

from ..config import AgentConfig
from ..types import TaskHandler, TaskRequest, TaskResponse, TaskType
from .command import handle_command
from .config_ops import ConfigReloadManager
from .iostream import (
    RawIOStreamCall,
    handle_fm,
    handle_fs_transfer,
    handle_nat,
    handle_terminal_grpc,
)
from .mcp import (
    PathLockRegistry,
    handle_mcp_exec,
    handle_mcp_fs_delete,
    handle_mcp_fs_list,
    handle_mcp_fs_read,
    handle_mcp_fs_write,
)
from .probes import handle_http_get, handle_icmp_ping, handle_tcp_ping

logger = logging.getLogger(__name__)

LONG_LIVED_TASK_TYPES: frozenset[int] = frozenset(
    {
        int(TaskType.TERMINAL_GRPC),
        int(TaskType.NAT),
        int(TaskType.FM),
        int(TaskType.FS_TRANSFER),
    }
)

INLINE_TASK_TYPES: frozenset[int] = frozenset(
    {
        int(TaskType.APPLY_CONFIG),
        int(TaskType.SERVER_TRANSFER_APPLY),
    }
)

OpenIOStreamFn = Callable[[], Awaitable[RawIOStreamCall]]
UpgradeHook = Callable[[TaskRequest], Awaitable[TaskResponse | None] | TaskResponse | None]


class TaskDispatcher:
    """Dispatches all 20 ``TaskType``s with custom handler overrides and SDK hooks."""

    def __init__(
        self,
        get_config: Callable[[], AgentConfig],
        reload_manager: ConfigReloadManager,
        *,
        custom_handlers: dict[TaskType, TaskHandler] | None = None,
        on_upgrade: UpgradeHook | None = None,
    ) -> None:
        self._get_config = get_config
        self._reload_manager = reload_manager
        self._custom_handlers: dict[int, TaskHandler] = (
            {int(k): v for k, v in custom_handlers.items()} if custom_handlers else {}
        )
        self._on_upgrade = on_upgrade
        self._path_locks = PathLockRegistry()

    @property
    def path_locks(self) -> PathLockRegistry:
        return self._path_locks

    async def _invoke_hook(
        self,
        handler: TaskHandler,
        task: TaskRequest,
    ) -> TaskResponse | None:
        res = handler(task)
        if inspect.isawaitable(res):
            return await res
        return res

    async def handle_request_response(self, task: TaskRequest) -> TaskResponse | None:
        """Execute a non-IOStream task and return optional ``TaskResponse``."""
        custom = self._custom_handlers.get(task.type)
        if custom is not None:
            return await self._invoke_hook(custom, task)

        cfg = self._get_config()

        if task.type == TaskType.HTTP_GET:
            return await handle_http_get(task, cfg)
        if task.type == TaskType.ICMP_PING:
            return await handle_icmp_ping(task, cfg)
        if task.type == TaskType.TCP_PING:
            return await handle_tcp_ping(task, cfg)
        if task.type == TaskType.COMMAND:
            return await handle_command(task, cfg)
        if task.type in (TaskType.TERMINAL, TaskType.REPORT_HOST_INFO_DEPRECATED):
            return None
        if task.type == TaskType.UPGRADE:
            if cfg.disable_force_update:
                return TaskResponse(id=task.id, type=task.type)
            if self._on_upgrade is not None:
                hook_res = await self._invoke_hook(self._on_upgrade, task)
                if hook_res is not None:
                    return hook_res
            return TaskResponse(
                id=task.id,
                type=task.type,
                successful=False,
                data="self-upgrade not supported in SDK mode",
            )
        if task.type == TaskType.KEEPALIVE:
            return TaskResponse(id=task.id, type=task.type, delay=0.0, data="", successful=False)
        if task.type == TaskType.REPORT_CONFIG:
            return await self._reload_manager.handle_report_config(task)
        if task.type == TaskType.APPLY_CONFIG:
            return await self._reload_manager.handle_apply_config(task)
        if task.type == TaskType.SERVER_TRANSFER_APPLY:
            return await self._reload_manager.handle_server_transfer_apply(task)
        if task.type == TaskType.EXEC:
            return await handle_mcp_exec(task, cfg)
        if task.type == TaskType.FS_LIST:
            return await handle_mcp_fs_list(task, cfg)
        if task.type == TaskType.FS_READ:
            return await handle_mcp_fs_read(task, cfg)
        if task.type == TaskType.FS_WRITE:
            return await handle_mcp_fs_write(task, cfg, self._path_locks)
        if task.type == TaskType.FS_DELETE:
            return await handle_mcp_fs_delete(task, cfg)

        logger.debug("Ignoring unknown task type: %s", task.type)
        return None

    async def handle_iostream_task(
        self,
        task: TaskRequest,
        open_iostream: OpenIOStreamFn,
    ) -> None:
        """Execute a long-lived IOStream task (8, 9, 11, 20). Never returns a ``TaskResult``."""
        custom = self._custom_handlers.get(task.type)
        if custom is not None:
            await self._invoke_hook(custom, task)
            return

        cfg = self._get_config()

        if task.type == TaskType.TERMINAL_GRPC:
            await handle_terminal_grpc(task, cfg, open_iostream)
        elif task.type == TaskType.NAT:
            await handle_nat(task, cfg, open_iostream)
        elif task.type == TaskType.FM:
            await handle_fm(task, cfg, open_iostream)
        elif task.type == TaskType.FS_TRANSFER:
            await handle_fs_transfer(task, cfg, open_iostream, self._path_locks)


__all__ = [
    "ConfigReloadManager",
    "INLINE_TASK_TYPES",
    "LONG_LIVED_TASK_TYPES",
    "PathLockRegistry",
    "TaskDispatcher",
    "handle_command",
    "handle_fm",
    "handle_fs_transfer",
    "handle_http_get",
    "handle_icmp_ping",
    "handle_mcp_exec",
    "handle_mcp_fs_delete",
    "handle_mcp_fs_list",
    "handle_mcp_fs_read",
    "handle_mcp_fs_write",
    "handle_nat",
    "handle_tcp_ping",
    "handle_terminal_grpc",
]

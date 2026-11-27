"""Remote config RPCs: ReportConfig (12), ApplyConfig (13), ServerTransferApply (14)."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from ..config import AgentConfig, ConfigValidationError, is_valid_transfer_secret
from ..types import TaskRequest, TaskResponse

logger = logging.getLogger(__name__)

DISABLED_CMD_REPORT_MSG = "此 Agent 已禁止命令执行"
DISABLED_CMD_APPLY_MSG = "此 Agent 已禁止命令执行 (DisableCommandExecute)"
MAX_REPORT_CONFIG_BYTES = 65_536


class ConfigReloadManager:
    """Serialized remote config reload coordinator with 10s save-first-then-swap timer."""

    def __init__(
        self,
        get_config: Callable[[], AgentConfig],
        save_config_fn: Callable[[AgentConfig], Awaitable[None]],
        swap_config_fn: Callable[[AgentConfig], Awaitable[None]],
    ) -> None:
        self._get_config = get_config
        self._save_config_fn = save_config_fn
        self._swap_config_fn = swap_config_fn
        self._lock = asyncio.Lock()
        self._timer_task: asyncio.Task[None] | None = None
        self._timer_token: int = 0
        self._is_transfer: bool = False

    @property
    def is_reload_pending(self) -> bool:
        return self._timer_task is not None and not self._timer_task.done()

    @property
    def is_transfer_pending(self) -> bool:
        return self.is_reload_pending and self._is_transfer

    async def cancel_pending(self) -> None:
        """Cancel any scheduled delayed reload timer (used during agent shutdown)."""
        async with self._lock:
            self._timer_token += 1
            if self._timer_task is not None and not self._timer_task.done():
                self._timer_task.cancel()
            self._timer_task = None
            self._is_transfer = False

    async def handle_report_config(self, task: TaskRequest) -> TaskResponse:
        """Handle ``TaskTypeReportConfig`` (12)."""
        async with self._lock:
            if self.is_reload_pending:
                return TaskResponse(
                    id=task.id,
                    type=task.type,
                    successful=False,
                    data="another reload is in process",
                )
            cfg = self._get_config()
            if cfg.disable_command_execute:
                return TaskResponse(
                    id=task.id,
                    type=task.type,
                    successful=False,
                    data=DISABLED_CMD_REPORT_MSG,
                )
            payload = json.dumps(cfg.to_upstream_dict(), ensure_ascii=False)
            if len(payload.encode("utf-8")) > MAX_REPORT_CONFIG_BYTES:
                return TaskResponse(
                    id=task.id,
                    type=task.type,
                    successful=False,
                    data="config exceeds maximum 64 KiB limit",
                )
            return TaskResponse(
                id=task.id,
                type=task.type,
                successful=True,
                data=payload,
            )

    def _merge_and_validate(self, current: AgentConfig, raw_json: str) -> AgentConfig:
        try:
            parsed: Any = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ConfigValidationError(f"invalid config JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ConfigValidationError("config payload must be a JSON object")

        candidate = current.clone()
        candidate.apply_mapping(parsed, allow_stealth=False)
        candidate.validate(require_uuid=True)
        return candidate

    def _schedule_locked(self, candidate: AgentConfig, *, is_transfer: bool, delay: float) -> None:
        if self._timer_task is not None and not self._timer_task.done():
            self._timer_task.cancel()
        self._timer_token += 1
        token = self._timer_token
        self._is_transfer = is_transfer
        loop = asyncio.get_running_loop()
        self._timer_task = loop.create_task(self._delayed_commit(token, candidate, delay))

    async def _delayed_commit(self, token: int, candidate: AgentConfig, delay: float) -> None:
        try:
            if delay > 0:
                await asyncio.sleep(delay)
        except asyncio.CancelledError:
            return

        async with self._lock:
            if token != self._timer_token:
                # Superseded by a newer timer
                return
            self._timer_task = None
            self._is_transfer = False

            # Save-first-then-swap: persist before mutating live runtime state
            try:
                await self._save_config_fn(candidate)
            except Exception as exc:
                logger.error("Config reload aborted: failed to persist config: %s", exc)
                return

            try:
                await self._swap_config_fn(candidate)
            except Exception as exc:
                logger.error("Config reload swap callback raised an error: %s", exc)

    async def handle_apply_config(self, task: TaskRequest) -> TaskResponse:
        """Handle ``TaskTypeApplyConfig`` (13) inline under reload lock."""
        async with self._lock:
            current = self._get_config()
            if current.disable_command_execute:
                return TaskResponse(
                    id=task.id,
                    type=task.type,
                    successful=False,
                    data=DISABLED_CMD_APPLY_MSG,
                )

            if self.is_transfer_pending:
                return TaskResponse(
                    id=task.id,
                    type=task.type,
                    successful=False,
                    data="ApplyConfig rejected: a server transfer reload is already pending",
                )

            try:
                candidate = self._merge_and_validate(current, task.data)
            except ConfigValidationError as exc:
                return TaskResponse(
                    id=task.id,
                    type=task.type,
                    successful=False,
                    data=str(exc),
                )

            if candidate.client_secret != current.client_secret:
                return TaskResponse(
                    id=task.id,
                    type=task.type,
                    successful=False,
                    data=(
                        "ApplyConfig rejected: client_secret rotation must use "
                        "TaskTypeServerTransferApply"
                    ),
                )

            self._schedule_locked(candidate, is_transfer=False, delay=current.reload_delay)
            return TaskResponse(id=task.id, type=task.type, successful=True)

    async def handle_server_transfer_apply(self, task: TaskRequest) -> TaskResponse:
        """Handle ``TaskTypeServerTransferApply`` (14) inline under reload lock."""
        async with self._lock:
            current = self._get_config()
            if current.disable_command_execute:
                return TaskResponse(
                    id=task.id,
                    type=task.type,
                    successful=False,
                    data=DISABLED_CMD_APPLY_MSG,
                )

            try:
                candidate = self._merge_and_validate(current, task.data)
            except ConfigValidationError as exc:
                return TaskResponse(
                    id=task.id,
                    type=task.type,
                    successful=False,
                    data=str(exc),
                )

            if not is_valid_transfer_secret(candidate.client_secret):
                return TaskResponse(
                    id=task.id,
                    type=task.type,
                    successful=False,
                    data=(
                        "ServerTransferApply rejected: client_secret must be exactly "
                        "32 ASCII alphanumeric characters"
                    ),
                )

            if not candidate.tls or candidate.insecure_tls:
                return TaskResponse(
                    id=task.id,
                    type=task.type,
                    successful=False,
                    data=(
                        "ServerTransferApply rejected: tls must be true and "
                        "insecure_tls must be false"
                    ),
                )

            # Supersedes ANY earlier pending timer (including prior transfer timers)
            self._schedule_locked(candidate, is_transfer=True, delay=current.reload_delay)
            return TaskResponse(id=task.id, type=task.type, successful=True)

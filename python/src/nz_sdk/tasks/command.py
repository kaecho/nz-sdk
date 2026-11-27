"""Scheduled shell command task handler: TaskTypeCommand (4)."""

from __future__ import annotations

import asyncio
import os
import signal
import subprocess
import sys
import time

from ..config import AgentConfig
from ..types import TaskRequest, TaskResponse

DISABLED_COMMAND_MESSAGE = "此 Agent 已禁止命令执行"
DEFAULT_COMMAND_TIMEOUT = 7200.0  # 2 hours
MAX_RESULT_DATA_BYTES = 65_536  # 64 KiB


def truncate_utf8_bytes(text: str, max_bytes: int = MAX_RESULT_DATA_BYTES) -> str:
    """Truncate *text* to at most *max_bytes* on a valid UTF-8 character boundary."""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    return raw[:max_bytes].decode("utf-8", errors="ignore")


def _kill_process_group(proc: asyncio.subprocess.Process) -> None:
    if proc.pid is None:
        return
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except ProcessLookupError:
            return
        except OSError:
            pass
    try:
        proc.kill()
    except ProcessLookupError:
        pass


async def handle_command(
    task: TaskRequest,
    config: AgentConfig,
    *,
    timeout: float = DEFAULT_COMMAND_TIMEOUT,
) -> TaskResponse:
    """Handle ``TaskTypeCommand`` (4).

    Executes via system shell in an isolated process group and reports
    ``TaskResponse.delay`` in **seconds** (matching upstream Go agent).
    """
    if config.disable_command_execute:
        return TaskResponse(
            id=task.id,
            type=task.type,
            successful=False,
            data=DISABLED_COMMAND_MESSAGE,
        )

    start_ns = time.perf_counter_ns()
    if sys.platform == "win32":
        cmd = ["cmd", "/C", task.data]
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            creationflags=creationflags,
        )
    else:
        proc = await asyncio.create_subprocess_exec(
            "sh",
            "-c",
            task.data,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            start_new_session=True,
        )

    try:
        stdout_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        _kill_process_group(proc)
        partial = b""
        try:
            if proc.stdout is not None:
                partial = await asyncio.wait_for(proc.stdout.read(), timeout=1.0)
        except Exception:
            pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        except Exception:
            pass
        elapsed_secs = (time.perf_counter_ns() - start_ns) / 1_000_000_000.0
        partial_text = partial.decode("utf-8", errors="replace")
        return TaskResponse(
            id=task.id,
            type=task.type,
            delay=elapsed_secs,
            successful=False,
            data=truncate_utf8_bytes(f"任务执行超时\n{partial_text}\ncommand timed out"),
        )
    except asyncio.CancelledError:
        _kill_process_group(proc)
        try:
            await proc.wait()
        except Exception:
            pass
        raise

    elapsed_secs = (time.perf_counter_ns() - start_ns) / 1_000_000_000.0
    output_text = stdout_bytes.decode("utf-8", errors="replace")

    if proc.returncode == 0:
        return TaskResponse(
            id=task.id,
            type=task.type,
            delay=elapsed_secs,
            successful=True,
            data=truncate_utf8_bytes(output_text),
        )

    err_msg = f"exit status {proc.returncode}"
    combined = f"{output_text}\n{err_msg}" if output_text else err_msg
    return TaskResponse(
        id=task.id,
        type=task.type,
        delay=elapsed_secs,
        successful=False,
        data=truncate_utf8_bytes(combined),
    )

"""Terminal over IOStream: TaskTypeTerminalGRPC (8)."""

from __future__ import annotations

import asyncio
import errno
import logging
import os
import shutil
import signal
import struct
import subprocess
import sys
from collections.abc import Awaitable, Callable

from ...config import AgentConfig
from ...types import TaskRequest
from .framing import IOStreamSession, RawIOStreamCall, get_ci_field, parse_ci_json

logger = logging.getLogger(__name__)

_PTY_READ_CHUNK = 32_768  # 32 KiB
_DEFAULT_COLS = 80
_DEFAULT_ROWS = 24
_MIN_COLS, _MAX_COLS = 2, 1000
_MIN_ROWS, _MAX_ROWS = 2, 500

OpenIOStreamFn = Callable[[], Awaitable[RawIOStreamCall]]


def _find_shell() -> list[str]:
    if sys.platform == "win32":
        return [os.environ.get("COMSPEC", "cmd.exe")]
    for candidate in ("zsh", "fish", "bash", "sh"):
        found = shutil.which(candidate)
        if found:
            return [found]
    return ["/bin/sh"]


def _build_terminal_env() -> dict[str, str]:
    env = dict(os.environ)
    env["TERM"] = "xterm-256color"
    env["COLORTERM"] = "truecolor"
    env["TERM_PROGRAM"] = "Nezha"
    return env


def _set_pty_winsize(fd: int, cols: int, rows: int) -> None:
    if os.name != "posix":
        return
    try:
        import fcntl
        import termios

        winsize = struct.pack("HHHH", rows, cols, 0, 0)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
    except OSError:
        pass


def parse_resize_payload(payload: bytes) -> tuple[int, int] | None:
    """Parse ``0x01`` resize JSON frame (case-insensitive Cols/Rows) and validate bounds."""
    try:
        obj = parse_ci_json(payload)
        cols = int(get_ci_field(obj, "Cols", "cols", default=0))
        rows = int(get_ci_field(obj, "Rows", "rows", default=0))
    except (ValueError, TypeError):
        return None
    if _MIN_COLS <= cols <= _MAX_COLS and _MIN_ROWS <= rows <= _MAX_ROWS:
        return cols, rows
    return None


async def _run_posix_pty_session(session: IOStreamSession) -> None:
    import fcntl
    import pty
    import termios

    master_fd, slave_fd = pty.openpty()
    _set_pty_winsize(slave_fd, _DEFAULT_COLS, _DEFAULT_ROWS)

    shell_cmd = _find_shell()
    env = _build_terminal_env()

    def _child_setup() -> None:
        os.setsid()
        try:
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
        except OSError:
            pass
        os.close(master_fd)

    try:
        proc = subprocess.Popen(
            shell_cmd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            preexec_fn=_child_setup,
            close_fds=True,
        )
    except Exception:
        os.close(master_fd)
        os.close(slave_fd)
        raise

    os.close(slave_fd)

    # Set master_fd non-blocking and integrate with asyncio event loop
    flags = fcntl.fcntl(master_fd, fcntl.F_GETFL)
    fcntl.fcntl(master_fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)

    loop = asyncio.get_running_loop()
    read_queue: asyncio.Queue[bytes | Exception | None] = asyncio.Queue()

    def _on_master_readable() -> None:
        try:
            chunk = os.read(master_fd, _PTY_READ_CHUNK)
            if not chunk:
                loop.remove_reader(master_fd)
                read_queue.put_nowait(None)
            else:
                read_queue.put_nowait(chunk)
        except BlockingIOError:
            return
        except OSError as exc:
            loop.remove_reader(master_fd)
            if exc.errno == errno.EIO:
                # Normal Linux PTY EOF when slave closes
                read_queue.put_nowait(None)
            else:
                read_queue.put_nowait(exc)

    loop.add_reader(master_fd, _on_master_readable)

    local_cancel = False

    async def _pty_to_stream() -> None:
        while True:
            item = await read_queue.get()
            if item is None:
                return
            if isinstance(item, Exception):
                if not local_cancel:
                    try:
                        await session.send(str(item).encode("utf-8"))
                    except Exception:
                        pass
                return
            await session.send(item)

    async def _stream_to_pty() -> None:
        while True:
            frame = await session.recv_non_empty()
            if frame is None:
                return
            opcode = frame[0]
            body = frame[1:]
            if opcode == 0x00:
                if body:
                    view = memoryview(body)
                    written = 0
                    while written < len(view):
                        try:
                            written += os.write(master_fd, view[written:])
                        except BlockingIOError:
                            await asyncio.sleep(0.005)
                        except OSError:
                            return
            elif opcode == 0x01:
                dims = parse_resize_payload(body)
                if dims is not None:
                    cols, rows = dims
                    _set_pty_winsize(master_fd, cols, rows)

    t_out = asyncio.create_task(_pty_to_stream())
    t_in = asyncio.create_task(_stream_to_pty())
    try:
        done, pending = await asyncio.wait(
            {t_out, t_in},
            return_when=asyncio.FIRST_COMPLETED,
        )
        local_cancel = True
        for p in pending:
            p.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        for d in done:
            _ = d.exception() if not d.cancelled() else None
    except asyncio.CancelledError:
        local_cancel = True
        t_out.cancel()
        t_in.cancel()
        await asyncio.gather(t_out, t_in, return_exceptions=True)
        raise
    finally:
        try:
            loop.remove_reader(master_fd)
        except Exception:
            pass
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                await asyncio.to_thread(proc.wait, 2.0)
            except Exception:
                pass
        try:
            os.close(master_fd)
        except OSError:
            pass


async def _run_pipe_fallback_session(session: IOStreamSession) -> None:
    """Graceful non-POSIX pipe fallback when stdlib ``pty`` is unavailable."""
    shell_cmd = _find_shell()
    env = _build_terminal_env()
    proc = await asyncio.create_subprocess_exec(
        *shell_cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        env=env,
    )

    async def _out_loop() -> None:
        assert proc.stdout is not None
        while True:
            chunk = await proc.stdout.read(_PTY_READ_CHUNK)
            if not chunk:
                return
            await session.send(chunk)

    async def _in_loop() -> None:
        assert proc.stdin is not None
        while True:
            frame = await session.recv_non_empty()
            if frame is None:
                return
            if frame[0] == 0x00 and len(frame) > 1:
                proc.stdin.write(frame[1:])
                await proc.stdin.drain()

    t_out = asyncio.create_task(_out_loop())
    t_in = asyncio.create_task(_in_loop())
    try:
        _done, pending = await asyncio.wait({t_out, t_in}, return_when=asyncio.FIRST_COMPLETED)
        for p in pending:
            p.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    finally:
        if proc.returncode is None:
            try:
                proc.kill()
                await proc.wait()
            except Exception:
                pass


async def handle_terminal_grpc(
    task: TaskRequest,
    config: AgentConfig,
    open_iostream: OpenIOStreamFn,
) -> None:
    """Handle ``TaskTypeTerminalGRPC`` (8) over ``IOStream``."""
    if config.disable_command_execute:
        return

    try:
        obj = parse_ci_json(task.data)
    except Exception as exc:
        logger.debug("TerminalGRPC invalid JSON: %s", exc)
        return

    stream_id = str(get_ci_field(obj, "StreamID", "stream_id", "streamId", default="") or "")
    if not stream_id:
        return

    call = await open_iostream()
    session = IOStreamSession(call)
    try:
        await session.attach(stream_id)
        session.start_keepalive()
        if os.name == "posix":
            await _run_posix_pty_session(session)
        else:
            await _run_pipe_fallback_session(session)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.debug("TerminalGRPC session error: %s", exc)
        try:
            await session.send(str(exc).encode("utf-8"))
        except Exception:
            pass
    finally:
        await session.close_send_and_drain(drain=False)

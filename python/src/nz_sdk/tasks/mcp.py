"""MCP request-response RPC tasks: Exec (15), FsList (16), FsRead (17), FsWrite (18), FsDelete (19)."""

from __future__ import annotations

import asyncio
import base64
import errno
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

from ..config import AgentConfig
from ..types import TaskRequest, TaskResponse

MCP_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "TZ",
    "TERM",
    "SystemRoot",
    "windir",
    "TEMP",
    "TMP",
    "PATHEXT",
    "ComSpec",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "SystemDrive",
    "ProgramFiles",
)

EXEC_DEFAULT_TIMEOUT = 30
EXEC_MAX_TIMEOUT = 300
EXEC_DEFAULT_MAX_OUTPUT = 65_536
EXEC_MAX_OUTPUT = 1_048_576

FS_LIST_MAX_ENTRIES = 5_000
FS_READ_MAX_LENGTH = 1_048_576
FS_WRITE_MAX_BYTES = 8_388_608  # 8 MiB

_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:([\\/]|$)")
_WIN_EXTENDED_ROOT_RE = re.compile(r"^\\\\\?\\[A-Za-z]:[\\/]*$")
_WIN_UNC_ROOT_RE = re.compile(r"^\\\\[^\\/]+[\\/][^\\/]+[\\/]*$")


class PathLockRegistry:
    """In-process per-path asyncio lock table for optimistic-lock writes & transfers."""

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = {}

    def get(self, path: str) -> asyncio.Lock:
        norm = os.path.normpath(path)
        lock = self._locks.get(norm)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[norm] = lock
        return lock


def sanitize_os_error(exc: BaseException, *, for_exec: bool = False) -> str:
    """Sanitize OS exceptions so internal paths/details never leak over MCP."""
    if isinstance(exc, FileNotFoundError):
        return "command or working directory not found" if for_exec else "file or directory does not exist"
    if isinstance(exc, PermissionError):
        return "permission denied"
    if isinstance(exc, IsADirectoryError):
        return "path is a directory"
    if isinstance(exc, NotADirectoryError):
        return "path is not a directory"
    if isinstance(exc, OSError):
        err_no = exc.errno
        if err_no == errno.ENOENT:
            return (
                "command or working directory not found"
                if for_exec
                else "file or directory does not exist"
            )
        if err_no in (errno.EACCES, errno.EPERM):
            return "permission denied"
        if err_no == errno.EISDIR:
            return "path is a directory"
        if err_no == errno.ENOTDIR:
            return "path is not a directory"
        if err_no == errno.ELOOP:
            return "symlink not allowed"
    return "internal agent error"


def has_windows_ads(path: str) -> bool:
    """Return True if *path* contains a Windows NTFS Alternate Data Stream suffix."""
    p = path
    if p.startswith("\\\\?\\") or p.startswith("//?/"):
        p = p[4:]
    if _WIN_DRIVE_RE.match(p):
        rest = p[2:]
        return ":" in rest
    if p.startswith("\\\\") or p.startswith("//"):
        return ":" in p[2:]
    return False


def is_filesystem_root(path: str) -> bool:
    """Return True if *path* resolves to a POSIX or Windows filesystem/UNC root."""
    p = path.strip()
    if not p:
        return True
    if _WIN_EXTENDED_ROOT_RE.match(p):
        return True
    if _WIN_UNC_ROOT_RE.match(p):
        return True
    if _WIN_DRIVE_RE.match(p):
        rest = p[2:].replace("\\", "/").strip("/")
        return rest == ""
    norm = os.path.normpath(p)
    return bool(norm in ("/", "\\") or set(p) <= {"/", "\\"})


def is_absolute_path(path: str) -> bool:
    """Check POSIX or Windows absolute path."""
    if not path:
        return False
    if os.path.isabs(path):
        return True
    if _WIN_DRIVE_RE.match(path) and len(path) >= 3 and path[2] in ("/", "\\"):
        return True
    return path.startswith("\\\\")


def validate_mcp_path(path: str, *, forbid_root: bool = False, action: str = "access") -> str | None:
    """Return an error message if *path* is invalid, otherwise None."""
    if not isinstance(path, str) or not path.strip():
        return "path is required"
    if "\x00" in path:
        return "invalid path: contains null byte"
    if not is_absolute_path(path):
        return "path must be absolute"
    if has_windows_ads(path):
        return "path contains forbidden alternate data stream"
    if forbid_root and is_filesystem_root(path):
        return f"refusing to {action} root"
    return None


def parse_octal_mode(mode_str: str) -> int:
    s = mode_str.strip()
    val = int(s, 8)
    if val < 0 or val > 0o7777:
        raise ValueError("mode out of range")
    return val


def format_octal_mode(st_mode: int) -> str:
    perm = stat.S_IMODE(st_mode)
    return f"0{perm:o}" if perm else "0"


def _json_ok(task: TaskRequest, payload: dict[str, Any]) -> TaskResponse:
    return TaskResponse(
        id=task.id,
        type=task.type,
        successful=True,
        data=json.dumps(payload, ensure_ascii=False),
    )


def _parse_json_object(task: TaskRequest) -> tuple[dict[str, Any] | None, TaskResponse | None]:
    try:
        parsed = json.loads(task.data)
    except json.JSONDecodeError as exc:
        return None, TaskResponse(
            id=task.id,
            type=task.type,
            successful=False,
            data=f"invalid request: {exc}",
        )
    if not isinstance(parsed, dict):
        return None, TaskResponse(
            id=task.id,
            type=task.type,
            successful=False,
            data="invalid request: expected JSON object",
        )
    return parsed, None


async def _read_truncated(stream: asyncio.StreamReader | None, limit: int) -> tuple[bytes, bool]:
    if stream is None:
        return b"", False
    chunks: list[bytes] = []
    collected = 0
    truncated = False
    while True:
        chunk = await stream.read(16_384)
        if not chunk:
            break
        remaining = limit - collected
        if remaining > 0:
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                collected += remaining
                truncated = True
            else:
                chunks.append(chunk)
                collected += len(chunk)
        else:
            truncated = True
    return b"".join(chunks), truncated


def _kill_proc_group(proc: asyncio.subprocess.Process) -> None:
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


async def handle_mcp_exec(task: TaskRequest, config: AgentConfig) -> TaskResponse:
    """Handle ``TaskTypeExec`` (15): direct exec, env allowlist, truncating output."""
    req, err_resp = _parse_json_object(task)
    if err_resp is not None or req is None:
        assert err_resp is not None
        return err_resp

    if config.disable_command_execute:
        return _json_ok(
            task,
            {
                "exit_code": -1,
                "stdout": "",
                "stderr": "",
                "duration_ms": 0,
                "error": "command execution is disabled on this agent",
            },
        )

    cmd = req.get("cmd")
    if not isinstance(cmd, str) or not cmd.strip():
        return _json_ok(
            task,
            {
                "exit_code": -1,
                "stdout": "",
                "stderr": "",
                "duration_ms": 0,
                "error": "cmd is required",
            },
        )

    args_raw = req.get("args") or []
    if not isinstance(args_raw, list) or not all(isinstance(a, str) for a in args_raw):
        return _json_ok(
            task,
            {
                "exit_code": -1,
                "stdout": "",
                "stderr": "",
                "duration_ms": 0,
                "error": "args must be an array of strings",
            },
        )

    cwd = req.get("cwd")
    if cwd is not None and (not isinstance(cwd, str) or (cwd and not is_absolute_path(cwd))):
        return _json_ok(
            task,
            {
                "exit_code": -1,
                "stdout": "",
                "stderr": "",
                "duration_ms": 0,
                "error": "cwd must be an absolute path",
            },
        )

    env_req = req.get("env") or {}
    if not isinstance(env_req, dict):
        return _json_ok(
            task,
            {
                "exit_code": -1,
                "stdout": "",
                "stderr": "",
                "duration_ms": 0,
                "error": "env must be an object",
            },
        )

    timeout_raw = req.get("timeout_seconds", EXEC_DEFAULT_TIMEOUT)
    try:
        timeout_sec = int(timeout_raw) if timeout_raw is not None else EXEC_DEFAULT_TIMEOUT
    except (TypeError, ValueError):
        timeout_sec = EXEC_DEFAULT_TIMEOUT
    if timeout_sec <= 0:
        timeout_sec = EXEC_DEFAULT_TIMEOUT
    if timeout_sec > EXEC_MAX_TIMEOUT:
        timeout_sec = EXEC_MAX_TIMEOUT

    max_out_raw = req.get("max_output_bytes", EXEC_DEFAULT_MAX_OUTPUT)
    try:
        max_out = int(max_out_raw) if max_out_raw is not None else EXEC_DEFAULT_MAX_OUTPUT
    except (TypeError, ValueError):
        max_out = EXEC_DEFAULT_MAX_OUTPUT
    if max_out <= 0:
        max_out = EXEC_DEFAULT_MAX_OUTPUT
    if max_out > EXEC_MAX_OUTPUT:
        max_out = EXEC_MAX_OUTPUT

    stdin_str = req.get("stdin")
    if stdin_str is not None and not isinstance(stdin_str, str):
        return _json_ok(
            task,
            {
                "exit_code": -1,
                "stdout": "",
                "stderr": "",
                "duration_ms": 0,
                "error": "stdin must be a string",
            },
        )

    child_env: dict[str, str] = {}
    for k in MCP_ENV_ALLOWLIST:
        if k in os.environ:
            child_env[k] = os.environ[k]
    for k, v in env_req.items():
        child_env[str(k)] = str(v)

    start_ns = time.perf_counter_ns()
    try:
        kwargs: dict[str, Any] = {
            "stdin": asyncio.subprocess.PIPE if stdin_str is not None else asyncio.subprocess.DEVNULL,
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE,
            "env": child_env,
            "cwd": cwd or None,
        }
        if os.name == "posix":
            kwargs["start_new_session"] = True
        elif sys.platform == "win32":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

        proc = await asyncio.create_subprocess_exec(cmd, *args_raw, **kwargs)
    except OSError as exc:
        return _json_ok(
            task,
            {
                "exit_code": -1,
                "stdout": "",
                "stderr": "",
                "duration_ms": int((time.perf_counter_ns() - start_ns) / 1_000_000),
                "error": sanitize_os_error(exc, for_exec=True),
            },
        )

    async def _feed_stdin() -> None:
        if proc.stdin is None:
            return
        try:
            if stdin_str:
                proc.stdin.write(stdin_str.encode("utf-8"))
                await proc.stdin.drain()
        except OSError:
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    stdin_task = asyncio.create_task(_feed_stdin())
    stdout_task = asyncio.create_task(_read_truncated(proc.stdout, max_out))
    stderr_task = asyncio.create_task(_read_truncated(proc.stderr, max_out))

    timed_out = False
    try:
        await asyncio.wait_for(proc.wait(), timeout=float(timeout_sec))
    except asyncio.TimeoutError:
        timed_out = True
        _kill_proc_group(proc)
        try:
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        except Exception:
            pass
    except asyncio.CancelledError:
        _kill_proc_group(proc)
        stdin_task.cancel()
        stdout_task.cancel()
        stderr_task.cancel()
        raise

    await asyncio.gather(stdin_task, return_exceptions=True)
    stdout_bytes, stdout_trunc = await stdout_task
    stderr_bytes, stderr_trunc = await stderr_task
    duration_ms = int((time.perf_counter_ns() - start_ns) / 1_000_000)

    result: dict[str, Any] = {
        "exit_code": proc.returncode if proc.returncode is not None else -1,
        "stdout": stdout_bytes.decode("utf-8", errors="replace"),
        "stderr": stderr_bytes.decode("utf-8", errors="replace"),
        "duration_ms": duration_ms,
    }
    if stdout_trunc:
        result["stdout_truncated"] = True
    if stderr_trunc:
        result["stderr_truncated"] = True
    if timed_out:
        result["timed_out"] = True
        result["error"] = "command timed out"
    return _json_ok(task, result)


def _fs_list_sync(path: str, show_hidden: bool) -> dict[str, Any]:
    err = validate_mcp_path(path)
    if err:
        return {"entries": [], "error": err}

    try:
        st = os.lstat(path)
    except OSError as exc:
        return {"entries": [], "error": sanitize_os_error(exc)}

    if stat.S_ISLNK(st.st_mode):
        return {"entries": [], "error": "path is not a directory"}
    if not stat.S_ISDIR(st.st_mode):
        return {"entries": [], "error": "path is not a directory"}

    fd: int | None = None
    try:
        if os.name == "posix":
            flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(path, flags)
            scandir_target: int | str = fd
        else:
            scandir_target = path

        entries: list[dict[str, Any]] = []
        total = 0
        truncated = False

        with os.scandir(scandir_target) as it:
            for de in it:
                name = de.name
                if not show_hidden and name.startswith("."):
                    continue
                total += 1
                if len(entries) >= FS_LIST_MAX_ENTRIES:
                    truncated = True
                    continue
                try:
                    est = de.stat(follow_symlinks=False)
                except OSError:
                    continue
                mode = est.st_mode
                is_link = stat.S_ISLNK(mode)
                if is_link:
                    etype = "symlink"
                elif stat.S_ISDIR(mode):
                    etype = "dir"
                elif stat.S_ISREG(mode):
                    etype = "file"
                else:
                    etype = "special"

                entry_obj: dict[str, Any] = {
                    "name": name,
                    "type": etype,
                    "size": int(est.st_size),
                    "mode": format_octal_mode(mode),
                    "mtime": int(est.st_mtime),
                }
                if is_link:
                    entry_obj["is_symlink"] = True
                    try:
                        entry_obj["link_target"] = os.readlink(os.path.join(path, name))
                    except OSError:
                        pass
                entries.append(entry_obj)

        out: dict[str, Any] = {"entries": entries, "total": total}
        if truncated:
            out["truncated"] = True
        return out
    except OSError as exc:
        return {"entries": [], "error": sanitize_os_error(exc)}
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


async def handle_mcp_fs_list(task: TaskRequest, config: AgentConfig) -> TaskResponse:
    """Handle ``TaskTypeFsList`` (16)."""
    req, err_resp = _parse_json_object(task)
    if err_resp is not None or req is None:
        assert err_resp is not None
        return err_resp

    if config.disable_command_execute:
        return _json_ok(task, {"entries": [], "error": "command execution is disabled on this agent"})

    path = req.get("path", "")
    show_hidden = bool(req.get("show_hidden", False))
    result = await asyncio.to_thread(_fs_list_sync, path, show_hidden)
    return _json_ok(task, result)


def _fs_read_sync(path: str, offset: int, length: int, encoding: str) -> dict[str, Any]:
    err = validate_mcp_path(path)
    if err:
        return {"content": "", "encoding": encoding, "size": 0, "error": err}
    if encoding not in ("utf8", "base64"):
        return {"content": "", "encoding": encoding, "size": 0, "error": "invalid encoding: must be utf8 or base64"}
    if offset < 0:
        return {"content": "", "encoding": encoding, "size": 0, "error": "offset must be >= 0"}
    if length <= 0 or length > FS_READ_MAX_LENGTH:
        length = FS_READ_MAX_LENGTH

    try:
        lst = os.lstat(path)
    except OSError as exc:
        return {"content": "", "encoding": encoding, "size": 0, "error": sanitize_os_error(exc)}

    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        return {"content": "", "encoding": encoding, "size": 0, "error": "path is not a regular file"}

    fd: int | None = None
    try:
        flags = os.O_RDONLY
        if os.name == "posix":
            flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return {"content": "", "encoding": encoding, "size": 0, "error": "path is not a regular file"}

        total_size = int(fst.st_size)
        if offset > 0:
            os.lseek(fd, offset, os.SEEK_SET)

        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            chunk = os.read(fd, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)

        sha = hashlib.sha256(data).hexdigest()
        truncated = (offset + len(data)) < total_size
        if encoding == "base64":
            content = base64.b64encode(data).decode("ascii")
        else:
            content = data.decode("utf-8", errors="replace")

        out: dict[str, Any] = {
            "content": content,
            "encoding": encoding,
            "size": total_size,
            "sha256": sha,
        }
        if truncated:
            out["truncated"] = True
        return out
    except OSError as exc:
        return {"content": "", "encoding": encoding, "size": 0, "error": sanitize_os_error(exc)}
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


async def handle_mcp_fs_read(task: TaskRequest, config: AgentConfig) -> TaskResponse:
    """Handle ``TaskTypeFsRead`` (17)."""
    req, err_resp = _parse_json_object(task)
    if err_resp is not None or req is None:
        assert err_resp is not None
        return err_resp

    if config.disable_command_execute:
        return _json_ok(
            task,
            {"content": "", "encoding": "utf8", "size": 0, "error": "command execution is disabled on this agent"},
        )

    path = req.get("path", "")
    try:
        offset = int(req.get("offset", 0) or 0)
        length = int(req.get("length", FS_READ_MAX_LENGTH) or FS_READ_MAX_LENGTH)
    except (TypeError, ValueError):
        return _json_ok(task, {"content": "", "encoding": "utf8", "size": 0, "error": "invalid offset or length"})
    encoding = str(req.get("encoding") or "utf8")
    result = await asyncio.to_thread(_fs_read_sync, path, offset, length, encoding)
    return _json_ok(task, result)


def compute_file_sha256(path: str) -> str:
    h = hashlib.sha256()
    flags = os.O_RDONLY
    if os.name == "posix":
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError("not a regular file")
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            h.update(chunk)
    finally:
        os.close(fd)
    return h.hexdigest()


def _fsync_dir(dir_path: str) -> None:
    if os.name != "posix":
        return
    try:
        dfd = os.open(dir_path, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def _fs_write_sync(
    path: str,
    payload: bytes,
    mode_str: str | None,
    if_match_sha256: str,
    create_dirs: bool,
) -> dict[str, Any]:
    existing_mode: int | None = None
    existing_uid: int | None = None
    existing_gid: int | None = None

    try:
        lst = os.lstat(path)
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
            if if_match_sha256:
                return {"size": 0, "sha256": "", "error": "if_match precondition failed: target is not a regular file"}
            return {"size": 0, "sha256": "", "error": "target path is not a regular file"}
        existing_mode = stat.S_IMODE(lst.st_mode)
        existing_uid = lst.st_uid
        existing_gid = lst.st_gid
        if if_match_sha256:
            try:
                actual = compute_file_sha256(path)
            except (OSError, ValueError):
                return {"size": 0, "sha256": "", "error": "if_match precondition failed: unable to hash target"}
            if actual.lower() != if_match_sha256.lower():
                return {
                    "size": 0,
                    "sha256": "",
                    "error": f"if_match precondition failed: expected {if_match_sha256}, got {actual}",
                }
    except FileNotFoundError:
        if if_match_sha256:
            return {"size": 0, "sha256": "", "error": "if_match precondition failed: target file does not exist"}
    except OSError as exc:
        return {"size": 0, "sha256": "", "error": sanitize_os_error(exc)}

    if mode_str:
        try:
            target_mode = parse_octal_mode(mode_str)
        except ValueError:
            return {"size": 0, "sha256": "", "error": "invalid file mode"}
    elif existing_mode is not None:
        target_mode = existing_mode
    else:
        target_mode = 0o644

    parent = os.path.dirname(path) or "/"
    if create_dirs:
        try:
            os.makedirs(parent, mode=0o755, exist_ok=True)
        except OSError as exc:
            return {"size": 0, "sha256": "", "error": sanitize_os_error(exc)}

    tmp_path: str | None = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".mcp-write-", dir=parent)
        try:
            view = memoryview(payload)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            if os.name == "posix":
                os.fchmod(fd, target_mode)
                if existing_uid is not None and existing_gid is not None:
                    try:
                        os.fchown(fd, existing_uid, existing_gid)
                    except OSError:
                        pass
            os.fsync(fd)
        finally:
            os.close(fd)

        os.replace(tmp_path, path)
        tmp_path = None
        _fsync_dir(parent)
        return {
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }
    except OSError as exc:
        return {"size": 0, "sha256": "", "error": sanitize_os_error(exc)}
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


async def handle_mcp_fs_write(
    task: TaskRequest,
    config: AgentConfig,
    path_locks: PathLockRegistry,
) -> TaskResponse:
    """Handle ``TaskTypeFsWrite`` (18): atomic write with optimistic SHA-256 lock."""
    req, err_resp = _parse_json_object(task)
    if err_resp is not None or req is None:
        assert err_resp is not None
        return err_resp

    if config.disable_command_execute:
        return _json_ok(
            task,
            {"size": 0, "sha256": "", "error": "command execution is disabled on this agent"},
        )

    path = req.get("path", "")
    err = validate_mcp_path(path, forbid_root=True, action="write")
    if err:
        return _json_ok(task, {"size": 0, "sha256": "", "error": err})

    content = req.get("content")
    if not isinstance(content, str):
        return _json_ok(task, {"size": 0, "sha256": "", "error": "content must be a string"})

    encoding = str(req.get("encoding") or "utf8")
    if encoding == "utf8":
        payload = content.encode("utf-8")
    elif encoding == "base64":
        try:
            payload = base64.b64decode(content, validate=True)
        except Exception:
            return _json_ok(task, {"size": 0, "sha256": "", "error": "invalid base64 content"})
    else:
        return _json_ok(
            task,
            {"size": 0, "sha256": "", "error": "invalid encoding: must be utf8 or base64"},
        )

    if len(payload) > FS_WRITE_MAX_BYTES:
        return _json_ok(
            task,
            {"size": 0, "sha256": "", "error": "content exceeds maximum 8 MiB write limit"},
        )

    mode_str = req.get("mode")
    if mode_str is not None and not isinstance(mode_str, str):
        return _json_ok(task, {"size": 0, "sha256": "", "error": "mode must be an octal string"})
    if_match = str(req.get("if_match_sha256") or "")
    create_dirs = bool(req.get("create_dirs", False))

    async with path_locks.get(path):
        result = await asyncio.to_thread(
            _fs_write_sync, path, payload, mode_str, if_match, create_dirs
        )
    return _json_ok(task, result)


def _fs_delete_sync(path: str, recursive: bool) -> dict[str, Any]:
    err = validate_mcp_path(path, forbid_root=True, action="delete")
    if err:
        return {"deleted_count": 0, "error": err}

    try:
        lst = os.lstat(path)
    except OSError as exc:
        return {"deleted_count": 0, "error": sanitize_os_error(exc)}

    is_dir = stat.S_ISDIR(lst.st_mode) and not stat.S_ISLNK(lst.st_mode)
    if not recursive:
        if is_dir:
            return {
                "deleted_count": 0,
                "error": "is a directory; pass recursive=true to remove",
            }
        try:
            os.unlink(path)
            return {"deleted_count": 1}
        except OSError as exc:
            return {"deleted_count": 0, "error": sanitize_os_error(exc)}

    if not is_dir:
        try:
            os.unlink(path)
            return {"deleted_count": 1}
        except OSError as exc:
            return {"deleted_count": 0, "error": sanitize_os_error(exc)}

    # Recursive directory removal: count all entries including the root target
    count = 1
    try:
        for _root, dirs, files in os.walk(path, followlinks=False):
            count += len(dirs) + len(files)
        shutil.rmtree(path)
        return {"deleted_count": count}
    except OSError as exc:
        return {"deleted_count": 0, "error": sanitize_os_error(exc)}


async def handle_mcp_fs_delete(task: TaskRequest, config: AgentConfig) -> TaskResponse:
    """Handle ``TaskTypeFsDelete`` (19)."""
    req, err_resp = _parse_json_object(task)
    if err_resp is not None or req is None:
        assert err_resp is not None
        return err_resp

    if config.disable_command_execute:
        return _json_ok(
            task,
            {"deleted_count": 0, "error": "command execution is disabled on this agent"},
        )

    path = req.get("path", "")
    recursive = bool(req.get("recursive", False))
    result = await asyncio.to_thread(_fs_delete_sync, path, recursive)
    return _json_ok(task, result)

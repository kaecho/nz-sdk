"""MCP large file transfer over IOStream: TaskTypeFsTransfer (20)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import stat
import struct
import tempfile
from collections.abc import Awaitable, Callable
from typing import Any

from ...config import AgentConfig
from ...types import TaskRequest
from ..mcp import (
    PathLockRegistry,
    _fsync_dir,
    compute_file_sha256,
    parse_octal_mode,
    sanitize_os_error,
    validate_mcp_path,
)
from .framing import IOStreamSession, RawIOStreamCall

logger = logging.getLogger(__name__)

FS_TRANSFER_MAX_SIZE = 104_857_600  # 100 MiB
FS_TRANSFER_CHUNK_SIZE = 1_048_576  # 1 MiB
FS_TRANSFER_TIMEOUT = 300.0  # 5 minutes

MAGIC_NZTU = b"NZTU"
MAGIC_NZTD = b"NZTD"
MAGIC_NZTC = b"NZTC"
MAGIC_NZTO = b"NZTO"
MAGIC_NZTE = b"NZTE"

SIZE_OUT_OF_RANGE_MSG = "size out of range: must be 0..100MiB"

OpenIOStreamFn = Callable[[], Awaitable[RawIOStreamCall]]


def encode_nztu(size: int) -> bytes:
    """``NZTU || uint64_be(size)`` (exact 12 bytes)."""
    return MAGIC_NZTU + struct.pack(">Q", size)


def encode_nztd(size: int) -> bytes:
    """``NZTD || uint64_be(size) || 32 zero bytes`` (exact 44 bytes)."""
    return MAGIC_NZTD + struct.pack(">Q", size) + (b"\x00" * 32)


def encode_nztc(payload: bytes) -> bytes:
    """``NZTC || uint64_be(len(payload)) || payload``."""
    return MAGIC_NZTC + struct.pack(">Q", len(payload)) + payload


def encode_nzto(size: int, sha256_digest: bytes) -> bytes:
    """``NZTO || uint64_be(size) || 32 raw SHA-256 bytes`` (exact 44 bytes)."""
    if len(sha256_digest) != 32:
        raise ValueError("sha256_digest must be exactly 32 bytes")
    return MAGIC_NZTO + struct.pack(">Q", size) + sha256_digest


def encode_nzte(message: str) -> bytes:
    """``NZTE || UTF-8(message)``."""
    return MAGIC_NZTE + message.encode("utf-8")


async def _fail_with_nzte(session: IOStreamSession, message: str) -> None:
    try:
        await session.send(encode_nzte(message))
    except Exception:
        pass


def _prepare_upload_sync(
    path: str,
    mode_str: str | None,
    if_match_sha256: str,
    create_dirs: bool,
) -> tuple[int, str, int, int | None, int | None]:
    """Validate preconditions and create temp file ``.mcp-xfer-*`` in target directory.

    Returns ``(fd, tmp_path, target_mode, existing_uid, existing_gid)``.
    """
    existing_mode: int | None = None
    existing_uid: int | None = None
    existing_gid: int | None = None

    try:
        lst = os.lstat(path)
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
            if if_match_sha256:
                raise ValueError("if_match precondition failed: target is not a regular file")
            raise ValueError("target path is not a regular file")
        existing_mode = stat.S_IMODE(lst.st_mode)
        existing_uid = lst.st_uid
        existing_gid = lst.st_gid
        if if_match_sha256:
            actual = compute_file_sha256(path)
            if actual.lower() != if_match_sha256.lower():
                raise ValueError(
                    f"if_match precondition failed: expected {if_match_sha256}, got {actual}"
                )
    except FileNotFoundError:
        if if_match_sha256:
            raise ValueError("if_match precondition failed: target file does not exist") from None

    if mode_str:
        target_mode = parse_octal_mode(mode_str)
    elif existing_mode is not None:
        target_mode = existing_mode
    else:
        target_mode = 0o644

    parent = os.path.dirname(path) or "/"
    if create_dirs:
        os.makedirs(parent, mode=0o755, exist_ok=True)

    fd, tmp_path = tempfile.mkstemp(prefix=".mcp-xfer-", dir=parent)
    return fd, tmp_path, target_mode, existing_uid, existing_gid


def _finalize_upload_sync(
    fd: int,
    tmp_path: str,
    path: str,
    target_mode: int,
    existing_uid: int | None,
    existing_gid: int | None,
    if_match_sha256: str,
) -> None:
    try:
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

    # Re-verify if_match_sha256 under per-path lock before atomic rename
    if if_match_sha256:
        try:
            actual = compute_file_sha256(path)
        except FileNotFoundError:
            raise ValueError("if_match precondition failed: target file does not exist") from None
        except (OSError, ValueError):
            raise ValueError("if_match precondition failed: target is not a regular file") from None
        if actual.lower() != if_match_sha256.lower():
            raise ValueError(
                f"if_match precondition failed: expected {if_match_sha256}, got {actual}"
            )

    os.replace(tmp_path, path)
    _fsync_dir(os.path.dirname(path) or "/")


async def _do_upload(
    session: IOStreamSession,
    req: dict[str, Any],
    path_locks: PathLockRegistry,
) -> None:
    path = str(req.get("path") or "")
    path_err = validate_mcp_path(path, forbid_root=True, action="write")
    if path_err:
        await _fail_with_nzte(session, path_err)
        return

    raw_size = req.get("size")
    if isinstance(raw_size, bool) or not isinstance(raw_size, int):
        try:
            size = int(raw_size) if raw_size is not None else -1
        except (TypeError, ValueError):
            await _fail_with_nzte(session, SIZE_OUT_OF_RANGE_MSG)
            return
    else:
        size = raw_size

    if size < 0 or size > FS_TRANSFER_MAX_SIZE:
        await _fail_with_nzte(session, SIZE_OUT_OF_RANGE_MSG)
        return

    mode_str = req.get("mode")
    if mode_str is not None and not isinstance(mode_str, str):
        await _fail_with_nzte(session, "invalid file mode")
        return
    if_match = str(req.get("if_match_sha256") or "")
    expected_sha256 = str(req.get("expected_sha256") or "")
    create_dirs = bool(req.get("create_dirs", False))

    fd: int | None = None
    tmp_path: str | None = None
    try:
        async with path_locks.get(path):
            fd, tmp_path, target_mode, existing_uid, existing_gid = await asyncio.to_thread(
                _prepare_upload_sync, path, mode_str, if_match, create_dirs
            )
    except ValueError as exc:
        await _fail_with_nzte(session, str(exc))
        return
    except OSError as exc:
        await _fail_with_nzte(session, sanitize_os_error(exc))
        return

    hasher = hashlib.sha256()
    received = 0
    fd_closed = False
    try:
        await session.send(encode_nztu(size))

        while received < size:
            chunk = await session.recv_non_empty()
            if chunk is None:
                await _fail_with_nzte(session, "unexpected EOF before declared size")
                return
            remaining = size - received
            if len(chunk) > remaining:
                await _fail_with_nzte(
                    session, "upload oversend: payload exceeds declared remaining size"
                )
                return

            def _write_all(file_fd: int, data: bytes) -> None:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    written += os.write(file_fd, view[written:])

            assert fd is not None
            await asyncio.to_thread(_write_all, fd, chunk)
            hasher.update(chunk)
            received += len(chunk)

        digest = hasher.digest()
        digest_hex = hasher.hexdigest()
        if expected_sha256 and digest_hex.lower() != expected_sha256.lower():
            await _fail_with_nzte(session, "sha256 mismatch")
            return

        async with path_locks.get(path):
            assert fd is not None and tmp_path is not None
            fd_closed = True
            await asyncio.to_thread(
                _finalize_upload_sync,
                fd,
                tmp_path,
                path,
                target_mode,
                existing_uid,
                existing_gid,
                if_match,
            )
            tmp_path = None

        await session.send(encode_nzto(size, digest))
    except ValueError as exc:
        await _fail_with_nzte(session, str(exc))
    except OSError as exc:
        await _fail_with_nzte(session, sanitize_os_error(exc))
    finally:
        if fd is not None and not fd_closed:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _open_download_sync(path: str) -> tuple[int, int]:
    lst = os.lstat(path)
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise ValueError("path is not a regular file")
    flags = os.O_RDONLY
    if os.name == "posix":
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError("path is not a regular file")
        size = int(fst.st_size)
        if size > FS_TRANSFER_MAX_SIZE:
            raise ValueError(SIZE_OUT_OF_RANGE_MSG)
        return fd, size
    except BaseException:
        os.close(fd)
        raise


async def _do_download(session: IOStreamSession, req: dict[str, Any]) -> None:
    path = str(req.get("path") or "")
    path_err = validate_mcp_path(path, forbid_root=False)
    if path_err:
        await _fail_with_nzte(session, path_err)
        return

    try:
        fd, size = await asyncio.to_thread(_open_download_sync, path)
    except ValueError as exc:
        await _fail_with_nzte(session, str(exc))
        return
    except OSError as exc:
        await _fail_with_nzte(session, sanitize_os_error(exc))
        return

    hasher = hashlib.sha256()
    sent = 0
    try:
        await session.send(encode_nztd(size))

        while sent < size:
            want = min(FS_TRANSFER_CHUNK_SIZE, size - sent)
            chunk = await asyncio.to_thread(os.read, fd, want)
            if not chunk:
                await _fail_with_nzte(session, "source truncated mid-transfer")
                return
            hasher.update(chunk)
            await session.send(encode_nztc(chunk))
            sent += len(chunk)

        await session.send(encode_nzto(size, hasher.digest()))
    except OSError as exc:
        await _fail_with_nzte(session, sanitize_os_error(exc))
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


async def handle_fs_transfer(
    task: TaskRequest,
    config: AgentConfig,
    open_iostream: OpenIOStreamFn,
    path_locks: PathLockRegistry,
    *,
    timeout: float = FS_TRANSFER_TIMEOUT,
) -> None:
    """Handle ``TaskTypeFsTransfer`` (20) over ``IOStream`` with early-error fast-fail."""
    try:
        parsed = json.loads(task.data)
    except json.JSONDecodeError as exc:
        logger.debug("FsTransfer invalid JSON: %s", exc)
        return
    if not isinstance(parsed, dict):
        return

    stream_id = str(parsed.get("stream_id") or "").strip()
    if not stream_id:
        return

    call = await open_iostream()
    session = IOStreamSession(call)
    try:
        await session.attach(stream_id)
        session.start_keepalive()

        # Early-error fast-fail rules (SPEC §6.5)
        if config.disable_command_execute:
            await _fail_with_nzte(session, "command execution is disabled on this agent")
            return

        path = str(parsed.get("path") or "")
        if not path.strip():
            await _fail_with_nzte(session, "path is required")
            return

        op = str(parsed.get("op") or "").strip()
        if op == "upload":
            await asyncio.wait_for(_do_upload(session, parsed, path_locks), timeout=timeout)
        elif op == "download":
            await asyncio.wait_for(_do_download(session, parsed), timeout=timeout)
        else:
            await _fail_with_nzte(session, f"unknown op: {op}")
    except asyncio.TimeoutError:
        await _fail_with_nzte(session, "transfer timed out")
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.debug("FsTransfer error: %s", exc)
        await _fail_with_nzte(session, "internal agent error")
    finally:
        await session.close_send_and_drain(drain=True)

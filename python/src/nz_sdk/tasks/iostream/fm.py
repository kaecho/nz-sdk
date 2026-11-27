"""File Manager (FM) v1 + v2 over IOStream: TaskTypeFM (11)."""

from __future__ import annotations

import asyncio
import logging
import os
import stat
import struct
from collections.abc import Awaitable, Callable

from ...config import AgentConfig
from ...types import TaskRequest
from .framing import IOStreamSession, RawIOStreamCall, get_ci_field, parse_ci_json

logger = logging.getLogger(__name__)

FM_MAX_FRAME_SIZE = 1_048_576  # 1 MiB

CMD_LIST = 0x00
CMD_DOWNLOAD = 0x01
CMD_UPLOAD = 0x02
CMD_HELLO = 0x03

MAGIC_NERR = b"NERR"
MAGIC_NZUP = b"NZUP"
MAGIC_NZHI = b"NZHI"
MAGIC_NZFN = b"NZFN"
MAGIC_NZL2 = b"NZL2"
MAGIC_NZTD = b"NZTD"
MAGIC_NZDC = b"NZDC"
MAGIC_NZDE = b"NZDE"

OpenIOStreamFn = Callable[[], Awaitable[RawIOStreamCall]]


def encode_nerr(message: str) -> bytes:
    return MAGIC_NERR + message.encode("utf-8")


def encode_nzhi(version: int) -> bytes:
    return MAGIC_NZHI + bytes([version & 0xFF])


def encode_nztd_fm(file_size: int) -> bytes:
    return MAGIC_NZTD + struct.pack(">Q", file_size)


def encode_nzdc(payload: bytes) -> bytes:
    return MAGIC_NZDC + payload


def encode_nzde(sent_bytes: int) -> bytes:
    return MAGIC_NZDE + struct.pack(">Q", sent_bytes)


def encode_nzfn_v1(dir_path: str, entries: list[tuple[bool, str]]) -> bytes:
    """Encode FM v1 directory listing frame ``NZFN``."""
    dir_bytes = dir_path.encode("utf-8")
    parts = [MAGIC_NZFN, struct.pack(">I", len(dir_bytes)), dir_bytes]
    for is_dir, name in entries:
        name_bytes = name.encode("utf-8")
        if len(name_bytes) > 255:
            continue
        parts.append(bytes([1 if is_dir else 0, len(name_bytes)]))
        parts.append(name_bytes)
    return b"".join(parts)


def encode_nzl2_v2_pages(
    dir_path: str,
    entries: list[tuple[bool, str]],
    *,
    max_frame_size: int = FM_MAX_FRAME_SIZE,
) -> list[bytes]:
    """Encode FM v2 paginated ``NZL2`` directory listing frames (each <= 1 MiB)."""
    dir_bytes = dir_path.encode("utf-8")
    header_len = 4 + 1 + 4 + len(dir_bytes)
    if header_len > max_frame_size:
        raise ValueError("directory path exceeds FM max frame size")

    encoded_entries: list[bytes] = []
    for is_dir, name in entries:
        name_bytes = name.encode("utf-8")
        if len(name_bytes) > 65_535:
            continue
        rec = struct.pack(">BH", 1 if is_dir else 0, len(name_bytes)) + name_bytes
        if header_len + len(rec) > max_frame_size:
            continue
        encoded_entries.append(rec)

    pages_payloads: list[list[bytes]] = []
    current: list[bytes] = []
    current_size = header_len

    for rec in encoded_entries:
        if current and current_size + len(rec) > max_frame_size:
            pages_payloads.append(current)
            current = [rec]
            current_size = header_len + len(rec)
        else:
            current.append(rec)
            current_size += len(rec)

    # Always emit at least one page (even for an empty directory) with flags=0x01
    pages_payloads.append(current)

    frames: list[bytes] = []
    total_pages = len(pages_payloads)
    for idx, page in enumerate(pages_payloads):
        flags = 0x01 if idx == total_pages - 1 else 0x00
        frame = (
            MAGIC_NZL2
            + bytes([flags])
            + struct.pack(">I", len(dir_bytes))
            + dir_bytes
            + b"".join(page)
        )
        frames.append(frame)
    return frames


def _read_dir_entries_sync(path: str) -> tuple[str, list[tuple[bool, str]]]:
    def _scan(target: str) -> list[tuple[bool, str]]:
        out: list[tuple[bool, str]] = []
        with os.scandir(target) as it:
            for de in it:
                try:
                    is_dir = de.is_dir(follow_symlinks=True)
                except OSError:
                    try:
                        st = de.stat(follow_symlinks=False)
                        is_dir = stat.S_ISDIR(st.st_mode)
                    except OSError:
                        is_dir = False
                out.append((is_dir, de.name))
        out.sort(key=lambda item: item[1])
        return out

    try:
        return path, _scan(path)
    except OSError:
        home = os.path.expanduser("~")
        if not home.endswith(os.sep):
            home += os.sep
        return home, _scan(home)


async def _handle_list(session: IOStreamSession, path: str, version: int) -> None:
    try:
        actual_dir, entries = await asyncio.to_thread(_read_dir_entries_sync, path)
    except OSError as exc:
        await session.send(encode_nerr(str(exc)))
        return

    if version >= 2:
        try:
            frames = encode_nzl2_v2_pages(actual_dir, entries)
        except ValueError as exc:
            await session.send(encode_nerr(str(exc)))
            return
        for frame in frames:
            await session.send(frame)
    else:
        await session.send(encode_nzfn_v1(actual_dir, entries))


async def _handle_download(session: IOStreamSession, path: str, version: int) -> None:
    try:
        st = await asyncio.to_thread(os.stat, path)
        if not stat.S_ISREG(st.st_mode):
            await session.send(encode_nerr("requested path is not a regular file"))
            return
        file_size = int(st.st_size)
    except OSError as exc:
        await session.send(encode_nerr(str(exc)))
        return

    if version == 1 and file_size == 0:
        await session.send(encode_nerr("requested file is empty"))
        return

    try:
        fh = await asyncio.to_thread(open, path, "rb")
    except OSError as exc:
        await session.send(encode_nerr(str(exc)))
        return

    try:
        await session.send(encode_nztd_fm(file_size))

        chunk_cap = FM_MAX_FRAME_SIZE if version == 1 else (FM_MAX_FRAME_SIZE - len(MAGIC_NZDC))
        sent = 0
        while sent < file_size:
            want = min(chunk_cap, file_size - sent)
            # Full-read loop to guarantee exact chunk size up to remaining
            buf = bytearray()
            while len(buf) < want:
                piece = await asyncio.to_thread(fh.read, want - len(buf))
                if not piece:
                    await session.send(encode_nerr("unexpected EOF: file truncated during download"))
                    return
                buf.extend(piece)
            payload = bytes(buf)
            if version == 1:
                await session.send(payload)
            else:
                await session.send(encode_nzdc(payload))
            sent += len(payload)

        if version >= 2:
            await session.send(encode_nzde(sent))
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        try:
            await session.send(encode_nerr(str(exc)))
        except Exception:
            pass
    finally:
        await asyncio.to_thread(fh.close)


async def _handle_upload(session: IOStreamSession, frame: bytes) -> bool:
    """Handle ``0x02`` upload synchronously, draining full body on any error before ``NERR``.

    Returns False if the underlying stream hit EOF mid-upload.
    """
    if len(frame) < 9:
        await session.send(encode_nerr("data is invalid"))
        return True

    file_size = struct.unpack(">Q", frame[1:9])[0]
    path = frame[9:].decode("utf-8", errors="replace")

    fh = None
    upload_err: str | None = None
    if not path:
        upload_err = "data is invalid"
    else:
        try:
            fh = await asyncio.to_thread(open, path, "wb")
        except OSError as exc:
            upload_err = str(exc)

    arrived = 0
    try:
        while arrived < file_size:
            chunk = await session.recv_non_empty()
            if chunk is None:
                return False
            remaining = file_size - arrived
            to_write = chunk[:remaining]
            arrived += len(to_write)
            if fh is not None and upload_err is None:
                try:
                    await asyncio.to_thread(fh.write, to_write)
                except OSError as exc:
                    upload_err = str(exc)
                    try:
                        await asyncio.to_thread(fh.close)
                    except OSError:
                        pass
                    fh = None
    finally:
        if fh is not None:
            try:
                await asyncio.to_thread(fh.close)
            except OSError as exc:
                if upload_err is None:
                    upload_err = str(exc)

    if upload_err is not None:
        await session.send(encode_nerr(upload_err))
    else:
        await session.send(MAGIC_NZUP)
    return True


async def handle_fm(
    task: TaskRequest,
    config: AgentConfig,
    open_iostream: OpenIOStreamFn,
) -> None:
    """Handle ``TaskTypeFM`` (11) over ``IOStream`` supporting v1 and v2 framed modes."""
    if config.disable_command_execute:
        return

    try:
        obj = parse_ci_json(task.data)
    except Exception as exc:
        logger.debug("FM invalid JSON: %s", exc)
        return

    stream_id = str(get_ci_field(obj, "StreamID", "stream_id", "streamId", default="") or "")
    if not stream_id:
        return

    call = await open_iostream()
    session = IOStreamSession(call)
    bg_downloads: set[asyncio.Task[None]] = set()
    version = 1

    try:
        await session.attach(stream_id)
        session.start_keepalive()

        while True:
            frame = await session.recv_non_empty()
            if frame is None:
                break

            opcode = frame[0]
            if opcode == CMD_HELLO:
                if len(frame) < 2:
                    await session.send(encode_nerr("data is invalid"))
                    continue
                peer_ver = frame[1]
                version = 2 if peer_ver >= 2 else 1
                await session.send(encode_nzhi(version))
            elif opcode == CMD_LIST:
                path = frame[1:].decode("utf-8", errors="replace")
                await _handle_list(session, path, version)
            elif opcode == CMD_DOWNLOAD:
                path = frame[1:].decode("utf-8", errors="replace")
                dl_task = asyncio.create_task(_handle_download(session, path, version))
                bg_downloads.add(dl_task)
                dl_task.add_done_callback(bg_downloads.discard)
            elif opcode == CMD_UPLOAD:
                ok = await _handle_upload(session, frame)
                if not ok:
                    break
            else:
                await session.send(encode_nerr("data is invalid"))
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.debug("FM session error: %s", exc)
    finally:
        for dl in list(bg_downloads):
            if not dl.done():
                dl.cancel()
        if bg_downloads:
            await asyncio.gather(*bg_downloads, return_exceptions=True)
        await session.close_send_and_drain(drain=False)

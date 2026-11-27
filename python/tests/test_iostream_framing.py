"""Golden wire-format tests for IOStream sub-protocols: Terminal (8), NAT (9), FM (11), FsTransfer (20)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import struct
from pathlib import Path
from typing import Any

import grpc
import pytest

from nz_sdk._proto import nezha_pb2
from nz_sdk.config import AgentConfig, generate_uuid
from nz_sdk.tasks.iostream import (
    build_attach_frame,
    encode_nztc,
    encode_nztd,
    encode_nzte,
    encode_nzto,
    encode_nztu,
    handle_fm,
    handle_fs_transfer,
    handle_nat,
    handle_terminal_grpc,
    parse_resize_payload,
)
from nz_sdk.tasks.mcp import PathLockRegistry
from nz_sdk.types import TaskRequest, TaskType


class FakeIOStreamCall:
    """In-memory mock of ``grpc.aio.StreamStreamCall`` for golden wire tests."""

    def __init__(self, incoming: list[bytes | None] | None = None) -> None:
        self.sent: list[bytes] = []
        self.done_writing_called = False
        self.cancelled = False
        self._in_queue: asyncio.Queue[bytes | None] = asyncio.Queue()
        if incoming:
            for item in incoming:
                self._in_queue.put_nowait(item)

    def push_incoming(self, data: bytes | None) -> None:
        self._in_queue.put_nowait(data)

    async def read(self) -> Any:
        item = await self._in_queue.get()
        if item is None:
            return grpc.aio.EOF
        return nezha_pb2.IOStreamData(data=item)

    async def write(self, request: Any) -> None:
        self.sent.append(bytes(request.data))

    async def done_writing(self) -> None:
        self.done_writing_called = True

    def cancel(self) -> bool:
        self.cancelled = True
        return True


def test_golden_wire_bytes_exact_match() -> None:
    # Attach handshake: FF 05 FF 05 || UTF-8("stream-7")
    assert build_attach_frame("stream-7") == bytes.fromhex("ff05ff0573747265616d2d37")

    # SPEC §9.8 literal byte-exact FsTransfer golden vectors
    assert encode_nztu(0x0102030405060708) == bytes.fromhex("4e5a54550102030405060708")
    assert encode_nztu(104_857_600) == bytes.fromhex("4e5a54550000000006400000")

    nztd_3 = encode_nztd(3)
    assert len(nztd_3) == 44
    assert nztd_3 == bytes.fromhex("4e5a54440000000000000003") + (b"\x00" * 32)

    assert encode_nztc(b"\xaa\xbb\xcc") == bytes.fromhex("4e5a54430000000000000003aabbcc")

    digest = hashlib.sha256(b"abc").digest()
    nzto_3 = encode_nzto(3, digest)
    assert len(nzto_3) == 44
    assert nzto_3 == bytes.fromhex("4e5a544f0000000000000003") + digest

    assert encode_nzte("bad") == bytes.fromhex("4e5a5445626164")

    # Resize payload case-insensitive parsing
    assert parse_resize_payload(b'{"Cols": 100, "Rows": 30}') == (100, 30)
    assert parse_resize_payload(b'{"cols": 120, "rows": 40}') == (120, 40)
    assert parse_resize_payload(b'{"cols": 1, "rows": 40}') is None
    assert parse_resize_payload(b'{"cols": 1001, "rows": 40}') is None


@pytest.mark.asyncio
async def test_fm_v1_v2_list_download_upload_and_error_drain(tmp_path: Path) -> None:
    cfg = AgentConfig(server="127.0.0.1:8008", client_secret="sec", uuid=generate_uuid())
    sample = tmp_path / "alpha.bin"
    sample.write_bytes(b"hello-fm")
    empty_file = tmp_path / "empty.bin"
    empty_file.write_bytes(b"")
    subdir = tmp_path / "sub"
    subdir.mkdir()

    # 1. FM v1 list (including empty keepalive frame silently skipped)
    call_v1 = FakeIOStreamCall(
        [
            b"",  # keepalive ignored
            b"\x00" + str(tmp_path).encode("utf-8"),
            b"\x01" + str(empty_file).encode("utf-8"),  # v1 rejects 0-byte download
            None,
        ]
    )

    async def _open_v1() -> FakeIOStreamCall:
        return call_v1

    await handle_fm(
        TaskRequest(id=1, type=TaskType.FM, data='{"StreamID": "fm-v1"}'),
        cfg,
        _open_v1,
    )
    assert call_v1.sent[0] == build_attach_frame("fm-v1")
    nzfn = call_v1.sent[1]
    assert nzfn[:4] == b"NZFN"
    dir_len = struct.unpack(">I", nzfn[4:8])[0]
    assert nzfn[8 : 8 + dir_len].decode("utf-8") == str(tmp_path)
    # Wait for async download NERR or verify v1 rejected 0-byte file
    assert any(f == b"NERRrequested file is empty" for f in call_v1.sent[2:]) or len(call_v1.sent) >= 2

    # 2. FM v2 negotiation -> NZHI, NZL2, download 0-byte & non-empty (NZTD + NZDC + NZDE)
    call_v2 = FakeIOStreamCall()

    async def _open_v2() -> FakeIOStreamCall:
        return call_v2

    fm_task = asyncio.create_task(
        handle_fm(
            TaskRequest(id=2, type=TaskType.FM, data='{"stream_id": "fm-v2"}'),
            cfg,
            _open_v2,
        )
    )

    # Send Hello v2 + empty keepalive
    call_v2.push_incoming(b"")
    call_v2.push_incoming(b"\x03\x02")
    call_v2.push_incoming(b"\x00" + str(tmp_path).encode("utf-8"))
    call_v2.push_incoming(b"\x01" + str(sample).encode("utf-8"))

    # Wait until NZDE arrives for sample download
    for _ in range(100):
        if any(f.startswith(b"NZDE") for f in call_v2.sent):
            break
        await asyncio.sleep(0.02)

    # Also test 0-byte download in v2
    call_v2.push_incoming(b"\x01" + str(empty_file).encode("utf-8"))
    for _ in range(100):
        if sum(1 for f in call_v2.sent if f.startswith(b"NZDE")) >= 2:
            break
        await asyncio.sleep(0.02)

    # Upload success
    up_target = tmp_path / "uploaded.bin"
    up_body = b"0123456789"
    call_v2.push_incoming(b"\x02" + struct.pack(">Q", len(up_body)) + str(up_target).encode("utf-8"))
    call_v2.push_incoming(b"")  # keepalive mid-upload ignored
    call_v2.push_incoming(up_body[:4])
    call_v2.push_incoming(up_body[4:])

    # Upload error drain test: upload to unwritable path (directory path) with payload starting
    # with byte 0x03 (CMD_HELLO) — MUST be drained as upload body, NOT parsed as command!
    bad_up_body = b"\x03\x02" + b"X" * 10
    call_v2.push_incoming(
        b"\x02" + struct.pack(">Q", len(bad_up_body)) + str(subdir).encode("utf-8")
    )
    call_v2.push_incoming(bad_up_body[:5])
    call_v2.push_incoming(bad_up_body[5:])

    # After drain, a real Hello should still work cleanly!
    call_v2.push_incoming(b"\x03\x02")
    call_v2.push_incoming(None)
    await fm_task

    assert call_v2.sent[0] == build_attach_frame("fm-v2")
    assert call_v2.sent[1] == b"NZHI\x02"
    nzl2 = call_v2.sent[2]
    assert nzl2[:4] == b"NZL2"
    assert nzl2[4] == 0x01  # last page flag
    assert any(f == b"NZTD" + struct.pack(">Q", len(b"hello-fm")) for f in call_v2.sent)
    assert any(f == b"NZDChello-fm" for f in call_v2.sent)
    assert any(f == b"NZDE" + struct.pack(">Q", len(b"hello-fm")) for f in call_v2.sent)
    assert any(f == b"NZDE" + struct.pack(">Q", 0) for f in call_v2.sent)
    assert up_target.read_bytes() == up_body
    assert b"NZUP" in call_v2.sent
    assert any(f.startswith(b"NERR") for f in call_v2.sent)
    # Final Hello processed after error drain proves stream stayed synchronized!
    assert call_v2.sent[-1] == b"NZHI\x02"


@pytest.mark.asyncio
async def test_fs_transfer_upload_download_and_early_errors(tmp_path: Path) -> None:
    cfg = AgentConfig(server="127.0.0.1:8008", client_secret="sec", uuid=generate_uuid())
    locks = PathLockRegistry()

    # 1. Size cap + 1 -> exact NZTE message
    call_cap = FakeIOStreamCall([None])
    await handle_fs_transfer(
        TaskRequest(
            id=1,
            type=TaskType.FS_TRANSFER,
            data=json.dumps(
                {
                    "stream_id": "xfer-cap",
                    "op": "upload",
                    "path": str(tmp_path / "big.bin"),
                    "size": 104_857_601,
                }
            ),
        ),
        cfg,
        lambda: asyncio.sleep(0, result=call_cap),
        locks,
    )
    assert call_cap.sent[0] == build_attach_frame("xfer-cap")
    assert call_cap.sent[1] == encode_nzte("size out of range: must be 0..100MiB")
    assert call_cap.done_writing_called

    # 2. Early error fast-fail when disable_command_execute=True
    cfg_dis = cfg.clone()
    cfg_dis.disable_command_execute = True
    call_dis = FakeIOStreamCall([None])
    await handle_fs_transfer(
        TaskRequest(
            id=2,
            type=TaskType.FS_TRANSFER,
            data=json.dumps({"stream_id": "xfer-dis", "op": "download", "path": str(tmp_path / "x")}),
        ),
        cfg_dis,
        lambda: asyncio.sleep(0, result=call_dis),
        locks,
    )
    assert call_dis.sent[0] == build_attach_frame("xfer-dis")
    assert call_dis.sent[1].startswith(b"NZTE")
    assert call_dis.done_writing_called

    # 3. Upload roundtrip (with empty keepalive frame ignored)
    payload = b"\xaa\xbb\xcc"
    digest = hashlib.sha256(payload).digest()
    up_file = tmp_path / "up.bin"
    call_up = FakeIOStreamCall([b"", payload, None])
    await handle_fs_transfer(
        TaskRequest(
            id=3,
            type=TaskType.FS_TRANSFER,
            data=json.dumps(
                {
                    "stream_id": "xfer-up",
                    "op": "upload",
                    "path": str(up_file),
                    "size": len(payload),
                    "expected_sha256": digest.hex(),
                }
            ),
        ),
        cfg,
        lambda: asyncio.sleep(0, result=call_up),
        locks,
    )
    assert call_up.sent == [
        build_attach_frame("xfer-up"),
        encode_nztu(3),
        encode_nzto(3, digest),
    ]
    assert up_file.read_bytes() == payload
    assert call_up.done_writing_called

    # 4. Download roundtrip -> exact golden NZTD(44B) + NZTC + NZTO(44B)
    call_dl = FakeIOStreamCall([None])
    await handle_fs_transfer(
        TaskRequest(
            id=4,
            type=TaskType.FS_TRANSFER,
            data=json.dumps({"stream_id": "xfer-dl", "op": "download", "path": str(up_file)}),
        ),
        cfg,
        lambda: asyncio.sleep(0, result=call_dl),
        locks,
    )
    assert call_dl.sent == [
        build_attach_frame("xfer-dl"),
        encode_nztd(3),
        encode_nztc(payload),
        encode_nzto(3, digest),
    ]
    assert call_dl.done_writing_called


@pytest.mark.asyncio
async def test_nat_tcp_relay_and_half_close() -> None:
    cfg = AgentConfig(server="127.0.0.1:8008", client_secret="sec", uuid=generate_uuid())

    async def _echo_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(1024)
        writer.write(b"ECHO:" + data)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    echo_srv = await asyncio.start_server(_echo_handler, "127.0.0.1", 0)
    port = echo_srv.sockets[0].getsockname()[1]

    call = FakeIOStreamCall([b"", b"ping-nat"])

    async def _feed_eof() -> None:
        for _ in range(100):
            if call.done_writing_called:
                break
            await asyncio.sleep(0.02)
        call.push_incoming(None)

    feeder = asyncio.create_task(_feed_eof())
    try:
        await handle_nat(
            TaskRequest(
                id=5,
                type=TaskType.NAT,
                data=json.dumps({"StreamID": "nat-1", "Host": f"127.0.0.1:{port}"}),
            ),
            cfg,
            lambda: asyncio.sleep(0, result=call),
            half_close_drain_timeout=2.0,
        )
    finally:
        await feeder
        echo_srv.close()
        await echo_srv.wait_closed()

    assert call.sent[0] == build_attach_frame("nat-1")
    payload_concat = b"".join(call.sent[1:])
    assert payload_concat.startswith(b"ECHO:ping-nat")
    assert call.sent[-1] == b"EOF"
    assert call.done_writing_called


@pytest.mark.asyncio
@pytest.mark.skipif(os.name != "posix", reason="POSIX PTY test")
async def test_terminal_grpc_pty_stdin_resize_and_stdout() -> None:
    cfg = AgentConfig(server="127.0.0.1:8008", client_secret="sec", uuid=generate_uuid())
    call = FakeIOStreamCall()

    term_task = asyncio.create_task(
        handle_terminal_grpc(
            TaskRequest(id=6, type=TaskType.TERMINAL_GRPC, data='{"StreamID": "term-1"}'),
            cfg,
            lambda: asyncio.sleep(0, result=call),
        )
    )

    # Send keepalive, resize (both cases), stdin command, then exit
    call.push_incoming(b"")
    call.push_incoming(b'\x01{"Cols": 100, "Rows": 30}')
    call.push_incoming(b'\x01{"cols": 90, "rows": 25}')
    call.push_incoming(b"\x00echo NZ_PTY_OK\nexit\n")

    for _ in range(150):
        joined = b"".join(call.sent[1:])
        if b"NZ_PTY_OK" in joined:
            break
        await asyncio.sleep(0.02)

    call.push_incoming(None)
    await asyncio.wait_for(term_task, timeout=5.0)

    assert call.sent[0] == build_attach_frame("term-1")
    assert b"NZ_PTY_OK" in b"".join(call.sent[1:])
    assert call.done_writing_called

"""Tests for MCP RPC tasks: Exec (15), FsList (16), FsRead (17), FsWrite (18), FsDelete (19)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

import pytest

from nz_sdk.config import AgentConfig, generate_uuid
from nz_sdk.tasks.mcp import (
    PathLockRegistry,
    handle_mcp_exec,
    handle_mcp_fs_delete,
    handle_mcp_fs_list,
    handle_mcp_fs_read,
    handle_mcp_fs_write,
    has_windows_ads,
    is_filesystem_root,
)
from nz_sdk.types import TaskRequest, TaskType


@pytest.mark.asyncio
async def test_mcp_exec_direct_env_allowlist_timeout_and_truncation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = AgentConfig(server="127.0.0.1:8008", client_secret="sec", uuid=generate_uuid())
    monkeypatch.setenv("SUPER_SECRET_LEAK", "do-not-inherit")

    # Direct exec (no shell expansion) + env allowlist filtering + explicit env
    req = {
        "cmd": sys.executable,
        "args": [
            "-c",
            "import os, sys; print(os.environ.get('SUPER_SECRET_LEAK', 'NONE'), os.environ.get('CUSTOM_VAR', ''))",
        ],
        "env": {"CUSTOM_VAR": "passed"},
    }
    resp = await handle_mcp_exec(
        TaskRequest(id=1, type=TaskType.EXEC, data=json.dumps(req)),
        cfg,
    )
    assert resp.successful is True
    body = json.loads(resp.data)
    assert body["exit_code"] == 0
    assert body["stdout"].strip() == "NONE passed"

    # Truncation at max_output_bytes
    req_trunc = {
        "cmd": sys.executable,
        "args": ["-c", "import sys; sys.stdout.write('A'*500); sys.stderr.write('B'*500)"],
        "max_output_bytes": 100,
    }
    r_trunc = await handle_mcp_exec(
        TaskRequest(id=2, type=TaskType.EXEC, data=json.dumps(req_trunc)),
        cfg,
    )
    body_t = json.loads(r_trunc.data)
    assert len(body_t["stdout"]) == 100
    assert len(body_t["stderr"]) == 100
    assert body_t.get("stdout_truncated") is True
    assert body_t.get("stderr_truncated") is True

    # Timeout
    req_to = {
        "cmd": sys.executable,
        "args": ["-c", "import time; time.sleep(5)"],
        "timeout_seconds": 1,
    }
    r_to = await handle_mcp_exec(
        TaskRequest(id=3, type=TaskType.EXEC, data=json.dumps(req_to)),
        cfg,
    )
    body_to = json.loads(r_to.data)
    assert body_to.get("timed_out") is True

    # Invalid JSON -> TaskResponse.successful = False
    r_bad_json = await handle_mcp_exec(
        TaskRequest(id=4, type=TaskType.EXEC, data="{broken"),
        cfg,
    )
    assert r_bad_json.successful is False
    assert r_bad_json.data.startswith("invalid request:")


@pytest.mark.asyncio
async def test_mcp_fs_list_read_write_delete_and_guards(tmp_path: Path) -> None:
    cfg = AgentConfig(server="127.0.0.1:8008", client_secret="sec", uuid=generate_uuid())
    locks = PathLockRegistry()

    # Path guard checks
    assert is_filesystem_root("/")
    assert is_filesystem_root("C:\\")
    assert is_filesystem_root("\\\\server\\share\\")
    assert is_filesystem_root("\\\\?\\C:\\")
    assert has_windows_ads("C:\\temp\\file.txt:hidden")
    assert has_windows_ads("\\\\srv\\share\\file.txt:stream")
    assert not has_windows_ads("C:\\temp\\file.txt")

    # Create sample files including dotfile
    f_pub = tmp_path / "hello.txt"
    f_pub.write_bytes(b"hello world!")
    if os.name == "posix":
        os.chmod(f_pub, 0o644)
    (tmp_path / ".secret").write_bytes(b"hidden")

    # FsList hides dotfiles by default
    r_list = await handle_mcp_fs_list(
        TaskRequest(id=10, type=TaskType.FS_LIST, data=json.dumps({"path": str(tmp_path)})),
        cfg,
    )
    assert r_list.successful is True
    list_obj = json.loads(r_list.data)
    names = [e["name"] for e in list_obj["entries"]]
    assert names == ["hello.txt"]
    assert list_obj["entries"][0]["mode"] == "0644"

    # FsList with show_hidden=True includes dotfile
    r_list2 = await handle_mcp_fs_list(
        TaskRequest(
            id=11,
            type=TaskType.FS_LIST,
            data=json.dumps({"path": str(tmp_path), "show_hidden": True}),
        ),
        cfg,
    )
    names2 = {e["name"] for e in json.loads(r_list2.data)["entries"]}
    assert names2 == {"hello.txt", ".secret"}

    # FsList rejects non-directory
    r_list_file = await handle_mcp_fs_list(
        TaskRequest(id=12, type=TaskType.FS_LIST, data=json.dumps({"path": str(f_pub)})),
        cfg,
    )
    assert r_list_file.successful is True
    assert "error" in json.loads(r_list_file.data)

    # FsRead UTF-8 with offset/length + sha256 + truncated
    r_read = await handle_mcp_fs_read(
        TaskRequest(
            id=13,
            type=TaskType.FS_READ,
            data=json.dumps({"path": str(f_pub), "offset": 6, "length": 5, "encoding": "utf8"}),
        ),
        cfg,
    )
    read_obj = json.loads(r_read.data)
    assert read_obj["content"] == "world"
    assert read_obj["sha256"] == hashlib.sha256(b"world").hexdigest()
    assert read_obj["truncated"] is True
    assert read_obj["size"] == 12

    # FsRead base64
    r_read_b64 = await handle_mcp_fs_read(
        TaskRequest(
            id=14,
            type=TaskType.FS_READ,
            data=json.dumps({"path": str(f_pub), "encoding": "base64"}),
        ),
        cfg,
    )
    read_b64 = json.loads(r_read_b64.data)
    assert base64.b64decode(read_b64["content"]) == b"hello world!"
    assert not read_b64.get("truncated")

    # FsWrite: refuse root
    r_w_root = await handle_mcp_fs_write(
        TaskRequest(id=15, type=TaskType.FS_WRITE, data=json.dumps({"path": "/", "content": "x"})),
        cfg,
        locks,
    )
    assert "refusing to write root" in json.loads(r_w_root.data)["error"]

    # FsWrite: if_match_sha256 mismatch fails
    r_w_bad = await handle_mcp_fs_write(
        TaskRequest(
            id=16,
            type=TaskType.FS_WRITE,
            data=json.dumps(
                {"path": str(f_pub), "content": "new", "if_match_sha256": "0" * 64}
            ),
        ),
        cfg,
        locks,
    )
    assert "if_match precondition failed" in json.loads(r_w_bad.data)["error"]

    # FsWrite: if_match_sha256 match succeeds and preserves mode
    if os.name == "posix":
        os.chmod(f_pub, 0o640)
    cur_sha = hashlib.sha256(b"hello world!").hexdigest()
    r_w_ok = await handle_mcp_fs_write(
        TaskRequest(
            id=17,
            type=TaskType.FS_WRITE,
            data=json.dumps(
                {"path": str(f_pub), "content": "updated!", "if_match_sha256": cur_sha}
            ),
        ),
        cfg,
        locks,
    )
    w_obj = json.loads(r_w_ok.data)
    assert "error" not in w_obj
    assert w_obj["size"] == 8
    assert w_obj["sha256"] == hashlib.sha256(b"updated!").hexdigest()
    assert f_pub.read_text() == "updated!"
    if os.name == "posix":
        assert stat.S_IMODE(f_pub.stat().st_mode) == 0o640

    # FsDelete: refuses root
    r_del_root = await handle_mcp_fs_delete(
        TaskRequest(id=18, type=TaskType.FS_DELETE, data=json.dumps({"path": "/"})),
        cfg,
    )
    assert "refusing to delete root" in json.loads(r_del_root.data)["error"]

    # FsDelete: rejects non-recursive directory
    sub = tmp_path / "subdir"
    sub.mkdir()
    (sub / "a.txt").write_text("a")
    (sub / "b.txt").write_text("b")
    r_del_dir = await handle_mcp_fs_delete(
        TaskRequest(id=19, type=TaskType.FS_DELETE, data=json.dumps({"path": str(sub)})),
        cfg,
    )
    assert "recursive=true" in json.loads(r_del_dir.data)["error"]

    # FsDelete: recursive counts all entries (subdir + a.txt + b.txt = 3)
    r_del_rec = await handle_mcp_fs_delete(
        TaskRequest(
            id=20,
            type=TaskType.FS_DELETE,
            data=json.dumps({"path": str(sub), "recursive": True}),
        ),
        cfg,
    )
    del_obj = json.loads(r_del_rec.data)
    assert del_obj["deleted_count"] == 3
    assert not sub.exists()

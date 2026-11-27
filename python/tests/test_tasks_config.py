"""Tests for ReportConfig (12), ApplyConfig (13), and ServerTransferApply (14)."""

from __future__ import annotations

import asyncio
import json

import pytest

from nz_sdk.config import AgentConfig, generate_uuid
from nz_sdk.tasks.config_ops import ConfigReloadManager
from nz_sdk.types import TaskRequest, TaskType


@pytest.mark.asyncio
async def test_report_apply_and_transfer_config_semantics() -> None:
    uid = generate_uuid()
    active = AgentConfig(
        server="127.0.0.1:8008",
        client_secret="initial-secret",
        uuid=uid,
        reload_delay=0.15,
    )
    saved: list[AgentConfig] = []
    swapped: list[AgentConfig] = []
    fail_save = False

    async def _save(cfg: AgentConfig) -> None:
        if fail_save:
            raise OSError("disk full")
        saved.append(cfg)

    async def _swap(cfg: AgentConfig) -> None:
        nonlocal active
        active = cfg
        swapped.append(cfg)

    mgr = ConfigReloadManager(lambda: active, _save, _swap)

    # 1. ReportConfig returns valid snake_case JSON
    rep = await mgr.handle_report_config(TaskRequest(id=1, type=TaskType.REPORT_CONFIG))
    assert rep.successful is True
    rep_obj = json.loads(rep.data)
    assert rep_obj["server"] == "127.0.0.1:8008"
    assert rep_obj["uuid"] == uid

    # 2. ApplyConfig rejects client_secret mutation
    rej_sec = await mgr.handle_apply_config(
        TaskRequest(
            id=2,
            type=TaskType.APPLY_CONFIG,
            data=json.dumps({"client_secret": "rotated"}),
        )
    )
    assert rej_sec.successful is False
    assert "TaskTypeServerTransferApply" in rej_sec.data

    # 3. ApplyConfig accepts valid non-secret update, blocks ReportConfig while pending
    ok_apply = await mgr.handle_apply_config(
        TaskRequest(
            id=3,
            type=TaskType.APPLY_CONFIG,
            data=json.dumps({"debug": True, "report_delay": 2}),
        )
    )
    assert ok_apply.successful is True

    rep_busy = await mgr.handle_report_config(TaskRequest(id=4, type=TaskType.REPORT_CONFIG))
    assert rep_busy.successful is False
    assert "another reload is in process" in rep_busy.data

    await asyncio.sleep(0.25)
    assert len(saved) == 1
    assert len(swapped) == 1
    assert active.debug is True
    assert active.report_delay == 2

    # 4. Save-first-then-swap: failed persistence aborts swap
    fail_save = True
    ok_fail_save = await mgr.handle_apply_config(
        TaskRequest(id=5, type=TaskType.APPLY_CONFIG, data=json.dumps({"report_delay": 4}))
    )
    assert ok_fail_save.successful is True
    await asyncio.sleep(0.25)
    assert active.report_delay == 2  # unchanged because save failed!
    fail_save = False

    # 5. ServerTransferApply validations
    bad_len = await mgr.handle_server_transfer_apply(
        TaskRequest(
            id=6,
            type=TaskType.SERVER_TRANSFER_APPLY,
            data=json.dumps({"client_secret": "too-short", "tls": True, "insecure_tls": False}),
        )
    )
    assert bad_len.successful is False

    bad_tls = await mgr.handle_server_transfer_apply(
        TaskRequest(
            id=7,
            type=TaskType.SERVER_TRANSFER_APPLY,
            data=json.dumps({"client_secret": "A" * 32, "tls": False, "insecure_tls": False}),
        )
    )
    assert bad_tls.successful is False

    bad_insecure = await mgr.handle_server_transfer_apply(
        TaskRequest(
            id=8,
            type=TaskType.SERVER_TRANSFER_APPLY,
            data=json.dumps({"client_secret": "A" * 32, "tls": True, "insecure_tls": True}),
        )
    )
    assert bad_insecure.successful is False

    # 6. Valid transfer schedules timer, blocks ApplyConfig, and is superseded by a later transfer!
    secret_first = "A" * 32
    secret_second = "B" * 32
    t1 = await mgr.handle_server_transfer_apply(
        TaskRequest(
            id=9,
            type=TaskType.SERVER_TRANSFER_APPLY,
            data=json.dumps(
                {
                    "server": "first.example.com:443",
                    "client_secret": secret_first,
                    "tls": True,
                    "insecure_tls": False,
                }
            ),
        )
    )
    assert t1.successful is True

    # ApplyConfig MUST be rejected while transfer reload is pending
    blocked_apply = await mgr.handle_apply_config(
        TaskRequest(id=10, type=TaskType.APPLY_CONFIG, data=json.dumps({"debug": False}))
    )
    assert blocked_apply.successful is False

    # Superseding transfer arrives within window
    t2 = await mgr.handle_server_transfer_apply(
        TaskRequest(
            id=11,
            type=TaskType.SERVER_TRANSFER_APPLY,
            data=json.dumps(
                {
                    "server": "second.example.com:443",
                    "client_secret": secret_second,
                    "tls": True,
                    "insecure_tls": False,
                }
            ),
        )
    )
    assert t2.successful is True

    await asyncio.sleep(0.25)
    assert active.server == "second.example.com:443"
    assert active.client_secret == secret_second
    assert active.tls is True
    assert active.insecure_tls is False
    # First timer was superseded and never committed
    assert all(c.client_secret != secret_first for c in swapped)

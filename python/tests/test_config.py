"""Tests for AgentConfig schema, YAML 0600 persistence, NZ_* env overlay, and validation."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest
import yaml

from nz_sdk.config import (
    UPSTREAM_CONFIG_KEYS,
    AgentConfig,
    ConfigValidationError,
    generate_uuid,
    is_valid_transfer_secret,
    is_valid_uuid,
    load_config,
    save_config,
)


def test_config_validation_and_defaults() -> None:
    uid = generate_uuid()
    cfg = AgentConfig(server="127.0.0.1:8008", client_secret="secret123", uuid=uid)
    cfg.validate()
    assert cfg.report_delay == 3
    assert cfg.ip_report_period == 1800
    assert cfg.agent_version == "v2.4.0"

    # Coercions: report_delay=0 -> 3, ip_report_period=0 -> 1800, ip_report_period=5 -> 30
    cfg2 = AgentConfig(
        server="127.0.0.1:8008",
        client_secret="secret123",
        uuid=uid,
        report_delay=0,
        ip_report_period=5,
    )
    cfg2.validate()
    assert cfg2.report_delay == 3
    assert cfg2.ip_report_period == 30

    cfg3 = AgentConfig(
        server="127.0.0.1:8008",
        client_secret="secret123",
        uuid=uid,
        ip_report_period=0,
    )
    cfg3.validate()
    assert cfg3.ip_report_period == 1800


@pytest.mark.parametrize(
    "kwargs",
    [
        {"server": "", "client_secret": "s", "uuid": generate_uuid()},
        {"server": "127.0.0.1:8008", "client_secret": "", "uuid": generate_uuid()},
        {"server": "127.0.0.1:8008", "client_secret": "s", "uuid": "not-a-valid-uuid"},
        {"server": "127.0.0.1:8008", "client_secret": "s", "uuid": ""},
        {"server": "127.0.0.1:8008", "client_secret": "s", "uuid": generate_uuid(), "report_delay": 5},
        {"server": "127.0.0.1:8008", "client_secret": "s", "uuid": generate_uuid(), "report_delay": -1},
        {
            "server": "127.0.0.1:8008",
            "client_secret": "s",
            "uuid": generate_uuid(),
            "custom_ip_api": ["ftp://example.com/ip"],
        },
        {
            "server": "127.0.0.1:8008",
            "client_secret": "s",
            "uuid": generate_uuid(),
            "dns": ["not-host-port"],
        },
    ],
)
def test_config_validation_rejects_invalid(kwargs: dict[str, object]) -> None:
    cfg = AgentConfig(**kwargs)  # type: ignore[arg-type]
    with pytest.raises(ConfigValidationError):
        cfg.validate()


def test_yaml_persistence_permissions_and_uuid_generation(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "nested" / "nezha"
    cfg_file = cfg_dir / "config.yml"
    cfg_dir.mkdir(parents=True)
    # Create an overly permissive file (0644) without uuid
    cfg_file.write_text(
        yaml.safe_dump({"server": "127.0.0.1:8008", "client_secret": "topsecret"}),
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(cfg_file, 0o644)

    loaded = load_config(cfg_file, env={})
    assert is_valid_uuid(loaded.uuid)
    assert loaded.server == "127.0.0.1:8008"
    assert loaded.client_secret == "topsecret"

    # Auto-saved with 0600 permissions and persisted UUID
    if os.name == "posix":
        mode = stat.S_IMODE(cfg_file.stat().st_mode)
        assert mode == 0o600

    reloaded = load_config(cfg_file, env={})
    assert reloaded.uuid == loaded.uuid

    # Verify fresh directory creation uses 0750
    fresh_path = tmp_path / "fresh_dir" / "config.yml"
    save_config(loaded, fresh_path)
    if os.name == "posix":
        assert stat.S_IMODE(fresh_path.parent.stat().st_mode) == 0o750
        assert stat.S_IMODE(fresh_path.stat().st_mode) == 0o600


def test_env_overlay_all_types() -> None:
    uid = generate_uuid()
    env = {
        "NZ_SERVER": "panel.example.com:443",
        "NZ_CLIENT_SECRET": "env-secret",
        "NZ_UUID": uid,
        "NZ_TLS": "true",
        "NZ_INSECURE_TLS": "false",
        "NZ_DEBUG": "1",
        "NZ_REPORT_DELAY": "2",
        "NZ_IP_REPORT_PERIOD": "60",
        "NZ_USE_IPV6_COUNTRY_CODE": "yes",
        "NZ_CUSTOM_IP_API": "https://a.example/ip,https://b.example/ip",
        "NZ_HARD_DRIVE_PARTITION_ALLOWLIST": '["/", "/data"]',
        "NZ_NIC_ALLOWLIST": '{"eth0": true, "docker0": false}',
        "NZ_DNS": "1.1.1.1:53,[2606:4700:4700::1111]:53",
        "NZ_GPU": "true",
        "NZ_TEMPERATURE": "true",
        "NZ_SKIP_CONNECTION_COUNT": "true",
        "NZ_SKIP_PROCS_COUNT": "true",
        "NZ_DISABLE_COMMAND_EXECUTE": "true",
        "NZ_DISABLE_SEND_QUERY": "true",
        "NZ_DISABLE_NAT": "true",
        "NZ_DISABLE_AUTO_UPDATE": "true",
        "NZ_DISABLE_FORCE_UPDATE": "true",
        "NZ_SELF_UPDATE_PERIOD": "60",
        "NZ_USE_GITEE_TO_UPGRADE": "true",
        "NZ_USE_ATOMGIT_TO_UPGRADE": "false",
    }
    cfg = AgentConfig.from_env(env=env)
    assert cfg.server == "panel.example.com:443"
    assert cfg.client_secret == "env-secret"
    assert cfg.uuid == uid
    assert cfg.tls is True
    assert cfg.debug is True
    assert cfg.report_delay == 2
    assert cfg.ip_report_period == 60
    assert cfg.use_ipv6_country_code is True
    assert cfg.custom_ip_api == ["https://a.example/ip", "https://b.example/ip"]
    assert cfg.hard_drive_partition_allowlist == ["/", "/data"]
    assert cfg.nic_allowlist == {"eth0": True, "docker0": False}
    assert cfg.dns == ["1.1.1.1:53", "[2606:4700:4700::1111]:53"]
    assert cfg.gpu is True
    assert cfg.temperature is True
    assert cfg.disable_command_execute is True
    assert cfg.disable_send_query is True
    assert cfg.disable_nat is True

    upstream = cfg.to_upstream_dict()
    assert set(upstream.keys()) == set(UPSTREAM_CONFIG_KEYS)
    assert "agent_version" not in upstream
    assert "reconnect_delay" not in upstream


def test_transfer_secret_validator() -> None:
    assert is_valid_transfer_secret("A" * 16 + "b" * 10 + "012345")
    assert not is_valid_transfer_secret("short")
    assert not is_valid_transfer_secret("A" * 31 + "-")
    assert not is_valid_transfer_secret("A" * 33)

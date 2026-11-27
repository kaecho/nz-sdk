"""Configuration schema, YAML persistence, NZ_* environment overlay, and validation."""

from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
import uuid as uuid_lib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from .doh import DEFAULT_DOH_SERVERS
from .hpke import decode_ech_config_base64

# Exact upstream config.yml / ReportConfig JSON snake_case keys.
UPSTREAM_CONFIG_KEYS: tuple[str, ...] = (
    "server",
    "client_secret",
    "uuid",
    "debug",
    "tls",
    "insecure_tls",
    "report_delay",
    "ip_report_period",
    "use_ipv6_country_code",
    "custom_ip_api",
    "hard_drive_partition_allowlist",
    "nic_allowlist",
    "dns",
    "gpu",
    "temperature",
    "skip_connection_count",
    "skip_procs_count",
    "disable_command_execute",
    "disable_send_query",
    "disable_nat",
    "disable_auto_update",
    "disable_force_update",
    "self_update_period",
    "use_gitee_to_upgrade",
    "use_atomgit_to_upgrade",
)

# SDK-extension stealth transport keys (excluded from ReportConfig / upstream JSON).
STEALTH_CONFIG_KEYS: tuple[str, ...] = (
    "doh",
    "doh_servers",
    "doh_fallback_system_dns",
    "ech",
    "ech_config",
    "hide_sni",
    "sni",
    "sni_fallback",
)

_BOOL_KEYS: frozenset[str] = frozenset(
    {
        "debug",
        "tls",
        "insecure_tls",
        "use_ipv6_country_code",
        "gpu",
        "temperature",
        "skip_connection_count",
        "skip_procs_count",
        "disable_command_execute",
        "disable_send_query",
        "disable_nat",
        "disable_auto_update",
        "disable_force_update",
        "use_gitee_to_upgrade",
        "use_atomgit_to_upgrade",
        "doh",
        "doh_fallback_system_dns",
        "ech",
        "hide_sni",
        "sni_fallback",
    }
)

_INT_KEYS: frozenset[str] = frozenset(
    {
        "report_delay",
        "ip_report_period",
        "self_update_period",
    }
)

_LIST_STR_KEYS: frozenset[str] = frozenset(
    {
        "custom_ip_api",
        "hard_drive_partition_allowlist",
        "dns",
        "doh_servers",
    }
)

_DICT_BOOL_KEYS: frozenset[str] = frozenset({"nic_allowlist"})

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

_BASE62_32_RE = re.compile(r"^[0-9A-Za-z]{32}$")
_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


class ConfigValidationError(ValueError):
    """Raised when an AgentConfig fails validation."""


def is_valid_uuid(value: str) -> bool:
    """Return True if *value* is a valid canonical RFC 4122 UUID string."""
    if not isinstance(value, str) or not _UUID_RE.match(value):
        return False
    try:
        uuid_lib.UUID(value)
    except ValueError:
        return False
    return True


def is_valid_transfer_secret(value: str) -> bool:
    """Return True if *value* is an exact 32-char ASCII base62 secret."""
    return isinstance(value, str) and bool(_BASE62_32_RE.match(value))


def generate_uuid() -> str:
    """Generate a new RFC 4122 UUIDv4 string."""
    return str(uuid_lib.uuid4())


def _parse_bool(value: Any, key: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("1", "true", "yes", "on"):
            return True
        if low in ("0", "false", "no", "off", ""):
            return False
    raise ConfigValidationError(f"invalid boolean value for '{key}': {value!r}")


def _parse_int(value: Any, key: str) -> int:
    if isinstance(value, bool):
        raise ConfigValidationError(f"invalid integer value for '{key}': {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped == "":
            return 0
        try:
            return int(stripped, 10)
        except ValueError as exc:
            raise ConfigValidationError(f"invalid integer value for '{key}': {value!r}") from exc
    raise ConfigValidationError(f"invalid integer value for '{key}': {value!r}")


def _parse_str_list(value: Any, key: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return []
        if stripped.startswith("["):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ConfigValidationError(f"invalid list JSON for '{key}': {exc}") from exc
            if not isinstance(parsed, list):
                raise ConfigValidationError(f"'{key}' must be a list")
            return [str(v).strip() for v in parsed if str(v).strip()]
        return [part.strip() for part in stripped.split(",") if part.strip()]
    raise ConfigValidationError(f"invalid list value for '{key}': {value!r}")


def _parse_bool_dict(value: Any, key: str) -> dict[str, bool]:
    if value is None:
        return {}
    if isinstance(value, dict):
        return {str(k): _parse_bool(v, f"{key}.{k}") for k, v in value.items()}
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return {}
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ConfigValidationError(f"invalid mapping JSON for '{key}': {exc}") from exc
            if not isinstance(parsed, dict):
                raise ConfigValidationError(f"'{key}' must be a mapping")
            return {str(k): _parse_bool(v, f"{key}.{k}") for k, v in parsed.items()}
        result: dict[str, bool] = {}
        for item in stripped.split(","):
            item = item.strip()
            if not item:
                continue
            if "=" in item:
                k, v = item.split("=", 1)
                result[k.strip()] = _parse_bool(v, f"{key}.{k.strip()}")
            elif ":" in item:
                k, v = item.split(":", 1)
                result[k.strip()] = _parse_bool(v, f"{key}.{k.strip()}")
            else:
                result[item] = True
        return result
    raise ConfigValidationError(f"invalid mapping value for '{key}': {value!r}")


def _validate_host_port(entry: str, field_name: str) -> None:
    entry = entry.strip()
    if not entry:
        raise ConfigValidationError(f"{field_name} contains an empty entry")
    if entry.startswith("["):
        # Bracketed IPv6: [::1]:53
        bracket_end = entry.find("]")
        if bracket_end == -1 or bracket_end + 1 >= len(entry) or entry[bracket_end + 1] != ":":
            raise ConfigValidationError(f"invalid {field_name} entry (expected host:port): {entry!r}")
        host = entry[1:bracket_end]
        port_str = entry[bracket_end + 2 :]
    else:
        if ":" not in entry:
            raise ConfigValidationError(f"invalid {field_name} entry (expected host:port): {entry!r}")
        host, port_str = entry.rsplit(":", 1)
    if not host:
        raise ConfigValidationError(f"missing host in {field_name} entry: {entry!r}")
    try:
        port = int(port_str, 10)
    except ValueError as exc:
        raise ConfigValidationError(f"invalid port in {field_name} entry: {entry!r}") from exc
    if not (1 <= port <= 65535):
        raise ConfigValidationError(f"port out of range in {field_name} entry: {entry!r}")


def _validate_sni_hostname(sni: str) -> str:
    """Validate optional custom decoy SNI hostname (no scheme/port/whitespace/IP literal)."""
    cleaned = sni.strip()
    if not cleaned:
        return ""
    if (
        "://" in cleaned
        or ":" in cleaned
        or "/" in cleaned
        or "?" in cleaned
        or "#" in cleaned
        or any(ch.isspace() for ch in cleaned)
    ):
        raise ConfigValidationError(
            f"sni must be a bare DNS hostname without scheme, port, or whitespace, got: {sni!r}"
        )
    is_ip = False
    try:
        ipaddress.ip_address(cleaned.strip("[]"))
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        raise ConfigValidationError(
            f"sni must be a DNS hostname, not an IP literal (RFC 6066): {sni!r}"
        )
    stripped_dot = cleaned.rstrip(".")
    if not stripped_dot or len(stripped_dot) > 253:
        raise ConfigValidationError(f"sni hostname length invalid: {sni!r}")
    try:
        ascii_name = stripped_dot.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ConfigValidationError(f"invalid IDNA sni hostname {sni!r}: {exc}") from exc
    for label in ascii_name.split("."):
        if not _DNS_LABEL_RE.match(label):
            raise ConfigValidationError(f"invalid DNS label in sni hostname: {sni!r}")
    return cleaned


@dataclass
class AgentConfig:
    """Full Nezha agent configuration matching ``docs/SPEC.md`` & ``docs/STEALTH_SPEC.md``."""

    server: str = ""
    client_secret: str = ""
    uuid: str = ""
    debug: bool = False
    tls: bool = False
    insecure_tls: bool = False
    report_delay: int = 3
    ip_report_period: int = 1800
    use_ipv6_country_code: bool = False
    custom_ip_api: list[str] = field(default_factory=list)
    hard_drive_partition_allowlist: list[str] = field(default_factory=list)
    nic_allowlist: dict[str, bool] = field(default_factory=dict)
    dns: list[str] = field(default_factory=list)
    gpu: bool = False
    temperature: bool = False
    skip_connection_count: bool = False
    skip_procs_count: bool = False
    disable_command_execute: bool = False
    disable_send_query: bool = False
    disable_nat: bool = False
    disable_auto_update: bool = False
    disable_force_update: bool = False
    self_update_period: int = 0
    use_gitee_to_upgrade: bool = False
    use_atomgit_to_upgrade: bool = False

    # SDK stealth transport extensions (excluded from ReportConfig / upstream JSON)
    doh: bool = True
    doh_servers: list[str] = field(default_factory=lambda: list(DEFAULT_DOH_SERVERS))
    doh_fallback_system_dns: bool = True
    ech: bool = True
    ech_config: str = ""
    hide_sni: bool = True
    sni: str = ""
    sni_fallback: bool = False

    # SDK-only extensions (never serialized into upstream config.yml / ReportConfig)
    agent_version: str = "v2.4.0"
    reconnect_delay: float = 10.0
    reload_delay: float = 10.0
    config_path: str | Path | None = None

    def clone(self) -> AgentConfig:
        """Return a deep copy of this configuration."""
        return copy.deepcopy(self)

    def ensure_uuid(self) -> bool:
        """Generate a UUIDv4 if ``uuid`` is currently empty.

        Returns True if a new UUID was generated.
        """
        if not self.uuid or not self.uuid.strip():
            self.uuid = generate_uuid()
            return True
        return False

    def validate(self, *, require_uuid: bool = True) -> None:
        """Normalize defaults and strictly validate all configuration fields."""
        if not isinstance(self.server, str) or not self.server.strip():
            raise ConfigValidationError("server must be a non-empty host:port string")
        self.server = self.server.strip()

        if not isinstance(self.client_secret, str) or not self.client_secret.strip():
            raise ConfigValidationError("client_secret must be non-empty")
        self.client_secret = self.client_secret.strip()

        if self.uuid:
            self.uuid = self.uuid.strip()
            if not is_valid_uuid(self.uuid):
                raise ConfigValidationError(
                    f"uuid must be a valid RFC 4122 UUID, got: {self.uuid!r}"
                )
        elif require_uuid:
            raise ConfigValidationError("uuid must be non-empty and a valid RFC 4122 UUID")

        self.report_delay = _parse_int(self.report_delay, "report_delay")
        if self.report_delay == 0:
            self.report_delay = 3
        if not (1 <= self.report_delay <= 4):
            raise ConfigValidationError(
                f"report_delay must be between 1 and 4 seconds, got: {self.report_delay}"
            )

        self.ip_report_period = _parse_int(self.ip_report_period, "ip_report_period")
        if self.ip_report_period < 0:
            raise ConfigValidationError(
                f"ip_report_period must be >= 0, got: {self.ip_report_period}"
            )
        if self.ip_report_period == 0:
            self.ip_report_period = 1800
        elif self.ip_report_period < 30:
            self.ip_report_period = 30

        self.self_update_period = _parse_int(self.self_update_period, "self_update_period")
        if self.self_update_period < 0:
            raise ConfigValidationError(
                f"self_update_period must be >= 0, got: {self.self_update_period}"
            )

        if not isinstance(self.custom_ip_api, list):
            raise ConfigValidationError("custom_ip_api must be a list of URLs")
        cleaned_apis: list[str] = []
        for api in self.custom_ip_api:
            url_str = str(api).strip()
            parsed = urlparse(url_str)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ConfigValidationError(
                    f"custom_ip_api entry must be a valid http/https URL, got: {api!r}"
                )
            cleaned_apis.append(url_str)
        self.custom_ip_api = cleaned_apis

        if not isinstance(self.hard_drive_partition_allowlist, list):
            raise ConfigValidationError("hard_drive_partition_allowlist must be a list of strings")
        self.hard_drive_partition_allowlist = [
            str(p) for p in self.hard_drive_partition_allowlist if str(p).strip()
        ]

        if not isinstance(self.nic_allowlist, dict):
            raise ConfigValidationError("nic_allowlist must be a dict[str, bool]")
        self.nic_allowlist = {
            str(k): _parse_bool(v, f"nic_allowlist.{k}") for k, v in self.nic_allowlist.items()
        }

        if not isinstance(self.dns, list):
            raise ConfigValidationError("dns must be a list of ip:port strings")
        cleaned_dns: list[str] = []
        for dns_entry in self.dns:
            entry_str = str(dns_entry).strip()
            _validate_host_port(entry_str, "dns")
            cleaned_dns.append(entry_str)
        self.dns = cleaned_dns

        if self.reconnect_delay < 0:
            raise ConfigValidationError("reconnect_delay must be >= 0")
        if self.reload_delay < 0:
            raise ConfigValidationError("reload_delay must be >= 0")

        # Validate stealth transport fields
        self.doh = _parse_bool(self.doh, "doh")
        self.doh_fallback_system_dns = _parse_bool(
            self.doh_fallback_system_dns, "doh_fallback_system_dns"
        )
        self.ech = _parse_bool(self.ech, "ech")
        self.hide_sni = _parse_bool(self.hide_sni, "hide_sni")
        self.sni_fallback = _parse_bool(self.sni_fallback, "sni_fallback")

        if not isinstance(self.doh_servers, list):
            raise ConfigValidationError("doh_servers must be a list of https:// URLs")
        cleaned_doh: list[str] = []
        for entry in self.doh_servers:
            url_str = str(entry).strip()
            parsed = urlparse(url_str)
            if parsed.scheme != "https" or not parsed.netloc:
                raise ConfigValidationError(
                    f"doh_servers entry must be a valid https:// URL, got: {entry!r}"
                )
            cleaned_doh.append(url_str)
        self.doh_servers = cleaned_doh if cleaned_doh else list(DEFAULT_DOH_SERVERS)

        if not isinstance(self.ech_config, str):
            raise ConfigValidationError(
                f"ech_config must be a base64 string, got: {self.ech_config!r}"
            )
        self.ech_config = self.ech_config.strip()
        if self.ech_config:
            try:
                decode_ech_config_base64(self.ech_config)
            except ValueError as exc:
                raise ConfigValidationError(f"invalid ech_config: {exc}") from exc

        if not isinstance(self.sni, str):
            raise ConfigValidationError(f"sni must be a string, got: {self.sni!r}")
        self.sni = _validate_sni_hostname(self.sni)

    def to_upstream_dict(self) -> dict[str, Any]:
        """Serialize ONLY the 25 upstream config keys as exact snake_case dict."""
        return {
            "server": self.server,
            "client_secret": self.client_secret,
            "uuid": self.uuid,
            "debug": bool(self.debug),
            "tls": bool(self.tls),
            "insecure_tls": bool(self.insecure_tls),
            "report_delay": int(self.report_delay),
            "ip_report_period": int(self.ip_report_period),
            "use_ipv6_country_code": bool(self.use_ipv6_country_code),
            "custom_ip_api": list(self.custom_ip_api),
            "hard_drive_partition_allowlist": list(self.hard_drive_partition_allowlist),
            "nic_allowlist": dict(self.nic_allowlist),
            "dns": list(self.dns),
            "gpu": bool(self.gpu),
            "temperature": bool(self.temperature),
            "skip_connection_count": bool(self.skip_connection_count),
            "skip_procs_count": bool(self.skip_procs_count),
            "disable_command_execute": bool(self.disable_command_execute),
            "disable_send_query": bool(self.disable_send_query),
            "disable_nat": bool(self.disable_nat),
            "disable_auto_update": bool(self.disable_auto_update),
            "disable_force_update": bool(self.disable_force_update),
            "self_update_period": int(self.self_update_period),
            "use_gitee_to_upgrade": bool(self.use_gitee_to_upgrade),
            "use_atomgit_to_upgrade": bool(self.use_atomgit_to_upgrade),
        }

    def to_local_yaml_dict(self) -> dict[str, Any]:
        """Serialize upstream keys plus any non-default stealth fields for local YAML persistence."""
        out = self.to_upstream_dict()
        if self.doh is not True:
            out["doh"] = bool(self.doh)
        if list(self.doh_servers) != list(DEFAULT_DOH_SERVERS):
            out["doh_servers"] = list(self.doh_servers)
        if self.doh_fallback_system_dns is not True:
            out["doh_fallback_system_dns"] = bool(self.doh_fallback_system_dns)
        if self.ech is not True:
            out["ech"] = bool(self.ech)
        if self.ech_config != "":
            out["ech_config"] = self.ech_config
        if self.hide_sni is not True:
            out["hide_sni"] = bool(self.hide_sni)
        if self.sni != "":
            out["sni"] = self.sni
        if self.sni_fallback is not False:
            out["sni_fallback"] = bool(self.sni_fallback)
        return out

    def apply_mapping(
        self,
        data: Mapping[str, Any],
        *,
        allow_stealth: bool = True,
    ) -> None:
        """Overlay a dictionary of snake_case config keys onto this instance."""
        allowed = (
            set(UPSTREAM_CONFIG_KEYS) | set(STEALTH_CONFIG_KEYS)
            if allow_stealth
            else set(UPSTREAM_CONFIG_KEYS)
        )
        for key, value in data.items():
            norm_key = str(key).strip().lower()
            if norm_key not in allowed:
                continue
            if value is None:
                continue
            if norm_key in _BOOL_KEYS:
                setattr(self, norm_key, _parse_bool(value, norm_key))
            elif norm_key in _INT_KEYS:
                setattr(self, norm_key, _parse_int(value, norm_key))
            elif norm_key in _LIST_STR_KEYS:
                setattr(self, norm_key, _parse_str_list(value, norm_key))
            elif norm_key in _DICT_BOOL_KEYS:
                setattr(self, norm_key, _parse_bool_dict(value, norm_key))
            else:
                setattr(self, norm_key, str(value))

    def apply_env(
        self,
        *,
        env: Mapping[str, str] | None = None,
        env_prefix: str = "NZ_",
    ) -> None:
        """Overlay ``NZ_*`` environment variables (upstream + stealth) onto this config."""
        source = os.environ if env is None else env
        prefix_upper = env_prefix.upper()
        for key in UPSTREAM_CONFIG_KEYS + STEALTH_CONFIG_KEYS:
            env_name = f"{prefix_upper}{key.upper()}"
            if env_name not in source:
                continue
            raw_val = source[env_name]
            if key in _BOOL_KEYS:
                setattr(self, key, _parse_bool(raw_val, env_name))
            elif key in _INT_KEYS:
                setattr(self, key, _parse_int(raw_val, env_name))
            elif key in _LIST_STR_KEYS:
                setattr(self, key, _parse_str_list(raw_val, env_name))
            elif key in _DICT_BOOL_KEYS:
                setattr(self, key, _parse_bool_dict(raw_val, env_name))
            else:
                setattr(self, key, raw_val)

    def save(self, path: str | Path | None = None) -> None:
        """Persist this config to YAML with ``0750`` parent dirs and ``0600`` file mode."""
        target = path if path is not None else self.config_path
        if target is None:
            return
        save_config(self, target)

    @classmethod
    def from_yaml(
        cls,
        path: str | Path,
        *,
        env_prefix: str = "NZ_",
        auto_save: bool = True,
        env: Mapping[str, str] | None = None,
        validate: bool = True,
    ) -> AgentConfig:
        """Load config from a YAML file, overlay ``NZ_*`` env vars, auto-generate UUIDv4 if missing."""
        cfg_path = Path(path)
        cfg = cls(config_path=cfg_path)
        file_exists = cfg_path.is_file()

        if file_exists:
            raw_text = cfg_path.read_text(encoding="utf-8")
            loaded = yaml.safe_load(raw_text)
            if loaded is not None:
                if not isinstance(loaded, Mapping):
                    raise ConfigValidationError(f"config file {cfg_path} must contain a YAML mapping")
                cfg.apply_mapping(loaded)

        if env_prefix:
            cfg.apply_env(env=env, env_prefix=env_prefix)

        generated = cfg.ensure_uuid()
        if validate:
            cfg.validate(require_uuid=True)

        if auto_save and (not file_exists or generated):
            cfg.save(cfg_path)

        return cfg

    @classmethod
    def from_env(
        cls,
        *,
        env_prefix: str = "NZ_",
        env: Mapping[str, str] | None = None,
        validate: bool = True,
    ) -> AgentConfig:
        """Construct an ``AgentConfig`` purely from ``NZ_*`` environment variables."""
        cfg = cls()
        cfg.apply_env(env=env, env_prefix=env_prefix)
        cfg.ensure_uuid()
        if validate:
            cfg.validate(require_uuid=True)
        return cfg


def load_config(
    path: str | Path | None = None,
    *,
    env_prefix: str = "NZ_",
    auto_save: bool = True,
    env: Mapping[str, str] | None = None,
    validate: bool = True,
) -> AgentConfig:
    """Load an ``AgentConfig`` from YAML (if *path* given) or environment variables."""
    if path is None:
        return AgentConfig.from_env(env_prefix=env_prefix, env=env, validate=validate)
    return AgentConfig.from_yaml(
        path,
        env_prefix=env_prefix,
        auto_save=auto_save,
        env=env,
        validate=validate,
    )


def save_config(config: AgentConfig, path: str | Path) -> None:
    """Write ``AgentConfig`` YAML to *path* enforcing ``0750`` parent dir and ``0600`` file mode."""
    target = Path(path)
    parent = target.parent
    if not parent.exists():
        os.makedirs(parent, mode=0o750, exist_ok=True)
        if os.name == "posix":
            try:
                os.chmod(parent, 0o750)
            except OSError:
                pass

    content = yaml.safe_dump(
        config.to_local_yaml_dict(),
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
    )

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(target), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise

    if os.name == "posix":
        os.chmod(target, 0o600)

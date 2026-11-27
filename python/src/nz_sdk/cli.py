"""Drop-in CLI entrypoint (`nz-agent` and `python -m nz_sdk`)."""

from __future__ import annotations

import argparse
import asyncio
import logging
import signal
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .agent import NezhaAgent
from .config import AgentConfig, ConfigValidationError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nz-agent",
        description="Nezha Monitoring Agent (Python nz-sdk)",
    )
    parser.add_argument(
        "-c",
        "--config",
        type=str,
        default=None,
        help="Path to YAML config file (e.g. config.yml)",
    )
    parser.add_argument(
        "-s",
        "--server",
        type=str,
        default=None,
        help="Dashboard gRPC server address (host:port)",
    )
    parser.add_argument(
        "-p",
        "--secret",
        "--client-secret",
        dest="client_secret",
        type=str,
        default=None,
        help="Agent authentication secret",
    )
    parser.add_argument(
        "-u",
        "--uuid",
        type=str,
        default=None,
        help="Agent RFC 4122 UUID (auto-generated if omitted)",
    )
    parser.add_argument(
        "--tls",
        action="store_true",
        default=None,
        help="Enable TLS on gRPC connection",
    )
    parser.add_argument(
        "--no-tls",
        dest="tls",
        action="store_false",
        help="Disable TLS on gRPC connection",
    )
    parser.add_argument(
        "--insecure-tls",
        action="store_true",
        default=None,
        help="Skip TLS certificate verification (insecure)",
    )
    parser.add_argument(
        "--doh",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable/disable RFC 8484 DNS-over-HTTPS for server resolution (default: enabled)",
    )
    parser.add_argument(
        "--doh-server",
        dest="doh_servers",
        action="append",
        default=None,
        help="Custom https:// RFC 8484 DoH resolver URL (repeatable)",
    )
    parser.add_argument(
        "--doh-fallback",
        dest="doh_fallback_system_dns",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Allow/forbid fallback to system DNS if all DoH resolvers fail (default: enabled)",
    )
    parser.add_argument(
        "--ech",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable/disable automatic TLS 1.3 ECH via DoH HTTPS (TYPE 65) records (default: enabled)",
    )
    parser.add_argument(
        "--ech-config",
        type=str,
        default=None,
        help="Explicit base64-encoded RFC 9849 ECHConfigList override",
    )
    parser.add_argument(
        "--hide-sni",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Omit TLS ClientHello SNI extension (0x0000) while verifying real host cert (default: enabled)",
    )
    parser.add_argument(
        "--sni",
        type=str,
        default=None,
        help="Send a custom decoy/fronting SNI hostname (overrides --hide-sni; cert still verified against real host)",
    )
    parser.add_argument(
        "--sni-fallback",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Opt-in retry with real SNI on handshake alert/EOF or cert hostname mismatch (default: disabled)",
    )
    parser.add_argument(
        "-d",
        "--debug",
        action="store_true",
        default=None,
        help="Enable debug logging",
    )
    parser.add_argument(
        "--report-delay",
        type=int,
        default=None,
        help="State telemetry report interval in seconds (1..4, default 3)",
    )
    parser.add_argument(
        "--ip-report-period",
        type=int,
        default=None,
        help="GeoIP report period in seconds (>=30, default 1800)",
    )
    parser.add_argument(
        "--use-ipv6-country-code",
        action="store_true",
        default=None,
        help="Prefer IPv6 for GeoIP country flag lookup",
    )
    parser.add_argument(
        "--gpu",
        action="store_true",
        default=None,
        help="Enable GPU monitoring",
    )
    parser.add_argument(
        "--temperature",
        action="store_true",
        default=None,
        help="Enable hardware temperature sensor monitoring",
    )
    parser.add_argument(
        "--skip-conn",
        "--skip-connection-count",
        dest="skip_connection_count",
        action="store_true",
        default=None,
        help="Skip TCP/UDP connection counting",
    )
    parser.add_argument(
        "--skip-procs",
        "--skip-procs-count",
        dest="skip_procs_count",
        action="store_true",
        default=None,
        help="Skip process counting",
    )
    parser.add_argument(
        "--disable-command-execute",
        action="store_true",
        default=None,
        help="Disable shell command, terminal, FM, config reload, and MCP execution",
    )
    parser.add_argument(
        "--disable-send-query",
        action="store_true",
        default=None,
        help="Disable HTTPGet/ICMPPing/TCPPing probe execution",
    )
    parser.add_argument(
        "--disable-nat",
        action="store_true",
        default=None,
        help="Disable NAT tunnel tasks",
    )
    parser.add_argument(
        "--disable-auto-update",
        action="store_true",
        default=None,
        help="Disable automatic updates",
    )
    parser.add_argument(
        "--disable-force-update",
        action="store_true",
        default=None,
        help="Disable remote Upgrade task",
    )
    parser.add_argument(
        "--agent-version",
        type=str,
        default=None,
        help="Version string reported in Host.version (default: v2.4.0)",
    )
    parser.add_argument(
        "--reconnect-delay",
        type=float,
        default=None,
        help="Delay in seconds before reconnecting after error (default: 10.0)",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="store_true",
        help="Print SDK and protocol version and exit",
    )
    return parser


def resolve_cli_config(args: argparse.Namespace) -> AgentConfig:
    """Load base config from YAML/env and apply explicit CLI flag overrides."""
    if args.config:
        cfg_path = Path(args.config)
        cfg = AgentConfig.from_yaml(cfg_path, auto_save=False, validate=False)
        file_existed = cfg_path.is_file()
    else:
        cfg = AgentConfig.from_env(validate=False)
        file_existed = True

    flag_fields = (
        "server",
        "client_secret",
        "uuid",
        "tls",
        "insecure_tls",
        "doh",
        "doh_servers",
        "doh_fallback_system_dns",
        "ech",
        "ech_config",
        "hide_sni",
        "sni",
        "sni_fallback",
        "debug",
        "report_delay",
        "ip_report_period",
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
        "agent_version",
        "reconnect_delay",
    )
    for name in flag_fields:
        val = getattr(args, name, None)
        if val is not None:
            setattr(cfg, name, val)

    generated = cfg.ensure_uuid()
    cfg.validate(require_uuid=True)

    if args.config and (not file_existed or generated):
        cfg.save(args.config)

    return cfg


async def _run_agent_with_signals(agent: NezhaAgent) -> None:
    loop = asyncio.get_running_loop()
    stop_triggered = False

    def _request_stop() -> None:
        nonlocal stop_triggered
        if not stop_triggered:
            stop_triggered = True
            loop.create_task(agent.stop())

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _request_stop)
        except (NotImplementedError, ValueError, OSError):
            pass

    try:
        await agent.run_forever()
    finally:
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.remove_signal_handler(sig)
            except (NotImplementedError, ValueError, OSError):
                pass


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.version:
        print(f"nz-sdk {__version__} (protocol agent v2.4.0)")
        return 0

    try:
        cfg = resolve_cli_config(args)
    except ConfigValidationError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    log_level = logging.DEBUG if cfg.debug else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    agent = NezhaAgent(cfg)
    try:
        asyncio.run(_run_agent_with_signals(agent))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

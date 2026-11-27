"""Disk partition discovery, allowlist filtering, and Linux df fallback."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Sequence

import psutil

ALLOWED_FSTYPES: tuple[str, ...] = (
    "apfs",
    "ext4",
    "ext3",
    "ext2",
    "f2fs",
    "reiserfs",
    "jfs",
    "bcachefs",
    "btrfs",
    "fuseblk",
    "zfs",
    "simfs",
    "ntfs",
    "fat32",
    "exfat",
    "xfs",
    "fuse.rclone",
)

EXCLUDED_MOUNTPOINT_SUBSTRING = "/var/lib/kubelet"


def _is_allowed_fstype(fstype: str) -> bool:
    low = fstype.lower()
    return any(allowed in low for allowed in ALLOWED_FSTYPES)


def parse_df_pk_output(output: str) -> tuple[int, int]:
    """Parse ``df -P -k /`` output into ``(total_bytes, used_bytes)``."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if len(lines) < 2:
        return 0, 0
    parts = lines[-1].split()
    if len(parts) < 3:
        return 0, 0
    try:
        total_kb = int(parts[1], 10)
        used_kb = int(parts[2], 10)
    except ValueError:
        return 0, 0
    return max(0, total_kb * 1024), max(0, used_kb * 1024)


def _linux_df_fallback() -> tuple[int, int]:
    try:
        proc = subprocess.run(
            ["df", "-P", "-k", "/"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return 0, 0
    if proc.returncode != 0:
        return 0, 0
    return parse_df_pk_output(proc.stdout)


def collect_disk_usage(allowlist: Sequence[str] = ()) -> tuple[int, int]:
    """Return ``(disk_total_bytes, disk_used_bytes)`` matching upstream rules."""
    total = 0
    used = 0

    if allowlist:
        for mountpoint in allowlist:
            try:
                usage = psutil.disk_usage(mountpoint)
            except OSError:
                continue
            total += int(usage.total)
            used += int(usage.used)
        return total, used

    seen_devices: set[str] = set()
    try:
        partitions = psutil.disk_partitions(all=False)
    except OSError:
        partitions = []

    for part in partitions:
        if part.device in seen_devices:
            continue
        if EXCLUDED_MOUNTPOINT_SUBSTRING in part.mountpoint:
            continue
        if not _is_allowed_fstype(part.fstype):
            continue
        seen_devices.add(part.device)
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except OSError:
            continue
        total += int(usage.total)
        used += int(usage.used)

    if sys.platform.startswith("linux") and (total == 0 or used == 0):
        fb_total, fb_used = _linux_df_fallback()
        if total == 0:
            total = fb_total
        if used == 0:
            used = fb_used

    return total, used

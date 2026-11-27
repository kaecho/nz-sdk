"""Network interface filtering and checked uint64 speed delta tracking."""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass

import psutil

EXCLUDED_NIC_SUBSTRINGS: tuple[str, ...] = (
    "lo",
    "tun",
    "docker",
    "veth",
    "br-",
    "vmbr",
    "vnet",
    "kube",
    "Meta",
    "tailscale",
    "fw",
    "tap",
)


def is_nic_selected(name: str, nic_allowlist: Mapping[str, bool]) -> bool:
    """Return True if interface *name* should be included in NIC counters."""
    explicitly_allowed = bool(nic_allowlist.get(name, False))
    if any(sub in name for sub in EXCLUDED_NIC_SUBSTRINGS) and not explicitly_allowed:
        return False
    return not (len(nic_allowlist) > 0 and not explicitly_allowed)


def sub_checked_uint64(curr: int, prev: int) -> int:
    """Checked unsigned subtraction: returns ``curr - prev`` or ``0`` on counter wrap."""
    if curr >= prev:
        return curr - prev
    return 0


@dataclass
class NetworkSnapshot:
    net_in_transfer: int = 0
    net_out_transfer: int = 0
    net_in_speed: int = 0
    net_out_speed: int = 0


class NetworkSpeedTracker:
    """Tracks cumulative NIC transfer and computes checked bytes/sec speeds."""

    def __init__(self) -> None:
        self._prev_in: int | None = None
        self._prev_out: int | None = None
        self._prev_time: float | None = None
        self.latest = NetworkSnapshot()

    def update_from_counters(
        self,
        counters: Mapping[str, tuple[int, int]],
        nic_allowlist: Mapping[str, bool],
        *,
        now: float | None = None,
    ) -> NetworkSnapshot:
        """Update speed/transfer from ``{nic_name: (bytes_recv, bytes_sent)}``."""
        curr_in = 0
        curr_out = 0
        for name, (bytes_recv, bytes_sent) in counters.items():
            if not is_nic_selected(name, nic_allowlist):
                continue
            curr_in += max(0, int(bytes_recv))
            curr_out += max(0, int(bytes_sent))

        ts = time.monotonic() if now is None else now
        in_speed = 0
        out_speed = 0

        if self._prev_time is not None and self._prev_in is not None and self._prev_out is not None:
            elapsed = ts - self._prev_time
            if elapsed > 0:
                in_delta = sub_checked_uint64(curr_in, self._prev_in)
                out_delta = sub_checked_uint64(curr_out, self._prev_out)
                in_speed = int(in_delta / elapsed)
                out_speed = int(out_delta / elapsed)

        self._prev_in = curr_in
        self._prev_out = curr_out
        self._prev_time = ts
        self.latest = NetworkSnapshot(
            net_in_transfer=curr_in,
            net_out_transfer=curr_out,
            net_in_speed=in_speed,
            net_out_speed=out_speed,
        )
        return self.latest

    def track(self, nic_allowlist: Mapping[str, bool]) -> NetworkSnapshot:
        """Query ``psutil.net_io_counters(pernic=True)`` and compute updated snapshot."""
        try:
            raw = psutil.net_io_counters(pernic=True)
        except OSError:
            return self.latest
        counters = {name: (stat.bytes_recv, stat.bytes_sent) for name, stat in raw.items()}
        return self.update_from_counters(counters, nic_allowlist)

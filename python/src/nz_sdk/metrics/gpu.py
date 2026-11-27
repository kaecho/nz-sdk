"""Lazy GPU vendor detection and telemetry parsers (NVIDIA, AMD ROCm, Intel)."""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import xml.etree.ElementTree as ET
from enum import Enum

from ..types import GPUStat, sanitize_float

_GPU_TOOL_TIMEOUT = 10.0
_NUMBER_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)")


class GPUVendor(str, Enum):
    NONE = "none"
    NVIDIA = "nvidia"
    AMD = "amd"
    INTEL = "intel"


def _extract_number(text: str | None) -> float:
    if not text:
        return 0.0
    m = _NUMBER_RE.search(text)
    if not m:
        return 0.0
    return sanitize_float(float(m.group(1)))


def parse_nvidia_smi_xml(xml_text: str) -> tuple[list[str], list[GPUStat]]:
    """Parse ``nvidia-smi -q -x`` XML output into ``(models, stats)`` (MiB)."""
    root = ET.fromstring(xml_text)
    models: list[str] = []
    stats: list[GPUStat] = []
    for gpu_el in root.findall("gpu"):
        name_el = gpu_el.find("product_name")
        model = (name_el.text or "").strip() if name_el is not None else "NVIDIA GPU"
        util_el = gpu_el.find("utilization/gpu_util")
        utilization = _extract_number(util_el.text if util_el is not None else None)

        mem_used_el = gpu_el.find("fb_memory_usage/used")
        mem_total_el = gpu_el.find("fb_memory_usage/total")
        mem_used = int(_extract_number(mem_used_el.text if mem_used_el is not None else None))
        mem_total = int(_extract_number(mem_total_el.text if mem_total_el is not None else None))

        models.append(model)
        stats.append(
            GPUStat(
                utilization=utilization,
                memory_used=max(0, mem_used),
                memory_total=max(0, mem_total),
            )
        )
    return models, stats


def parse_rocm_smi_json(json_text: str) -> tuple[list[str], list[GPUStat]]:
    """Parse ``rocm-smi -u --showproductname --json`` output into ``(models, stats)``."""
    data = json.loads(json_text)
    if not isinstance(data, dict):
        return [], []
    models: list[str] = []
    stats: list[GPUStat] = []
    for card_key in sorted(data.keys()):
        entry = data[card_key]
        if not isinstance(entry, dict):
            continue
        model = (
            entry.get("Card series")
            or entry.get("Card Series")
            or entry.get("Card model")
            or entry.get("Card Model")
            or str(card_key)
        )
        util_raw = entry.get("GPU use (%)", entry.get("GPU Use (%)", 0))
        utilization = _extract_number(str(util_raw))

        # Optional VRAM fields if rocm-smi includes them (bytes -> MiB)
        vram_used_raw = entry.get("VRAM Total Used Memory (B)")
        vram_total_raw = entry.get("VRAM Total Memory (B)")
        mem_used = int(_extract_number(str(vram_used_raw)) // (1024 * 1024)) if vram_used_raw else 0
        mem_total = (
            int(_extract_number(str(vram_total_raw)) // (1024 * 1024)) if vram_total_raw else 0
        )

        models.append(str(model).strip())
        stats.append(
            GPUStat(
                utilization=utilization,
                memory_used=max(0, mem_used),
                memory_total=max(0, mem_total),
            )
        )
    return models, stats


def parse_intel_gpu_top_output(output: str) -> tuple[list[str], list[GPUStat]]:
    """Parse ``intel_gpu_top -s 1000 -l`` tabular output.

    Skips the first data row and takes the maximum busy % across RCS/BCS/VCS/VECS/CCS.
    """
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    header_cols: list[str] = []
    data_rows: list[list[str]] = []

    for line in lines:
        tokens = line.split()
        if not tokens:
            continue
        if any(k in line for k in ("RCS", "BCS", "VCS", "VECS", "CCS")) and not tokens[0][0].isdigit():
            header_cols = tokens
            continue
        # Data rows start with numeric values
        try:
            float(tokens[0])
            data_rows.append(tokens)
        except ValueError:
            continue

    if len(data_rows) < 2:
        return [], []

    row = data_rows[1]
    # Identify percentage columns for engine busy rates (or take numeric columns after initial freq/irq)
    busy_values: list[float] = []
    if header_cols:
        # Find columns corresponding to % / engine groups (RCS/BCS/VCS/VECS/CCS)
        for idx, tok in enumerate(row):
            if idx < len(header_cols) and any(
                eng in header_cols[idx] for eng in ("RCS", "BCS", "VCS", "VECS", "CCS", "%")
            ):
                try:
                    val = float(tok)
                    if 0.0 <= val <= 100.0:
                        busy_values.append(val)
                except ValueError:
                    pass
    if not busy_values:
        # Fallback: standard intel_gpu_top -l has 3 columns per engine: % se wa
        # Scan percentage-like values in the trailing engine columns
        for tok in row[6::3]:
            try:
                val = float(tok)
                if 0.0 <= val <= 100.0:
                    busy_values.append(val)
            except ValueError:
                pass

    max_busy = sanitize_float(max(busy_values)) if busy_values else 0.0
    return ["Intel GPU"], [GPUStat(utilization=max_busy, memory_used=0, memory_total=0)]


async def _run_cmd(args: list[str], timeout: float = _GPU_TOOL_TIMEOUT) -> str:
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise
    if proc.returncode != 0:
        raise RuntimeError(f"{args[0]} exited with status {proc.returncode}")
    return stdout.decode("utf-8", errors="replace")


async def _run_intel_gpu_top(timeout: float = 3.5) -> str:
    proc = await asyncio.create_subprocess_exec(
        "intel_gpu_top",
        "-s",
        "1000",
        "-l",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    collected: list[str] = []
    data_rows = 0
    assert proc.stdout is not None
    try:
        deadline = asyncio.get_running_loop().time() + timeout
        while data_rows < 2:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                break
            line_bytes = await asyncio.wait_for(proc.stdout.readline(), timeout=remaining)
            if not line_bytes:
                break
            line = line_bytes.decode("utf-8", errors="replace")
            collected.append(line)
            parts = line.strip().split()
            if parts:
                try:
                    float(parts[0])
                    data_rows += 1
                except ValueError:
                    pass
    except asyncio.TimeoutError:
        pass
    finally:
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), timeout=1.0)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
    return "".join(collected)


class GPUCollector:
    """Lazy-detecting GPU telemetry collector."""

    def __init__(self) -> None:
        self._vendor: GPUVendor | None = None

    def _detect_vendor(self) -> GPUVendor:
        if shutil.which("nvidia-smi"):
            return GPUVendor.NVIDIA
        if shutil.which("rocm-smi"):
            return GPUVendor.AMD
        if shutil.which("intel_gpu_top"):
            return GPUVendor.INTEL
        return GPUVendor.NONE

    async def collect(self) -> tuple[list[str], list[GPUStat]]:
        """Collect ``(gpu_models, gpu_stats)`` lazily detecting vendor on first call."""
        if self._vendor is None:
            self._vendor = self._detect_vendor()

        if self._vendor == GPUVendor.NONE:
            return [], []

        if self._vendor == GPUVendor.NVIDIA:
            out = await _run_cmd(["nvidia-smi", "-q", "-x"])
            return parse_nvidia_smi_xml(out)

        if self._vendor == GPUVendor.AMD:
            out = await _run_cmd(["rocm-smi", "-u", "--showproductname", "--json"])
            return parse_rocm_smi_json(out)

        if self._vendor == GPUVendor.INTEL:
            out = await _run_intel_gpu_top()
            return parse_intel_gpu_top_output(out)

        return [], []

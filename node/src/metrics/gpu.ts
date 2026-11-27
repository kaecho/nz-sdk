import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type { GPUStat } from '../types.js';

const execFileAsync = promisify(execFile);

const GPU_TOOL_TIMEOUT_MS = 10_000;

export interface GPUCollection {
  models: string[];
  stats: GPUStat[];
}

type GpuVendor = 'nvidia' | 'amd' | 'intel' | 'none';

function parseMemoryMiB(raw: string): bigint {
  const m = raw.trim().match(/^([\d.]+)\s*(KiB|MiB|GiB|TiB|KB|MB|GB|TB|B)?$/i);
  if (!m) return 0n;
  const val = parseFloat(m[1]);
  if (!Number.isFinite(val) || val < 0) return 0n;
  const unit = (m[2] ?? 'MiB').toLowerCase();
  switch (unit) {
    case 'b':
      return BigInt(Math.floor(val / (1024 * 1024)));
    case 'kib':
    case 'kb':
      return BigInt(Math.floor(val / 1024));
    case 'mib':
    case 'mb':
      return BigInt(Math.round(val));
    case 'gib':
    case 'gb':
      return BigInt(Math.round(val * 1024));
    case 'tib':
    case 'tb':
      return BigInt(Math.round(val * 1024 * 1024));
    default:
      return BigInt(Math.round(val));
  }
}

function parsePercent(raw: string): number {
  const m = raw.trim().match(/^([\d.]+)/);
  if (!m) return 0;
  const val = parseFloat(m[1]);
  if (!Number.isFinite(val) || val < 0) return 0;
  return Math.min(100, val);
}

export function parseNvidiaSmiXml(xml: string): GPUCollection {
  const models: string[] = [];
  const stats: GPUStat[] = [];

  const gpuBlocks = xml.match(/<gpu\b[^>]*>[\s\S]*?<\/gpu>/gi) ?? [];
  for (const block of gpuBlocks) {
    const productMatch = block.match(/<product_name>([\s\S]*?)<\/product_name>/i);
    const model = productMatch ? productMatch[1].trim() : 'NVIDIA GPU';

    const utilBlock = block.match(/<utilization>([\s\S]*?)<\/utilization>/i);
    const gpuUtilMatch = utilBlock?.[1].match(/<gpu_util>([\s\S]*?)<\/gpu_util>/i);
    const utilization = gpuUtilMatch ? parsePercent(gpuUtilMatch[1]) : 0;

    const fbBlock = block.match(/<fb_memory_usage>([\s\S]*?)<\/fb_memory_usage>/i);
    const usedMatch = fbBlock?.[1].match(/<used>([\s\S]*?)<\/used>/i);
    const totalMatch = fbBlock?.[1].match(/<total>([\s\S]*?)<\/total>/i);
    const memory_used = usedMatch ? parseMemoryMiB(usedMatch[1]) : 0n;
    const memory_total = totalMatch ? parseMemoryMiB(totalMatch[1]) : 0n;

    models.push(model);
    stats.push({ utilization, memory_used, memory_total });
  }

  return { models, stats };
}

export function parseRocmSmiJson(jsonText: string): GPUCollection {
  const models: string[] = [];
  const stats: GPUStat[] = [];

  const parsed = JSON.parse(jsonText) as Record<string, Record<string, unknown>>;
  if (!parsed || typeof parsed !== 'object') {
    return { models, stats };
  }

  const keys = Object.keys(parsed).sort();
  for (const key of keys) {
    const card = parsed[key];
    if (!card || typeof card !== 'object') continue;

    const rawName =
      card['Card series'] ??
      card['Card Series'] ??
      card['Card model'] ??
      card['Card Model'] ??
      'AMD GPU';
    const rawUtil =
      card['GPU use (%)'] ?? card['GPU Use (%)'] ?? card['gpu_use'] ?? 0;

    const usedBytes = card['VRAM Total Used Memory (B)'];
    const totalBytes = card['VRAM Total Memory (B)'];

    const memory_used =
      usedBytes !== undefined
        ? BigInt(Math.floor(Number(usedBytes) / (1024 * 1024)))
        : 0n;
    const memory_total =
      totalBytes !== undefined
        ? BigInt(Math.floor(Number(totalBytes) / (1024 * 1024)))
        : 0n;

    models.push(String(rawName).trim());
    stats.push({
      utilization: parsePercent(String(rawUtil)),
      memory_used: memory_used >= 0n ? memory_used : 0n,
      memory_total: memory_total >= 0n ? memory_total : 0n,
    });
  }

  return { models, stats };
}

export function parseIntelGpuTopOutput(output: string): GPUCollection {
  const lines = output
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);

  // Find header row containing engine names (RCS/BCS/VCS/VECS/CCS)
  let headerIdx = -1;
  let engineCols: number[] = [];

  for (let i = 0; i < lines.length; i++) {
    if (/\b(RCS|BCS|VCS|VECS|CCS)\b/.test(lines[i])) {
      headerIdx = i;
      const tokens = lines[i].split(/\s+/);
      engineCols = [];
      for (let c = 0; c < tokens.length; c++) {
        if (/^(RCS|BCS|VCS|VECS|CCS)/i.test(tokens[c])) {
          engineCols.push(c);
        }
      }
      break;
    }
  }

  // Find numeric data rows after header, skip first data row per spec
  const dataRows: number[][] = [];
  for (let i = headerIdx + 1; i < lines.length; i++) {
    const tokens = lines[i].split(/\s+/);
    const nums = tokens.map((t) => parseFloat(t));
    if (nums.length >= 2 && nums.every((n) => Number.isFinite(n))) {
      dataRows.push(nums);
    }
  }

  if (dataRows.length < 2) {
    return { models: [], stats: [] };
  }

  const row = dataRows[1];
  let maxBusy = 0;
  if (engineCols.length > 0) {
    for (const idx of engineCols) {
      if (idx < row.length && Number.isFinite(row[idx])) {
        maxBusy = Math.max(maxBusy, row[idx]);
      }
    }
  } else {
    for (const v of row) {
      if (v >= 0 && v <= 100) maxBusy = Math.max(maxBusy, v);
    }
  }

  return {
    models: ['Intel GPU'],
    stats: [
      {
        utilization: Math.min(100, Math.max(0, maxBusy)),
        memory_used: 0n,
        memory_total: 0n,
      },
    ],
  };
}

export class GpuCollector {
  private detectedVendor: GpuVendor | null = null;

  private async probeNvidia(): Promise<GPUCollection> {
    const { stdout } = await execFileAsync('nvidia-smi', ['-q', '-x'], {
      timeout: GPU_TOOL_TIMEOUT_MS,
      maxBuffer: 4 * 1024 * 1024,
    });
    return parseNvidiaSmiXml(stdout);
  }

  private async probeAmd(): Promise<GPUCollection> {
    const { stdout } = await execFileAsync(
      'rocm-smi',
      ['-u', '--showproductname', '--json'],
      {
        timeout: GPU_TOOL_TIMEOUT_MS,
        maxBuffer: 2 * 1024 * 1024,
      }
    );
    return parseRocmSmiJson(stdout);
  }

  private async probeIntel(): Promise<GPUCollection> {
    // intel_gpu_top -s 1000 -l streams forever; capture ~2.5s then kill
    try {
      const { stdout } = await execFileAsync('intel_gpu_top', ['-s', '1000', '-l'], {
        timeout: 2500,
        maxBuffer: 1024 * 1024,
      });
      return parseIntelGpuTopOutput(stdout);
    } catch (err: unknown) {
      const e = err as { stdout?: string; killed?: boolean };
      if (e.stdout) {
        return parseIntelGpuTopOutput(e.stdout);
      }
      throw err;
    }
  }

  async collect(): Promise<GPUCollection> {
    if (process.platform !== 'linux') {
      this.detectedVendor = 'none';
      return { models: [], stats: [] };
    }

    if (this.detectedVendor === 'none') {
      return { models: [], stats: [] };
    }

    if (this.detectedVendor === 'nvidia') {
      return this.probeNvidia();
    }
    if (this.detectedVendor === 'amd') {
      return this.probeAmd();
    }
    if (this.detectedVendor === 'intel') {
      return this.probeIntel();
    }

    // Lazy first-time vendor detection
    try {
      const nv = await this.probeNvidia();
      if (nv.models.length > 0) {
        this.detectedVendor = 'nvidia';
        return nv;
      }
    } catch {
      // Try next vendor
    }

    try {
      const amd = await this.probeAmd();
      if (amd.models.length > 0) {
        this.detectedVendor = 'amd';
        return amd;
      }
    } catch {
      // Try next vendor
    }

    try {
      const intel = await this.probeIntel();
      if (intel.models.length > 0) {
        this.detectedVendor = 'intel';
        return intel;
      }
    } catch {
      // None detected
    }

    this.detectedVendor = 'none';
    return { models: [], stats: [] };
  }
}

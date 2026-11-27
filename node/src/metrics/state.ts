import fs from 'node:fs';
import os from 'node:os';
import type { GPUStat, HostState, ResolvedAgentConfig, SensorTemperature } from '../types.js';
import { collectDiskUsage } from './disk.js';
import type { GpuCollector } from './gpu.js';
import { parseMemInfo } from './host.js';
import type { NetworkSpeedTracker } from './nic.js';
import type { AsyncTemperatureCollector } from './temperature.js';

const INT64_MAX = 9223372036854775807n;

interface CpuTickSnapshot {
  idle: number;
  total: number;
}

function sampleCpuTicks(): CpuTickSnapshot {
  const cpus = os.cpus();
  let idle = 0;
  let total = 0;
  for (const cpu of cpus) {
    const t = cpu.times;
    idle += t.idle;
    total += t.user + t.nice + t.sys + t.idle + t.irq;
  }
  return { idle, total };
}

export class CpuUsageTracker {
  private prev: CpuTickSnapshot | null = null;

  constructor() {
    try {
      this.prev = sampleCpuTicks();
    } catch {
      this.prev = null;
    }
  }

  samplePercent(): number {
    const curr = sampleCpuTicks();
    if (!this.prev) {
      this.prev = curr;
      return 0;
    }
    const deltaTotal = curr.total - this.prev.total;
    const deltaIdle = curr.idle - this.prev.idle;
    this.prev = curr;
    if (deltaTotal <= 0) return 0;
    const busy = ((deltaTotal - deltaIdle) / deltaTotal) * 100;
    if (!Number.isFinite(busy)) return 0;
    return Math.min(100, Math.max(0, busy));
  }
}

async function readMemoryUsed(): Promise<{ memUsed: bigint; swapUsed: bigint }> {
  if (process.platform === 'linux') {
    try {
      const content = await fs.promises.readFile('/proc/meminfo', 'utf8');
      const info = parseMemInfo(content);
      const total = info['MemTotal'] ?? BigInt(os.totalmem());
      const free = info['MemFree'] ?? BigInt(os.freemem());
      const available = info['MemAvailable'];
      let memUsed: bigint;
      if (available !== undefined) {
        memUsed = total >= available ? total - available : 0n;
      } else {
        const buffers = info['Buffers'] ?? 0n;
        const cached = info['Cached'] ?? 0n;
        const sub = free + buffers + cached;
        memUsed = total >= sub ? total - sub : 0n;
      }
      if (memUsed > INT64_MAX) {
        memUsed = total >= free ? total - free : 0n;
      }

      const swapTotal = info['SwapTotal'] ?? 0n;
      const swapFree = info['SwapFree'] ?? 0n;
      const swapUsed = swapTotal >= swapFree ? swapTotal - swapFree : 0n;
      return { memUsed, swapUsed };
    } catch {
      // Fallback below
    }
  }
  const total = BigInt(os.totalmem());
  const free = BigInt(os.freemem());
  return {
    memUsed: total >= free ? total - free : 0n,
    swapUsed: 0n,
  };
}

async function countProcNetEntries(filePath: string): Promise<bigint> {
  try {
    const content = await fs.promises.readFile(filePath, 'utf8');
    let count = 0n;
    const lines = content.split('\n');
    for (let i = 1; i < lines.length; i++) {
      if (lines[i].trim().length > 0) count += 1n;
    }
    return count;
  } catch {
    return 0n;
  }
}

async function readConnectionCounts(): Promise<{ tcp: bigint; udp: bigint }> {
  if (process.platform !== 'linux') {
    return { tcp: 0n, udp: 0n };
  }
  const [tcp4, tcp6, udp4, udp6] = await Promise.all([
    countProcNetEntries('/proc/net/tcp'),
    countProcNetEntries('/proc/net/tcp6'),
    countProcNetEntries('/proc/net/udp'),
    countProcNetEntries('/proc/net/udp6'),
  ]);
  return { tcp: tcp4 + tcp6, udp: udp4 + udp6 };
}

async function readProcessCount(): Promise<bigint> {
  if (process.platform !== 'linux') {
    return 0n;
  }
  try {
    const entries = await fs.promises.readdir('/proc');
    let count = 0n;
    for (const name of entries) {
      if (/^\d+$/.test(name)) count += 1n;
    }
    return count;
  } catch {
    return 0n;
  }
}

export interface StateCollectorDeps {
  cpuTracker: CpuUsageTracker;
  nicTracker: NetworkSpeedTracker;
  gpuCollector: GpuCollector;
  tempCollector: AsyncTemperatureCollector;
  getCachedBootTime: () => bigint | null;
  runCpuProbe: <T>(fn: () => Promise<T>, fallback: T) => Promise<T>;
  runGpuProbe: <T>(fn: () => Promise<T>, fallback: T) => Promise<T>;
  runLoadProbe: <T>(fn: () => Promise<T>, fallback: T) => Promise<T>;
  runTempProbe: <T>(fn: () => Promise<T>, fallback: T) => Promise<T>;
}

export async function collectHostState(
  config: ResolvedAgentConfig,
  deps: StateCollectorDeps
): Promise<HostState> {
  const [mem, disk, netMetrics, conns, procs, cpuPct, load] = await Promise.all([
    readMemoryUsed(),
    collectDiskUsage(config),
    deps.nicTracker.track(config),
    config.skip_connection_count
      ? Promise.resolve({ tcp: 0n, udp: 0n })
      : readConnectionCounts(),
    config.skip_procs_count ? Promise.resolve(0n) : readProcessCount(),
    deps.runCpuProbe(async () => deps.cpuTracker.samplePercent(), 0),
    deps.runLoadProbe(
      async () => {
        const [l1, l5, l15] = os.loadavg();
        return [
          Number.isFinite(l1) ? l1 : 0,
          Number.isFinite(l5) ? l5 : 0,
          Number.isFinite(l15) ? l15 : 0,
        ] as [number, number, number];
      },
      [0, 0, 0] as [number, number, number]
    ),
  ]);

  let temperatures: SensorTemperature[] = [];
  if (config.temperature) {
    temperatures = await deps.runTempProbe(async () => {
      const snap = deps.tempCollector.getSnapshotAndRefresh();
      const err = deps.tempCollector.getLastError();
      if (err) throw err;
      return snap;
    }, []);
  }

  let gpuUtil: number[] = [];
  let gpus: GPUStat[] = [];
  if (config.gpu) {
    const gpuRes = await deps.runGpuProbe(
      async () => deps.gpuCollector.collect(),
      { models: [], stats: [] }
    );
    gpus = gpuRes.stats;
    gpuUtil = gpuRes.stats.map((g) => g.utilization);
  }

  const cachedBoot = deps.getCachedBootTime();
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  const uptime =
    cachedBoot !== null && cachedBoot > 0n
      ? nowSec >= cachedBoot
        ? nowSec - cachedBoot
        : 0n
      : BigInt(Math.max(0, Math.floor(os.uptime())));

  return {
    cpu: cpuPct,
    mem_used: mem.memUsed,
    swap_used: mem.swapUsed,
    disk_used: disk.used,
    net_in_transfer: netMetrics.inTransfer,
    net_out_transfer: netMetrics.outTransfer,
    net_in_speed: netMetrics.inSpeed,
    net_out_speed: netMetrics.outSpeed,
    uptime,
    load1: load[0],
    load5: load[1],
    load15: load[2],
    tcp_conn_count: conns.tcp,
    udp_conn_count: conns.udp,
    process_count: procs,
    temperatures,
    gpu: gpuUtil,
    gpus,
  };
}

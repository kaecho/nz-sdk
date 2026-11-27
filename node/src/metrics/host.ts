import fs from 'node:fs';
import os from 'node:os';
import type { HostInfo, ResolvedAgentConfig } from '../types.js';
import { collectDiskUsage } from './disk.js';
import type { GpuCollector } from './gpu.js';

export interface VirtualizationInfo {
  system: string;
  role: 'guest' | 'host' | '';
}

export function mapArch(nodeArch: string): string {
  switch (nodeArch) {
    case 'x64':
      return 'x86_64';
    case 'arm64':
      return 'aarch64';
    case 'ia32':
      return 'i386';
    case 'arm':
      return 'armv7l';
    default:
      return nodeArch;
  }
}

async function readFileSafe(filePath: string): Promise<string | null> {
  try {
    return await fs.promises.readFile(filePath, 'utf8');
  } catch {
    return null;
  }
}

export function parseOsRelease(content: string): { id: string; versionId: string } {
  let id = '';
  let versionId = '';
  for (const line of content.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    const val = trimmed
      .slice(eq + 1)
      .trim()
      .replace(/^["']|["']$/g, '');
    if (key === 'ID') id = val;
    else if (key === 'VERSION_ID') versionId = val;
  }
  return { id, versionId };
}

export async function detectPlatform(): Promise<{
  platform: string;
  platformVersion: string;
}> {
  if (process.platform === 'linux') {
    const content = await readFileSafe('/etc/os-release');
    if (content) {
      const { id, versionId } = parseOsRelease(content);
      return {
        platform: id || 'linux',
        platformVersion: versionId || os.release(),
      };
    }
    return { platform: 'linux', platformVersion: os.release() };
  }
  if (process.platform === 'win32') {
    return { platform: 'windows', platformVersion: os.release() };
  }
  return { platform: process.platform, platformVersion: os.release() };
}

export async function detectVirtualization(): Promise<VirtualizationInfo> {
  if (process.platform !== 'linux') {
    return { system: '', role: '' };
  }

  // Container checks
  if (fs.existsSync('/.dockerenv')) {
    return { system: 'docker', role: 'guest' };
  }

  const cgroup = await readFileSafe('/proc/1/cgroup');
  if (cgroup) {
    const lower = cgroup.toLowerCase();
    if (lower.includes('docker')) return { system: 'docker', role: 'guest' };
    if (lower.includes('lxc')) return { system: 'lxc', role: 'guest' };
    if (lower.includes('kubepods')) return { system: 'docker', role: 'guest' };
  }

  if (fs.existsSync('/proc/vz') && !fs.existsSync('/proc/bc')) {
    return { system: 'openvz', role: 'guest' };
  }

  const product = (
    (await readFileSafe('/sys/class/dmi/id/product_name')) ?? ''
  ).toLowerCase();
  const vendor = (
    (await readFileSafe('/sys/class/dmi/id/sys_vendor')) ?? ''
  ).toLowerCase();
  const combined = `${product} ${vendor}`;

  if (combined.includes('kvm') || combined.includes('qemu')) {
    return { system: 'kvm', role: 'guest' };
  }
  if (combined.includes('vmware')) {
    return { system: 'vmware', role: 'guest' };
  }
  if (combined.includes('virtualbox')) {
    return { system: 'virtualbox', role: 'guest' };
  }
  if (combined.includes('microsoft corporation') && product.includes('virtual')) {
    return { system: 'hyperv', role: 'guest' };
  }
  if (combined.includes('xen')) {
    return { system: 'xen', role: 'guest' };
  }
  if (combined.includes('bochs')) {
    return { system: 'bochs', role: 'guest' };
  }

  return { system: '', role: '' };
}

export function formatCpuStrings(
  cpus: ReadonlyArray<{ model: string }>,
  isGuest: boolean
): string[] {
  const counts = new Map<string, number>();
  for (const cpu of cpus) {
    const model = (cpu.model || 'Unknown CPU').trim();
    counts.set(model, (counts.get(model) ?? 0) + 1);
  }
  const kind = isGuest ? 'Virtual' : 'Physical';
  const result: string[] = [];
  for (const [model, count] of counts.entries()) {
    result.push(`${model} ${count} ${kind} Core`);
  }
  return result;
}

export function parseMemInfo(content: string): Record<string, bigint> {
  const result: Record<string, bigint> = {};
  for (const line of content.split('\n')) {
    const m = line.match(/^([^:]+):\s*(\d+)\s*(kB)?/i);
    if (!m) continue;
    const key = m[1].trim();
    const val = BigInt(m[2]);
    result[key] = m[3] ? val * 1024n : val;
  }
  return result;
}

export async function readMemoryTotals(): Promise<{
  memTotal: bigint;
  swapTotal: bigint;
}> {
  if (process.platform === 'linux') {
    const content = await readFileSafe('/proc/meminfo');
    if (content) {
      const info = parseMemInfo(content);
      return {
        memTotal: info['MemTotal'] ?? BigInt(os.totalmem()),
        swapTotal: info['SwapTotal'] ?? 0n,
      };
    }
  }
  return {
    memTotal: BigInt(os.totalmem()),
    swapTotal: 0n,
  };
}

export async function readBootTime(): Promise<bigint> {
  if (process.platform === 'linux') {
    const stat = await readFileSafe('/proc/stat');
    if (stat) {
      const m = stat.match(/^btime\s+(\d+)/m);
      if (m) {
        return BigInt(m[1]);
      }
    }
  }
  const sec = Math.max(0, Math.floor(Date.now() / 1000 - os.uptime()));
  return BigInt(sec);
}

export interface HostCollectorDeps {
  gpuCollector: GpuCollector;
  runCpuProbe: <T>(fn: () => Promise<T>, fallback: T) => Promise<T>;
  runGpuProbe: <T>(fn: () => Promise<T>, fallback: T) => Promise<T>;
}

export async function collectHostInfo(
  config: ResolvedAgentConfig,
  deps: HostCollectorDeps
): Promise<HostInfo> {
  const [plat, virt, mem, disk, bootTime] = await Promise.all([
    detectPlatform(),
    detectVirtualization(),
    readMemoryTotals(),
    collectDiskUsage(config),
    readBootTime(),
  ]);

  const isGuest = virt.role === 'guest';
  const cpuStrings = await deps.runCpuProbe(async () => {
    const cpus = os.cpus();
    return formatCpuStrings(cpus, isGuest);
  }, []);

  let gpuModels: string[] = [];
  if (config.gpu) {
    gpuModels = await deps.runGpuProbe(async () => {
      const res = await deps.gpuCollector.collect();
      return res.models;
    }, []);
  }

  return {
    platform: plat.platform,
    platform_version: plat.platformVersion,
    cpu: cpuStrings,
    mem_total: mem.memTotal,
    disk_total: disk.total,
    swap_total: mem.swapTotal,
    arch: mapArch(process.arch),
    virtualization: isGuest ? virt.system : '',
    boot_time: bootTime,
    version: config.agentVersion,
    gpu: gpuModels,
  };
}

import fs from 'node:fs';
import type { ResolvedAgentConfig } from '../types.js';

export const DEFAULT_EXCLUDED_NIC_SUBSTRINGS: readonly string[] = [
  'lo',
  'tun',
  'docker',
  'veth',
  'br-',
  'vmbr',
  'vnet',
  'kube',
  'Meta',
  'tailscale',
  'fw',
  'tap',
];

export interface NicCounter {
  name: string;
  bytesRecv: bigint;
  bytesSent: bigint;
}

export interface NetworkTransfer {
  inTransfer: bigint;
  outTransfer: bigint;
}

export interface NetworkMetrics extends NetworkTransfer {
  inSpeed: bigint;
  outSpeed: bigint;
}

export function isNicIncluded(
  name: string,
  nicAllowlist: Record<string, boolean>
): boolean {
  const explicitlyAllowed = Boolean(nicAllowlist[name]);
  const isExcluded = DEFAULT_EXCLUDED_NIC_SUBSTRINGS.some((sub) =>
    name.includes(sub)
  );
  if (isExcluded && !explicitlyAllowed) {
    return false;
  }
  if (Object.keys(nicAllowlist).length > 0 && !explicitlyAllowed) {
    return false;
  }
  return true;
}

export function sumNicCounters(
  counters: NicCounter[],
  nicAllowlist: Record<string, boolean>
): NetworkTransfer {
  let inTransfer = 0n;
  let outTransfer = 0n;
  for (const nic of counters) {
    if (!isNicIncluded(nic.name, nicAllowlist)) continue;
    inTransfer += nic.bytesRecv;
    outTransfer += nic.bytesSent;
  }
  return { inTransfer, outTransfer };
}

export function parseProcNetDev(content: string): NicCounter[] {
  const counters: NicCounter[] = [];
  const lines = content.split('\n');
  for (let i = 2; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;
    const name = line.slice(0, colonIdx).trim();
    const rest = line
      .slice(colonIdx + 1)
      .trim()
      .split(/\s+/);
    if (rest.length < 9) continue;
    try {
      const bytesRecv = BigInt(rest[0]);
      const bytesSent = BigInt(rest[8]);
      counters.push({ name, bytesRecv, bytesSent });
    } catch {
      // Skip malformed line
    }
  }
  return counters;
}

export async function readSystemNicCounters(): Promise<NicCounter[]> {
  if (process.platform === 'linux') {
    try {
      const content = await fs.promises.readFile('/proc/net/dev', 'utf8');
      return parseProcNetDev(content);
    } catch {
      return [];
    }
  }
  return [];
}

export function subChecked(curr: bigint, prev: bigint): bigint {
  return curr >= prev ? curr - prev : 0n;
}

export class NetworkSpeedTracker {
  private lastSampleAtMs = 0;
  private lastIn = 0n;
  private lastOut = 0n;
  private initialized = false;

  update(transfer: NetworkTransfer, nowMs = Date.now()): NetworkMetrics {
    if (!this.initialized) {
      this.initialized = true;
      this.lastSampleAtMs = nowMs;
      this.lastIn = transfer.inTransfer;
      this.lastOut = transfer.outTransfer;
      return {
        inTransfer: transfer.inTransfer,
        outTransfer: transfer.outTransfer,
        inSpeed: 0n,
        outSpeed: 0n,
      };
    }

    const elapsedSec = BigInt(Math.floor((nowMs - this.lastSampleAtMs) / 1000));
    let inSpeed = 0n;
    let outSpeed = 0n;

    if (elapsedSec > 0n) {
      inSpeed = subChecked(transfer.inTransfer, this.lastIn) / elapsedSec;
      outSpeed = subChecked(transfer.outTransfer, this.lastOut) / elapsedSec;
      this.lastSampleAtMs = nowMs;
      this.lastIn = transfer.inTransfer;
      this.lastOut = transfer.outTransfer;
    }

    return {
      inTransfer: transfer.inTransfer,
      outTransfer: transfer.outTransfer,
      inSpeed,
      outSpeed,
    };
  }

  async track(
    config: Pick<ResolvedAgentConfig, 'nic_allowlist'>,
    nowMs = Date.now()
  ): Promise<NetworkMetrics> {
    const counters = await readSystemNicCounters();
    const transfer = sumNicCounters(counters, config.nic_allowlist ?? {});
    return this.update(transfer, nowMs);
  }
}

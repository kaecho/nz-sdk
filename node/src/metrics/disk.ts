import { execFile } from 'node:child_process';
import fs from 'node:fs';
import { promisify } from 'node:util';
import type { ResolvedAgentConfig } from '../types.js';

const execFileAsync = promisify(execFile);

export const ALLOWED_FS_TYPES: readonly string[] = [
  'apfs',
  'ext4',
  'ext3',
  'ext2',
  'f2fs',
  'reiserfs',
  'jfs',
  'bcachefs',
  'btrfs',
  'fuseblk',
  'zfs',
  'simfs',
  'ntfs',
  'fat32',
  'exfat',
  'xfs',
  'fuse.rclone',
];

export interface MountEntry {
  device: string;
  mountpoint: string;
  fstype: string;
}

export interface DiskUsage {
  total: bigint;
  used: bigint;
}

export function isAllowedFsType(fstype: string): boolean {
  const lower = fstype.toLowerCase();
  return ALLOWED_FS_TYPES.some((allowed) => lower.includes(allowed));
}

export function selectPartitions(mounts: MountEntry[]): MountEntry[] {
  const seenDevices = new Set<string>();
  const selected: MountEntry[] = [];

  for (const m of mounts) {
    if (!m.device || !m.mountpoint) continue;
    if (m.mountpoint.includes('/var/lib/kubelet')) continue;
    if (!isAllowedFsType(m.fstype)) continue;
    if (seenDevices.has(m.device)) continue;
    seenDevices.add(m.device);
    selected.push(m);
  }
  return selected;
}

function unescapeMountPath(raw: string): string {
  return raw.replace(/\\([0-7]{3})/g, (_, oct: string) =>
    String.fromCharCode(parseInt(oct, 8))
  );
}

export function parseProcMounts(content: string): MountEntry[] {
  const entries: MountEntry[] = [];
  for (const line of content.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 3) continue;
    entries.push({
      device: unescapeMountPath(parts[0]),
      mountpoint: unescapeMountPath(parts[1]),
      fstype: parts[2],
    });
  }
  return entries;
}

export function parseDfRootOutput(stdout: string): DiskUsage {
  const lines = stdout
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length < 2) {
    return { total: 0n, used: 0n };
  }
  const cols = lines[lines.length - 1].split(/\s+/);
  if (cols.length < 4) {
    return { total: 0n, used: 0n };
  }
  try {
    const totalKb = BigInt(cols[1]);
    const usedKb = BigInt(cols[2]);
    return {
      total: totalKb >= 0n ? totalKb * 1024n : 0n,
      used: usedKb >= 0n ? usedKb * 1024n : 0n,
    };
  } catch {
    return { total: 0n, used: 0n };
  }
}

async function statfsUsage(mountpoint: string): Promise<DiskUsage | null> {
  if (typeof fs.promises.statfs === 'function') {
    try {
      const st = await fs.promises.statfs(mountpoint, { bigint: true });
      const total = st.bsize * st.blocks;
      const free = st.bsize * st.bfree;
      const used = total >= free ? total - free : 0n;
      return { total, used };
    } catch {
      return null;
    }
  }
  // Fallback for Node 18.0-18.14 without fs.promises.statfs
  if (process.platform !== 'win32') {
    try {
      const { stdout } = await execFileAsync('df', ['-P', '-k', mountpoint], {
        timeout: 5000,
      });
      return parseDfRootOutput(stdout);
    } catch {
      return null;
    }
  }
  return null;
}

async function dfRootFallback(): Promise<DiskUsage> {
  try {
    const { stdout } = await execFileAsync('df', ['-P', '-k', '/'], {
      timeout: 5000,
    });
    return parseDfRootOutput(stdout);
  } catch {
    return { total: 0n, used: 0n };
  }
}

export async function collectDiskUsage(
  config: Pick<ResolvedAgentConfig, 'hard_drive_partition_allowlist'>
): Promise<DiskUsage> {
  const allowlist = config.hard_drive_partition_allowlist ?? [];
  let total = 0n;
  let used = 0n;

  if (allowlist.length > 0) {
    for (const mp of allowlist) {
      const u = await statfsUsage(mp);
      if (u) {
        total += u.total;
        used += u.used;
      }
    }
    return { total, used };
  }

  if (process.platform === 'linux') {
    try {
      const content = await fs.promises.readFile('/proc/mounts', 'utf8');
      const selected = selectPartitions(parseProcMounts(content));
      for (const part of selected) {
        const u = await statfsUsage(part.mountpoint);
        if (u) {
          total += u.total;
          used += u.used;
        }
      }
    } catch {
      // Fall through to df fallback
    }

    if (total === 0n || used === 0n) {
      const fb = await dfRootFallback();
      if (total === 0n) total = fb.total;
      if (used === 0n) used = fb.used;
    }
    return { total, used };
  }

  // Non-Linux fallback (macOS / Windows)
  const rootPath = process.platform === 'win32' ? 'C:\\' : '/';
  const u = await statfsUsage(rootPath);
  return u ?? { total: 0n, used: 0n };
}

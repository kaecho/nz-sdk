import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  TaskType,
  type ResolvedAgentConfig,
  type TaskRequest,
  type TaskResponse,
} from '../types.js';

const EXEC_ENV_ALLOWLIST = new Set([
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'LANG',
  'LC_ALL',
  'TZ',
  'TERM',
  'SystemRoot',
  'windir',
  'TEMP',
  'TMP',
  'PATHEXT',
  'ComSpec',
  'USERPROFILE',
  'HOMEDRIVE',
  'HOMEPATH',
  'SystemDrive',
  'ProgramFiles',
]);

const DEFAULT_EXEC_TIMEOUT_SEC = 30;
const MAX_EXEC_TIMEOUT_SEC = 300;
const DEFAULT_EXEC_MAX_OUTPUT = 65_536;
const MAX_EXEC_MAX_OUTPUT = 1_048_576;

const MAX_FS_LIST_ENTRIES = 5000;
const MAX_FS_READ_LENGTH = 1_048_576;
const MAX_FS_WRITE_BYTES = 8 * 1024 * 1024;

export class PerPathMutex {
  private readonly queues = new Map<string, Promise<void>>();

  async runExclusive<T>(targetPath: string, fn: () => Promise<T>): Promise<T> {
    const key = path.resolve(targetPath);
    const prev = this.queues.get(key) ?? Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const chained = prev.then(() => next);
    this.queues.set(key, chained);

    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.queues.get(key) === chained) {
        this.queues.delete(key);
      }
    }
  }
}

export const sharedFsMutex = new PerPathMutex();

export function sanitizeMcpError(err: unknown, context: 'exec' | 'fs' = 'fs'): string {
  const code = (err as { code?: string } | null)?.code;
  switch (code) {
    case 'ENOENT':
      return context === 'exec'
        ? 'command or working directory not found'
        : 'file or directory does not exist';
    case 'EACCES':
    case 'EPERM':
      return 'permission denied';
    case 'EISDIR':
      return 'is a directory';
    case 'ENOTDIR':
      return 'not a directory';
    case 'ENOSPC':
      return 'no space left on device';
    case 'EROFS':
      return 'read-only file system';
    case 'ELOOP':
      return 'too many symbolic links';
    case 'ENAMETOOLONG':
      return 'file name too long';
    case 'EBUSY':
      return 'resource busy';
    default:
      return 'internal agent error';
  }
}

export function isAbsoluteMcpPath(p: string): boolean {
  if (!p) return false;
  if (path.isAbsolute(p)) return true;
  if (/^[A-Za-z]:[\\/]/.test(p)) return true;
  if (/^\\\\[^\\]+\\[^\\]+/.test(p)) return true;
  return false;
}

export function hasWindowsAds(p: string): boolean {
  // Strip optional \\?\ or \\.\ prefix, then optional drive letter C:
  let rest = p;
  if (rest.startsWith('\\\\?\\') || rest.startsWith('\\\\.\\')) {
    rest = rest.slice(4);
  }
  if (/^[A-Za-z]:/.test(rest)) {
    rest = rest.slice(2);
    return rest.includes(':');
  }
  // UNC path \\server\share\file:stream
  if (rest.startsWith('\\\\')) {
    return rest.includes(':');
  }
  return false;
}

export function isFilesystemRoot(p: string): boolean {
  const trimmed = p.trim();
  if (!trimmed) return false;
  // POSIX root: /, //, ///, /./, /..
  if (/^\/+$/.test(trimmed)) return true;
  if (trimmed.startsWith('/') && path.posix.resolve(trimmed) === '/') return true;

  // Windows extended prefix \\?\C:\ or \\?\UNC\host\share
  let stripped = trimmed;
  if (stripped.startsWith('\\\\?\\') || stripped.startsWith('\\\\.\\')) {
    stripped = stripped.slice(4);
  }
  // Drive root: C:\, C:/, C:\., C:\..
  if (/^[A-Za-z]:[\\/]*$/.test(stripped)) return true;
  if (/^[A-Za-z]:[\\/]/.test(stripped)) {
    const norm = path.win32.normalize(stripped);
    if (/^[A-Za-z]:\\?$/.test(norm)) return true;
  }
  // UNC share root: \\host\share or \\host\share\
  if (/^\\\\[^\\]+\\[^\\]+[\\/]*$/.test(stripped)) return true;
  if (/^UNC\\[^\\]+\\[^\\]+[\\/]*$/i.test(stripped)) return true;

  return false;
}

export function validateMcpPath(
  p: unknown,
  options: { rejectRoot?: boolean; rootErrorMessage?: string } = {}
): string | null {
  if (typeof p !== 'string' || p.trim().length === 0) {
    return 'path must be a non-empty absolute path';
  }
  if (p.includes('\0')) {
    return 'invalid path';
  }
  if (!isAbsoluteMcpPath(p)) {
    return 'path must be absolute';
  }
  if (hasWindowsAds(p)) {
    return 'alternate data streams are not allowed';
  }
  if (options.rejectRoot && isFilesystemRoot(p)) {
    return options.rootErrorMessage ?? 'refusing to modify filesystem root';
  }
  return null;
}

export async function computeFileSha256(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const rs = fs.createReadStream(filePath);
    rs.on('data', (chunk) => hash.update(chunk));
    rs.on('end', () => resolve(hash.digest('hex')));
    rs.on('error', reject);
  });
}

export function parseOctalMode(modeStr: string): number {
  const trimmed = modeStr.trim();
  if (!/^[0-7]{1,4}$/.test(trimmed)) {
    throw new Error('invalid octal mode');
  }
  return parseInt(trimmed, 8);
}

export function formatOctalMode(mode: number): string {
  const perm = mode & 0o777;
  return perm === 0 ? '0' : `0${perm.toString(8)}`;
}

function mcpJsonResult(task: TaskRequest, payload: Record<string, unknown>): TaskResponse {
  return {
    id: task.id,
    type: task.type,
    delay: 0,
    data: JSON.stringify(payload),
    successful: true,
  };
}

function parseRequestJson<T>(
  task: TaskRequest
): { ok: true; value: T } | { ok: false; response: TaskResponse } {
  try {
    const parsed = JSON.parse(task.data);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('expected JSON object');
    }
    return { ok: true, value: parsed as T };
  } catch (err) {
    return {
      ok: false,
      response: {
        id: task.id,
        type: task.type,
        delay: 0,
        data: `invalid request: ${err instanceof Error ? err.message : String(err)}`,
        successful: false,
      },
    };
  }
}

function killProcessGroup(pid: number | undefined): void {
  if (!pid) return;
  try {
    if (process.platform !== 'win32') {
      process.kill(-pid, 'SIGKILL');
    } else {
      process.kill(pid, 'SIGKILL');
    }
  } catch {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // ignore
    }
  }
}

interface ExecRequest {
  cmd?: unknown;
  args?: unknown;
  cwd?: unknown;
  env?: unknown;
  timeout_seconds?: unknown;
  stdin?: unknown;
  max_output_bytes?: unknown;
}

export async function handleMcpExec(
  task: TaskRequest,
  config: ResolvedAgentConfig
): Promise<TaskResponse> {
  const parsed = parseRequestJson<ExecRequest>(task);
  if (!parsed.ok) return parsed.response;

  if (config.disable_command_execute) {
    return mcpJsonResult(task, {
      exit_code: -1,
      stdout: '',
      stderr: '',
      duration_ms: 0,
      error: 'command execution is disabled',
    });
  }

  const req = parsed.value;
  if (typeof req.cmd !== 'string' || req.cmd.trim().length === 0) {
    return mcpJsonResult(task, {
      exit_code: -1,
      stdout: '',
      stderr: '',
      duration_ms: 0,
      error: 'cmd must be a non-empty string',
    });
  }

  const args = Array.isArray(req.args) ? req.args.map((a) => String(a)) : [];
  let cwd: string | undefined;
  if (req.cwd !== undefined && req.cwd !== '') {
    if (typeof req.cwd !== 'string' || !isAbsoluteMcpPath(req.cwd)) {
      return mcpJsonResult(task, {
        exit_code: -1,
        stdout: '',
        stderr: '',
        duration_ms: 0,
        error: 'cwd must be an absolute path',
      });
    }
    cwd = req.cwd;
  }

  let timeoutSec = DEFAULT_EXEC_TIMEOUT_SEC;
  if (typeof req.timeout_seconds === 'number' && Number.isFinite(req.timeout_seconds) && req.timeout_seconds > 0) {
    timeoutSec = Math.min(Math.floor(req.timeout_seconds), MAX_EXEC_TIMEOUT_SEC);
  }

  let maxOutputBytes = DEFAULT_EXEC_MAX_OUTPUT;
  if (typeof req.max_output_bytes === 'number' && Number.isFinite(req.max_output_bytes) && req.max_output_bytes > 0) {
    maxOutputBytes = Math.min(Math.floor(req.max_output_bytes), MAX_EXEC_MAX_OUTPUT);
  }

  // Build allowlisted environment + request overrides
  const childEnv: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined && EXEC_ENV_ALLOWLIST.has(k)) {
      childEnv[k] = v;
    }
  }
  if (req.env && typeof req.env === 'object' && !Array.isArray(req.env)) {
    for (const [k, v] of Object.entries(req.env as Record<string, unknown>)) {
      if (v !== undefined && v !== null) {
        childEnv[k] = String(v);
      }
    }
  }

  const startMs = Date.now();
  return new Promise<TaskResponse>((resolve) => {
    const isWin = process.platform === 'win32';
    const child = spawn(req.cmd as string, args, {
      cwd,
      env: childEnv,
      shell: false,
      detached: !isWin,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutLen = 0;
    let stderrLen = 0;
    let stdoutTruncated = false;
    let stderrTruncated = false;
    let timedOut = false;
    let settled = false;

    child.stdout?.on('data', (chunk: Buffer) => {
      if (stdoutLen >= maxOutputBytes) {
        stdoutTruncated = true;
        return;
      }
      const remain = maxOutputBytes - stdoutLen;
      if (chunk.length > remain) {
        stdoutChunks.push(chunk.subarray(0, remain));
        stdoutLen += remain;
        stdoutTruncated = true;
      } else {
        stdoutChunks.push(chunk);
        stdoutLen += chunk.length;
      }
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderrLen >= maxOutputBytes) {
        stderrTruncated = true;
        return;
      }
      const remain = maxOutputBytes - stderrLen;
      if (chunk.length > remain) {
        stderrChunks.push(chunk.subarray(0, remain));
        stderrLen += remain;
        stderrTruncated = true;
      } else {
        stderrChunks.push(chunk);
        stderrLen += chunk.length;
      }
    });

    if (child.stdin) {
      child.stdin.on('error', () => {});
      if (typeof req.stdin === 'string' && req.stdin.length > 0) {
        child.stdin.write(req.stdin);
      }
      child.stdin.end();
    }

    const timer = setTimeout(() => {
      timedOut = true;
      killProcessGroup(child.pid);
    }, timeoutSec * 1000);

    const finish = (exitCode: number, errMsg?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const durationMs = Math.max(0, Date.now() - startMs);
      const resObj: Record<string, unknown> = {
        exit_code: exitCode,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
        duration_ms: durationMs,
      };
      if (stdoutTruncated) resObj.stdout_truncated = true;
      if (stderrTruncated) resObj.stderr_truncated = true;
      if (timedOut) resObj.timed_out = true;
      if (errMsg) resObj.error = errMsg;
      resolve(mcpJsonResult(task, resObj));
    };

    child.on('error', (err) => {
      finish(-1, sanitizeMcpError(err, 'exec'));
    });

    child.on('close', (code) => {
      if (timedOut) {
        finish(code ?? -1, 'command timed out');
      } else {
        finish(code ?? -1);
      }
    });
  });
}

interface FsListRequest {
  path?: unknown;
  show_hidden?: unknown;
}

interface FsEntry {
  name: string;
  type: 'file' | 'dir' | 'symlink' | 'special';
  size: number;
  mode: string;
  mtime: number;
  is_symlink?: boolean;
  link_target?: string;
}

export async function handleMcpFsList(
  task: TaskRequest,
  config: ResolvedAgentConfig
): Promise<TaskResponse> {
  const parsed = parseRequestJson<FsListRequest>(task);
  if (!parsed.ok) return parsed.response;

  if (config.disable_command_execute) {
    return mcpJsonResult(task, { entries: [], error: 'command execution is disabled' });
  }

  const req = parsed.value;
  const pathErr = validateMcpPath(req.path);
  if (pathErr) {
    return mcpJsonResult(task, { entries: [], error: pathErr });
  }
  const targetPath = req.path as string;
  const showHidden = Boolean(req.show_hidden);

  try {
    const lstat = await fs.promises.lstat(targetPath);
    if (!lstat.isDirectory()) {
      return mcpJsonResult(task, { entries: [], error: 'path is not a directory' });
    }

    // On Unix, verify directory open with O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK to prevent FIFO/symlink DoS
    if (process.platform !== 'win32') {
      const flags =
        fs.constants.O_RDONLY |
        (fs.constants.O_DIRECTORY ?? 0) |
        (fs.constants.O_NOFOLLOW ?? 0) |
        (fs.constants.O_NONBLOCK ?? 0);
      const fh = await fs.promises.open(targetPath, flags);
      await fh.close();
    }

    const names = await fs.promises.readdir(targetPath);
    const entries: FsEntry[] = [];
    let total = 0;

    for (const name of names) {
      if (!showHidden && name.startsWith('.')) {
        continue;
      }
      total += 1;
      if (entries.length >= MAX_FS_LIST_ENTRIES) {
        continue;
      }

      const full = path.join(targetPath, name);
      try {
        const st = await fs.promises.lstat(full);
        let entryType: FsEntry['type'] = 'special';
        let isSymlink = false;
        let linkTarget: string | undefined;

        if (st.isSymbolicLink()) {
          entryType = 'symlink';
          isSymlink = true;
          try {
            linkTarget = await fs.promises.readlink(full);
          } catch {
            // ignore unreadable symlink target
          }
        } else if (st.isDirectory()) {
          entryType = 'dir';
        } else if (st.isFile()) {
          entryType = 'file';
        }

        const entry: FsEntry = {
          name,
          type: entryType,
          size: st.size,
          mode: formatOctalMode(st.mode),
          mtime: Math.floor(st.mtimeMs / 1000),
        };
        if (isSymlink) {
          entry.is_symlink = true;
          if (linkTarget !== undefined) entry.link_target = linkTarget;
        }
        entries.push(entry);
      } catch {
        // Entry disappeared mid-listing
      }
    }

    const res: Record<string, unknown> = { entries, total };
    if (total > MAX_FS_LIST_ENTRIES) {
      res.truncated = true;
    }
    return mcpJsonResult(task, res);
  } catch (err) {
    return mcpJsonResult(task, {
      entries: [],
      error: sanitizeMcpError(err, 'fs'),
    });
  }
}

interface FsReadRequest {
  path?: unknown;
  offset?: unknown;
  length?: unknown;
  encoding?: unknown;
}

export async function handleMcpFsRead(
  task: TaskRequest,
  config: ResolvedAgentConfig
): Promise<TaskResponse> {
  const parsed = parseRequestJson<FsReadRequest>(task);
  if (!parsed.ok) return parsed.response;

  if (config.disable_command_execute) {
    return mcpJsonResult(task, {
      content: '',
      encoding: 'utf8',
      size: 0,
      error: 'command execution is disabled',
    });
  }

  const req = parsed.value;
  const pathErr = validateMcpPath(req.path);
  if (pathErr) {
    return mcpJsonResult(task, { content: '', encoding: 'utf8', size: 0, error: pathErr });
  }
  const targetPath = req.path as string;

  const encoding = req.encoding === undefined || req.encoding === '' ? 'utf8' : String(req.encoding);
  if (encoding !== 'utf8' && encoding !== 'base64') {
    return mcpJsonResult(task, {
      content: '',
      encoding: 'utf8',
      size: 0,
      error: 'unsupported encoding: must be utf8 or base64',
    });
  }

  const offset = req.offset === undefined ? 0 : Number(req.offset);
  if (!Number.isInteger(offset) || offset < 0) {
    return mcpJsonResult(task, {
      content: '',
      encoding,
      size: 0,
      error: 'offset must be a non-negative integer',
    });
  }

  let length = MAX_FS_READ_LENGTH;
  if (req.length !== undefined) {
    const rawLen = Number(req.length);
    if (!Number.isInteger(rawLen) || rawLen < 0) {
      return mcpJsonResult(task, {
        content: '',
        encoding,
        size: 0,
        error: 'length must be a non-negative integer',
      });
    }
    if (rawLen > 0) {
      length = Math.min(rawLen, MAX_FS_READ_LENGTH);
    }
  }

  let fh: fs.promises.FileHandle | null = null;
  try {
    const lstat = await fs.promises.lstat(targetPath);
    if (!lstat.isFile()) {
      return mcpJsonResult(task, {
        content: '',
        encoding,
        size: 0,
        error: 'path is not a regular file',
      });
    }

    const flags =
      process.platform !== 'win32'
        ? fs.constants.O_RDONLY |
          (fs.constants.O_NOFOLLOW ?? 0) |
          (fs.constants.O_NONBLOCK ?? 0)
        : fs.constants.O_RDONLY;

    fh = await fs.promises.open(targetPath, flags);
    const fstat = await fh.stat();
    if (!fstat.isFile()) {
      return mcpJsonResult(task, {
        content: '',
        encoding,
        size: 0,
        error: 'path is not a regular file',
      });
    }

    const totalSize = fstat.size;
    const toRead = offset >= totalSize ? 0 : Math.min(length, totalSize - offset);
    const buf = Buffer.alloc(toRead);
    let totalRead = 0;
    while (totalRead < toRead) {
      const { bytesRead } = await fh.read(buf, totalRead, toRead - totalRead, offset + totalRead);
      if (bytesRead === 0) break;
      totalRead += bytesRead;
    }

    const slice = buf.subarray(0, totalRead);
    const sha256 = crypto.createHash('sha256').update(slice).digest('hex');
    const truncated = offset + totalRead < totalSize;

    const res: Record<string, unknown> = {
      content: encoding === 'base64' ? slice.toString('base64') : slice.toString('utf8'),
      encoding,
      size: totalSize,
      sha256,
    };
    if (truncated) {
      res.truncated = true;
    }
    return mcpJsonResult(task, res);
  } catch (err) {
    return mcpJsonResult(task, {
      content: '',
      encoding,
      size: 0,
      error: sanitizeMcpError(err, 'fs'),
    });
  } finally {
    if (fh) {
      await fh.close().catch(() => {});
    }
  }
}

interface FsWriteRequest {
  path?: unknown;
  content?: unknown;
  encoding?: unknown;
  mode?: unknown;
  if_match_sha256?: unknown;
  create_dirs?: unknown;
}

export async function handleMcpFsWrite(
  task: TaskRequest,
  config: ResolvedAgentConfig
): Promise<TaskResponse> {
  const parsed = parseRequestJson<FsWriteRequest>(task);
  if (!parsed.ok) return parsed.response;

  if (config.disable_command_execute) {
    return mcpJsonResult(task, { size: 0, sha256: '', error: 'command execution is disabled' });
  }

  const req = parsed.value;
  const pathErr = validateMcpPath(req.path, {
    rejectRoot: true,
    rootErrorMessage: 'refusing to write to filesystem root',
  });
  if (pathErr) {
    return mcpJsonResult(task, { size: 0, sha256: '', error: pathErr });
  }
  const targetPath = req.path as string;

  if (typeof req.content !== 'string') {
    return mcpJsonResult(task, { size: 0, sha256: '', error: 'content must be a string' });
  }

  const encoding = req.encoding === undefined || req.encoding === '' ? 'utf8' : String(req.encoding);
  if (encoding !== 'utf8' && encoding !== 'base64') {
    return mcpJsonResult(task, {
      size: 0,
      sha256: '',
      error: 'unsupported encoding: must be utf8 or base64',
    });
  }

  let data: Buffer;
  if (encoding === 'base64') {
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(req.content.replace(/\s+/g, ''))) {
      return mcpJsonResult(task, { size: 0, sha256: '', error: 'invalid base64 content' });
    }
    data = Buffer.from(req.content, 'base64');
  } else {
    data = Buffer.from(req.content, 'utf8');
  }

  if (data.length > MAX_FS_WRITE_BYTES) {
    return mcpJsonResult(task, {
      size: 0,
      sha256: '',
      error: `content exceeds maximum write size of ${MAX_FS_WRITE_BYTES} bytes`,
    });
  }

  let explicitMode: number | null = null;
  if (typeof req.mode === 'string' && req.mode.trim().length > 0) {
    try {
      explicitMode = parseOctalMode(req.mode);
    } catch {
      return mcpJsonResult(task, { size: 0, sha256: '', error: 'invalid file mode' });
    }
  }

  const ifMatch =
    typeof req.if_match_sha256 === 'string' ? req.if_match_sha256.trim().toLowerCase() : '';
  const createDirs = Boolean(req.create_dirs);

  return sharedFsMutex.runExclusive(targetPath, async () => {
    let existingStat: fs.Stats | null = null;
    try {
      existingStat = await fs.promises.lstat(targetPath);
    } catch (err) {
      if ((err as { code?: string }).code !== 'ENOENT') {
        return mcpJsonResult(task, {
          size: 0,
          sha256: '',
          error: sanitizeMcpError(err, 'fs'),
        });
      }
    }

    if (ifMatch) {
      if (!existingStat) {
        return mcpJsonResult(task, {
          size: 0,
          sha256: '',
          error: 'if_match precondition failed: target does not exist',
        });
      }
      if (!existingStat.isFile()) {
        return mcpJsonResult(task, {
          size: 0,
          sha256: '',
          error: 'if_match precondition failed: target is not a regular file',
        });
      }
      try {
        const currentHash = await computeFileSha256(targetPath);
        if (currentHash !== ifMatch) {
          return mcpJsonResult(task, {
            size: 0,
            sha256: '',
            error: 'if_match precondition failed: sha256 mismatch',
          });
        }
      } catch (err) {
        return mcpJsonResult(task, {
          size: 0,
          sha256: '',
          error: sanitizeMcpError(err, 'fs'),
        });
      }
    } else if (existingStat && !existingStat.isFile()) {
      return mcpJsonResult(task, {
        size: 0,
        sha256: '',
        error: 'target exists and is not a regular file',
      });
    }

    const parentDir = path.dirname(targetPath);
    if (createDirs) {
      try {
        await fs.promises.mkdir(parentDir, { recursive: true, mode: 0o755 });
      } catch (err) {
        return mcpJsonResult(task, {
          size: 0,
          sha256: '',
          error: sanitizeMcpError(err, 'fs'),
        });
      }
    }

    const targetMode =
      explicitMode !== null
        ? explicitMode
        : existingStat
          ? existingStat.mode & 0o7777
          : 0o644;

    const tmpName = `.mcp-write-${crypto.randomBytes(8).toString('hex')}`;
    const tmpPath = path.join(parentDir, tmpName);
    let fh: fs.promises.FileHandle | null = null;

    try {
      const openFlags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL;
      fh = await fs.promises.open(tmpPath, openFlags, 0o600);
      await fh.writeFile(data);
      if (process.platform !== 'win32') {
        await fh.chmod(targetMode);
        if (existingStat) {
          await fh.chown(existingStat.uid, existingStat.gid).catch(() => {});
        }
      }
      await fh.sync();
      await fh.close();
      fh = null;

      await fs.promises.rename(tmpPath, targetPath);

      // Best-effort parent directory fsync on Unix
      if (process.platform !== 'win32') {
        try {
          const dirFh = await fs.promises.open(parentDir, fs.constants.O_RDONLY);
          await dirFh.sync().catch(() => {});
          await dirFh.close();
        } catch {
          // ignore
        }
      }

      const sha256 = crypto.createHash('sha256').update(data).digest('hex');
      return mcpJsonResult(task, { size: data.length, sha256 });
    } catch (err) {
      if (fh) {
        await fh.close().catch(() => {});
      }
      await fs.promises.unlink(tmpPath).catch(() => {});
      return mcpJsonResult(task, {
        size: 0,
        sha256: '',
        error: sanitizeMcpError(err, 'fs'),
      });
    }
  });
}

interface FsDeleteRequest {
  path?: unknown;
  recursive?: unknown;
}

async function countEntriesRecursive(targetPath: string): Promise<number> {
  const st = await fs.promises.lstat(targetPath);
  if (!st.isDirectory()) {
    return 1;
  }
  let count = 1;
  const children = await fs.promises.readdir(targetPath);
  for (const name of children) {
    count += await countEntriesRecursive(path.join(targetPath, name));
  }
  return count;
}

export async function handleMcpFsDelete(
  task: TaskRequest,
  config: ResolvedAgentConfig
): Promise<TaskResponse> {
  const parsed = parseRequestJson<FsDeleteRequest>(task);
  if (!parsed.ok) return parsed.response;

  if (config.disable_command_execute) {
    return mcpJsonResult(task, { deleted_count: 0, error: 'command execution is disabled' });
  }

  const req = parsed.value;
  const pathErr = validateMcpPath(req.path, {
    rejectRoot: true,
    rootErrorMessage: 'refusing to delete root',
  });
  if (pathErr) {
    return mcpJsonResult(task, { deleted_count: 0, error: pathErr });
  }
  const targetPath = req.path as string;
  const recursive = Boolean(req.recursive);

  try {
    const st = await fs.promises.lstat(targetPath);
    if (!recursive) {
      if (st.isDirectory()) {
        return mcpJsonResult(task, {
          deleted_count: 0,
          error: 'is a directory; pass recursive=true to remove',
        });
      }
      await fs.promises.unlink(targetPath);
      return mcpJsonResult(task, { deleted_count: 1 });
    }

    const deletedCount = await countEntriesRecursive(targetPath);
    await fs.promises.rm(targetPath, { recursive: true, force: false });
    return mcpJsonResult(task, { deleted_count: deletedCount });
  } catch (err) {
    return mcpJsonResult(task, {
      deleted_count: 0,
      error: sanitizeMcpError(err, 'fs'),
    });
  }
}

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { ResolvedAgentConfig, TaskRequest } from '../types.js';
import { IOStreamSession } from './iostream.js';
import {
  computeFileSha256,
  parseOctalMode,
  sanitizeMcpError,
  sharedFsMutex,
  validateMcpPath,
} from './mcp.js';
import type { IOStreamTaskDeps } from './terminal.js';

export const MAX_FS_TRANSFER_SIZE = 104_857_600n; // 100 MiB
export const FS_TRANSFER_CHUNK_SIZE = 1_048_576; // 1 MiB
const FS_TRANSFER_TIMEOUT_MS = 5 * 60 * 1000; // 5 minutes

const MAGIC_NZTU = Buffer.from('NZTU', 'ascii'); // 4E 5A 54 55
const MAGIC_NZTD = Buffer.from('NZTD', 'ascii'); // 4E 5A 54 44
const MAGIC_NZTC = Buffer.from('NZTC', 'ascii'); // 4E 5A 54 43
const MAGIC_NZTO = Buffer.from('NZTO', 'ascii'); // 4E 5A 54 4F
const MAGIC_NZTE = Buffer.from('NZTE', 'ascii'); // 4E 5A 54 45

/** 12 bytes: NZTU || uint64_be(size) */
export function encodeNztu(size: bigint): Buffer {
  const buf = Buffer.alloc(12);
  MAGIC_NZTU.copy(buf, 0);
  buf.writeBigUInt64BE(size, 4);
  return buf;
}

/** 44 bytes: NZTD || uint64_be(size) || 32 zero bytes */
export function encodeNztd(size: bigint): Buffer {
  const buf = Buffer.alloc(44); // zero-filled
  MAGIC_NZTD.copy(buf, 0);
  buf.writeBigUInt64BE(size, 4);
  return buf;
}

/** 12 + len(payload) bytes: NZTC || uint64_be(len(payload)) || payload */
export function encodeNztc(payload: Buffer): Buffer {
  const hdr = Buffer.alloc(12);
  MAGIC_NZTC.copy(hdr, 0);
  hdr.writeBigUInt64BE(BigInt(payload.length), 4);
  return Buffer.concat([hdr, payload]);
}

/** 44 bytes: NZTO || uint64_be(size) || 32 raw SHA-256 bytes */
export function encodeNzto(size: bigint, sha256Raw: Buffer): Buffer {
  if (sha256Raw.length !== 32) {
    throw new Error(`NZTO requires 32-byte SHA-256 digest, got ${sha256Raw.length}`);
  }
  const buf = Buffer.alloc(44);
  MAGIC_NZTO.copy(buf, 0);
  buf.writeBigUInt64BE(size, 4);
  sha256Raw.copy(buf, 12);
  return buf;
}

/** 4 + len(message) bytes: NZTE || UTF-8(message) */
export function encodeNzte(message: string): Buffer {
  return Buffer.concat([MAGIC_NZTE, Buffer.from(message, 'utf8')]);
}

interface FsTransferRequest {
  stream_id?: unknown;
  op?: unknown;
  path?: unknown;
  size?: unknown;
  mode?: unknown;
  create_dirs?: unknown;
  if_match_sha256?: unknown;
  expected_sha256?: unknown;
}

async function runUpload(
  req: FsTransferRequest,
  targetPath: string,
  session: IOStreamSession,
  signal: AbortSignal
): Promise<void> {
  // Parse declared size
  let size: bigint;
  if (typeof req.size === 'number' && Number.isInteger(req.size)) {
    size = BigInt(req.size);
  } else if (typeof req.size === 'string' && /^-?\d+$/.test(req.size)) {
    size = BigInt(req.size);
  } else {
    await session.send(encodeNzte('size out of range: must be 0..100MiB'));
    return;
  }

  if (size < 0n || size > MAX_FS_TRANSFER_SIZE) {
    await session.send(encodeNzte('size out of range: must be 0..100MiB'));
    return;
  }

  let explicitMode: number | null = null;
  if (typeof req.mode === 'string' && req.mode.trim().length > 0) {
    try {
      explicitMode = parseOctalMode(req.mode);
    } catch {
      await session.send(encodeNzte('invalid file mode'));
      return;
    }
  }

  const ifMatch =
    typeof req.if_match_sha256 === 'string'
      ? req.if_match_sha256.trim().toLowerCase()
      : '';
  const expectedSha256 =
    typeof req.expected_sha256 === 'string'
      ? req.expected_sha256.trim().toLowerCase()
      : '';
  const createDirs = Boolean(req.create_dirs);

  let existingStat: fs.Stats | null = null;
  try {
    existingStat = await fs.promises.lstat(targetPath);
  } catch (err) {
    if ((err as { code?: string }).code !== 'ENOENT') {
      await session.send(encodeNzte(sanitizeMcpError(err, 'fs')));
      return;
    }
  }

  if (ifMatch) {
    if (!existingStat) {
      await session.send(encodeNzte('if_match precondition failed: target does not exist'));
      return;
    }
    if (!existingStat.isFile()) {
      await session.send(
        encodeNzte('if_match precondition failed: target is not a regular file')
      );
      return;
    }
    try {
      const currentHash = await computeFileSha256(targetPath);
      if (currentHash !== ifMatch) {
        await session.send(encodeNzte('if_match precondition failed: sha256 mismatch'));
        return;
      }
    } catch (err) {
      await session.send(encodeNzte(sanitizeMcpError(err, 'fs')));
      return;
    }
  } else if (existingStat && !existingStat.isFile()) {
    await session.send(encodeNzte('target exists and is not a regular file'));
    return;
  }

  const parentDir = path.dirname(targetPath);
  if (createDirs) {
    try {
      await fs.promises.mkdir(parentDir, { recursive: true, mode: 0o755 });
    } catch (err) {
      await session.send(encodeNzte(sanitizeMcpError(err, 'fs')));
      return;
    }
  }

  const targetMode =
    explicitMode !== null
      ? explicitMode
      : existingStat
        ? existingStat.mode & 0o7777
        : 0o644;

  const tmpName = `.mcp-xfer-${crypto.randomBytes(8).toString('hex')}`;
  const tmpPath = path.join(parentDir, tmpName);
  let fh: fs.promises.FileHandle | null = null;

  try {
    const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL;
    fh = await fs.promises.open(tmpPath, flags, 0o600);

    // Notify server we are ready to receive `size` bytes
    await session.send(encodeNztu(size));

    const hasher = crypto.createHash('sha256');
    let received = 0n;

    while (received < size) {
      if (signal.aborted) {
        throw new Error('transfer cancelled');
      }
      const chunk = await session.readFrame();
      if (chunk === null) {
        await session.send(encodeNzte('upload stream ended prematurely')).catch(() => {});
        return;
      }
      const remaining = size - received;
      if (BigInt(chunk.length) > remaining) {
        await session.send(
          encodeNzte('upload oversend: payload exceeds declared remaining size')
        );
        return;
      }
      await fh.write(chunk);
      hasher.update(chunk);
      received += BigInt(chunk.length);
    }

    const digestBuf = hasher.digest();
    const digestHex = digestBuf.toString('hex');

    if (expectedSha256 && digestHex !== expectedSha256) {
      await session.send(encodeNzte('sha256 mismatch'));
      return;
    }

    if (process.platform !== 'win32') {
      await fh.chmod(targetMode);
      if (existingStat) {
        await fh.chown(existingStat.uid, existingStat.gid).catch(() => {});
      }
    }
    await fh.sync();
    await fh.close();
    fh = null;

    // Re-check if_match_sha256 and atomically rename under per-path mutex
    const commitErr = await sharedFsMutex.runExclusive(targetPath, async (): Promise<string | null> => {
      if (ifMatch) {
        try {
          const stNow = await fs.promises.lstat(targetPath);
          if (!stNow.isFile()) {
            return 'if_match precondition failed: target is not a regular file';
          }
          const hashNow = await computeFileSha256(targetPath);
          if (hashNow !== ifMatch) {
            return 'if_match precondition failed: sha256 mismatch';
          }
        } catch {
          return 'if_match precondition failed: target changed';
        }
      }
      await fs.promises.rename(tmpPath, targetPath);
      if (process.platform !== 'win32') {
        try {
          const dirFh = await fs.promises.open(parentDir, fs.constants.O_RDONLY);
          await dirFh.sync().catch(() => {});
          await dirFh.close();
        } catch {
          // ignore
        }
      }
      return null;
    });

    if (commitErr) {
      await fs.promises.unlink(tmpPath).catch(() => {});
      await session.send(encodeNzte(commitErr));
      return;
    }

    await session.send(encodeNzto(size, digestBuf));
  } catch (err) {
    if (fh) {
      await fh.close().catch(() => {});
      fh = null;
    }
    await fs.promises.unlink(tmpPath).catch(() => {});
    if (!signal.aborted) {
      await session.send(encodeNzte(sanitizeMcpError(err, 'fs'))).catch(() => {});
    }
  } finally {
    if (fh) {
      await fh.close().catch(() => {});
    }
    // Remove temp file if rename didn't happen
    await fs.promises.unlink(tmpPath).catch(() => {});
  }
}

async function runDownload(
  targetPath: string,
  session: IOStreamSession,
  signal: AbortSignal
): Promise<void> {
  let fh: fs.promises.FileHandle | null = null;
  try {
    const lstat = await fs.promises.lstat(targetPath);
    if (!lstat.isFile()) {
      await session.send(encodeNzte('path is not a regular file'));
      return;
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
      await session.send(encodeNzte('path is not a regular file'));
      return;
    }

    const fileSize = BigInt(fstat.size);
    if (fileSize > MAX_FS_TRANSFER_SIZE) {
      await session.send(encodeNzte('size out of range: must be 0..100MiB'));
      return;
    }

    await session.send(encodeNztd(fileSize));

    const hasher = crypto.createHash('sha256');
    const buf = Buffer.alloc(FS_TRANSFER_CHUNK_SIZE);
    let sent = 0n;

    while (sent < fileSize) {
      if (signal.aborted) return;
      const remaining = fileSize - sent;
      const want =
        remaining < BigInt(FS_TRANSFER_CHUNK_SIZE)
          ? Number(remaining)
          : FS_TRANSFER_CHUNK_SIZE;

      const { bytesRead } = await fh.read(buf, 0, want, Number(sent));
      if (bytesRead === 0) {
        await session.send(encodeNzte('source truncated mid-transfer'));
        return;
      }

      const slice = Buffer.from(buf.subarray(0, bytesRead));
      hasher.update(slice);
      await session.send(encodeNztc(slice));
      sent += BigInt(bytesRead);
    }

    const digestBuf = hasher.digest();
    await session.send(encodeNzto(fileSize, digestBuf));
  } catch (err) {
    if (!signal.aborted) {
      await session.send(encodeNzte(sanitizeMcpError(err, 'fs'))).catch(() => {});
    }
  } finally {
    if (fh) {
      await fh.close().catch(() => {});
    }
  }
}

export async function handleFsTransfer(
  task: TaskRequest,
  config: ResolvedAgentConfig,
  deps: IOStreamTaskDeps
): Promise<void> {
  // Parse JSON; if invalid or stream_id is empty, log and return WITHOUT opening IOStream
  let req: FsTransferRequest;
  try {
    const parsed = JSON.parse(task.data);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return;
    }
    req = parsed as FsTransferRequest;
  } catch {
    deps.logger?.warn('FsTransfer: invalid JSON payload');
    return;
  }

  const streamId = typeof req.stream_id === 'string' ? req.stream_id.trim() : '';
  if (!streamId) {
    deps.logger?.warn('FsTransfer: missing stream_id');
    return;
  }

  const grpcStream = deps.client.IOStream(deps.createMetadata());
  const session = new IOStreamSession(grpcStream, streamId, {
    keepaliveIntervalMs: deps.keepaliveIntervalMs,
  });

  const transferAbort = new AbortController();
  const timeoutTimer = setTimeout(() => {
    transferAbort.abort();
    session.abort();
  }, FS_TRANSFER_TIMEOUT_MS);
  if (typeof timeoutTimer.unref === 'function') {
    timeoutTimer.unref();
  }

  const onParentAbort = () => {
    transferAbort.abort();
    session.abort();
  };
  if (deps.signal.aborted) {
    clearTimeout(timeoutTimer);
    session.abort();
    return;
  }
  deps.signal.addEventListener('abort', onParentAbort, { once: true });

  try {
    // Early-error fast-fail rule: ALWAYS attach with FF 05 FF 05 + stream_id even on early errors!
    await session.attach(true);

    if (config.disable_command_execute) {
      await session.send(encodeNzte('command execution is disabled'));
      await session.closeGracefully(2000);
      return;
    }

    const op = typeof req.op === 'string' ? req.op.trim() : '';
    if (op !== 'upload' && op !== 'download') {
      await session.send(encodeNzte(`unsupported transfer op: ${op || '(empty)'}`));
      await session.closeGracefully(2000);
      return;
    }

    const pathErr = validateMcpPath(req.path, {
      rejectRoot: op === 'upload',
      rootErrorMessage: 'refusing to write to filesystem root',
    });
    if (pathErr) {
      await session.send(encodeNzte(pathErr));
      await session.closeGracefully(2000);
      return;
    }
    const targetPath = req.path as string;

    if (op === 'upload') {
      await runUpload(req, targetPath, session, transferAbort.signal);
    } else {
      await runDownload(targetPath, session, transferAbort.signal);
    }

    await session.closeGracefully(2000);
  } catch (err) {
    deps.logger?.debug(
      `FsTransfer stream ${streamId} error:`,
      err instanceof Error ? err.message : String(err)
    );
    await session.closeGracefully(500).catch(() => session.abort());
  } finally {
    clearTimeout(timeoutTimer);
    deps.signal.removeEventListener('abort', onParentAbort);
  }
}

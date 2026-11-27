import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { ResolvedAgentConfig, TaskRequest } from '../types.js';
import { getFieldCI, IOStreamSession } from './iostream.js';
import type { IOStreamTaskDeps } from './terminal.js';

export const FM_MAX_FRAME_SIZE = 1_048_576; // 1 MiB
const FM_V2_DATA_CHUNK_MAX = FM_MAX_FRAME_SIZE - 4; // 1,048,572 bytes

const MAGIC_NERR = Buffer.from('NERR', 'ascii');
const MAGIC_NZUP = Buffer.from('NZUP', 'ascii');
const MAGIC_NZHI = Buffer.from('NZHI', 'ascii');
const MAGIC_NZFN = Buffer.from('NZFN', 'ascii');
const MAGIC_NZL2 = Buffer.from('NZL2', 'ascii');
const MAGIC_NZTD = Buffer.from('NZTD', 'ascii');
const MAGIC_NZDC = Buffer.from('NZDC', 'ascii');
const MAGIC_NZDE = Buffer.from('NZDE', 'ascii');

const CMD_LIST = 0x00;
const CMD_DOWNLOAD = 0x01;
const CMD_UPLOAD = 0x02;
const CMD_HELLO = 0x03;

export function encodeFmError(message: string): Buffer {
  return Buffer.concat([MAGIC_NERR, Buffer.from(message, 'utf8')]);
}

export function encodeFmHello(version: number): Buffer {
  return Buffer.concat([MAGIC_NZHI, Buffer.from([version & 0xff])]);
}

export function encodeFmDownloadStart(fileSize: bigint): Buffer {
  const buf = Buffer.alloc(12);
  MAGIC_NZTD.copy(buf, 0);
  buf.writeBigUInt64BE(fileSize, 4);
  return buf;
}

export function encodeFmV2DownloadChunk(payload: Buffer): Buffer {
  return Buffer.concat([MAGIC_NZDC, payload]);
}

export function encodeFmV2DownloadEnd(sentBytes: bigint): Buffer {
  const buf = Buffer.alloc(12);
  MAGIC_NZDE.copy(buf, 0);
  buf.writeBigUInt64BE(sentBytes, 4);
  return buf;
}

export interface FmDirEntry {
  name: string;
  isDir: boolean;
}

export function encodeFmV1List(dirPath: string, entries: FmDirEntry[]): Buffer {
  const dirBytes = Buffer.from(dirPath, 'utf8');
  const header = Buffer.alloc(8 + dirBytes.length);
  MAGIC_NZFN.copy(header, 0);
  header.writeUInt32BE(dirBytes.length, 4);
  dirBytes.copy(header, 8);

  const parts: Buffer[] = [header];
  for (const entry of entries) {
    const nameBytes = Buffer.from(entry.name, 'utf8');
    if (nameBytes.length > 255) continue;
    const item = Buffer.alloc(2 + nameBytes.length);
    item[0] = entry.isDir ? 1 : 0;
    item[1] = nameBytes.length;
    nameBytes.copy(item, 2);
    parts.push(item);
  }
  return Buffer.concat(parts);
}

export function encodeFmV2ListPages(
  dirPath: string,
  entries: FmDirEntry[],
  maxFrameSize = FM_MAX_FRAME_SIZE
): Buffer[] {
  const dirBytes = Buffer.from(dirPath, 'utf8');
  const headerSize = 4 + 1 + 4 + dirBytes.length; // NZL2 + flags + uint32_be(len) + dir

  const makePage = (items: Buffer[], isLast: boolean): Buffer => {
    const hdr = Buffer.alloc(headerSize);
    MAGIC_NZL2.copy(hdr, 0);
    hdr[4] = isLast ? 0x01 : 0x00;
    hdr.writeUInt32BE(dirBytes.length, 5);
    dirBytes.copy(hdr, 9);
    return Buffer.concat([hdr, ...items]);
  };

  const rawPages: Buffer[][] = [];
  let currentItems: Buffer[] = [];
  let currentLen = headerSize;

  for (const entry of entries) {
    const nameBytes = Buffer.from(entry.name, 'utf8');
    if (nameBytes.length > 65535) continue;
    const itemSize = 3 + nameBytes.length;
    if (headerSize + itemSize > maxFrameSize) continue;

    const item = Buffer.alloc(itemSize);
    item[0] = entry.isDir ? 1 : 0;
    item.writeUInt16BE(nameBytes.length, 1);
    nameBytes.copy(item, 3);

    if (currentItems.length > 0 && currentLen + itemSize > maxFrameSize) {
      rawPages.push(currentItems);
      currentItems = [item];
      currentLen = headerSize + itemSize;
    } else {
      currentItems.push(item);
      currentLen += itemSize;
    }
  }

  rawPages.push(currentItems);
  return rawPages.map((items, idx) => makePage(items, idx === rawPages.length - 1));
}

async function readDirectoryWithHomeFallback(
  requestedPath: string
): Promise<{ actualDir: string; entries: FmDirEntry[] }> {
  const tryRead = async (dir: string): Promise<FmDirEntry[]> => {
    const dirents = await fs.promises.readdir(dir, { withFileTypes: true });
    return dirents.map((d) => ({
      name: d.name,
      isDir: d.isDirectory(),
    }));
  };

  try {
    const entries = await tryRead(requestedPath);
    return { actualDir: requestedPath, entries };
  } catch {
    const homeDir = os.homedir() + path.sep;
    const entries = await tryRead(homeDir);
    return { actualDir: homeDir, entries };
  }
}

async function runFmDownload(
  filePath: string,
  protocolVersion: number,
  session: IOStreamSession,
  signal: AbortSignal
): Promise<void> {
  let fh: fs.promises.FileHandle | null = null;
  try {
    const st = await fs.promises.stat(filePath);
    if (!st.isFile()) {
      await session.send(encodeFmError('requested path is not a regular file'));
      return;
    }

    const fileSize = BigInt(st.size);
    if (protocolVersion === 1 && fileSize === 0n) {
      await session.send(encodeFmError('requested file is empty'));
      return;
    }

    fh = await fs.promises.open(filePath, 'r');
    await session.send(encodeFmDownloadStart(fileSize));

    const chunkCap = protocolVersion === 2 ? FM_V2_DATA_CHUNK_MAX : FM_MAX_FRAME_SIZE;
    const buf = Buffer.alloc(chunkCap);
    let sent = 0n;

    while (sent < fileSize) {
      if (signal.aborted) return;
      const remaining = fileSize - sent;
      const want = remaining < BigInt(chunkCap) ? Number(remaining) : chunkCap;
      let filled = 0;
      while (filled < want) {
        const { bytesRead } = await fh.read(buf, filled, want - filled, Number(sent) + filled);
        if (bytesRead === 0) {
          await session.send(encodeFmError('unexpected EOF during file download'));
          return;
        }
        filled += bytesRead;
      }

      const slice = Buffer.from(buf.subarray(0, filled));
      if (protocolVersion === 2) {
        await session.send(encodeFmV2DownloadChunk(slice));
      } else {
        await session.send(slice);
      }
      sent += BigInt(filled);
    }

    if (protocolVersion === 2) {
      await session.send(encodeFmV2DownloadEnd(sent));
    }
  } catch (err) {
    await session
      .send(encodeFmError(err instanceof Error ? err.message : String(err)))
      .catch(() => {});
  } finally {
    if (fh) {
      await fh.close().catch(() => {});
    }
  }
}

export async function handleFM(
  task: TaskRequest,
  config: ResolvedAgentConfig,
  deps: IOStreamTaskDeps
): Promise<void> {
  if (config.disable_command_execute) {
    return;
  }

  let streamId = '';
  try {
    const parsed = JSON.parse(task.data) as Record<string, unknown>;
    const rawId = getFieldCI(parsed, 'StreamID', 'stream_id', 'streamId');
    if (typeof rawId === 'string') streamId = rawId.trim();
  } catch {
    return;
  }
  if (!streamId) return;

  const grpcStream = deps.client.IOStream(deps.createMetadata());
  const session = new IOStreamSession(grpcStream, streamId, {
    keepaliveIntervalMs: deps.keepaliveIntervalMs,
  });

  const downloadAbort = new AbortController();
  const activeDownloads = new Set<Promise<void>>();

  const onAbort = () => {
    downloadAbort.abort();
    session.abort();
  };
  if (deps.signal.aborted) {
    session.abort();
    return;
  }
  deps.signal.addEventListener('abort', onAbort, { once: true });

  let protocolVersion = 1;

  try {
    await session.attach(true);

    while (true) {
      const frame = await session.readFrame();
      if (frame === null) break;

      const opcode = frame[0];

      if (opcode === CMD_HELLO) {
        if (frame.length < 2) {
          await session.send(encodeFmError('data is invalid'));
          continue;
        }
        const peerVersion = frame[1];
        protocolVersion = peerVersion >= 2 ? 2 : 1;
        await session.send(encodeFmHello(protocolVersion));
      } else if (opcode === CMD_LIST) {
        const reqPath = frame.subarray(1).toString('utf8');
        try {
          const { actualDir, entries } = await readDirectoryWithHomeFallback(reqPath);
          if (protocolVersion === 2) {
            const pages = encodeFmV2ListPages(actualDir, entries);
            for (const page of pages) {
              await session.send(page);
            }
          } else {
            await session.send(encodeFmV1List(actualDir, entries));
          }
        } catch (err) {
          await session.send(
            encodeFmError(err instanceof Error ? err.message : String(err))
          );
        }
      } else if (opcode === CMD_DOWNLOAD) {
        const reqPath = frame.subarray(1).toString('utf8');
        if (!reqPath) {
          await session.send(encodeFmError('data is invalid'));
          continue;
        }
        const ver = protocolVersion;
        const job = runFmDownload(reqPath, ver, session, downloadAbort.signal).finally(() => {
          activeDownloads.delete(job);
        });
        activeDownloads.add(job);
      } else if (opcode === CMD_UPLOAD) {
        if (frame.length < 9) {
          await session.send(encodeFmError('data is invalid'));
          continue;
        }
        const fileSize = frame.readBigUInt64BE(1);
        const filePath = frame.subarray(9).toString('utf8');

        let fh: fs.promises.FileHandle | null = null;
        let uploadErr: Error | null = null;

        if (!filePath) {
          uploadErr = new Error('data is invalid');
        } else {
          try {
            fh = await fs.promises.open(filePath, 'w');
          } catch (err) {
            uploadErr = err instanceof Error ? err : new Error(String(err));
          }
        }

        // CRITICAL: ALWAYS drain all fileSize bytes from incoming frames before sending NERR,
        // so upload body chunks are never misparsed as subsequent FM commands!
        let received = 0n;
        let streamEndedEarly = false;

        while (received < fileSize) {
          const chunk = await session.readFrame();
          if (chunk === null) {
            streamEndedEarly = true;
            break;
          }
          const remaining = fileSize - received;
          const slice =
            BigInt(chunk.length) > remaining
              ? chunk.subarray(0, Number(remaining))
              : chunk;
          received += BigInt(slice.length);

          if (fh && !uploadErr) {
            try {
              await fh.write(slice);
            } catch (err) {
              uploadErr = err instanceof Error ? err : new Error(String(err));
              await fh.close().catch(() => {});
              fh = null;
            }
          }
        }

        if (fh) {
          await fh.close().catch((err: unknown) => {
            if (!uploadErr) {
              uploadErr = err instanceof Error ? err : new Error(String(err));
            }
          });
          fh = null;
        }

        if (streamEndedEarly) {
          break;
        }

        if (uploadErr) {
          await session.send(encodeFmError(uploadErr.message));
        } else {
          await session.send(MAGIC_NZUP);
        }
      } else {
        await session.send(encodeFmError('data is invalid'));
      }
    }

    await Promise.allSettled(Array.from(activeDownloads));
    await session.closeGracefully(2000);
  } catch (err) {
    deps.logger?.debug(
      `FM stream ${streamId} error:`,
      err instanceof Error ? err.message : String(err)
    );
    downloadAbort.abort();
    await session.closeGracefully(500).catch(() => session.abort());
  } finally {
    deps.signal.removeEventListener('abort', onAbort);
  }
}

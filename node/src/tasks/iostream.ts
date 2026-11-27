import type * as grpc from '@grpc/grpc-js';
import type { ProtoIOStreamData } from '../proto.js';

export const IOSTREAM_ATTACH_MAGIC = Buffer.from([0xff, 0x05, 0xff, 0x05]);
export const DEFAULT_IOSTREAM_KEEPALIVE_MS = 30_000;
export const DEFAULT_IOSTREAM_CLOSE_GRACE_MS = 2_000;

export function encodeAttachFrame(streamId: string): Buffer {
  return Buffer.concat([IOSTREAM_ATTACH_MAGIC, Buffer.from(streamId, 'utf8')]);
}

/**
 * Case-insensitive JSON object property lookup for legacy IOStream payloads
 * (TerminalTask, TaskNAT, TaskFM, terminalWindowSize).
 */
export function getFieldCI(
  obj: Record<string, unknown>,
  ...candidates: string[]
): unknown {
  const lowerCandidates = new Set(candidates.map((c) => c.toLowerCase()));
  for (const [key, value] of Object.entries(obj)) {
    if (lowerCandidates.has(key.toLowerCase())) {
      return value;
    }
  }
  return undefined;
}

export interface IOStreamSessionOptions {
  keepaliveIntervalMs?: number;
}

/**
 * Manages a single Nezha IOStream bidirectional gRPC stream with:
 * - mandatory FF 05 FF 05 || UTF-8(stream_id) attach handshake
 * - serialized write queue (no concurrent Send races)
 * - 30-second empty keepalive heartbeat
 * - incoming frame queue that skips empty keepalive frames
 * - graceful CloseSend() + remote drain before cancel()
 */
export class IOStreamSession {
  private readonly incoming: Buffer[] = [];
  private readonly waiters: Array<(buf: Buffer | null) => void> = [];
  private remoteEnded = false;
  private endSent = false;
  private closed = false;
  private keepaliveTimer: ReturnType<typeof setInterval> | null = null;
  private writeChain: Promise<void> = Promise.resolve();
  private readonly remoteEndPromise: Promise<void>;
  private resolveRemoteEnd!: () => void;

  constructor(
    private readonly stream: grpc.ClientDuplexStream<ProtoIOStreamData, ProtoIOStreamData>,
    public readonly streamId: string,
    private readonly options: IOStreamSessionOptions = {}
  ) {
    this.remoteEndPromise = new Promise<void>((resolve) => {
      this.resolveRemoteEnd = resolve;
    });

    this.stream.on('data', (msg: ProtoIOStreamData) => {
      const buf = msg?.data
        ? Buffer.isBuffer(msg.data)
          ? msg.data
          : Buffer.from(msg.data)
        : Buffer.alloc(0);

      if (this.waiters.length > 0) {
        const waiter = this.waiters.shift()!;
        waiter(buf);
      } else {
        this.incoming.push(buf);
      }
    });

    const markRemoteEnded = () => {
      if (this.remoteEnded) return;
      this.remoteEnded = true;
      this.resolveRemoteEnd();
      while (this.waiters.length > 0) {
        const waiter = this.waiters.shift()!;
        waiter(null);
      }
    };

    this.stream.on('end', markRemoteEnded);
    this.stream.on('close', () => {
      this.closed = true;
      markRemoteEnded();
    });
    this.stream.on('error', () => {
      markRemoteEnded();
    });
  }

  async attach(startKeepalive = true): Promise<void> {
    await this.send(encodeAttachFrame(this.streamId));
    if (startKeepalive) {
      this.startKeepalive();
    }
  }

  startKeepalive(): void {
    if (this.keepaliveTimer !== null || this.endSent || this.closed) return;
    const interval = this.options.keepaliveIntervalMs ?? DEFAULT_IOSTREAM_KEEPALIVE_MS;
    if (interval <= 0) return;
    this.keepaliveTimer = setInterval(() => {
      if (this.endSent || this.closed) return;
      void this.send(Buffer.alloc(0)).catch(() => {});
    }, interval);
    if (typeof this.keepaliveTimer.unref === 'function') {
      this.keepaliveTimer.unref();
    }
  }

  stopKeepalive(): void {
    if (this.keepaliveTimer !== null) {
      clearInterval(this.keepaliveTimer);
      this.keepaliveTimer = null;
    }
  }

  /** Serialized send; guarantees keepalive frames never interleave concurrently with data frames. */
  send(data: Buffer): Promise<void> {
    const task = this.writeChain.then(() => this.writeOne(data));
    this.writeChain = task.catch(() => {});
    return task;
  }

  private writeOne(data: Buffer): Promise<void> {
    if (this.endSent || this.closed) {
      return Promise.reject(new Error('IOStream is closed for writing'));
    }
    return new Promise<void>((resolve, reject) => {
      let settled = false;
      const done = (err?: Error) => {
        if (settled) return;
        settled = true;
        cleanup();
        if (err) reject(err);
        else resolve();
      };

      const onError = (err: Error) => done(err);
      const onClose = () => done(new Error('IOStream closed during write'));
      const onDrain = () => done();

      const cleanup = () => {
        this.stream.off('error', onError);
        this.stream.off('close', onClose);
        this.stream.off('drain', onDrain);
      };

      this.stream.once('error', onError);
      this.stream.once('close', onClose);

      try {
        const ok = this.stream.write({ data }, (err?: Error | null) => {
          if (err) done(err);
          else if (ok) done();
        });
        if (!ok) {
          this.stream.once('drain', onDrain);
        }
      } catch (err) {
        done(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  private readRawFrame(): Promise<Buffer | null> {
    if (this.incoming.length > 0) {
      return Promise.resolve(this.incoming.shift()!);
    }
    if (this.remoteEnded) {
      return Promise.resolve(null);
    }
    return new Promise<Buffer | null>((resolve) => {
      this.waiters.push(resolve);
    });
  }

  /** Reads next non-empty frame (silently skipping 0-byte keepalives), or null on EOF/error. */
  async readFrame(): Promise<Buffer | null> {
    while (true) {
      const frame = await this.readRawFrame();
      if (frame === null) return null;
      if (frame.length === 0) continue;
      return frame;
    }
  }

  async closeSend(flushTimeoutMs = DEFAULT_IOSTREAM_CLOSE_GRACE_MS): Promise<void> {
    this.stopKeepalive();
    if (this.endSent) return;

    await Promise.race([
      this.writeChain.catch(() => {}),
      new Promise<void>((r) => setTimeout(r, flushTimeoutMs)),
    ]);

    this.endSent = true;
    try {
      this.stream.end();
    } catch {
      // ignore if already ended
    }
  }

  async drainRemote(timeoutMs = DEFAULT_IOSTREAM_CLOSE_GRACE_MS): Promise<void> {
    if (this.remoteEnded) return;
    await Promise.race([
      this.remoteEndPromise,
      new Promise<void>((r) => setTimeout(r, timeoutMs)),
    ]);
  }

  /**
   * Graceful close ordering per SPEC §6.1:
   * stop keepalive -> flush writes -> CloseSend() -> drain peer EOF -> cancel if still open.
   */
  async closeGracefully(drainTimeoutMs = DEFAULT_IOSTREAM_CLOSE_GRACE_MS): Promise<void> {
    await this.closeSend(DEFAULT_IOSTREAM_CLOSE_GRACE_MS);
    await this.drainRemote(drainTimeoutMs);
    if (!this.closed && !this.remoteEnded) {
      try {
        this.stream.cancel();
      } catch {
        // ignore
      }
    }
  }

  abort(): void {
    this.stopKeepalive();
    this.endSent = true;
    if (!this.closed) {
      try {
        this.stream.cancel();
      } catch {
        // ignore
      }
    }
  }
}

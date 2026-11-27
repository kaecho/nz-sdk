import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as grpc from '@grpc/grpc-js';
import {
  IOSTREAM_ATTACH_MAGIC,
  loadNezhaProto,
  type ProtoGeoIP,
  type ProtoHost,
  type ProtoIOStreamData,
  type ProtoReceipt,
  type ProtoState,
  type ProtoTask,
  type ProtoTaskResult,
  type ProtoUint64Receipt,
} from '../src/index.js';

export interface RecordedAuthHeaders {
  method: string;
  host: string;
  clientSecretHyphen: string | undefined;
  clientUuidHyphen: string | undefined;
  clientSecretUnderscore: string | undefined;
  clientUuidUnderscore: string | undefined;
}

export interface MockServerOptions {
  expectedSecret?: string;
  expectedUuid?: string;
  dashboardBootTime?: bigint;
  countryCode?: string;
  tls?: { cert: Buffer; key: Buffer };
}

export interface ServerIOStreamHandle {
  streamId: string;
  firstFrame: Buffer;
  frames: Buffer[];
  send(data: Buffer): void;
  readNext(timeoutMs?: number): Promise<Buffer | null>;
  end(): void;
  waitClosed(timeoutMs?: number): Promise<void>;
}

export function generateSelfSignedCert(commonName = 'localhost'): {
  cert: Buffer;
  key: Buffer;
  notAfter: Date;
} {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nz-sdk-cert-'));
  const keyPath = path.join(tmpDir, 'key.pem');
  const certPath = path.join(tmpDir, 'cert.pem');
  try {
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '30',
        '-nodes',
        '-subj',
        `/CN=${commonName}`,
        '-addext',
        'subjectAltName=DNS:localhost,IP:127.0.0.1',
      ],
      { stdio: 'pipe' }
    );
    const cert = fs.readFileSync(certPath);
    const key = fs.readFileSync(keyPath);
    const endDateOut = execFileSync(
      'openssl',
      ['x509', '-in', certPath, '-noout', '-enddate'],
      { encoding: 'utf8' }
    );
    const m = endDateOut.match(/notAfter=(.+)/);
    const notAfter = m ? new Date(m[1].trim()) : new Date(Date.now() + 30 * 86400_000);
    return { cert, key, notAfter };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export class MockNezhaServer {
  private readonly server: grpc.Server;
  public address = '';
  public expectedSecret?: string;
  public expectedUuid?: string;
  public dashboardBootTime: bigint;
  public countryCode: string;

  public readonly authLogs: RecordedAuthHeaders[] = [];
  public readonly receivedHosts: ProtoHost[] = [];
  public readonly receivedStates: ProtoState[] = [];
  public readonly receivedGeoIPs: ProtoGeoIP[] = [];
  public readonly receivedTaskResults: ProtoTaskResult[] = [];
  public stateStreamCount = 0;
  public taskStreamCount = 0;

  private activeTaskStream: grpc.ServerDuplexStream<ProtoTaskResult, ProtoTask> | null = null;
  private activeStateStream: grpc.ServerDuplexStream<ProtoState, ProtoReceipt> | null = null;
  private readonly taskResultWaiters = new Map<string, (res: ProtoTaskResult) => void>();
  private readonly taskStreamReadyWaiters: Array<() => void> = [];
  private readonly ioStreamHandlers = new Map<string, (handle: ServerIOStreamHandle) => void>();
  private readonly ioStreamEarlyHandles = new Map<string, ServerIOStreamHandle>();

  constructor(options: MockServerOptions = {}) {
    this.expectedSecret = options.expectedSecret;
    this.expectedUuid = options.expectedUuid;
    this.dashboardBootTime = options.dashboardBootTime ?? 1700000000n;
    this.countryCode = options.countryCode ?? 'US';

    this.server = new grpc.Server();
    const { NezhaService } = loadNezhaProto();

    this.server.addService(NezhaService.service, {
      ReportSystemInfo: (
        call: grpc.ServerUnaryCall<ProtoHost, ProtoReceipt>,
        callback: grpc.sendUnaryData<ProtoReceipt>
      ) => {
        if (!this.checkAuth('ReportSystemInfo', call.getHost(), call.metadata, callback)) return;
        this.receivedHosts.push(call.request);
        callback(null, { proced: true });
      },

      ReportSystemInfo2: (
        call: grpc.ServerUnaryCall<ProtoHost, ProtoUint64Receipt>,
        callback: grpc.sendUnaryData<ProtoUint64Receipt>
      ) => {
        if (!this.checkAuth('ReportSystemInfo2', call.getHost(), call.metadata, callback)) return;
        this.receivedHosts.push(call.request);
        callback(null, { data: this.dashboardBootTime.toString() });
      },

      ReportGeoIP: (
        call: grpc.ServerUnaryCall<ProtoGeoIP, ProtoGeoIP>,
        callback: grpc.sendUnaryData<ProtoGeoIP>
      ) => {
        if (!this.checkAuth('ReportGeoIP', call.getHost(), call.metadata, callback)) return;
        this.receivedGeoIPs.push(call.request);
        callback(null, {
          use6: false,
          ip: null,
          country_code: this.countryCode,
          dashboard_boot_time: this.dashboardBootTime.toString(),
        });
      },

      ReportSystemState: (
        call: grpc.ServerDuplexStream<ProtoState, ProtoReceipt>
      ) => {
        if (!this.checkStreamAuth('ReportSystemState', call)) return;
        this.stateStreamCount += 1;
        this.activeStateStream = call;

        call.on('data', (state: ProtoState) => {
          this.receivedStates.push(state);
          call.write({ proced: true });
        });
        call.on('end', () => {
          if (this.activeStateStream === call) this.activeStateStream = null;
          call.end();
        });
        call.on('error', () => {
          if (this.activeStateStream === call) this.activeStateStream = null;
        });
      },

      RequestTask: (
        call: grpc.ServerDuplexStream<ProtoTaskResult, ProtoTask>
      ) => {
        if (!this.checkStreamAuth('RequestTask', call)) return;
        this.taskStreamCount += 1;
        this.activeTaskStream = call;

        while (this.taskStreamReadyWaiters.length > 0) {
          this.taskStreamReadyWaiters.shift()!();
        }

        call.on('data', (res: ProtoTaskResult) => {
          this.receivedTaskResults.push(res);
          const waiter = this.taskResultWaiters.get(res.id);
          if (waiter) {
            this.taskResultWaiters.delete(res.id);
            waiter(res);
          }
        });
        call.on('end', () => {
          if (this.activeTaskStream === call) this.activeTaskStream = null;
          call.end();
        });
        call.on('error', () => {
          if (this.activeTaskStream === call) this.activeTaskStream = null;
        });
      },

      IOStream: (
        call: grpc.ServerDuplexStream<ProtoIOStreamData, ProtoIOStreamData>
      ) => {
        if (!this.checkStreamAuth('IOStream', call)) return;

        let attached = false;
        const incoming: Buffer[] = [];
        const waiters: Array<(buf: Buffer | null) => void> = [];
        let ended = false;
        let resolveClosed!: () => void;
        const closedPromise = new Promise<void>((r) => {
          resolveClosed = r;
        });

        const finishIncoming = () => {
          if (ended) return;
          ended = true;
          resolveClosed();
          while (waiters.length > 0) {
            waiters.shift()!(null);
          }
        };

        let handle: ServerIOStreamHandle | null = null;

        call.on('data', (msg: ProtoIOStreamData) => {
          const buf = msg?.data
            ? Buffer.isBuffer(msg.data)
              ? msg.data
              : Buffer.from(msg.data)
            : Buffer.alloc(0);

          if (!attached) {
            attached = true;
            let streamId = '';
            if (
              buf.length >= 4 &&
              buf.subarray(0, 4).equals(IOSTREAM_ATTACH_MAGIC)
            ) {
              streamId = buf.subarray(4).toString('utf8');
            }
            handle = {
              streamId,
              firstFrame: buf,
              frames: [buf],
              send(data: Buffer) {
                call.write({ data });
              },
              readNext(timeoutMs = 5000): Promise<Buffer | null> {
                if (incoming.length > 0) {
                  return Promise.resolve(incoming.shift()!);
                }
                if (ended) {
                  return Promise.resolve(null);
                }
                return new Promise<Buffer | null>((resolve) => {
                  const timer = setTimeout(() => {
                    const idx = waiters.indexOf(onVal);
                    if (idx >= 0) waiters.splice(idx, 1);
                    resolve(null);
                  }, timeoutMs);
                  const onVal = (v: Buffer | null) => {
                    clearTimeout(timer);
                    resolve(v);
                  };
                  waiters.push(onVal);
                });
              },
              end() {
                call.end();
              },
              waitClosed(timeoutMs = 5000): Promise<void> {
                return Promise.race([
                  closedPromise,
                  new Promise<void>((r) => setTimeout(r, timeoutMs)),
                ]);
              },
            };

            const cb = this.ioStreamHandlers.get(streamId);
            if (cb) {
              this.ioStreamHandlers.delete(streamId);
              cb(handle);
            } else {
              this.ioStreamEarlyHandles.set(streamId, handle);
            }
            return;
          }

          if (handle) {
            handle.frames.push(buf);
          }
          if (waiters.length > 0) {
            waiters.shift()!(buf);
          } else {
            incoming.push(buf);
          }
        });

        call.on('end', () => {
          finishIncoming();
          call.end();
        });
        call.on('error', () => {
          finishIncoming();
        });
        call.on('cancelled', () => {
          finishIncoming();
        });
      },
    });
  }

  private recordHeaders(
    method: string,
    host: string,
    metadata: grpc.Metadata
  ): RecordedAuthHeaders {
    const getFirst = (key: string): string | undefined => {
      const vals = metadata.get(key);
      return vals.length > 0 ? String(vals[0]) : undefined;
    };
    const rec: RecordedAuthHeaders = {
      method,
      host,
      clientSecretHyphen: getFirst('client-secret'),
      clientUuidHyphen: getFirst('client-uuid'),
      clientSecretUnderscore: getFirst('client_secret'),
      clientUuidUnderscore: getFirst('client_uuid'),
    };
    this.authLogs.push(rec);
    return rec;
  }

  private isAuthorized(rec: RecordedAuthHeaders): boolean {
    const secret = rec.clientSecretHyphen ?? rec.clientSecretUnderscore;
    const uuid = rec.clientUuidHyphen ?? rec.clientUuidUnderscore;
    if (this.expectedSecret && secret !== this.expectedSecret) return false;
    if (this.expectedUuid && uuid !== this.expectedUuid) return false;
    return Boolean(secret && uuid);
  }

  private checkAuth<Res>(
    method: string,
    host: string,
    metadata: grpc.Metadata,
    callback: grpc.sendUnaryData<Res>
  ): boolean {
    const rec = this.recordHeaders(method, host, metadata);
    if (!this.isAuthorized(rec)) {
      callback({
        code: grpc.status.UNAUTHENTICATED,
        message: 'invalid credentials',
      } as grpc.ServiceError);
      return false;
    }
    return true;
  }

  private checkStreamAuth<Req, Res>(
    method: string,
    call: grpc.ServerDuplexStream<Req, Res>
  ): boolean {
    const rec = this.recordHeaders(method, call.getHost(), call.metadata);
    if (!this.isAuthorized(rec)) {
      call.emit('error', {
        code: grpc.status.UNAUTHENTICATED,
        message: 'invalid credentials',
      });
      call.end();
      return false;
    }
    return true;
  }

  async start(tls?: { cert: Buffer; key: Buffer }): Promise<string> {
    const creds = tls
      ? grpc.ServerCredentials.createSsl(null, [
          { cert_chain: tls.cert, private_key: tls.key },
        ])
      : grpc.ServerCredentials.createInsecure();

    const port = await new Promise<number>((resolve, reject) => {
      this.server.bindAsync('127.0.0.1:0', creds, (err, boundPort) => {
        if (err) reject(err);
        else resolve(boundPort);
      });
    });
    this.address = `127.0.0.1:${port}`;
    return this.address;
  }

  async stop(): Promise<void> {
    await new Promise<void>((resolve) => {
      this.server.tryShutdown(() => resolve());
    });
  }

  forceStop(): void {
    this.server.forceShutdown();
  }

  async waitForTaskStream(timeoutMs = 5000): Promise<void> {
    if (this.activeTaskStream) return;
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error('Timed out waiting for RequestTask stream')),
        timeoutMs
      );
      this.taskStreamReadyWaiters.push(() => {
        clearTimeout(timer);
        resolve();
      });
    });
  }

  async dispatchTaskAndWaitResult(
    task: { id: bigint | number; type: number; data: string },
    timeoutMs = 10_000
  ): Promise<ProtoTaskResult> {
    await this.waitForTaskStream(timeoutMs);
    const idStr = task.id.toString();
    const resPromise = new Promise<ProtoTaskResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.taskResultWaiters.delete(idStr);
        reject(new Error(`Timed out waiting for TaskResult id=${idStr}`));
      }, timeoutMs);
      this.taskResultWaiters.set(idStr, (res) => {
        clearTimeout(timer);
        resolve(res);
      });
    });

    this.activeTaskStream!.write({
      id: idStr,
      type: String(task.type),
      data: task.data,
    });
    return resPromise;
  }

  async dispatchTask(task: { id: bigint | number; type: number; data: string }): Promise<void> {
    await this.waitForTaskStream();
    this.activeTaskStream!.write({
      id: task.id.toString(),
      type: String(task.type),
      data: task.data,
    });
  }

  waitForIOStream(streamId: string, timeoutMs = 5000): Promise<ServerIOStreamHandle> {
    const existing = this.ioStreamEarlyHandles.get(streamId);
    if (existing) {
      this.ioStreamEarlyHandles.delete(streamId);
      return Promise.resolve(existing);
    }
    return new Promise<ServerIOStreamHandle>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.ioStreamHandlers.delete(streamId);
        reject(new Error(`Timed out waiting for IOStream stream_id=${streamId}`));
      }, timeoutMs);
      this.ioStreamHandlers.set(streamId, (handle) => {
        clearTimeout(timer);
        resolve(handle);
      });
    });
  }

  abortStateStream(): void {
    const stream = this.activeStateStream;
    if (stream) {
      this.activeStateStream = null;
      stream.emit('error', {
        code: grpc.status.ABORTED,
        message: 'state stream superseded',
      });
      stream.end();
    }
  }

  abortTaskStream(): void {
    const stream = this.activeTaskStream;
    if (stream) {
      this.activeTaskStream = null;
      stream.emit('error', {
        code: grpc.status.UNAVAILABLE,
        message: 'task stream closed',
      });
      stream.end();
    }
  }
}

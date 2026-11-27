import { EventEmitter } from 'node:events';
import type * as grpc from '@grpc/grpc-js';
import { validateConfig } from './config.js';
import { DefaultSystemCollector, GeoIPState } from './metrics/index.js';
import {
  createAuthMetadata,
  createStealthNezhaConnection,
  decodeTask,
  encodeGeoIP,
  encodeHost,
  encodeState,
  encodeTaskResult,
  toBigInt,
  type NezhaServiceClient,
  type ProtoGeoIP,
  type ProtoReceipt,
  type ProtoState,
  type ProtoTask,
  type ProtoTaskResult,
  type ProtoUint64Receipt,
  type StealthNezhaConnection,
} from './proto.js';
import { DoHResolver } from './transport/index.js';
import {
  ConfigReloadController,
  dispatchIOStreamTask,
  dispatchStandardTask,
  isInlineTask,
  isIOStreamTask,
} from './tasks/index.js';
import type {
  AgentConfig,
  GeoIPInfo,
  HostInfo,
  HostState,
  Logger,
  NezhaAgentEvents,
  NezhaAgentOptions,
  ResolvedAgentConfig,
  SystemCollector,
  TaskRequest,
  TaskResponse,
} from './types.js';

const HOST_REFRESH_INTERVAL_MS = 10 * 60 * 1000; // 10 minutes
const UNARY_RPC_TIMEOUT_MS = 10_000;
const SESSION_TEARDOWN_GRACE_MS = 10_000;

function createDefaultLogger(isDebug: () => boolean): Logger {
  return {
    debug(msg: string, ...args: unknown[]) {
      if (isDebug()) console.debug(`[nz-sdk] [DEBUG] ${msg}`, ...args);
    },
    info(msg: string, ...args: unknown[]) {
      console.info(`[nz-sdk] [INFO] ${msg}`, ...args);
    },
    warn(msg: string, ...args: unknown[]) {
      console.warn(`[nz-sdk] [WARN] ${msg}`, ...args);
    },
    error(msg: string, ...args: unknown[]) {
      console.error(`[nz-sdk] [ERROR] ${msg}`, ...args);
    },
  };
}

function sleepInterruptible(ms: number, signal: AbortSignal): Promise<void> {
  if (ms <= 0 || signal.aborted) return Promise.resolve();
  return new Promise<void>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

class StreamWriteSerializer<T> {
  private chain: Promise<void> = Promise.resolve();
  private closed = false;

  constructor(private readonly stream: grpc.ClientDuplexStream<T, unknown>) {}

  send(payload: T): Promise<void> {
    if (this.closed) {
      return Promise.reject(new Error('stream closed for writing'));
    }
    const op = this.chain.then(
      () =>
        new Promise<void>((resolve, reject) => {
          if (this.closed) {
            reject(new Error('stream closed for writing'));
            return;
          }
          let settled = false;
          const finish = (err?: Error) => {
            if (settled) return;
            settled = true;
            this.stream.off('error', onError);
            this.stream.off('close', onClose);
            this.stream.off('drain', onDrain);
            if (err) reject(err);
            else resolve();
          };
          const onError = (err: Error) => finish(err);
          const onClose = () => finish(new Error('stream closed during write'));
          const onDrain = () => finish();

          this.stream.once('error', onError);
          this.stream.once('close', onClose);

          try {
            const ok = this.stream.write(payload, (err?: Error | null) => {
              if (err) finish(err);
              else if (ok) finish();
            });
            if (!ok) {
              this.stream.once('drain', onDrain);
            }
          } catch (err) {
            finish(err instanceof Error ? err : new Error(String(err)));
          }
        })
    );
    this.chain = op.catch(() => {});
    return op;
  }

  async flushAndEnd(graceMs = 2000): Promise<void> {
    this.closed = true;
    await Promise.race([
      this.chain.catch(() => {}),
      new Promise<void>((r) => setTimeout(r, graceMs)),
    ]);
    try {
      this.stream.end();
    } catch {
      // ignore
    }
  }
}

export declare interface NezhaAgent {
  on<K extends keyof NezhaAgentEvents>(
    event: K,
    listener: (...args: NezhaAgentEvents[K]) => void
  ): this;
  once<K extends keyof NezhaAgentEvents>(
    event: K,
    listener: (...args: NezhaAgentEvents[K]) => void
  ): this;
  off<K extends keyof NezhaAgentEvents>(
    event: K,
    listener: (...args: NezhaAgentEvents[K]) => void
  ): this;
  addListener<K extends keyof NezhaAgentEvents>(
    event: K,
    listener: (...args: NezhaAgentEvents[K]) => void
  ): this;
  removeListener<K extends keyof NezhaAgentEvents>(
    event: K,
    listener: (...args: NezhaAgentEvents[K]) => void
  ): this;
  emit<K extends keyof NezhaAgentEvents>(
    event: K,
    ...args: NezhaAgentEvents[K]
  ): boolean;
}

export class NezhaAgent extends EventEmitter {
  private readonly collector: SystemCollector;
  private readonly options: NezhaAgentOptions;
  private readonly logger: Logger;
  private readonly reloadController: ConfigReloadController;
  private readonly geoipState = new GeoIPState();
  private dohResolver: DoHResolver;

  private started = false;
  private stopping = false;
  private connected = false;
  private prevDashboardBootTime = 0n;

  private loopAbort: AbortController | null = null;
  private sessionReloadAbort: AbortController | null = null;
  private reloadRequested = false;
  private loopPromise: Promise<void> | null = null;

  constructor(config: AgentConfig, options: NezhaAgentOptions = {}) {
    super();
    const resolved = validateConfig(config);
    this.options = options;
    this.collector = options.collector ?? new DefaultSystemCollector();

    this.logger =
      options.logger ??
      createDefaultLogger(() =>
        this.reloadController ? this.reloadController.getConfig().debug : resolved.debug
      );

    this.dohResolver = this.createDohResolver(resolved);

    this.reloadController = new ConfigReloadController({
      initialConfig: resolved,
      onConfigSave: options.onConfigSave,
      onReloadCommitted: (nextConfig) => {
        this.dohResolver = this.createDohResolver(nextConfig);
        this.geoipState.resetForDashboardRestart();
        this.emit('configReload', nextConfig);
        this.triggerSessionReload();
      },
      logger: this.logger,
    });
  }

  private createDohResolver(cfg: ResolvedAgentConfig): DoHResolver {
    return new DoHResolver({
      servers: cfg.doh_servers,
      fallbackSystemDns: cfg.doh_fallback_system_dns,
      rootCertificates: cfg.rootCertificates,
      logger: this.logger,
    });
  }

  getConfig(): ResolvedAgentConfig {
    return this.reloadController.getConfig();
  }

  isConnected(): boolean {
    return this.connected;
  }

  getDashboardBootTime(): bigint {
    return this.prevDashboardBootTime;
  }

  async collectHost(): Promise<HostInfo> {
    return this.collector.collectHost(this.getConfig());
  }

  async collectState(): Promise<HostState> {
    return this.collector.collectState(this.getConfig());
  }

  async start(): Promise<void> {
    if (this.started) {
      return;
    }
    this.started = true;
    this.stopping = false;
    this.loopAbort = new AbortController();
    this.loopPromise = this.runSupervisorLoop(this.loopAbort.signal);
  }

  async stop(timeoutMs = SESSION_TEARDOWN_GRACE_MS): Promise<void> {
    if (!this.started) {
      return;
    }
    this.stopping = true;
    this.reloadController.cancelPending();
    this.loopAbort?.abort();
    this.sessionReloadAbort?.abort();

    if (this.loopPromise) {
      await Promise.race([
        this.loopPromise.catch(() => {}),
        new Promise<void>((r) => setTimeout(r, timeoutMs)),
      ]);
      this.loopPromise = null;
    }
    this.started = false;
    this.connected = false;
  }

  private triggerSessionReload(): void {
    this.reloadRequested = true;
    this.sessionReloadAbort?.abort();
  }

  private emitError(err: Error): void {
    if (this.listenerCount('error') > 0) {
      this.emit('error', err);
    }
  }

  private async runSupervisorLoop(stopSignal: AbortSignal): Promise<void> {
    while (!this.stopping && !stopSignal.aborted) {
      this.reloadRequested = false;
      const sessionAbort = new AbortController();
      this.sessionReloadAbort = sessionAbort;

      const onStop = () => sessionAbort.abort();
      stopSignal.addEventListener('abort', onStop, { once: true });

      try {
        await this.runSingleSession(sessionAbort);
      } catch (err) {
        const error = err instanceof Error ? err : new Error(String(err));
        this.logger.warn(`Session ended with error: ${error.message}`);
        this.emitError(error);
      } finally {
        stopSignal.removeEventListener('abort', onStop);
        if (this.sessionReloadAbort === sessionAbort) {
          this.sessionReloadAbort = null;
        }
      }

      if (this.stopping || stopSignal.aborted) {
        break;
      }

      // Immediately reconnect if woken by a committed config reload; otherwise sleep reconnectDelayMs
      if (!this.reloadRequested) {
        const delayMs = this.getConfig().reconnectDelayMs;
        this.logger.debug(`Reconnecting in ${delayMs}ms...`);
        await sleepInterruptible(delayMs, stopSignal);
      }
    }
  }

  private callReportSystemInfo2(
    client: NezhaServiceClient,
    host: HostInfo,
    config: ResolvedAgentConfig
  ): Promise<bigint> {
    const metadata = createAuthMetadata(config.client_secret, config.uuid);
    const deadline = new Date(Date.now() + UNARY_RPC_TIMEOUT_MS);
    return new Promise<bigint>((resolve, reject) => {
      client.ReportSystemInfo2(
        encodeHost(host),
        metadata,
        { deadline },
        (err, response?: ProtoUint64Receipt) => {
          if (err) {
            reject(err);
            return;
          }
          resolve(toBigInt(response?.data));
        }
      );
    });
  }

  private callReportGeoIP(
    client: NezhaServiceClient,
    geo: GeoIPInfo,
    config: ResolvedAgentConfig
  ): Promise<{ countryCode: string; dashboardBootTime: bigint }> {
    const metadata = createAuthMetadata(config.client_secret, config.uuid);
    const deadline = new Date(Date.now() + UNARY_RPC_TIMEOUT_MS);
    return new Promise((resolve, reject) => {
      client.ReportGeoIP(
        encodeGeoIP(geo),
        metadata,
        { deadline },
        (err, response?: ProtoGeoIP) => {
          if (err) {
            reject(err);
            return;
          }
          resolve({
            countryCode: response?.country_code ?? '',
            dashboardBootTime: toBigInt(response?.dashboard_boot_time),
          });
        }
      );
    });
  }

  private async runSingleSession(sessionAbort: AbortController): Promise<void> {
    // 1. Snapshot connection tuple atomically so credentials & TLS mode match one config generation
    const snapshot = this.getConfig();

    let conn: StealthNezhaConnection | null = null;
    let client: NezhaServiceClient | null = null;
    let stateStream: grpc.ClientDuplexStream<ProtoState, ProtoReceipt> | null = null;
    let taskStream: grpc.ClientDuplexStream<ProtoTaskResult, ProtoTask> | null = null;
    let stateSerializer: StreamWriteSerializer<ProtoState> | null = null;
    let taskSerializer: StreamWriteSerializer<ProtoTaskResult> | null = null;
    let sessionErr: Error | undefined;

    const activeIOStreamTasks = new Set<Promise<void>>();
    const activeStandardTasks = new Set<Promise<void>>();
    const backgroundJobs = new Set<Promise<void>>();

    let hostRefreshInFlight = false;
    let geoipInFlight = false;
    let lastHostReportAtMs = 0;

    try {
      // 2. Collect initial Host metrics BEFORE starting the 10s ReportSystemInfo2 RPC timeout!
      const initialHost = await this.collector.collectHost(snapshot);
      if (sessionAbort.signal.aborted) {
        return;
      }

      // 3. Establish transport (DoH + Loopback TLS bridge when active) and call unary ReportSystemInfo2 with 10s deadline
      conn = await createStealthNezhaConnection(snapshot, this.dohResolver, this.logger);
      client = conn.client;
      if (sessionAbort.signal.aborted) {
        return;
      }

      let bootTime: bigint;
      try {
        bootTime = await this.callReportSystemInfo2(client, initialHost, snapshot);
      } catch (rpcErr) {
        if (conn.bridge?.lastError) {
          const baseMsg = rpcErr instanceof Error ? rpcErr.message : String(rpcErr);
          const wrapped = new Error(`${baseMsg} (${conn.bridge.lastError.message})`);
          (wrapped as { cause?: unknown }).cause = conn.bridge.lastError;
          throw wrapped;
        }
        throw rpcErr;
      }
      const keepGeoReported =
        this.geoipState.reported &&
        this.prevDashboardBootTime > 0n &&
        bootTime === this.prevDashboardBootTime;
      this.geoipState.reported = keepGeoReported;
      this.prevDashboardBootTime = bootTime;
      lastHostReportAtMs = Date.now();

      this.connected = true;
      this.emit('hostReported', initialHost, bootTime);
      this.emit('connected', { server: snapshot.server, dashboardBootTime: bootTime });

      if (sessionAbort.signal.aborted) {
        return;
      }

      // 4. Open bidi stream RequestTask()
      taskStream = client.RequestTask(
        createAuthMetadata(snapshot.client_secret, snapshot.uuid)
      );
      taskSerializer = new StreamWriteSerializer<ProtoTaskResult>(taskStream);

      // 5. Open bidi stream ReportSystemState()
      stateStream = client.ReportSystemState(
        createAuthMetadata(snapshot.client_secret, snapshot.uuid)
      );
      stateSerializer = new StreamWriteSerializer<ProtoState>(stateStream);

      // Helper: best-effort 10-minute host refresh (single-flight)
      const triggerHostRefresh = () => {
        if (hostRefreshInFlight || sessionAbort.signal.aborted) return;
        hostRefreshInFlight = true;
        const job = (async () => {
          try {
            const cfg = this.getConfig();
            // Collect BEFORE starting 10s RPC deadline
            const host = await this.collector.collectHost(cfg);
            if (sessionAbort.signal.aborted || !client) return;
            const newBoot = await this.callReportSystemInfo2(client, host, snapshot);
            lastHostReportAtMs = Date.now();
            if (this.prevDashboardBootTime > 0n && newBoot !== this.prevDashboardBootTime) {
              this.geoipState.resetForDashboardRestart();
            }
            this.prevDashboardBootTime = newBoot;
            this.emit('hostReported', host, newBoot);
          } catch (err) {
            this.logger.debug(
              `Periodic ReportSystemInfo2 failed: ${err instanceof Error ? err.message : String(err)}`
            );
          } finally {
            hostRefreshInFlight = false;
          }
        })().finally(() => backgroundJobs.delete(job));
        backgroundJobs.add(job);
      };

      // Helper: best-effort GeoIP sync (single-flight)
      const triggerGeoIPSync = () => {
        if (geoipInFlight || sessionAbort.signal.aborted) return;
        geoipInFlight = true;
        const job = (async () => {
          try {
            const cfg = this.getConfig();
            const probed = this.collector.collectGeoIP
              ? await this.collector.collectGeoIP(cfg)
              : null;
            if (sessionAbort.signal.aborted || !client) return;

            const decision = this.geoipState.evaluateProbe(probed, Date.now());
            if (!decision.shouldReport || !decision.payload) {
              return;
            }

            const resp = await this.callReportGeoIP(client, decision.payload, snapshot);
            if (resp.dashboardBootTime > 0n) {
              this.prevDashboardBootTime = resp.dashboardBootTime;
            }
            this.geoipState.recordSuccess(decision.payload, resp.countryCode, Date.now());
            this.emit('geoipReported', {
              ...decision.payload,
              country_code: resp.countryCode,
              dashboard_boot_time: resp.dashboardBootTime,
            });
          } catch (err) {
            this.logger.debug(
              `ReportGeoIP failed: ${err instanceof Error ? err.message : String(err)}`
            );
          } finally {
            geoipInFlight = false;
          }
        })().finally(() => backgroundJobs.delete(job));
        backgroundJobs.add(job);
      };

      // --- Task receive loop ---
      const taskLoop = new Promise<Error | undefined>((resolve) => {
        let done = false;
        const finish = (err?: Error) => {
          if (done) return;
          done = true;
          resolve(err);
        };

        let inlineChain: Promise<void> = Promise.resolve();

        taskStream!.on('data', (protoTask: ProtoTask) => {
          const task = decodeTask(protoTask);
          this.emit('task', task);

          if (isInlineTask(task.type)) {
            // ApplyConfig (13) and ServerTransferApply (14) MUST run inline/serialized
            inlineChain = inlineChain
              .then(async () => {
                if (sessionAbort.signal.aborted) return;
                const result = await dispatchStandardTask(task, {
                  getConfig: () => this.getConfig(),
                  reloadController: this.reloadController,
                  customHandlers: this.options.taskHandlers,
                  onUpgrade: (t) => this.emit('upgrade', t),
                });
                if (result && !sessionAbort.signal.aborted) {
                  await taskSerializer!.send(encodeTaskResult(result));
                  this.emit('taskResult', result);
                }
              })
              .catch((err) => {
                this.logger.warn(
                  `Inline task ${task.type} error: ${err instanceof Error ? err.message : String(err)}`
                );
              });
            return;
          }

          if (isIOStreamTask(task.type)) {
            // Custom handler override if explicitly registered
            const custom = this.options.taskHandlers?.[task.type as keyof typeof this.options.taskHandlers];
            const job = (async () => {
              if (custom) {
                const res = await custom(task, this.getConfig());
                if (res && !sessionAbort.signal.aborted) {
                  await taskSerializer!.send(encodeTaskResult(res));
                  this.emit('taskResult', res);
                }
                return;
              }
              if (!client) return;
              await dispatchIOStreamTask(task, this.getConfig(), {
                client,
                createMetadata: () =>
                  createAuthMetadata(snapshot.client_secret, snapshot.uuid),
                signal: sessionAbort.signal,
                logger: this.logger,
              });
            })()
              .catch((err) => {
                this.logger.debug(
                  `IOStream task ${task.type} error: ${err instanceof Error ? err.message : String(err)}`
                );
              })
              .finally(() => {
                activeIOStreamTasks.delete(job);
              });
            activeIOStreamTasks.add(job);
            return;
          }

          // Standard concurrent tasks
          const job = (async () => {
            try {
              const result = await dispatchStandardTask(task, {
                getConfig: () => this.getConfig(),
                reloadController: this.reloadController,
                customHandlers: this.options.taskHandlers,
                onUpgrade: (t) => this.emit('upgrade', t),
              });
              if (result && !sessionAbort.signal.aborted) {
                await taskSerializer!.send(encodeTaskResult(result));
                this.emit('taskResult', result);
              }
            } catch (err) {
              this.logger.warn(
                `Task ${task.type} failed: ${err instanceof Error ? err.message : String(err)}`
              );
            }
          })().finally(() => {
            activeStandardTasks.delete(job);
          });
          activeStandardTasks.add(job);
        });

        taskStream!.on('end', () => finish(new Error('RequestTask stream ended by server')));
        taskStream!.on('error', (err) => finish(err));
      });

      // --- State report lockstep loop ---
      const stateLoop = (async (): Promise<Error | undefined> => {
        const receiptQueue: Array<ProtoReceipt | null> = [];
        let receiptWaiter: ((r: ProtoReceipt | null) => void) | null = null;
        let stateStreamErr: Error | undefined;
        let stateStreamEnded = false;

        const deliverReceipt = (val: ProtoReceipt | null) => {
          if (receiptWaiter) {
            const w = receiptWaiter;
            receiptWaiter = null;
            w(val);
          } else {
            receiptQueue.push(val);
          }
        };

        stateStream!.on('data', (receipt: ProtoReceipt) => {
          deliverReceipt(receipt);
        });
        stateStream!.on('end', () => {
          stateStreamEnded = true;
          deliverReceipt(null);
        });
        stateStream!.on('error', (err: Error) => {
          stateStreamErr = err;
          stateStreamEnded = true;
          deliverReceipt(null);
        });

        const awaitReceipt = (): Promise<ProtoReceipt | null> => {
          if (receiptQueue.length > 0) {
            return Promise.resolve(receiptQueue.shift()!);
          }
          if (stateStreamEnded) {
            return Promise.resolve(null);
          }
          return new Promise<ProtoReceipt | null>((resolve) => {
            const onAbort = () => {
              if (receiptWaiter === wrapped) {
                receiptWaiter = null;
                resolve(null);
              }
            };
            const wrapped = (val: ProtoReceipt | null) => {
              sessionAbort.signal.removeEventListener('abort', onAbort);
              resolve(val);
            };
            receiptWaiter = wrapped;
            sessionAbort.signal.addEventListener('abort', onAbort, { once: true });
          });
        };

        while (!sessionAbort.signal.aborted && !stateStreamEnded) {
          const cfg = this.getConfig();
          const state = await this.collector.collectState(cfg);
          if (sessionAbort.signal.aborted || stateStreamEnded) break;

          await stateSerializer!.send(encodeState(state));

          // Lockstep wait for Receipt ack
          const receipt = await awaitReceipt();
          if (sessionAbort.signal.aborted) break;
          if (!receipt) {
            return stateStreamErr ?? new Error('ReportSystemState stream ended by server');
          }

          this.emit('stateReported', state);

          const nowMs = Date.now();
          if (nowMs - lastHostReportAtMs >= HOST_REFRESH_INTERVAL_MS) {
            triggerHostRefresh();
          }

          if (
            !this.geoipState.reported ||
            nowMs - this.geoipState.lastReportAtMs > cfg.ip_report_period * 1000
          ) {
            triggerGeoIPSync();
          }

          await sleepInterruptible(cfg.report_delay * 1000, sessionAbort.signal);
        }
        return stateStreamErr;
      })();

      const abortPromise = new Promise<Error | undefined>((resolve) => {
        if (sessionAbort.signal.aborted) {
          resolve(undefined);
          return;
        }
        sessionAbort.signal.addEventListener('abort', () => resolve(undefined), { once: true });
      });

      // Wait for ANY trigger (stop, config reload, RequestTask end/error, ReportSystemState end/error)
      sessionErr = await Promise.race([taskLoop, stateLoop, abortPromise]);
    } catch (err) {
      sessionErr = err instanceof Error ? err : new Error(String(err));
      throw sessionErr;
    } finally {
      // Graceful session teardown (10s grace timeout)
      sessionAbort.abort();

      const teardown = async () => {
        // CloseSend on RequestTask & ReportSystemState after flushing in-flight writes
        const closeOps: Promise<void>[] = [];
        if (taskSerializer) {
          closeOps.push(taskSerializer.flushAndEnd(2000));
        }
        if (stateSerializer) {
          closeOps.push(stateSerializer.flushAndEnd(2000));
        }
        await Promise.allSettled(closeOps);

        // Drain ReportSystemState to EOF/error briefly before cancel
        if (stateStream) {
          await Promise.race([
            new Promise<void>((resolve) => {
              stateStream!.once('end', resolve);
              stateStream!.once('close', resolve);
              stateStream!.once('error', () => resolve());
            }),
            new Promise<void>((r) => setTimeout(r, 1000)),
          ]);
        }

        // Wait for cancelled IOStream tasks & background jobs to clean up
        await Promise.allSettled([
          ...Array.from(activeIOStreamTasks),
          ...Array.from(activeStandardTasks),
          ...Array.from(backgroundJobs),
        ]);
      };

      await Promise.race([
        teardown(),
        new Promise<void>((r) => setTimeout(r, SESSION_TEARDOWN_GRACE_MS)),
      ]);

      try {
        taskStream?.cancel();
      } catch {
        // ignore
      }
      try {
        stateStream?.cancel();
      } catch {
        // ignore
      }
      if (conn) {
        await conn.close().catch(() => {});
      } else {
        try {
          client?.close();
        } catch {
          // ignore
        }
      }

      if (this.connected) {
        this.connected = false;
        this.emit('disconnected', sessionErr);
      }
    }
  }
}

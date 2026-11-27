import type {
  GeoIPInfo,
  HostInfo,
  HostState,
  ResolvedAgentConfig,
  SystemCollector,
} from '../types.js';
import { discoverPublicGeoIP } from './geoip.js';
import { GpuCollector } from './gpu.js';
import { collectHostInfo } from './host.js';
import { NetworkSpeedTracker } from './nic.js';
import { collectHostState, CpuUsageTracker } from './state.js';
import { AsyncTemperatureCollector } from './temperature.js';

export const MAX_DEVICE_DATA_FETCH_ATTEMPTS = 3;

export class ProbeCircuitBreaker {
  private failures = 0;

  constructor(private readonly maxAttempts = MAX_DEVICE_DATA_FETCH_ATTEMPTS) {}

  get failureCount(): number {
    return this.failures;
  }

  get isOpen(): boolean {
    return this.failures >= this.maxAttempts;
  }

  async run<T>(probe: () => Promise<T>, fallback: T): Promise<T> {
    if (this.isOpen) {
      return fallback;
    }
    try {
      const result = await probe();
      this.failures = 0;
      return result;
    } catch {
      this.failures += 1;
      return fallback;
    }
  }

  reset(): void {
    this.failures = 0;
  }
}

export class DefaultSystemCollector implements SystemCollector {
  private readonly cpuTracker = new CpuUsageTracker();
  private readonly nicTracker = new NetworkSpeedTracker();
  private readonly gpuCollector = new GpuCollector();
  private readonly tempCollector = new AsyncTemperatureCollector();

  private readonly hostCpuBreaker = new ProbeCircuitBreaker();
  private readonly hostGpuBreaker = new ProbeCircuitBreaker();
  private readonly stateCpuBreaker = new ProbeCircuitBreaker();
  private readonly stateGpuBreaker = new ProbeCircuitBreaker();
  private readonly stateLoadBreaker = new ProbeCircuitBreaker();
  private readonly stateTempBreaker = new ProbeCircuitBreaker();

  private cachedBootTime: bigint | null = null;

  async collectHost(config: ResolvedAgentConfig): Promise<HostInfo> {
    const host = await collectHostInfo(config, {
      gpuCollector: this.gpuCollector,
      runCpuProbe: (fn, fb) => this.hostCpuBreaker.run(fn, fb),
      runGpuProbe: (fn, fb) => this.hostGpuBreaker.run(fn, fb),
    });
    if (host.boot_time > 0n) {
      this.cachedBootTime = host.boot_time;
    }
    return host;
  }

  async collectState(config: ResolvedAgentConfig): Promise<HostState> {
    return collectHostState(config, {
      cpuTracker: this.cpuTracker,
      nicTracker: this.nicTracker,
      gpuCollector: this.gpuCollector,
      tempCollector: this.tempCollector,
      getCachedBootTime: () => this.cachedBootTime,
      runCpuProbe: (fn, fb) => this.stateCpuBreaker.run(fn, fb),
      runGpuProbe: (fn, fb) => this.stateGpuBreaker.run(fn, fb),
      runLoadProbe: (fn, fb) => this.stateLoadBreaker.run(fn, fb),
      runTempProbe: (fn, fb) => this.stateTempBreaker.run(fn, fb),
    });
  }

  async collectGeoIP(config: ResolvedAgentConfig): Promise<GeoIPInfo | null> {
    return discoverPublicGeoIP(config);
  }
}

export * from './disk.js';
export * from './geoip.js';
export * from './gpu.js';
export * from './host.js';
export * from './nic.js';
export * from './state.js';
export * from './temperature.js';

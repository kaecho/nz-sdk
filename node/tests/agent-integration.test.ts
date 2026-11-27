import { afterEach, describe, expect, it } from 'vitest';
import {
  NezhaAgent,
  TaskType,
  type GeoIPInfo,
  type HostInfo,
  type HostState,
  type SystemCollector,
} from '../src/index.js';
import { MockNezhaServer, generateSelfSignedCert } from './mock-server.js';

const servers: MockNezhaServer[] = [];
const agents: NezhaAgent[] = [];

afterEach(async () => {
  while (agents.length > 0) {
    await agents.pop()!.stop(3000);
  }
  while (servers.length > 0) {
    await servers.pop()!.stop();
  }
});

function createMockCollector(geoipFn?: () => Promise<GeoIPInfo | null>): SystemCollector {
  return {
    async collectHost(config): Promise<HostInfo> {
      return {
        platform: 'ubuntu',
        platform_version: '24.04',
        cpu: ['Mock CPU 4 Virtual Core'],
        mem_total: 8_000_000_000n,
        disk_total: 100_000_000_000n,
        swap_total: 2_000_000_000n,
        arch: 'x86_64',
        virtualization: 'kvm',
        boot_time: 1700000000n,
        version: config.agentVersion,
        gpu: config.gpu ? ['NVIDIA RTX 4090'] : [],
      };
    },
    async collectState(config): Promise<HostState> {
      return {
        cpu: 12.5,
        mem_used: 2_000_000_000n,
        swap_used: 0n,
        disk_used: 20_000_000_000n,
        net_in_transfer: 5000n,
        net_out_transfer: 3000n,
        net_in_speed: 100n,
        net_out_speed: 50n,
        uptime: 3600n,
        load1: 0.5,
        load5: 0.4,
        load15: 0.3,
        tcp_conn_count: 10n,
        udp_conn_count: 2n,
        process_count: 100n,
        temperatures: config.temperature ? [{ name: 'cpu0', temperature: 45.2 }] : [],
        gpu: config.gpu ? [55.0] : [],
        gpus: config.gpu
          ? [{ utilization: 55.0, memory_used: 1024n, memory_total: 24564n }]
          : [],
      };
    },
    async collectGeoIP(): Promise<GeoIPInfo | null> {
      if (geoipFn) return geoipFn();
      return { ipv4: '203.0.113.10', ipv6: '', use6: false };
    },
  };
}

function waitUntil(cond: () => boolean, timeoutMs = 5000): Promise<void> {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const tick = () => {
      if (cond()) {
        resolve();
        return;
      }
      if (Date.now() - start > timeoutMs) {
        reject(new Error('Condition timed out'));
        return;
      }
      setTimeout(tick, 20);
    };
    tick();
  });
}

describe('NezhaAgent end-to-end integration against real mock gRPC NezhaService', () => {
  const secret = 'test-agent-secret';
  const uuid = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';

  it('sends all 4 auth headers on every RPC, streams state & GPU dual fields, handles Keepalive/Command/ReportConfig/ApplyConfig reload', async () => {
    const srv = new MockNezhaServer({
      expectedSecret: secret,
      expectedUuid: uuid,
      dashboardBootTime: 1700001234n,
      countryCode: 'JP',
    });
    servers.push(srv);
    const addr = await srv.start();

    const agent = new NezhaAgent(
      {
        server: addr,
        client_secret: secret,
        uuid,
        gpu: true,
        temperature: true,
        report_delay: 1,
        reconnectDelayMs: 100,
        reloadDelayMs: 80,
      },
      { collector: createMockCollector() }
    );
    agents.push(agent);

    let connectedInfo: { server: string; dashboardBootTime: bigint } | null = null;
    agent.on('connected', (info) => {
      connectedInfo = info;
    });

    await agent.start();
    await waitUntil(
      () =>
        srv.receivedHosts.length >= 1 &&
        srv.receivedStates.length >= 1 &&
        srv.receivedGeoIPs.length >= 1 &&
        srv.taskStreamCount >= 1
    );

    expect(connectedInfo).toEqual({ server: addr, dashboardBootTime: 1700001234n });
    expect(agent.isConnected()).toBe(true);
    expect(agent.getDashboardBootTime()).toBe(1700001234n);

    // Check dual GPU fields on wire
    expect(srv.receivedHosts[0].gpu).toEqual(['NVIDIA RTX 4090']);
    expect(srv.receivedHosts[0].version).toBe('v2.4.0');
    expect(srv.receivedStates[0].gpu).toEqual([55]);
    expect(srv.receivedStates[0].gpus).toEqual([
      { utilization: 55, memory_used: '1024', memory_total: '24564' },
    ]);

    // Check GeoIP reported
    expect(srv.receivedGeoIPs[0].ip).toEqual({ ipv4: '203.0.113.10', ipv6: '' });

    // Drive Keepalive task over RequestTask
    const ka = await srv.dispatchTaskAndWaitResult({
      id: 9007199254740993n, // > 2^53 to verify uint64 string fidelity!
      type: TaskType.Keepalive,
      data: '',
    });
    expect(ka.id).toBe('9007199254740993');
    expect(ka.type).toBe(String(TaskType.Keepalive));

    // Drive Command task
    const cmdRes = await srv.dispatchTaskAndWaitResult({
      id: 42n,
      type: TaskType.Command,
      data: 'printf integration_ok',
    });
    expect(cmdRes.successful).toBe(true);
    expect(cmdRes.data).toBe('integration_ok');

    // Drive ReportConfig
    const repCfg = await srv.dispatchTaskAndWaitResult({
      id: 43n,
      type: TaskType.ReportConfig,
      data: '',
    });
    expect(repCfg.successful).toBe(true);
    expect(JSON.parse(repCfg.data).debug).toBe(false);

    // Drive ApplyConfig hot-reload -> should reconnect with debug=true
    const prevTaskStreams = srv.taskStreamCount;
    const applyRes = await srv.dispatchTaskAndWaitResult({
      id: 44n,
      type: TaskType.ApplyConfig,
      data: JSON.stringify({ debug: true }),
    });
    expect(applyRes.successful).toBe(true);

    await waitUntil(() => srv.taskStreamCount > prevTaskStreams, 5000);
    expect(agent.getConfig().debug).toBe(true);

    // Assert ALL 4 auth headers present on EVERY recorded RPC!
    const methodsSeen = new Set(srv.authLogs.map((l) => l.method));
    expect(methodsSeen.has('ReportSystemInfo2')).toBe(true);
    expect(methodsSeen.has('ReportSystemState')).toBe(true);
    expect(methodsSeen.has('RequestTask')).toBe(true);
    expect(methodsSeen.has('ReportGeoIP')).toBe(true);

    for (const log of srv.authLogs) {
      expect(log.clientSecretHyphen).toBe(secret);
      expect(log.clientUuidHyphen).toBe(uuid);
      expect(log.clientSecretUnderscore).toBe(secret);
      expect(log.clientUuidUnderscore).toBe(uuid);
    }

    await agent.stop(3000);
    expect(agent.isConnected()).toBe(false);
  });

  it('handles UNAUTHENTICATED cleanly and reconnects after stream abort & dashboard boot_time change re-triggers GeoIP', async () => {
    const srv = new MockNezhaServer({
      expectedSecret: 'right-secret',
      expectedUuid: uuid,
      dashboardBootTime: 1000n,
    });
    servers.push(srv);
    const addr = await srv.start();

    const agent = new NezhaAgent(
      {
        server: addr,
        client_secret: 'wrong-secret',
        uuid,
        report_delay: 1,
        reconnectDelayMs: 80,
      },
      { collector: createMockCollector() }
    );
    agents.push(agent);

    await agent.start();
    // Wait for at least 2 rejected attempts
    await waitUntil(() => srv.authLogs.length >= 2, 3000);
    expect(agent.isConnected()).toBe(false);

    // Now allow the agent's secret on the server side -> agent reconnects cleanly
    srv.expectedSecret = 'wrong-secret';
    await waitUntil(
      () => srv.receivedStates.length >= 1 && srv.receivedGeoIPs.length >= 1,
      5000
    );
    expect(agent.isConnected()).toBe(true);

    // Simulate dashboard restart (new dashboard_boot_time) + state stream abort -> reconnect re-triggers GeoIP!
    const prevGeoCount = srv.receivedGeoIPs.length;
    const prevStateStreams = srv.stateStreamCount;
    srv.dashboardBootTime = 2000n;
    srv.abortStateStream();

    await waitUntil(
      () =>
        srv.stateStreamCount > prevStateStreams &&
        srv.receivedGeoIPs.length > prevGeoCount,
      5000
    );
    expect(agent.getDashboardBootTime()).toBe(2000n);
  });

  it('enforces TLS certificate verification when insecure_tls=false and connects when insecure_tls=true', async () => {
    const cert = generateSelfSignedCert('localhost');
    const srv = new MockNezhaServer({ expectedSecret: secret, expectedUuid: uuid });
    servers.push(srv);
    const addr = await srv.start({ cert: cert.cert, key: cert.key });

    // 1. tls=true, insecure_tls=false MUST fail TLS handshake against self-signed cert
    const strictAgent = new NezhaAgent(
      {
        server: addr,
        client_secret: secret,
        uuid,
        tls: true,
        insecure_tls: false,
        reconnectDelayMs: 500,
      },
      { collector: createMockCollector() }
    );
    agents.push(strictAgent);
    let strictErrors = 0;
    strictAgent.on('error', () => {
      strictErrors += 1;
    });
    await strictAgent.start();
    await waitUntil(() => strictErrors >= 1, 5000);
    expect(strictAgent.isConnected()).toBe(false);
    expect(srv.receivedHosts.length).toBe(0);
    await strictAgent.stop(2000);

    // 2. tls=true, insecure_tls=true connects and completes ReportSystemInfo2 + ReportSystemState
    const insecureAgent = new NezhaAgent(
      {
        server: addr,
        client_secret: secret,
        uuid,
        tls: true,
        insecure_tls: true,
        report_delay: 1,
        reconnectDelayMs: 100,
      },
      { collector: createMockCollector() }
    );
    agents.push(insecureAgent);
    await insecureAgent.start();
    await waitUntil(
      () => srv.receivedHosts.length >= 1 && srv.receivedStates.length >= 1,
      5000
    );
    expect(insecureAgent.isConnected()).toBe(true);
  });

  it('sends fallback empty GeoIP after >2 consecutive public IP probe failures', async () => {
    const srv = new MockNezhaServer({ expectedSecret: secret, expectedUuid: uuid });
    servers.push(srv);
    const addr = await srv.start();

    let probeCalls = 0;
    const failingGeoCollector = createMockCollector(async () => {
      probeCalls += 1;
      return { ipv4: '', ipv6: '', use6: false };
    });

    const agent = new NezhaAgent(
      {
        server: addr,
        client_secret: secret,
        uuid,
        report_delay: 1,
        reconnectDelayMs: 100,
      },
      { collector: failingGeoCollector }
    );
    agents.push(agent);

    await agent.start();
    // Each 1s state tick probes GeoIP while !geoipState.reported; 3rd failure triggers fallback!
    await waitUntil(() => srv.receivedGeoIPs.length >= 1, 6000);
    expect(probeCalls).toBeGreaterThanOrEqual(3);
    expect(srv.receivedGeoIPs[0].use6).toBe(false);
    expect(srv.receivedGeoIPs[0].ip).toEqual({ ipv4: '', ipv6: '' });
  });
});

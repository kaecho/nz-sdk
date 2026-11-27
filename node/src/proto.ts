import dns from 'node:dns';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import * as grpc from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';
import {
  DoHResolver,
  LoopbackTlsBridge,
  decodeEchConfigBase64,
  shouldBypassDoH,
} from './transport/index.js';
import type {
  GeoIPInfo,
  HostInfo,
  HostState,
  Logger,
  ResolvedAgentConfig,
  TaskRequest,
  TaskResponse,
} from './types.js';

export interface ProtoHost {
  platform: string;
  platform_version: string;
  cpu: string[];
  mem_total: string;
  disk_total: string;
  swap_total: string;
  arch: string;
  virtualization: string;
  boot_time: string;
  version: string;
  gpu: string[];
}

export interface ProtoStateGPU {
  utilization: number;
  memory_used: string;
  memory_total: string;
}

export interface ProtoStateSensorTemperature {
  name: string;
  temperature: number;
}

export interface ProtoState {
  cpu: number;
  mem_used: string;
  swap_used: string;
  disk_used: string;
  net_in_transfer: string;
  net_out_transfer: string;
  net_in_speed: string;
  net_out_speed: string;
  uptime: string;
  load1: number;
  load5: number;
  load15: number;
  tcp_conn_count: string;
  udp_conn_count: string;
  process_count: string;
  temperatures: ProtoStateSensorTemperature[];
  gpu: number[];
  gpus: ProtoStateGPU[];
}

export interface ProtoTask {
  id: string;
  type: string;
  data: string;
}

export interface ProtoTaskResult {
  id: string;
  type: string;
  delay: number;
  data: string;
  successful: boolean;
}

export interface ProtoReceipt {
  proced: boolean;
}

export interface ProtoUint64Receipt {
  data: string;
}

export interface ProtoIOStreamData {
  data: Buffer;
}

export interface ProtoIP {
  ipv4: string;
  ipv6: string;
}

export interface ProtoGeoIP {
  use6: boolean;
  ip: ProtoIP | null;
  country_code: string;
  dashboard_boot_time: string;
}

export interface NezhaServiceClient extends grpc.Client {
  ReportSystemInfo(
    request: ProtoHost,
    metadata: grpc.Metadata,
    options: grpc.CallOptions,
    callback: (error: grpc.ServiceError | null, response?: ProtoReceipt) => void
  ): grpc.ClientUnaryCall;

  ReportSystemInfo2(
    request: ProtoHost,
    metadata: grpc.Metadata,
    options: grpc.CallOptions,
    callback: (error: grpc.ServiceError | null, response?: ProtoUint64Receipt) => void
  ): grpc.ClientUnaryCall;

  ReportSystemState(
    metadata: grpc.Metadata,
    options?: grpc.CallOptions
  ): grpc.ClientDuplexStream<ProtoState, ProtoReceipt>;

  RequestTask(
    metadata: grpc.Metadata,
    options?: grpc.CallOptions
  ): grpc.ClientDuplexStream<ProtoTaskResult, ProtoTask>;

  IOStream(
    metadata: grpc.Metadata,
    options?: grpc.CallOptions
  ): grpc.ClientDuplexStream<ProtoIOStreamData, ProtoIOStreamData>;

  ReportGeoIP(
    request: ProtoGeoIP,
    metadata: grpc.Metadata,
    options: grpc.CallOptions,
    callback: (error: grpc.ServiceError | null, response?: ProtoGeoIP) => void
  ): grpc.ClientUnaryCall;
}

export type NezhaServiceConstructor = new (
  address: string,
  credentials: grpc.ChannelCredentials,
  options?: grpc.ChannelOptions
) => NezhaServiceClient;

export const PROTO_LOADER_OPTIONS: protoLoader.Options = {
  keepCase: true,
  longs: String,
  enums: String,
  defaults: true,
  oneofs: true,
};

const RFC4122_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isValidUuid(value: string): boolean {
  return RFC4122_UUID_RE.test(value);
}

let cachedPackageDefinition: protoLoader.PackageDefinition | null = null;
let cachedGrpcObject: grpc.GrpcObject | null = null;

export function resolveProtoPath(): string {
  const candidates = [
    path.resolve(__dirname, '..', 'proto', 'nezha.proto'),
    path.resolve(__dirname, '..', '..', 'proto', 'nezha.proto'),
    path.resolve(__dirname, 'proto', 'nezha.proto'),
    path.resolve(process.cwd(), 'proto', 'nezha.proto'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `Could not locate bundled nezha.proto. Searched: ${candidates.join(', ')}`
  );
}

export function loadProtoPackageDefinition(): protoLoader.PackageDefinition {
  if (!cachedPackageDefinition) {
    const protoPath = resolveProtoPath();
    cachedPackageDefinition = protoLoader.loadSync(protoPath, PROTO_LOADER_OPTIONS);
  }
  return cachedPackageDefinition;
}

export function loadNezhaProto(): {
  NezhaService: NezhaServiceConstructor & { service: grpc.ServiceDefinition };
} {
  if (!cachedGrpcObject) {
    cachedGrpcObject = grpc.loadPackageDefinition(loadProtoPackageDefinition());
  }
  const protoNs = cachedGrpcObject.proto as Record<string, unknown> | undefined;
  if (!protoNs || !protoNs.NezhaService) {
    throw new Error('Failed to load proto.NezhaService from nezha.proto');
  }
  return protoNs as unknown as {
    NezhaService: NezhaServiceConstructor & { service: grpc.ServiceDefinition };
  };
}

export function createAuthMetadata(clientSecret: string, uuid: string): grpc.Metadata {
  if (!clientSecret) {
    throw new Error('client_secret must not be empty');
  }
  if (!uuid || !isValidUuid(uuid)) {
    throw new Error(`uuid must be a valid RFC 4122 UUID, got: ${JSON.stringify(uuid)}`);
  }
  const metadata = new grpc.Metadata();
  metadata.set('client-secret', clientSecret);
  metadata.set('client-uuid', uuid);
  metadata.set('client_secret', clientSecret);
  metadata.set('client_uuid', uuid);
  return metadata;
}

export interface ParsedServerEndpoint {
  host: string;
  port: number;
  authority: string;
}

export function formatHostPort(host: string, port: number): string {
  const clean = host.replace(/^\[|\]$/g, '');
  return net.isIPv6(clean) ? `[${clean}]:${port}` : `${clean}:${port}`;
}

export function parseServerEndpoint(
  server: string,
  defaultPort: number
): ParsedServerEndpoint {
  let target = server.trim();
  const schemeIdx = target.indexOf(':///');
  if (schemeIdx >= 0) {
    target = target.slice(schemeIdx + 4);
  }

  let host: string;
  let port = defaultPort;

  if (target.startsWith('[')) {
    const close = target.indexOf(']');
    if (close < 0) {
      throw new Error(`Invalid IPv6 server address: ${server}`);
    }
    host = target.slice(1, close);
    const rest = target.slice(close + 1);
    if (rest.startsWith(':')) {
      const parsedPort = Number(rest.slice(1));
      if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
        throw new Error(`Invalid port in server address: ${server}`);
      }
      port = parsedPort;
    }
  } else {
    const lastColon = target.lastIndexOf(':');
    if (lastColon > 0 && target.indexOf(':') === lastColon) {
      host = target.slice(0, lastColon);
      const parsedPort = Number(target.slice(lastColon + 1));
      if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
        throw new Error(`Invalid port in server address: ${server}`);
      }
      port = parsedPort;
    } else {
      host = target;
    }
  }

  return {
    host,
    port,
    authority: formatHostPort(host, port),
  };
}

function extractTargetHost(server: string): string {
  try {
    return parseServerEndpoint(server, 443).host;
  } catch {
    return server.trim();
  }
}

export interface StealthNezhaConnection {
  client: NezhaServiceClient;
  bridge: LoopbackTlsBridge | null;
  close(): Promise<void>;
}

async function resolveSystemDnsIps(hostname: string): Promise<string[]> {
  const results = await dns.promises.lookup(hostname, { all: true, verbatim: false });
  const v4: string[] = [];
  const v6: string[] = [];
  const seen = new Set<string>();
  for (const r of results) {
    if (seen.has(r.address)) continue;
    seen.add(r.address);
    if (r.family === 4) v4.push(r.address);
    else if (r.family === 6) v6.push(r.address);
  }
  return [...v4, ...v6];
}

/**
 * Creates a gRPC NezhaService connection following the STEALTH_SPEC §2.3 Connection Mode Decision Matrix:
 * - tls=false + doh=true (domain): resolve via DoH -> plaintext channel to IP with grpc.default_authority
 * - tls=true + any stealth/DoH/insecure_tls/IP/custom-CA: LoopbackTlsBridge -> plaintext loopback with grpc.default_authority
 * - tls=true + all stealth/DoH opted out (non-IP domain): direct secure channel
 */
export async function createStealthNezhaConnection(
  config: ResolvedAgentConfig,
  dohResolver: DoHResolver,
  logger?: Logger
): Promise<StealthNezhaConnection> {
  const { NezhaService } = loadNezhaProto();
  const baseOptions: grpc.ChannelOptions = {
    'grpc.max_receive_message_length': 4 * 1024 * 1024,
    'grpc.max_send_message_length': 4 * 1024 * 1024,
  };

  const endpoint = parseServerEndpoint(config.server, config.tls ? 443 : 80);

  if (!config.tls) {
    if (config.doh && !shouldBypassDoH(endpoint.host)) {
      const ips = await dohResolver.resolve(endpoint.host);
      const targetAddr = formatHostPort(ips[0], endpoint.port);
      const client = new NezhaService(targetAddr, grpc.credentials.createInsecure(), {
        ...baseOptions,
        'grpc.default_authority': endpoint.authority,
      });
      return {
        client,
        bridge: null,
        async close() {
          try {
            client.close();
          } catch {
            // ignore
          }
        },
      };
    }

    const client = new NezhaService(
      config.server,
      grpc.credentials.createInsecure(),
      baseOptions
    );
    return {
      client,
      bridge: null,
      async close() {
        try {
          client.close();
        } catch {
          // ignore
        }
      },
    };
  }

  // TLS enabled
  const isIpHost = net.isIP(endpoint.host) !== 0;
  const needsBridge =
    config.ech ||
    config.ech_config.length > 0 ||
    config.hide_sni ||
    config.sni.length > 0 ||
    config.doh ||
    config.insecure_tls ||
    isIpHost ||
    config.rootCertificates !== undefined;

  if (!needsBridge) {
    const client = new NezhaService(
      config.server,
      grpc.credentials.createSsl(),
      baseOptions
    );
    return {
      client,
      bridge: null,
      async close() {
        try {
          client.close();
        } catch {
          // ignore
        }
      },
    };
  }

  if (config.insecure_tls) {
    const msg =
      'WARNING: insecure_tls is enabled; TLS certificate verification is disabled. Do not use in untrusted networks.';
    if (logger) {
      logger.warn(msg);
    } else {
      console.warn(`[nz-sdk] ${msg}`);
    }
  }

  const resolveIps = async (): Promise<string[]> => {
    if (isIpHost) {
      return [endpoint.host];
    }
    if (config.doh) {
      return dohResolver.resolve(endpoint.host);
    }
    return resolveSystemDnsIps(endpoint.host);
  };

  const explicitEchConfig =
    config.ech_config.length > 0 ? decodeEchConfigBase64(config.ech_config) : null;

  const bridge = new LoopbackTlsBridge({
    realHost: endpoint.host,
    remotePort: endpoint.port,
    resolveIps,
    onAllIpsFailed: () => {
      if (config.doh && !isIpHost) {
        dohResolver.invalidate(endpoint.host);
      }
    },
    ech: config.ech,
    echConfig: explicitEchConfig,
    resolveEchConfig:
      config.ech && config.doh && !isIpHost
        ? () => dohResolver.resolveEchConfigList(endpoint.host)
        : undefined,
    onEchRetryConfigs: (retryConfigs) => {
      if (config.doh && !isIpHost) {
        dohResolver.updateEchConfigCache(endpoint.host, retryConfigs);
      }
    },
    hideSni: config.hide_sni,
    sni: config.sni,
    sniFallback: config.sni_fallback,
    insecureTls: config.insecure_tls,
    rootCertificates: config.rootCertificates,
    logger,
  });

  await bridge.start();

  const client = new NezhaService(
    bridge.address,
    grpc.credentials.createInsecure(),
    {
      ...baseOptions,
      'grpc.default_authority': endpoint.authority,
    }
  );

  let closed = false;
  return {
    client,
    bridge,
    async close() {
      if (closed) return;
      closed = true;
      try {
        client.close();
      } catch {
        // ignore
      }
      await bridge.close();
    },
  };
}

export function createChannelCredentials(
  config: Pick<ResolvedAgentConfig, 'tls' | 'insecure_tls'> & { server?: string },
  logger?: Logger
): grpc.ChannelCredentials {
  if (!config.tls) {
    return grpc.credentials.createInsecure();
  }
  if (config.insecure_tls) {
    const msg =
      'WARNING: insecure_tls is enabled; TLS certificate verification is disabled. Do not use in untrusted networks.';
    if (logger) {
      logger.warn(msg);
    } else {
      console.warn(`[nz-sdk] ${msg}`);
    }
    return grpc.credentials.createSsl(null, null, null, {
      rejectUnauthorized: false,
      checkServerIdentity: () => undefined,
    });
  }
  const host = config.server ? extractTargetHost(config.server) : '';
  if (host && net.isIP(host) !== 0) {
    // When dialing an IP literal with TLS on Node 20+, @grpc/grpc-js needs a non-IP SNI override
    // while still checking the peer certificate against the real IP literal.
    return grpc.credentials.createSsl(null, null, null, {
      checkServerIdentity: (_hostname, cert) => tls.checkServerIdentity(host, cert),
    });
  }
  return grpc.credentials.createSsl();
}

export function createNezhaClient(
  config: Pick<ResolvedAgentConfig, 'server' | 'tls' | 'insecure_tls'>,
  logger?: Logger
): NezhaServiceClient {
  const { NezhaService } = loadNezhaProto();
  const credentials = createChannelCredentials(config, logger);
  const channelOptions: grpc.ChannelOptions = {
    'grpc.max_receive_message_length': 4 * 1024 * 1024,
    'grpc.max_send_message_length': 4 * 1024 * 1024,
  };
  if (config.tls) {
    const host = extractTargetHost(config.server);
    if (host && net.isIP(host) !== 0) {
      // RFC 6066 / Node 20+ forbids IP literals in TLS SNI servername.
      channelOptions['grpc.ssl_target_name_override'] = 'localhost';
    }
  }
  return new NezhaService(config.server, credentials, channelOptions);
}

export function sanitizeFloat(value: number | undefined): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return 0;
  }
  return value;
}

export function toUint64String(value: number | bigint | string | undefined): string {
  if (value === undefined || value === null) return '0';
  if (typeof value === 'bigint') {
    return value < 0n ? '0' : value.toString();
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value < 0) return '0';
    return Math.floor(value).toString();
  }
  try {
    const bi = BigInt(value);
    return bi < 0n ? '0' : bi.toString();
  } catch {
    return '0';
  }
}

export function toBigInt(value: string | number | bigint | undefined): bigint {
  if (value === undefined || value === null || value === '') return 0n;
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return 0n;
    return BigInt(Math.trunc(value));
  }
  try {
    return BigInt(value);
  } catch {
    return 0n;
  }
}

export function encodeHost(host: HostInfo): ProtoHost {
  return {
    platform: host.platform ?? '',
    platform_version: host.platform_version ?? '',
    cpu: Array.isArray(host.cpu) ? host.cpu : [],
    mem_total: toUint64String(host.mem_total),
    disk_total: toUint64String(host.disk_total),
    swap_total: toUint64String(host.swap_total),
    arch: host.arch ?? '',
    virtualization: host.virtualization ?? '',
    boot_time: toUint64String(host.boot_time),
    version: host.version ?? '',
    gpu: Array.isArray(host.gpu) ? host.gpu : [],
  };
}

export function encodeState(state: HostState): ProtoState {
  return {
    cpu: sanitizeFloat(state.cpu),
    mem_used: toUint64String(state.mem_used),
    swap_used: toUint64String(state.swap_used),
    disk_used: toUint64String(state.disk_used),
    net_in_transfer: toUint64String(state.net_in_transfer),
    net_out_transfer: toUint64String(state.net_out_transfer),
    net_in_speed: toUint64String(state.net_in_speed),
    net_out_speed: toUint64String(state.net_out_speed),
    uptime: toUint64String(state.uptime),
    load1: sanitizeFloat(state.load1),
    load5: sanitizeFloat(state.load5),
    load15: sanitizeFloat(state.load15),
    tcp_conn_count: toUint64String(state.tcp_conn_count),
    udp_conn_count: toUint64String(state.udp_conn_count),
    process_count: toUint64String(state.process_count),
    temperatures: (state.temperatures ?? []).map((t) => ({
      name: t.name,
      temperature: sanitizeFloat(t.temperature),
    })),
    gpu: (state.gpu ?? []).map((g) => sanitizeFloat(g)),
    gpus: (state.gpus ?? []).map((g) => ({
      utilization: sanitizeFloat(g.utilization),
      memory_used: toUint64String(g.memory_used),
      memory_total: toUint64String(g.memory_total),
    })),
  };
}

export function encodeGeoIP(geo: GeoIPInfo): ProtoGeoIP {
  return {
    use6: Boolean(geo.use6),
    ip: {
      ipv4: geo.ipv4 ?? '',
      ipv6: geo.ipv6 ?? '',
    },
    country_code: geo.country_code ?? '',
    dashboard_boot_time: toUint64String(geo.dashboard_boot_time ?? 0n),
  };
}

export function decodeTask(proto: ProtoTask): TaskRequest {
  return {
    id: toBigInt(proto.id),
    type: Number(toBigInt(proto.type)),
    data: proto.data ?? '',
  };
}

export function encodeTaskResult(res: TaskResponse): ProtoTaskResult {
  return {
    id: toUint64String(res.id),
    type: toUint64String(res.type),
    delay: sanitizeFloat(res.delay),
    data: res.data ?? '',
    successful: Boolean(res.successful),
  };
}

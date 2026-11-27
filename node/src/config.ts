import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import YAML from 'yaml';
import { isValidUuid } from './proto.js';
import { DEFAULT_DOH_SERVERS } from './transport/doh.js';
import { decodeEchConfigBase64 } from './transport/ech-config.js';
import type {
  AgentConfig,
  ResolvedAgentConfig,
  StealthConfig,
  UpstreamAgentConfig,
} from './types.js';

export const DEFAULT_AGENT_VERSION = 'v2.4.0';
export const DEFAULT_RECONNECT_DELAY_MS = 10_000;
export const DEFAULT_RELOAD_DELAY_MS = 10_000;

export const STEALTH_CONFIG_KEYS: ReadonlyArray<keyof StealthConfig> = [
  'doh',
  'doh_servers',
  'doh_fallback_system_dns',
  'hide_sni',
  'sni',
  'sni_fallback',
  'ech',
  'ech_config',
] as const;

export const UPSTREAM_CONFIG_KEYS: ReadonlyArray<keyof UpstreamAgentConfig> = [
  'server',
  'client_secret',
  'uuid',
  'debug',
  'tls',
  'insecure_tls',
  'report_delay',
  'ip_report_period',
  'use_ipv6_country_code',
  'custom_ip_api',
  'hard_drive_partition_allowlist',
  'nic_allowlist',
  'dns',
  'gpu',
  'temperature',
  'skip_connection_count',
  'skip_procs_count',
  'disable_auto_update',
  'disable_force_update',
  'disable_command_execute',
  'disable_nat',
  'disable_send_query',
  'self_update_period',
  'use_gitee_to_upgrade',
  'use_atomgit_to_upgrade',
] as const;

const BOOLEAN_KEYS = new Set<keyof UpstreamAgentConfig | keyof StealthConfig>([
  'debug',
  'tls',
  'insecure_tls',
  'use_ipv6_country_code',
  'gpu',
  'temperature',
  'skip_connection_count',
  'skip_procs_count',
  'disable_auto_update',
  'disable_force_update',
  'disable_command_execute',
  'disable_nat',
  'disable_send_query',
  'use_gitee_to_upgrade',
  'use_atomgit_to_upgrade',
  'doh',
  'doh_fallback_system_dns',
  'hide_sni',
  'sni_fallback',
  'ech',
]);

const NUMBER_KEYS = new Set<keyof UpstreamAgentConfig>([
  'report_delay',
  'ip_report_period',
  'self_update_period',
]);

const STRING_ARRAY_KEYS = new Set<keyof UpstreamAgentConfig | keyof StealthConfig>([
  'custom_ip_api',
  'hard_drive_partition_allowlist',
  'dns',
  'doh_servers',
]);

export function generateUuid(): string {
  return crypto.randomUUID();
}

export function isValidTransferSecret(secret: string): boolean {
  return /^[0-9A-Za-z]{32}$/.test(secret);
}

function parseBoolEnv(raw: string): boolean {
  const lowered = raw.trim().toLowerCase();
  if (lowered === 'true' || lowered === '1' || lowered === 'yes' || lowered === 'on') {
    return true;
  }
  if (lowered === 'false' || lowered === '0' || lowered === 'no' || lowered === 'off' || lowered === '') {
    return false;
  }
  throw new Error(`Invalid boolean env value: ${JSON.stringify(raw)}`);
}

function parseStringArrayEnv(raw: string): string[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('[')) {
    const parsed = JSON.parse(trimmed);
    if (!Array.isArray(parsed)) {
      throw new Error(`Expected JSON array for env value: ${trimmed}`);
    }
    return parsed.map((v) => String(v));
  }
  return trimmed
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function parseNicAllowlistEnv(raw: string): Record<string, boolean> {
  const trimmed = raw.trim();
  if (!trimmed) return {};
  if (trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new Error(`Expected JSON object for nic_allowlist: ${trimmed}`);
    }
    const result: Record<string, boolean> = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      result[k] = Boolean(v);
    }
    return result;
  }
  const result: Record<string, boolean> = {};
  for (const part of trimmed.split(',')) {
    const item = part.trim();
    if (!item) continue;
    const eqIdx = item.includes('=') ? item.indexOf('=') : item.indexOf(':');
    if (eqIdx > 0) {
      const name = item.slice(0, eqIdx).trim();
      const val = item.slice(eqIdx + 1).trim();
      if (name) result[name] = parseBoolEnv(val);
    } else {
      result[item] = true;
    }
  }
  return result;
}

export function readConfigFromEnv(
  env: NodeJS.ProcessEnv = process.env,
  envPrefix = 'NZ_'
): Partial<AgentConfig> {
  const result: Record<string, unknown> = {};
  const allKeys: ReadonlyArray<keyof UpstreamAgentConfig | keyof StealthConfig> = [
    ...UPSTREAM_CONFIG_KEYS,
    ...STEALTH_CONFIG_KEYS,
  ];
  for (const key of allKeys) {
    const envName = `${envPrefix}${key.toUpperCase()}`;
    const raw = env[envName];
    if (raw === undefined) continue;

    if (BOOLEAN_KEYS.has(key)) {
      result[key] = parseBoolEnv(raw);
    } else if (NUMBER_KEYS.has(key as keyof UpstreamAgentConfig)) {
      const n = Number(raw.trim());
      if (!Number.isFinite(n) || n < 0 || !Number.isInteger(n)) {
        throw new Error(`Invalid integer value for ${envName}: ${JSON.stringify(raw)}`);
      }
      result[key] = n;
    } else if (STRING_ARRAY_KEYS.has(key)) {
      result[key] = parseStringArrayEnv(raw);
    } else if (key === 'nic_allowlist') {
      result[key] = parseNicAllowlistEnv(raw);
    } else {
      result[key] = raw;
    }
  }
  return result as Partial<AgentConfig>;
}

function validateSniHostname(raw: string): string {
  if (raw === '') return '';
  if (/\s/.test(raw)) {
    throw new Error(`Config validation failed: "sni" must not contain whitespace: ${JSON.stringify(raw)}`);
  }
  if (raw.includes('://') || raw.includes(':') || raw.includes('/') || raw.includes('\\')) {
    throw new Error(`Config validation failed: "sni" must be a bare DNS hostname without scheme or port: ${JSON.stringify(raw)}`);
  }
  const stripped = raw.replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!stripped || net.isIP(stripped) !== 0) {
    throw new Error(`Config validation failed: "sni" must be a valid DNS hostname, not an IP literal: ${JSON.stringify(raw)}`);
  }
  let asciiHost: string;
  try {
    const parsed = new URL(`http://${stripped}`);
    asciiHost = parsed.hostname.replace(/\.+$/, '');
  } catch {
    throw new Error(`Config validation failed: invalid "sni" hostname: ${JSON.stringify(raw)}`);
  }
  if (!asciiHost || asciiHost.length > 253 || net.isIP(asciiHost) !== 0) {
    throw new Error(`Config validation failed: invalid "sni" hostname: ${JSON.stringify(raw)}`);
  }
  const labels = asciiHost.split('.');
  for (const label of labels) {
    if (label.length < 1 || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)) {
      throw new Error(`Config validation failed: invalid DNS label in "sni": ${JSON.stringify(raw)}`);
    }
  }
  return asciiHost;
}

export function validateConfig(input: AgentConfig): ResolvedAgentConfig {
  const server = typeof input.server === 'string' ? input.server.trim() : '';
  if (!server) {
    throw new Error('Config validation failed: "server" must be a non-empty host:port string');
  }

  const clientSecret = typeof input.client_secret === 'string' ? input.client_secret.trim() : '';
  if (!clientSecret) {
    throw new Error('Config validation failed: "client_secret" must be non-empty');
  }

  let uuid = typeof input.uuid === 'string' ? input.uuid.trim() : '';
  if (!uuid) {
    uuid = generateUuid();
  } else if (!isValidUuid(uuid)) {
    throw new Error(`Config validation failed: "uuid" must be a valid RFC 4122 UUID, got ${JSON.stringify(uuid)}`);
  }

  let reportDelay = input.report_delay ?? 3;
  if (reportDelay === 0) {
    reportDelay = 3;
  }
  if (!Number.isInteger(reportDelay) || reportDelay < 1 || reportDelay > 4) {
    throw new Error(
      `Config validation failed: "report_delay" must be an integer between 1 and 4, got ${reportDelay}`
    );
  }

  let ipReportPeriod = input.ip_report_period ?? 1800;
  if (!Number.isInteger(ipReportPeriod) || ipReportPeriod < 0) {
    throw new Error(
      `Config validation failed: "ip_report_period" must be a non-negative integer, got ${ipReportPeriod}`
    );
  }
  if (ipReportPeriod === 0) {
    ipReportPeriod = 1800;
  } else if (ipReportPeriod < 30) {
    ipReportPeriod = 30;
  }

  const customIpApi = Array.isArray(input.custom_ip_api)
    ? input.custom_ip_api.map((u) => String(u).trim()).filter(Boolean)
    : [];
  for (const apiUrl of customIpApi) {
    let parsed: URL;
    try {
      parsed = new URL(apiUrl);
    } catch {
      throw new Error(`Config validation failed: invalid custom_ip_api URL: ${apiUrl}`);
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(
        `Config validation failed: custom_ip_api URL must use http or https scheme: ${apiUrl}`
      );
    }
  }

  const hardDriveAllowlist = Array.isArray(input.hard_drive_partition_allowlist)
    ? input.hard_drive_partition_allowlist.map((p) => String(p))
    : [];

  const nicAllowlist: Record<string, boolean> = {};
  if (input.nic_allowlist && typeof input.nic_allowlist === 'object') {
    for (const [k, v] of Object.entries(input.nic_allowlist)) {
      nicAllowlist[k] = Boolean(v);
    }
  }

  const dns = Array.isArray(input.dns) ? input.dns.map((d) => String(d).trim()).filter(Boolean) : [];

  const selfUpdatePeriod = input.self_update_period ?? 0;
  if (!Number.isInteger(selfUpdatePeriod) || selfUpdatePeriod < 0) {
    throw new Error(
      `Config validation failed: "self_update_period" must be a non-negative integer, got ${selfUpdatePeriod}`
    );
  }

  const reconnectDelayMs = input.reconnectDelayMs ?? DEFAULT_RECONNECT_DELAY_MS;
  if (!Number.isFinite(reconnectDelayMs) || reconnectDelayMs < 0) {
    throw new Error(`Config validation failed: "reconnectDelayMs" must be >= 0`);
  }

  const reloadDelayMs = input.reloadDelayMs ?? DEFAULT_RELOAD_DELAY_MS;
  if (!Number.isFinite(reloadDelayMs) || reloadDelayMs < 0) {
    throw new Error(`Config validation failed: "reloadDelayMs" must be >= 0`);
  }

  let dohServers: string[];
  if (input.doh_servers === undefined) {
    dohServers = [...DEFAULT_DOH_SERVERS];
  } else if (Array.isArray(input.doh_servers)) {
    const cleaned = input.doh_servers.map((u) => String(u).trim()).filter(Boolean);
    dohServers = cleaned.length > 0 ? cleaned : [...DEFAULT_DOH_SERVERS];
  } else {
    throw new Error('Config validation failed: "doh_servers" must be an array of https:// URLs');
  }

  for (const dohUrl of dohServers) {
    let parsed: URL;
    try {
      parsed = new URL(dohUrl);
    } catch {
      throw new Error(`Config validation failed: invalid doh_servers URL: ${dohUrl}`);
    }
    if (parsed.protocol !== 'https:') {
      throw new Error(
        `Config validation failed: doh_servers URL must use https:// scheme: ${dohUrl}`
      );
    }
  }

  const sniRaw = input.sni === undefined ? '' : String(input.sni);
  const sni = validateSniHostname(sniRaw);

  const echConfigRaw = input.ech_config === undefined ? '' : String(input.ech_config).trim();
  if (echConfigRaw.length > 0) {
    try {
      decodeEchConfigBase64(echConfigRaw);
    } catch (err) {
      throw new Error(
        `Config validation failed: invalid "ech_config": ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  return {
    server,
    client_secret: clientSecret,
    uuid,
    debug: Boolean(input.debug ?? false),
    tls: Boolean(input.tls ?? false),
    insecure_tls: Boolean(input.insecure_tls ?? false),
    report_delay: reportDelay,
    ip_report_period: ipReportPeriod,
    use_ipv6_country_code: Boolean(input.use_ipv6_country_code ?? false),
    custom_ip_api: customIpApi,
    hard_drive_partition_allowlist: hardDriveAllowlist,
    nic_allowlist: nicAllowlist,
    dns,
    gpu: Boolean(input.gpu ?? false),
    temperature: Boolean(input.temperature ?? false),
    skip_connection_count: Boolean(input.skip_connection_count ?? false),
    skip_procs_count: Boolean(input.skip_procs_count ?? false),
    disable_auto_update: Boolean(input.disable_auto_update ?? false),
    disable_force_update: Boolean(input.disable_force_update ?? false),
    disable_command_execute: Boolean(input.disable_command_execute ?? false),
    disable_nat: Boolean(input.disable_nat ?? false),
    disable_send_query: Boolean(input.disable_send_query ?? false),
    self_update_period: selfUpdatePeriod,
    use_gitee_to_upgrade: Boolean(input.use_gitee_to_upgrade ?? false),
    use_atomgit_to_upgrade: Boolean(input.use_atomgit_to_upgrade ?? false),
    doh: Boolean(input.doh ?? true),
    doh_servers: dohServers,
    doh_fallback_system_dns: Boolean(input.doh_fallback_system_dns ?? true),
    hide_sni: Boolean(input.hide_sni ?? true),
    sni,
    sni_fallback: Boolean(input.sni_fallback ?? false),
    ech: Boolean(input.ech ?? true),
    ech_config: echConfigRaw,
    agentVersion: input.agentVersion?.trim() || DEFAULT_AGENT_VERSION,
    reconnectDelayMs,
    reloadDelayMs,
    configPath: input.configPath,
    rootCertificates: input.rootCertificates,
  };
}

export function toUpstreamConfig(config: ResolvedAgentConfig): UpstreamAgentConfig {
  return {
    server: config.server,
    client_secret: config.client_secret,
    uuid: config.uuid,
    debug: config.debug,
    tls: config.tls,
    insecure_tls: config.insecure_tls,
    report_delay: config.report_delay,
    ip_report_period: config.ip_report_period,
    use_ipv6_country_code: config.use_ipv6_country_code,
    custom_ip_api: [...config.custom_ip_api],
    hard_drive_partition_allowlist: [...config.hard_drive_partition_allowlist],
    nic_allowlist: { ...config.nic_allowlist },
    dns: [...config.dns],
    gpu: config.gpu,
    temperature: config.temperature,
    skip_connection_count: config.skip_connection_count,
    skip_procs_count: config.skip_procs_count,
    disable_auto_update: config.disable_auto_update,
    disable_force_update: config.disable_force_update,
    disable_command_execute: config.disable_command_execute,
    disable_nat: config.disable_nat,
    disable_send_query: config.disable_send_query,
    self_update_period: config.self_update_period,
    use_gitee_to_upgrade: config.use_gitee_to_upgrade,
    use_atomgit_to_upgrade: config.use_atomgit_to_upgrade,
  };
}

export function cloneConfig(config: ResolvedAgentConfig): ResolvedAgentConfig {
  return {
    ...toUpstreamConfig(config),
    doh: config.doh,
    doh_servers: [...config.doh_servers],
    doh_fallback_system_dns: config.doh_fallback_system_dns,
    hide_sni: config.hide_sni,
    sni: config.sni,
    sni_fallback: config.sni_fallback,
    ech: config.ech,
    ech_config: config.ech_config,
    agentVersion: config.agentVersion,
    reconnectDelayMs: config.reconnectDelayMs,
    reloadDelayMs: config.reloadDelayMs,
    configPath: config.configPath,
    rootCertificates: config.rootCertificates,
  };
}

function areStringArraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function toSerializableLocalConfig(config: ResolvedAgentConfig): Record<string, unknown> {
  const out: Record<string, unknown> = { ...toUpstreamConfig(config) };
  // Preserve non-default stealth fields in local YAML while keeping default saves byte-clean upstream format
  if (config.doh !== true) out.doh = config.doh;
  if (!areStringArraysEqual(config.doh_servers, DEFAULT_DOH_SERVERS)) {
    out.doh_servers = [...config.doh_servers];
  }
  if (config.doh_fallback_system_dns !== true) {
    out.doh_fallback_system_dns = config.doh_fallback_system_dns;
  }
  if (config.hide_sni !== true) out.hide_sni = config.hide_sni;
  if (config.sni !== '') out.sni = config.sni;
  if (config.sni_fallback !== false) out.sni_fallback = config.sni_fallback;
  if (config.ech !== true) out.ech = config.ech;
  if (config.ech_config !== '') out.ech_config = config.ech_config;
  return out;
}

export function saveConfig(config: ResolvedAgentConfig, filePath: string): void {
  const dir = path.dirname(path.resolve(filePath));
  fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
  const content = YAML.stringify(toSerializableLocalConfig(config));
  fs.writeFileSync(filePath, content, { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') {
    fs.chmodSync(filePath, 0o600);
  }
}

export interface LoadConfigOptions {
  envPrefix?: string;
  autoSave?: boolean;
  env?: NodeJS.ProcessEnv;
  overrides?: Partial<AgentConfig>;
}

export function loadConfig(
  configPath?: string,
  options: LoadConfigOptions = {}
): ResolvedAgentConfig {
  const { envPrefix = 'NZ_', autoSave = true, env = process.env, overrides = {} } = options;

  let fileData: Partial<AgentConfig> = {};
  let fileExisted = false;

  if (configPath && fs.existsSync(configPath)) {
    fileExisted = true;
    const rawYaml = fs.readFileSync(configPath, 'utf8');
    const parsed = YAML.parse(rawYaml);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      fileData = parsed as Partial<AgentConfig>;
    }
  }

  const envData = readConfigFromEnv(env, envPrefix);

  const mergedRaw: Partial<AgentConfig> = {
    ...fileData,
    ...envData,
    ...overrides,
    configPath: configPath ?? overrides.configPath,
  };

  const hadUuid = typeof mergedRaw.uuid === 'string' && mergedRaw.uuid.trim().length > 0;
  const resolved = validateConfig(mergedRaw as AgentConfig);

  if (configPath && autoSave && (!fileExisted || !hadUuid)) {
    saveConfig(resolved, configPath);
  }

  return resolved;
}

export function mergePartialConfig(
  current: ResolvedAgentConfig,
  partial: Record<string, unknown>
): ResolvedAgentConfig {
  const merged: Record<string, unknown> = {
    ...toUpstreamConfig(current),
    // Preserve all active stealth fields & SDK extensions across ApplyConfig / ServerTransferApply
    doh: current.doh,
    doh_servers: [...current.doh_servers],
    doh_fallback_system_dns: current.doh_fallback_system_dns,
    hide_sni: current.hide_sni,
    sni: current.sni,
    sni_fallback: current.sni_fallback,
    ech: current.ech,
    ech_config: current.ech_config,
    agentVersion: current.agentVersion,
    reconnectDelayMs: current.reconnectDelayMs,
    reloadDelayMs: current.reloadDelayMs,
    configPath: current.configPath,
    rootCertificates: current.rootCertificates,
  };

  for (const key of UPSTREAM_CONFIG_KEYS) {
    if (Object.prototype.hasOwnProperty.call(partial, key) && partial[key] !== undefined) {
      merged[key] = partial[key];
    }
  }

  return validateConfig(merged as unknown as AgentConfig);
}

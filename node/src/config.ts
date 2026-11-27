import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import { isValidUuid } from './proto.js';
import type { AgentConfig, ResolvedAgentConfig, UpstreamAgentConfig } from './types.js';

export const DEFAULT_AGENT_VERSION = 'v2.4.0';
export const DEFAULT_RECONNECT_DELAY_MS = 10_000;
export const DEFAULT_RELOAD_DELAY_MS = 10_000;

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

const BOOLEAN_KEYS = new Set<keyof UpstreamAgentConfig>([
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
]);

const NUMBER_KEYS = new Set<keyof UpstreamAgentConfig>([
  'report_delay',
  'ip_report_period',
  'self_update_period',
]);

const STRING_ARRAY_KEYS = new Set<keyof UpstreamAgentConfig>([
  'custom_ip_api',
  'hard_drive_partition_allowlist',
  'dns',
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
  for (const key of UPSTREAM_CONFIG_KEYS) {
    const envName = `${envPrefix}${key.toUpperCase()}`;
    const raw = env[envName];
    if (raw === undefined) continue;

    if (BOOLEAN_KEYS.has(key)) {
      result[key] = parseBoolEnv(raw);
    } else if (NUMBER_KEYS.has(key)) {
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
    agentVersion: input.agentVersion?.trim() || DEFAULT_AGENT_VERSION,
    reconnectDelayMs,
    reloadDelayMs,
    configPath: input.configPath,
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
    agentVersion: config.agentVersion,
    reconnectDelayMs: config.reconnectDelayMs,
    reloadDelayMs: config.reloadDelayMs,
    configPath: config.configPath,
  };
}

export function saveConfig(config: ResolvedAgentConfig, filePath: string): void {
  const dir = path.dirname(path.resolve(filePath));
  fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
  const content = YAML.stringify(toUpstreamConfig(config));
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
    agentVersion: current.agentVersion,
    reconnectDelayMs: current.reconnectDelayMs,
    reloadDelayMs: current.reloadDelayMs,
    configPath: current.configPath,
  };

  for (const key of UPSTREAM_CONFIG_KEYS) {
    if (Object.prototype.hasOwnProperty.call(partial, key) && partial[key] !== undefined) {
      merged[key] = partial[key];
    }
  }

  return validateConfig(merged as unknown as AgentConfig);
}

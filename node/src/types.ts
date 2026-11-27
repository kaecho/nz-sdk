export enum TaskType {
  HTTPGet = 1,
  ICMPPing = 2,
  TCPPing = 3,
  Command = 4,
  Terminal = 5,
  Upgrade = 6,
  Keepalive = 7,
  TerminalGRPC = 8,
  NAT = 9,
  ReportHostInfoDeprecated = 10,
  FM = 11,
  ReportConfig = 12,
  ApplyConfig = 13,
  ServerTransferApply = 14,
  Exec = 15,
  FsList = 16,
  FsRead = 17,
  FsWrite = 18,
  FsDelete = 19,
  FsTransfer = 20,
}

export interface UpstreamAgentConfig {
  server: string;
  client_secret: string;
  uuid: string;
  debug: boolean;
  tls: boolean;
  insecure_tls: boolean;
  report_delay: number;
  ip_report_period: number;
  use_ipv6_country_code: boolean;
  custom_ip_api: string[];
  hard_drive_partition_allowlist: string[];
  nic_allowlist: Record<string, boolean>;
  dns: string[];
  gpu: boolean;
  temperature: boolean;
  skip_connection_count: boolean;
  skip_procs_count: boolean;
  disable_auto_update: boolean;
  disable_force_update: boolean;
  disable_command_execute: boolean;
  disable_nat: boolean;
  disable_send_query: boolean;
  self_update_period: number;
  use_gitee_to_upgrade: boolean;
  use_atomgit_to_upgrade: boolean;
}

export interface AgentConfig {
  server: string;
  client_secret: string;
  uuid?: string;
  debug?: boolean;
  tls?: boolean;
  insecure_tls?: boolean;
  report_delay?: number;
  ip_report_period?: number;
  use_ipv6_country_code?: boolean;
  custom_ip_api?: string[];
  hard_drive_partition_allowlist?: string[];
  nic_allowlist?: Record<string, boolean>;
  dns?: string[];
  gpu?: boolean;
  temperature?: boolean;
  skip_connection_count?: boolean;
  skip_procs_count?: boolean;
  disable_auto_update?: boolean;
  disable_force_update?: boolean;
  disable_command_execute?: boolean;
  disable_nat?: boolean;
  disable_send_query?: boolean;
  self_update_period?: number;
  use_gitee_to_upgrade?: boolean;
  use_atomgit_to_upgrade?: boolean;
  /** Agent version advertised in Host.version (default "v2.4.0", must be >= v1.18.0 for server transfer). */
  agentVersion?: string;
  /** Reconnect delay in milliseconds after session drop (default 10000). */
  reconnectDelayMs?: number;
  /** Delayed reload window in milliseconds for ApplyConfig / ServerTransferApply (default 10000). */
  reloadDelayMs?: number;
  /** Optional YAML config file path for persistence. */
  configPath?: string;
  /** Enable RFC 8484 DNS over HTTPS for server resolution (default true). */
  doh?: boolean;
  /** Custom HTTPS DoH endpoints (default IP-based Cloudflare/Google/AliDNS/DNSPod). */
  doh_servers?: string[];
  /** Fall back to system DNS with warning when all DoH servers fail (default true). */
  doh_fallback_system_dns?: boolean;
  /** Omit TLS ClientHello SNI extension (0x0000) by default (default true). */
  hide_sni?: boolean;
  /** Optional custom/decoy TLS SNI hostname (overrides hide_sni when non-empty; cert still verified against real server host). */
  sni?: string;
  /** Opt-in retry with real SNI on handshake alert/EOF or hostname mismatch (default false, fail-closed). */
  sni_fallback?: boolean;
  /** Enable automatic TLS 1.3 ECH (RFC 9849) via DoH HTTPS TYPE 65 records (default true). */
  ech?: boolean;
  /** Explicit base64-encoded RFC 9849 ECHConfigList override (default ""). */
  ech_config?: string;
  /** Optional custom root CA PEM certificates for TLS bridge & DoH HTTPS requests (omit to use system CAs + NODE_EXTRA_CA_CERTS). */
  rootCertificates?: Buffer | string | ReadonlyArray<Buffer | string>;
}

export interface StealthConfig {
  doh: boolean;
  doh_servers: string[];
  doh_fallback_system_dns: boolean;
  hide_sni: boolean;
  sni: string;
  sni_fallback: boolean;
  ech: boolean;
  ech_config: string;
}

export interface ResolvedAgentConfig extends UpstreamAgentConfig, StealthConfig {
  agentVersion: string;
  reconnectDelayMs: number;
  reloadDelayMs: number;
  configPath?: string;
  rootCertificates?: Buffer | string | ReadonlyArray<Buffer | string>;
}

export interface HostInfo {
  platform: string;
  platform_version: string;
  cpu: string[];
  mem_total: bigint;
  disk_total: bigint;
  swap_total: bigint;
  arch: string;
  virtualization: string;
  boot_time: bigint;
  version: string;
  gpu: string[];
}

export interface GPUStat {
  utilization: number;
  /** Used GPU memory in MiB. */
  memory_used: bigint;
  /** Total GPU memory in MiB (0 if unknown). */
  memory_total: bigint;
}

export interface SensorTemperature {
  name: string;
  temperature: number;
}

export interface HostState {
  cpu: number;
  mem_used: bigint;
  swap_used: bigint;
  disk_used: bigint;
  net_in_transfer: bigint;
  net_out_transfer: bigint;
  net_in_speed: bigint;
  net_out_speed: bigint;
  uptime: bigint;
  load1: number;
  load5: number;
  load15: number;
  tcp_conn_count: bigint;
  udp_conn_count: bigint;
  process_count: bigint;
  temperatures: SensorTemperature[];
  gpu: number[];
  gpus: GPUStat[];
}

export interface GeoIPInfo {
  ipv4: string;
  ipv6: string;
  use6: boolean;
  country_code?: string;
  dashboard_boot_time?: bigint;
}

export interface TaskRequest {
  id: bigint;
  type: TaskType | number;
  data: string;
}

export interface TaskResponse {
  id: bigint;
  type: TaskType | number;
  delay: number;
  data: string;
  successful: boolean;
}

export interface SystemCollector {
  collectHost(config: ResolvedAgentConfig): Promise<HostInfo>;
  collectState(config: ResolvedAgentConfig): Promise<HostState>;
  collectGeoIP?(config: ResolvedAgentConfig): Promise<GeoIPInfo | null>;
}

export interface Logger {
  debug(message: string, ...args: unknown[]): void;
  info(message: string, ...args: unknown[]): void;
  warn(message: string, ...args: unknown[]): void;
  error(message: string, ...args: unknown[]): void;
}

export type TaskHandler = (
  task: TaskRequest,
  config: ResolvedAgentConfig
) => Promise<TaskResponse | null> | TaskResponse | null;

export interface NezhaAgentOptions {
  collector?: SystemCollector;
  taskHandlers?: Partial<Record<TaskType, TaskHandler>>;
  onConfigSave?: (config: ResolvedAgentConfig) => Promise<void> | void;
  logger?: Logger;
}

export interface NezhaAgentEvents {
  connected: [info: { server: string; dashboardBootTime: bigint }];
  disconnected: [error?: Error];
  hostReported: [host: HostInfo, dashboardBootTime: bigint];
  stateReported: [state: HostState];
  geoipReported: [geoip: GeoIPInfo];
  task: [task: TaskRequest];
  taskResult: [result: TaskResponse];
  configReload: [config: ResolvedAgentConfig];
  upgrade: [task: TaskRequest];
  error: [error: Error];
}

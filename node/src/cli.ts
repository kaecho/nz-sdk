#!/usr/bin/env node
import { NezhaAgent } from './agent.js';
import { DEFAULT_AGENT_VERSION, loadConfig } from './config.js';
import type { AgentConfig } from './types.js';

const SDK_VERSION = '0.3.0';

function printHelp(): void {
  console.log(`nz-agent (nz-sdk v${SDK_VERSION}, protocol ${DEFAULT_AGENT_VERSION})

Usage:
  nz-agent [options]

Options:
  -c, --config <path>          Path to YAML config file (default: env/CLI only)
  -s, --server <host:port>     Nezha dashboard gRPC endpoint (NZ_SERVER)
  -p, --secret <secret>        Agent client secret (NZ_CLIENT_SECRET)
      --client-secret <secret> Alias for --secret
  -u, --uuid <uuid>            Agent RFC 4122 UUID (NZ_UUID)
      --tls                    Enable TLS transport (NZ_TLS)
      --insecure-tls           Skip TLS certificate verification (NZ_INSECURE_TLS)
      --doh / --no-doh         Enable/disable RFC 8484 DoH resolution (NZ_DOH, default: on)
      --doh-server <url>       Custom https:// DoH endpoint (repeatable, NZ_DOH_SERVERS)
      --doh-fallback / --no-doh-fallback
                               Allow/deny system DNS fallback if all DoH servers fail (NZ_DOH_FALLBACK_SYSTEM_DNS, default: on)
      --hide-sni / --no-hide-sni
                               Omit/send TLS ClientHello SNI extension (NZ_HIDE_SNI, default: on)
      --sni <host>             Custom/decoy TLS SNI hostname (NZ_SNI)
      --sni-fallback / --no-sni-fallback
                               Retry with real SNI on handshake alert/hostname mismatch (NZ_SNI_FALLBACK, default: off)
      --ech / --no-ech         Enable/disable TLS 1.3 ECH via DoH HTTPS TYPE 65 records (NZ_ECH, default: on)
      --ech-config <base64>    Explicit base64-encoded RFC 9849 ECHConfigList override (NZ_ECH_CONFIG)
      --debug                  Enable verbose debug logging (NZ_DEBUG)
      --report-delay <1-4>     Telemetry interval in seconds (NZ_REPORT_DELAY)
      --ip-report-period <sec> GeoIP report interval in seconds (NZ_IP_REPORT_PERIOD)
      --gpu                    Enable GPU metrics collection (NZ_GPU)
      --temperature            Enable temperature sensor collection (NZ_TEMPERATURE)
      --disable-command-execute Disable command/terminal/FM/MCP/config execution
      --disable-nat            Disable NAT tunnel tasks
      --disable-send-query     Disable HTTP/ICMP/TCP probes
      --agent-version <ver>    Override Host.version reported to dashboard
  -v, --version                Show version and exit
  -h, --help                   Show this help message and exit
`);
}

interface ParsedCliArgs {
  configPath?: string;
  overrides: Partial<AgentConfig>;
  showVersion: boolean;
  showHelp: boolean;
}

function parseArgs(argv: string[]): ParsedCliArgs {
  let configPath: string | undefined;
  const overrides: Partial<AgentConfig> = {};
  let showVersion = false;
  let showHelp = false;

  const takeValue = (flag: string, idx: number, allowEmpty = false): string => {
    const val = argv[idx + 1];
    if (val === undefined || (!allowEmpty && val.startsWith('-'))) {
      throw new Error(`Missing value for option ${flag}`);
    }
    return val;
  };

  let dohServersCli: string[] | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case '-h':
      case '--help':
        showHelp = true;
        break;
      case '-v':
      case '--version':
        showVersion = true;
        break;
      case '-c':
      case '--config':
        configPath = takeValue(arg, i++);
        break;
      case '-s':
      case '--server':
        overrides.server = takeValue(arg, i++);
        break;
      case '-p':
      case '--secret':
      case '--client-secret':
        overrides.client_secret = takeValue(arg, i++);
        break;
      case '-u':
      case '--uuid':
        overrides.uuid = takeValue(arg, i++);
        break;
      case '--tls':
        overrides.tls = true;
        break;
      case '--insecure-tls':
        overrides.insecure_tls = true;
        break;
      case '--doh':
        overrides.doh = true;
        break;
      case '--no-doh':
        overrides.doh = false;
        break;
      case '--doh-server': {
        const url = takeValue(arg, i++);
        if (!dohServersCli) dohServersCli = [];
        dohServersCli.push(url);
        overrides.doh_servers = dohServersCli;
        break;
      }
      case '--doh-fallback':
        overrides.doh_fallback_system_dns = true;
        break;
      case '--no-doh-fallback':
        overrides.doh_fallback_system_dns = false;
        break;
      case '--hide-sni':
        overrides.hide_sni = true;
        break;
      case '--no-hide-sni':
        overrides.hide_sni = false;
        break;
      case '--sni':
        overrides.sni = takeValue(arg, i++, true);
        break;
      case '--sni-fallback':
        overrides.sni_fallback = true;
        break;
      case '--no-sni-fallback':
        overrides.sni_fallback = false;
        break;
      case '--ech':
        overrides.ech = true;
        break;
      case '--no-ech':
        overrides.ech = false;
        break;
      case '--ech-config':
        overrides.ech_config = takeValue(arg, i++, true);
        break;
      case '--debug':
        overrides.debug = true;
        break;
      case '--gpu':
        overrides.gpu = true;
        break;
      case '--temperature':
        overrides.temperature = true;
        break;
      case '--disable-command-execute':
        overrides.disable_command_execute = true;
        break;
      case '--disable-nat':
        overrides.disable_nat = true;
        break;
      case '--disable-send-query':
        overrides.disable_send_query = true;
        break;
      case '--report-delay':
        overrides.report_delay = Number(takeValue(arg, i++));
        break;
      case '--ip-report-period':
        overrides.ip_report_period = Number(takeValue(arg, i++));
        break;
      case '--agent-version':
        overrides.agentVersion = takeValue(arg, i++);
        break;
      default:
        throw new Error(`Unknown option: ${arg}`);
    }
  }

  return { configPath, overrides, showVersion, showHelp };
}

async function main(): Promise<void> {
  let parsed: ParsedCliArgs;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    printHelp();
    process.exit(1);
    return;
  }

  if (parsed.showHelp) {
    printHelp();
    return;
  }
  if (parsed.showVersion) {
    console.log(`nz-agent ${SDK_VERSION} (protocol ${DEFAULT_AGENT_VERSION})`);
    return;
  }

  let config;
  try {
    config = loadConfig(parsed.configPath, {
      overrides: parsed.overrides,
      autoSave: Boolean(parsed.configPath),
    });
  } catch (err) {
    console.error(`Configuration error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
    return;
  }

  const agent = new NezhaAgent(config);

  agent.on('connected', ({ server, dashboardBootTime }) => {
    console.info(
      `[nz-agent] Connected to ${server} (uuid=${agent.getConfig().uuid}, dashboard_boot_time=${dashboardBootTime})`
    );
  });

  agent.on('disconnected', (err) => {
    console.warn(
      `[nz-agent] Disconnected${err ? `: ${err.message}` : ''}`
    );
  });

  agent.on('configReload', (next) => {
    console.info(`[nz-agent] Reloading with updated config (server=${next.server})`);
  });

  let shuttingDown = false;
  const shutdown = async (signalName: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.info(`[nz-agent] Received ${signalName}, shutting down gracefully...`);
    await agent.stop(10_000);
    process.exit(0);
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));

  await agent.start();
}

void main();

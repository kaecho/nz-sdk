import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import type { GeoIPInfo, ResolvedAgentConfig } from '../types.js';

export const DEFAULT_IP_APIS: readonly string[] = [
  'https://blog.cloudflare.com/cdn-cgi/trace',
  'https://developers.cloudflare.com/cdn-cgi/trace',
  'https://hostinger.com/cdn-cgi/trace',
  'https://ahrefs.com/cdn-cgi/trace',
];

const MAX_IP_RESPONSE_BYTES = 64 * 1024;
const IP_TOTAL_TIMEOUT_MS = 20_000;
const IP_SOCKET_TIMEOUT_MS = 5_000;
const USER_AGENT = 'nezha-agent/1.0';

export function isPureIPv4(ip: string): boolean {
  return net.isIPv4(ip);
}

export function isPureIPv6(ip: string): boolean {
  if (!ip || ip.includes('%')) return false;
  if (!net.isIPv6(ip)) return false;
  // Reject IPv4-mapped IPv6 addresses such as ::ffff:192.0.2.1 or ::ffff:c000:0201
  const lower = ip.toLowerCase();
  if (lower.startsWith('::ffff:')) {
    const tail = lower.slice(7);
    if (net.isIPv4(tail) || /^[0-9a-f]{1,4}:[0-9a-f]{1,4}$/.test(tail)) {
      return false;
    }
  }
  return true;
}

export function parseIpResponse(body: string, family: 4 | 6): string | null {
  let candidate: string | null = null;
  if (body.includes('ip=')) {
    for (const line of body.split(/\r?\n/)) {
      if (line.startsWith('ip=')) {
        candidate = line.slice(3).trim();
        break;
      }
    }
  } else {
    candidate = body.trim();
  }

  if (!candidate) return null;
  if (family === 4) {
    return isPureIPv4(candidate) ? candidate : null;
  }
  return isPureIPv6(candidate) ? candidate : null;
}

function fetchSingleUrl(urlStr: string, family: 4 | 6): Promise<string> {
  return new Promise((resolve, reject) => {
    let parsed: URL;
    try {
      parsed = new URL(urlStr);
    } catch (err) {
      reject(err);
      return;
    }

    const mod = parsed.protocol === 'https:' ? https : http;
    let settled = false;
    const finish = (err: Error | null, val?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(totalTimer);
      if (err) reject(err);
      else resolve(val ?? '');
    };

    const req = mod.request(
      parsed,
      {
        method: 'GET',
        headers: {
          'User-Agent': USER_AGENT,
        },
        timeout: IP_SOCKET_TIMEOUT_MS,
        lookup: (hostname, _options, callback) => {
          dns.lookup(hostname, { family, all: false }, (err, address, fam) => {
            if (err) {
              callback(err, '', 0);
            } else {
              callback(null, address, fam);
            }
          });
        },
      },
      (res) => {
        if ((res.statusCode ?? 0) < 200 || (res.statusCode ?? 0) >= 400) {
          res.resume();
          finish(new Error(`HTTP ${res.statusCode}`));
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          if (total < MAX_IP_RESPONSE_BYTES) {
            const remaining = MAX_IP_RESPONSE_BYTES - total;
            chunks.push(chunk.length > remaining ? chunk.subarray(0, remaining) : chunk);
            total += Math.min(chunk.length, remaining);
          }
        });
        res.on('end', () => {
          finish(null, Buffer.concat(chunks).toString('utf8'));
        });
        res.on('error', (err) => finish(err));
      }
    );

    const totalTimer = setTimeout(() => {
      req.destroy(new Error('IP fetch timed out'));
    }, IP_TOTAL_TIMEOUT_MS);

    req.on('timeout', () => {
      req.destroy(new Error('IP fetch socket timed out'));
    });

    req.on('error', (err) => finish(err));
    req.end();
  });
}

function isNoRouteError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as { code?: string; message?: string };
  if (e.code === 'EHOSTUNREACH' || e.code === 'ENETUNREACH') return true;
  if (typeof e.message === 'string' && e.message.toLowerCase().includes('no route to host')) {
    return true;
  }
  return false;
}

export async function fetchPublicIp(
  urls: readonly string[],
  family: 4 | 6,
  fetcher: (url: string, fam: 4 | 6) => Promise<string> = fetchSingleUrl
): Promise<string> {
  const list = urls.length > 0 ? urls : DEFAULT_IP_APIS;
  for (const url of list) {
    try {
      const body = await fetcher(url, family);
      const ip = parseIpResponse(body, family);
      if (ip) return ip;
    } catch (err) {
      if (isNoRouteError(err)) {
        break;
      }
    }
  }
  return '';
}

export async function discoverPublicGeoIP(
  config: Pick<ResolvedAgentConfig, 'custom_ip_api' | 'use_ipv6_country_code'>,
  fetcher?: (url: string, fam: 4 | 6) => Promise<string>
): Promise<GeoIPInfo> {
  const urls = config.custom_ip_api.length > 0 ? config.custom_ip_api : DEFAULT_IP_APIS;
  const [ipv4, ipv6] = await Promise.all([
    fetchPublicIp(urls, 4, fetcher),
    fetchPublicIp(urls, 6, fetcher),
  ]);
  return {
    ipv4,
    ipv6,
    use6: config.use_ipv6_country_code,
  };
}

export function selectPrimaryIp(geo: Pick<GeoIPInfo, 'ipv4' | 'ipv6' | 'use6'>): string {
  if (geo.ipv6 && (geo.use6 || !geo.ipv4)) {
    return geo.ipv6;
  }
  return geo.ipv4;
}

export interface GeoIPDecision {
  shouldReport: boolean;
  payload?: GeoIPInfo;
}

export class GeoIPState {
  public countryCode = '';
  public lastPrimaryIp = '';
  public reported = false;
  public lastReportAtMs = 0;
  private failCount = 0;
  private failedStartedAtMs = 0;
  private latestRetryAtMs = 0;

  resetForDashboardRestart(): void {
    this.reported = false;
  }

  /**
   * Evaluate freshly probed GeoIP against skip-when-unchanged and >2 failures fallback rules.
   */
  evaluateProbe(
    probed: GeoIPInfo | null,
    nowMs = Date.now()
  ): GeoIPDecision {
    const ipv4 = probed && isPureIPv4(probed.ipv4) ? probed.ipv4 : '';
    const ipv6 = probed && isPureIPv6(probed.ipv6) ? probed.ipv6 : '';
    const use6 = Boolean(probed?.use6);

    if (!ipv4 && !ipv6) {
      // Public IP lookup failed
      this.failCount += 1;
      if (this.failCount === 1) {
        this.failedStartedAtMs = nowMs;
      }
      const prevLatest = this.latestRetryAtMs;
      this.latestRetryAtMs = nowMs;

      if (this.failCount > 2) {
        // Inside backoff window or immediately on >2 consecutive failures: fallback to peer IP
        const backoffEnd =
          prevLatest > 0
            ? prevLatest + 2 * Math.max(0, prevLatest - this.failedStartedAtMs)
            : nowMs + 1;
        if (nowMs <= backoffEnd || !this.reported) {
          return {
            shouldReport: true,
            payload: { ipv4: '', ipv6: '', use6: false },
          };
        }
      }
      return { shouldReport: false };
    }

    // Success: reset failure counters
    this.failCount = 0;
    this.failedStartedAtMs = 0;
    this.latestRetryAtMs = 0;

    const primary = selectPrimaryIp({ ipv4, ipv6, use6 });
    if (this.reported && primary && primary === this.lastPrimaryIp) {
      this.lastReportAtMs = nowMs;
      return { shouldReport: false };
    }

    return {
      shouldReport: true,
      payload: { ipv4, ipv6, use6 },
    };
  }

  recordSuccess(
    payload: GeoIPInfo,
    countryCode: string,
    nowMs = Date.now()
  ): void {
    const primary = selectPrimaryIp(payload);
    if (primary) {
      this.lastPrimaryIp = primary;
    }
    if (countryCode) {
      this.countryCode = countryCode;
    }
    this.reported = true;
    this.lastReportAtMs = nowMs;
  }
}

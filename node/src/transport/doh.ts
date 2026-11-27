import dns from 'node:dns';
import https from 'node:https';
import net from 'node:net';
import type { Logger } from '../types.js';

export const DEFAULT_DOH_SERVERS: readonly string[] = [
  'https://1.1.1.1/dns-query',
  'https://8.8.8.8/dns-query',
  'https://223.5.5.5/dns-query',
  'https://1.12.12.12/dns-query',
];

export const DNS_TYPE_A = 1;
export const DNS_TYPE_CNAME = 5;
export const DNS_TYPE_AAAA = 28;
export const DNS_TYPE_HTTPS = 65;

const DNS_CLASS_IN = 1;
const MAX_POINTER_HOPS = 16;
const MAX_CACHE_ENTRIES = 256;
const MIN_CACHE_TTL_SEC = 30;
const MAX_CACHE_TTL_SEC = 3600;
const DEFAULT_CACHE_TTL_SEC = 60;
const DEFAULT_DOH_TIMEOUT_MS = 5_000;
const DEFAULT_HEDGE_DELAY_MS = 250;
const MAX_DOH_RESPONSE_BYTES = 64 * 1024;

export class DoHResolutionError extends Error {
  public readonly hostname: string;

  constructor(hostname: string, message: string) {
    super(message);
    this.name = 'DoHResolutionError';
    this.hostname = hostname;
  }
}

export interface DnsAddressRecord {
  type: typeof DNS_TYPE_A | typeof DNS_TYPE_AAAA;
  address: string;
  ttl: number;
}

export interface HttpsSvcRecord {
  priority: number;
  targetName: string;
  ttl: number;
  alpn: string[];
  ech?: Buffer;
  params: Map<number, Buffer>;
}

export interface ParsedDnsResponse {
  id: number;
  flags: number;
  rcode: number;
  answers: DnsAddressRecord[];
  httpsRecords: HttpsSvcRecord[];
}

export function normalizeHostname(raw: string): string {
  let host = raw.trim();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  while (host.endsWith('.')) {
    host = host.slice(0, -1);
  }
  return host.toLowerCase();
}

export function shouldBypassDoH(hostname: string): boolean {
  const norm = normalizeHostname(hostname);
  if (!norm) return true;
  if (net.isIP(norm) !== 0) return true;
  if (norm === 'localhost' || norm.endsWith('.localhost') || norm.endsWith('.local')) {
    return true;
  }
  return false;
}

function toAsciiHostname(hostname: string): string {
  const norm = normalizeHostname(hostname);
  if (!norm) {
    throw new Error('Hostname must not be empty');
  }
  // Use WHATWG URL for RFC 5891 IDNA punycode encoding
  try {
    const u = new URL(`http://${norm}`);
    const ascii = u.hostname.replace(/\.+$/, '');
    if (!ascii) throw new Error('empty hostname');
    return ascii;
  } catch {
    throw new Error(`Invalid DNS hostname: ${hostname}`);
  }
}

/**
 * Encodes an RFC 1035 / RFC 8484 §4.1 binary DNS query packet (ID=0, RD=1, QDCOUNT=1).
 */
export function encodeDnsQuery(hostname: string, qtype: number): Buffer {
  const ascii = toAsciiHostname(hostname);
  const labels = ascii.split('.');
  const labelBufs: Buffer[] = [];
  let wireLen = 1; // trailing 0x00 root label

  for (const label of labels) {
    const buf = Buffer.from(label, 'ascii');
    if (buf.length < 1 || buf.length > 63) {
      throw new Error(`Invalid DNS label length (${buf.length}) in hostname: ${hostname}`);
    }
    wireLen += 1 + buf.length;
    if (wireLen > 255) {
      throw new Error(`DNS QNAME exceeds 255 octets: ${hostname}`);
    }
    labelBufs.push(buf);
  }

  const packet = Buffer.alloc(12 + wireLen + 4);
  // Header: ID=0x0000, Flags=0x0100 (RD=1), QDCOUNT=1, AN=0, NS=0, AR=0
  packet.writeUInt16BE(0x0000, 0);
  packet.writeUInt16BE(0x0100, 2);
  packet.writeUInt16BE(1, 4);
  packet.writeUInt16BE(0, 6);
  packet.writeUInt16BE(0, 8);
  packet.writeUInt16BE(0, 10);

  let offset = 12;
  for (const buf of labelBufs) {
    packet[offset++] = buf.length;
    buf.copy(packet, offset);
    offset += buf.length;
  }
  packet[offset++] = 0x00;

  packet.writeUInt16BE(qtype, offset);
  packet.writeUInt16BE(DNS_CLASS_IN, offset + 2);
  return packet;
}

/**
 * Decodes an RFC 1035 domain name with compression pointer bounds & loop protection.
 */
export function decodeDnsName(
  packet: Buffer,
  startOffset: number,
  maxHops = MAX_POINTER_HOPS
): { name: string; nextOffset: number } {
  if (startOffset < 0 || startOffset >= packet.length) {
    throw new Error('DNS name offset out of bounds');
  }

  const labels: string[] = [];
  const visitedPointers = new Set<number>();
  let offset = startOffset;
  let nextOffset = -1;
  let hops = 0;

  while (true) {
    if (offset >= packet.length) {
      throw new Error('Truncated DNS name');
    }
    const len = packet[offset];

    if (len === 0) {
      if (nextOffset === -1) {
        nextOffset = offset + 1;
      }
      break;
    }

    const typeBits = len & 0xc0;
    if (typeBits === 0xc0) {
      if (offset + 1 >= packet.length) {
        throw new Error('Truncated DNS compression pointer');
      }
      const target = ((len & 0x3f) << 8) | packet[offset + 1];
      if (target >= packet.length) {
        throw new Error('DNS compression pointer out of bounds');
      }
      if (visitedPointers.has(target)) {
        throw new Error('Cyclic DNS compression pointer detected');
      }
      hops += 1;
      if (hops > maxHops) {
        throw new Error('Too many DNS compression pointer hops');
      }
      visitedPointers.add(target);
      if (nextOffset === -1) {
        nextOffset = offset + 2;
      }
      offset = target;
      continue;
    }

    if (typeBits !== 0) {
      throw new Error(`Invalid DNS label type bits: 0x${len.toString(16)}`);
    }

    offset += 1;
    if (offset + len > packet.length) {
      throw new Error('Truncated DNS label');
    }
    labels.push(packet.subarray(offset, offset + len).toString('ascii'));
    offset += len;
  }

  return { name: labels.join('.'), nextOffset };
}

function formatIpv6(bytes: Buffer): string {
  const groups: number[] = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(bytes.readUInt16BE(i));
  }
  // RFC 5952 longest run of >= 2 zero groups compression
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen += 1;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(':');
  }
  const left = groups
    .slice(0, bestStart)
    .map((g) => g.toString(16))
    .join(':');
  const right = groups
    .slice(bestStart + bestLen)
    .map((g) => g.toString(16))
    .join(':');
  return `${left}::${right}`;
}

function parseAlpnSvcParam(buf: Buffer): string[] {
  const protocols: string[] = [];
  let off = 0;
  while (off < buf.length) {
    const len = buf[off++];
    if (len === 0 || off + len > buf.length) break;
    protocols.push(buf.subarray(off, off + len).toString('utf8'));
    off += len;
  }
  return protocols;
}

function parseHttpsRdata(
  packet: Buffer,
  rdataStart: number,
  rdlength: number,
  ttl: number
): HttpsSvcRecord | null {
  const rdataEnd = rdataStart + rdlength;
  if (rdlength < 3 || rdataEnd > packet.length) {
    return null;
  }
  const priority = packet.readUInt16BE(rdataStart);
  const { name: targetName, nextOffset } = decodeDnsName(packet, rdataStart + 2);
  if (nextOffset > rdataEnd) {
    return null;
  }

  const params = new Map<number, Buffer>();
  let alpn: string[] = [];
  let ech: Buffer | undefined;

  let off = nextOffset;
  while (off + 4 <= rdataEnd) {
    const key = packet.readUInt16BE(off);
    const valLen = packet.readUInt16BE(off + 2);
    off += 4;
    if (off + valLen > rdataEnd) {
      return null;
    }
    const val = Buffer.from(packet.subarray(off, off + valLen));
    params.set(key, val);
    if (key === 1) {
      alpn = parseAlpnSvcParam(val);
    } else if (key === 5) {
      ech = val;
    }
    off += valLen;
  }

  return { priority, targetName, ttl, alpn, ech, params };
}

/**
 * Parses an RFC 1035 / RFC 8484 binary DNS response packet.
 */
export function parseDnsResponse(packet: Buffer): ParsedDnsResponse {
  if (packet.length < 12) {
    throw new Error('DNS response shorter than 12 bytes');
  }

  const id = packet.readUInt16BE(0);
  const flags = packet.readUInt16BE(2);
  if ((flags & 0x8000) === 0) {
    throw new Error('Invalid DNS response: QR bit is 0');
  }
  const rcode = flags & 0x000f;
  const qdcount = packet.readUInt16BE(4);
  const ancount = packet.readUInt16BE(6);

  let offset = 12;
  for (let i = 0; i < qdcount; i++) {
    const decoded = decodeDnsName(packet, offset);
    offset = decoded.nextOffset;
    if (offset + 4 > packet.length) {
      throw new Error('Truncated DNS question section');
    }
    offset += 4;
  }

  const answers: DnsAddressRecord[] = [];
  const httpsRecords: HttpsSvcRecord[] = [];

  for (let i = 0; i < ancount; i++) {
    const decoded = decodeDnsName(packet, offset);
    offset = decoded.nextOffset;
    if (offset + 10 > packet.length) {
      throw new Error('Truncated DNS answer header');
    }
    const rtype = packet.readUInt16BE(offset);
    const rclass = packet.readUInt16BE(offset + 2);
    const ttl = packet.readUInt32BE(offset + 4);
    const rdlength = packet.readUInt16BE(offset + 8);
    offset += 10;

    if (offset + rdlength > packet.length) {
      throw new Error('Truncated DNS answer RDATA');
    }

    if (rclass === DNS_CLASS_IN) {
      if (rtype === DNS_TYPE_A && rdlength === 4) {
        const ip = `${packet[offset]}.${packet[offset + 1]}.${packet[offset + 2]}.${packet[offset + 3]}`;
        answers.push({ type: DNS_TYPE_A, address: ip, ttl });
      } else if (rtype === DNS_TYPE_AAAA && rdlength === 16) {
        const ip = formatIpv6(packet.subarray(offset, offset + 16));
        answers.push({ type: DNS_TYPE_AAAA, address: ip, ttl });
      } else if (rtype === DNS_TYPE_HTTPS) {
        const rec = parseHttpsRdata(packet, offset, rdlength, ttl);
        if (rec) {
          httpsRecords.push(rec);
        }
      }
    }

    offset += rdlength;
  }

  return { id, flags, rcode, answers, httpsRecords };
}

interface CacheEntry {
  ips: string[];
  expiresAtMs: number;
}

interface HttpsCacheEntry {
  records: HttpsSvcRecord[];
  echConfigList: Buffer | null;
  expiresAtMs: number;
}

export interface DoHResolverOptions {
  servers?: readonly string[];
  fallbackSystemDns?: boolean;
  timeoutMs?: number;
  hedgeDelayMs?: number;
  rootCertificates?: Buffer | string | ReadonlyArray<Buffer | string>;
  logger?: Logger;
  /** Optional injectable system DNS lookup (primarily for testing). */
  systemLookup?: (hostname: string) => Promise<string[]>;
}

async function defaultSystemLookup(hostname: string): Promise<string[]> {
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

function postDohQuery(
  serverUrl: string,
  wireQuery: Buffer,
  timeoutMs: number,
  signal: AbortSignal,
  rootCertificates?: Buffer | string | ReadonlyArray<Buffer | string>
): Promise<ParsedDnsResponse> {
  return new Promise<ParsedDnsResponse>((resolve, reject) => {
    if (signal.aborted) {
      reject(new Error('DoH request aborted'));
      return;
    }

    let parsed: URL;
    try {
      parsed = new URL(serverUrl);
    } catch (err) {
      reject(err);
      return;
    }

    if (parsed.protocol !== 'https:') {
      reject(new Error(`DoH server must use https:// scheme: ${serverUrl}`));
      return;
    }

    let settled = false;
    const finish = (err: Error | null, res?: ParsedDnsResponse) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
      if (err) reject(err);
      else resolve(res!);
    };

    const hostNoBrackets = parsed.hostname.replace(/^\[|\]$/g, '');
    const isIpHost = net.isIP(hostNoBrackets) !== 0;

    const reqOpts: https.RequestOptions = {
      protocol: 'https:',
      hostname: hostNoBrackets,
      port: parsed.port ? Number(parsed.port) : 443,
      path: `${parsed.pathname}${parsed.search}`,
      method: 'POST',
      headers: {
        'Content-Type': 'application/dns-message',
        Accept: 'application/dns-message',
        'Content-Length': wireQuery.length,
      },
      minVersion: 'TLSv1.2',
      timeout: timeoutMs,
    };

    // Never send an IP literal in TLS SNI (RFC 6066); omit servername for IP hosts.
    if (!isIpHost) {
      reqOpts.servername = hostNoBrackets;
    }
    // Only set ca when custom rootCertificates is explicitly provided so system CAs + NODE_EXTRA_CA_CERTS remain active!
    if (rootCertificates !== undefined) {
      reqOpts.ca = rootCertificates as Buffer | string | Array<Buffer | string>;
    }

    const req = https.request(reqOpts, (res) => {
      if (res.statusCode !== 200) {
        res.resume();
        finish(new Error(`DoH server ${serverUrl} returned HTTP ${res.statusCode}`));
        return;
      }

      const chunks: Buffer[] = [];
      let total = 0;
      res.on('data', (chunk: Buffer) => {
        total += chunk.length;
        if (total > MAX_DOH_RESPONSE_BYTES) {
          req.destroy(new Error('DoH response exceeds 64 KiB limit'));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        try {
          const parsedResp = parseDnsResponse(Buffer.concat(chunks));
          finish(null, parsedResp);
        } catch (err) {
          finish(err instanceof Error ? err : new Error(String(err)));
        }
      });
      res.on('error', (err) => finish(err));
    });

    const onAbort = () => {
      req.destroy(new Error('DoH request aborted'));
    };
    signal.addEventListener('abort', onAbort, { once: true });

    const timer = setTimeout(() => {
      req.destroy(new Error(`DoH query timed out after ${timeoutMs}ms (${serverUrl})`));
    }, timeoutMs);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }

    req.on('timeout', () => {
      req.destroy(new Error(`DoH socket timed out (${serverUrl})`));
    });
    req.on('error', (err) => finish(err));

    req.write(wireQuery);
    req.end();
  });
}

export class DoHResolver {
  private readonly servers: readonly string[];
  private readonly fallbackSystemDns: boolean;
  private readonly timeoutMs: number;
  private readonly hedgeDelayMs: number;
  private readonly rootCertificates?: Buffer | string | ReadonlyArray<Buffer | string>;
  private readonly logger?: Logger;
  private readonly systemLookup: (hostname: string) => Promise<string[]>;

  private readonly cache = new Map<string, CacheEntry>();
  private readonly httpsCache = new Map<string, HttpsCacheEntry>();
  private stickyServer: string | null = null;
  private loggedHostnameServers = false;

  constructor(options: DoHResolverOptions = {}) {
    this.servers =
      options.servers && options.servers.length > 0
        ? [...options.servers]
        : [...DEFAULT_DOH_SERVERS];
    this.fallbackSystemDns = options.fallbackSystemDns ?? true;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_DOH_TIMEOUT_MS;
    this.hedgeDelayMs = options.hedgeDelayMs ?? DEFAULT_HEDGE_DELAY_MS;
    this.rootCertificates = options.rootCertificates;
    this.logger = options.logger;
    this.systemLookup = options.systemLookup ?? defaultSystemLookup;
  }

  getStickyServer(): string | null {
    return this.stickyServer;
  }

  invalidate(hostname: string): void {
    const key = normalizeHostname(hostname);
    this.cache.delete(key);
    this.httpsCache.delete(key);
  }

  clearCache(): void {
    this.cache.clear();
    this.httpsCache.clear();
  }

  updateEchConfigCache(
    hostname: string,
    echConfigList: Buffer,
    ttlSec = DEFAULT_CACHE_TTL_SEC,
    nowMs = Date.now()
  ): void {
    const key = normalizeHostname(hostname);
    if (!key) return;
    const clampedTtl = Math.min(MAX_CACHE_TTL_SEC, Math.max(MIN_CACHE_TTL_SEC, ttlSec));
    const prev = this.httpsCache.get(key);
    this.putHttpsCache(key, prev?.records ?? [], Buffer.from(echConfigList), clampedTtl, nowMs);
  }

  private getCachedHttps(key: string, nowMs = Date.now()): HttpsCacheEntry | null {
    const entry = this.httpsCache.get(key);
    if (!entry) return null;
    if (nowMs >= entry.expiresAtMs) {
      this.httpsCache.delete(key);
      return null;
    }
    return entry;
  }

  private putHttpsCache(
    key: string,
    records: HttpsSvcRecord[],
    echConfigList: Buffer | null,
    ttlSec: number,
    nowMs = Date.now()
  ): void {
    if (this.httpsCache.size >= MAX_CACHE_ENTRIES) {
      for (const [k, v] of this.httpsCache.entries()) {
        if (nowMs >= v.expiresAtMs) {
          this.httpsCache.delete(k);
        }
      }
      if (this.httpsCache.size >= MAX_CACHE_ENTRIES) {
        const oldestKey = this.httpsCache.keys().next().value;
        if (oldestKey !== undefined) {
          this.httpsCache.delete(oldestKey);
        }
      }
    }
    const clampedTtl = Math.min(MAX_CACHE_TTL_SEC, Math.max(MIN_CACHE_TTL_SEC, ttlSec));
    this.httpsCache.set(key, {
      records: [...records],
      echConfigList: echConfigList ? Buffer.from(echConfigList) : null,
      expiresAtMs: nowMs + clampedTtl * 1000,
    });
  }

  private getCached(key: string, nowMs = Date.now()): string[] | null {
    const entry = this.cache.get(key);
    if (!entry) return null;
    if (nowMs >= entry.expiresAtMs) {
      this.cache.delete(key);
      return null;
    }
    return [...entry.ips];
  }

  private putCache(key: string, ips: string[], ttlSec: number, nowMs = Date.now()): void {
    // Evict expired entries first, then oldest if at capacity
    if (this.cache.size >= MAX_CACHE_ENTRIES) {
      for (const [k, v] of this.cache.entries()) {
        if (nowMs >= v.expiresAtMs) {
          this.cache.delete(k);
        }
      }
      if (this.cache.size >= MAX_CACHE_ENTRIES) {
        const oldestKey = this.cache.keys().next().value;
        if (oldestKey !== undefined) {
          this.cache.delete(oldestKey);
        }
      }
    }
    const clampedTtl = Math.min(MAX_CACHE_TTL_SEC, Math.max(MIN_CACHE_TTL_SEC, ttlSec));
    this.cache.set(key, {
      ips: [...ips],
      expiresAtMs: nowMs + clampedTtl * 1000,
    });
  }

  private logHostnameResolversOnce(): void {
    if (this.loggedHostnameServers) return;
    this.loggedHostnameServers = true;
    for (const urlStr of this.servers) {
      try {
        const host = new URL(urlStr).hostname.replace(/^\[|\]$/g, '');
        if (net.isIP(host) === 0) {
          this.logger?.debug(
            `Custom DoH server ${urlStr} uses hostname "${host}"; resolving the DoH server itself uses system DNS.`
          );
        }
      } catch {
        // already validated in config
      }
    }
  }

  /**
   * Executes a single DNS QTYPE query across configured DoH resolvers using sticky-winner + hedged parallel race.
   * Returns first response with RCODE=0 and >=1 matching record; waits out remaining resolvers on NXDOMAIN/empty.
   */
  private async raceResolvers(
    wireQuery: Buffer,
    hasUsefulRecords: (resp: ParsedDnsResponse) => boolean,
    nodataGraceMs = 0
  ): Promise<{ resp: ParsedDnsResponse | null; allFailed: boolean; errors: Error[] }> {
    this.logHostnameResolversOnce();

    const ordered = this.stickyServer && this.servers.includes(this.stickyServer)
      ? [this.stickyServer, ...this.servers.filter((s) => s !== this.stickyServer)]
      : [...this.servers];

    const useHedge = this.stickyServer !== null && ordered.length > 1;
    const raceAbort = new AbortController();

    return new Promise((resolve) => {
      let settled = false;
      let launchedCount = 0;
      let completedCount = 0;
      let validEmptyResp: ParsedDnsResponse | null = null;
      const errors: Error[] = [];
      let hedgeTimer: ReturnType<typeof setTimeout> | null = null;
      let nodataTimer: ReturnType<typeof setTimeout> | null = null;

      const finish = (
        resp: ParsedDnsResponse | null,
        allFailed: boolean
      ) => {
        if (settled) return;
        settled = true;
        if (hedgeTimer) clearTimeout(hedgeTimer);
        if (nodataTimer) clearTimeout(nodataTimer);
        raceAbort.abort();
        resolve({ resp, allFailed, errors });
      };

      const checkAllDone = () => {
        if (completedCount === ordered.length) {
          finish(validEmptyResp, validEmptyResp === null);
        }
      };

      const launchServer = (serverUrl: string) => {
        if (settled) return;
        launchedCount += 1;
        postDohQuery(
          serverUrl,
          wireQuery,
          this.timeoutMs,
          raceAbort.signal,
          this.rootCertificates
        )
          .then((resp) => {
            if (settled) return;
            completedCount += 1;
            if (resp.rcode === 0 && hasUsefulRecords(resp)) {
              this.stickyServer = serverUrl;
              finish(resp, false);
              return;
            }
            // RCODE=0 (empty) or RCODE=3 (NXDOMAIN): remember valid DNS reply, wait for remaining resolvers
            if (resp.rcode === 0 || resp.rcode === 3) {
              if (!validEmptyResp || resp.rcode === 0) {
                validEmptyResp = resp;
              }
              if (resp.rcode === 0 && nodataGraceMs > 0 && !nodataTimer) {
                if (serverUrl === this.stickyServer) {
                  finish(resp, false);
                  return;
                }
                nodataTimer = setTimeout(() => {
                  finish(validEmptyResp, false);
                }, nodataGraceMs);
                if (typeof nodataTimer.unref === 'function') {
                  nodataTimer.unref();
                }
              }
            } else {
              errors.push(new Error(`DoH ${serverUrl} returned RCODE=${resp.rcode}`));
            }
            // If sticky winner failed to produce useful records early, immediately launch hedged servers
            if (useHedge && launchedCount === 1 && ordered.length > 1) {
              if (hedgeTimer) {
                clearTimeout(hedgeTimer);
                hedgeTimer = null;
              }
              for (let i = 1; i < ordered.length; i++) {
                launchServer(ordered[i]);
              }
            }
            checkAllDone();
          })
          .catch((err: unknown) => {
            if (settled) return;
            completedCount += 1;
            errors.push(err instanceof Error ? err : new Error(String(err)));
            if (useHedge && launchedCount === 1 && ordered.length > 1) {
              if (hedgeTimer) {
                clearTimeout(hedgeTimer);
                hedgeTimer = null;
              }
              for (let i = 1; i < ordered.length; i++) {
                launchServer(ordered[i]);
              }
            }
            checkAllDone();
          });
      };

      if (useHedge) {
        launchServer(ordered[0]);
        hedgeTimer = setTimeout(() => {
          hedgeTimer = null;
          if (settled || launchedCount >= ordered.length) return;
          for (let i = 1; i < ordered.length; i++) {
            launchServer(ordered[i]);
          }
        }, this.hedgeDelayMs);
        if (typeof hedgeTimer.unref === 'function') {
          hedgeTimer.unref();
        }
      } else {
        for (const s of ordered) {
          launchServer(s);
        }
      }
    });
  }

  /**
   * Resolves a hostname to an ordered list of IP strings (IPv4 first, then IPv6) via RFC 8484 DoH.
   */
  async resolve(hostname: string): Promise<string[]> {
    const norm = normalizeHostname(hostname);
    if (!norm) {
      throw new DoHResolutionError(hostname, 'Cannot resolve empty hostname');
    }

    // Mandatory bypass for IP literals and localhost/*.localhost/*.local
    if (net.isIP(norm) !== 0) {
      return [norm];
    }
    if (shouldBypassDoH(norm)) {
      return this.systemLookup(norm);
    }

    const cached = this.getCached(norm);
    if (cached && cached.length > 0) {
      return cached;
    }

    const queryA = encodeDnsQuery(norm, DNS_TYPE_A);
    const queryAAAA = encodeDnsQuery(norm, DNS_TYPE_AAAA);

    const [resA, resAAAA] = await Promise.all([
      this.raceResolvers(queryA, (r) =>
        r.answers.some((a) => a.type === DNS_TYPE_A)
      ),
      this.raceResolvers(queryAAAA, (r) =>
        r.answers.some((a) => a.type === DNS_TYPE_AAAA)
      ),
    ]);

    const v4: string[] = [];
    const v6: string[] = [];
    const seen = new Set<string>();
    let minTtl = Number.POSITIVE_INFINITY;

    for (const r of [resA.resp, resAAAA.resp]) {
      if (!r || r.rcode !== 0) continue;
      for (const ans of r.answers) {
        if (ans.ttl > 0 && ans.ttl < minTtl) {
          minTtl = ans.ttl;
        }
        if (seen.has(ans.address)) continue;
        seen.add(ans.address);
        if (ans.type === DNS_TYPE_A) v4.push(ans.address);
        else if (ans.type === DNS_TYPE_AAAA) v6.push(ans.address);
      }
    }

    const ips = [...v4, ...v6];
    if (ips.length > 0) {
      const ttlSec = Number.isFinite(minTtl) ? minTtl : DEFAULT_CACHE_TTL_SEC;
      this.putCache(norm, ips, ttlSec);
      return ips;
    }

    // All DoH resolvers failed or returned empty/NXDOMAIN
    const details = [...resA.errors, ...resAAAA.errors]
      .map((e) => e.message)
      .slice(0, 3)
      .join('; ');

    if (this.fallbackSystemDns) {
      this.logger?.warn(
        `DoH resolution failed for ${norm}; falling back to system DNS${details ? ` (${details})` : ''}`
      );
      try {
        const sysIps = await this.systemLookup(norm);
        if (sysIps.length > 0) {
          return sysIps;
        }
      } catch (err) {
        throw new DoHResolutionError(
          norm,
          `DoH and system DNS resolution failed for ${norm}: ${err instanceof Error ? err.message : String(err)}`
        );
      }
    }

    throw new DoHResolutionError(
      norm,
      `DoH resolution failed for ${norm}${details ? `: ${details}` : ' (no records)'}`
    );
  }

  /**
   * RFC 9460 HTTPS (TYPE 65) record query & TTL cache (extracts ALPN & ECHConfigList SvcParam key 5).
   * Bypasses IP literals and localhost/*.local without touching DoH or system DNS.
   */
  async resolveHttpsRecord(hostname: string): Promise<HttpsSvcRecord[]> {
    const norm = normalizeHostname(hostname);
    if (!norm || shouldBypassDoH(norm)) {
      return [];
    }
    const cached = this.getCachedHttps(norm);
    if (cached) {
      return [...cached.records];
    }
    const query = encodeDnsQuery(norm, DNS_TYPE_HTTPS);
    const { resp } = await this.raceResolvers(
      query,
      (r) => r.httpsRecords.length > 0,
      300
    );
    if (!resp || resp.rcode !== 0) {
      return [];
    }
    const records = resp.httpsRecords;
    const echRec = records.find((r) => r.ech && r.ech.length > 0);
    let minTtl = Number.POSITIVE_INFINITY;
    for (const r of records) {
      if (r.ttl > 0 && r.ttl < minTtl) minTtl = r.ttl;
    }
    const ttlSec = Number.isFinite(minTtl) ? minTtl : DEFAULT_CACHE_TTL_SEC;
    this.putHttpsCache(norm, records, echRec?.ech ?? null, ttlSec);
    return [...records];
  }

  /**
   * Resolves and caches the raw ECHConfigList bytes (SvcParam key 5) from DoH HTTPS (TYPE 65) records.
   */
  async resolveEchConfigList(hostname: string): Promise<Buffer | null> {
    const norm = normalizeHostname(hostname);
    if (!norm || shouldBypassDoH(norm)) {
      return null;
    }
    const cached = this.getCachedHttps(norm);
    if (cached) {
      return cached.echConfigList ? Buffer.from(cached.echConfigList) : null;
    }
    const records = await this.resolveHttpsRecord(norm);
    const echRec = records.find((r) => r.ech && r.ech.length > 0);
    return echRec?.ech ? Buffer.from(echRec.ech) : null;
  }
}

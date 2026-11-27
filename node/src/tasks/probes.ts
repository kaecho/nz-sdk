import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import type { TLSSocket } from 'node:tls';
import { promisify } from 'node:util';
import {
  TaskType,
  type ResolvedAgentConfig,
  type TaskRequest,
  type TaskResponse,
} from '../types.js';

const execFileAsync = promisify(execFile);

const DISABLED_QUERY_MSG = 'This server has disabled query sending';
const HTTP_TIMEOUT_MS = 30_000;
const ICMP_TIMEOUT_MS = 20_000;
const TCP_TIMEOUT_MS = 10_000;

export function formatGoUtcTime(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return (
    `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ` +
    `${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())} +0000 UTC`
  );
}

export function splitHostPort(input: string): { host: string; port: number } {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error('empty host:port');
  }
  let host: string;
  let portStr: string;
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx < 0 || trimmed[closeIdx + 1] !== ':') {
      throw new Error(`invalid IPv6 host:port: ${input}`);
    }
    host = trimmed.slice(1, closeIdx);
    portStr = trimmed.slice(closeIdx + 2);
  } else {
    const lastColon = trimmed.lastIndexOf(':');
    if (lastColon <= 0) {
      throw new Error(`missing port in host:port: ${input}`);
    }
    host = trimmed.slice(0, lastColon);
    portStr = trimmed.slice(lastColon + 1);
  }
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`invalid port: ${portStr}`);
  }
  return { host, port };
}

function extractCertHeader(tlsSocket: TLSSocket): string | null {
  try {
    const peerCert = tlsSocket.getPeerCertificate(false);
    if (!peerCert || Object.keys(peerCert).length === 0) {
      return null;
    }
    let issuerCN = '';
    if (peerCert.issuer && peerCert.issuer.CN !== undefined) {
      issuerCN = Array.isArray(peerCert.issuer.CN)
        ? (peerCert.issuer.CN[0] ?? '')
        : String(peerCert.issuer.CN);
    }

    let notAfter: Date | null = null;
    if (peerCert.raw && peerCert.raw.length > 0 && typeof crypto.X509Certificate === 'function') {
      const x509 = new crypto.X509Certificate(peerCert.raw);
      notAfter = new Date(x509.validTo);
    } else if (peerCert.valid_to) {
      notAfter = new Date(peerCert.valid_to);
    }

    if (!notAfter || Number.isNaN(notAfter.getTime())) {
      return null;
    }
    return `${issuerCN}|${formatGoUtcTime(notAfter)}`;
  } catch {
    return null;
  }
}

export async function handleHTTPGet(
  task: TaskRequest,
  config: ResolvedAgentConfig
): Promise<TaskResponse> {
  if (config.disable_send_query) {
    return {
      id: task.id,
      type: TaskType.HTTPGet,
      delay: 0,
      data: DISABLED_QUERY_MSG,
      successful: false,
    };
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(task.data.trim());
  } catch {
    return {
      id: task.id,
      type: TaskType.HTTPGet,
      delay: 0,
      data: 'invalid URL: only http and https schemes are supported',
      successful: false,
    };
  }

  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    return {
      id: task.id,
      type: TaskType.HTTPGet,
      delay: 0,
      data: 'invalid URL: only http and https schemes are supported',
      successful: false,
    };
  }

  const isHttps = parsedUrl.protocol === 'https:';
  const startNs = process.hrtime.bigint();

  return new Promise<TaskResponse>((resolve) => {
    let settled = false;
    const done = (res: TaskResponse) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(res);
    };

    const reqOptions: https.RequestOptions = {
      method: 'GET',
      headers: {
        'User-Agent': 'nezha-agent/1.0',
        Accept:
          'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8',
        'Accept-Language': 'en,zh-CN;q=0.9,zh;q=0.8',
      },
      timeout: HTTP_TIMEOUT_MS,
      ...(isHttps ? { rejectUnauthorized: false } : {}),
    };

    const req = (isHttps ? https : http).request(parsedUrl, reqOptions, (res) => {
      let certInfo: string | null = null;
      if (isHttps && res.socket && 'getPeerCertificate' in res.socket) {
        certInfo = extractCertHeader(res.socket as TLSSocket);
      }

      // Discard body completely
      res.on('data', () => {});
      res.on('end', () => {
        const delayMs = Number(process.hrtime.bigint() - startNs) / 1e6;
        const status = res.statusCode ?? 0;
        if (status < 200 || status > 399) {
          done({
            id: task.id,
            type: TaskType.HTTPGet,
            delay: delayMs,
            data: `\n应用错误: ${status}`,
            successful: false,
          });
          return;
        }
        done({
          id: task.id,
          type: TaskType.HTTPGet,
          delay: delayMs,
          data: certInfo ?? '',
          successful: true,
        });
      });
      res.on('error', (err) => {
        const delayMs = Number(process.hrtime.bigint() - startNs) / 1e6;
        done({
          id: task.id,
          type: TaskType.HTTPGet,
          delay: delayMs,
          data: err.message,
          successful: false,
        });
      });
    });

    const timer = setTimeout(() => {
      req.destroy(new Error('request timeout'));
    }, HTTP_TIMEOUT_MS);

    req.on('timeout', () => {
      req.destroy(new Error('request timeout'));
    });

    req.on('error', (err) => {
      const delayMs = Number(process.hrtime.bigint() - startNs) / 1e6;
      done({
        id: task.id,
        type: TaskType.HTTPGet,
        delay: delayMs,
        data: err.message,
        successful: false,
      });
    });

    req.end();
  });
}

export function parsePingAverageMs(stdout: string): { received: number; avgMs: number } {
  // Linux/macOS summary line: rtt min/avg/max/mdev = 0.041/0.052/0.064/0.008 ms
  // or round-trip min/avg/max/stddev = 0.041/0.052/0.064/0.008 ms
  const summaryMatch = stdout.match(
    /(?:rtt|round-trip)\s+min\/avg\/max\/[^\s=]+\s*=\s*[\d.]+\/([\d.]+)\/[\d.]+\/[\d.]+\s*ms/i
  );
  // Packet received count: "5 packets transmitted, 5 received" or "5 packets transmitted, 5 packets received"
  const recvMatch = stdout.match(/(\d+)\s+(?:packets\s+)?received/i);
  const winRecvMatch = stdout.match(/Received\s*=\s*(\d+)/i);
  const winAvgMatch = stdout.match(/Average\s*=\s*([\d.]+)\s*ms/i);

  let received = 0;
  if (recvMatch) {
    received = parseInt(recvMatch[1], 10);
  } else if (winRecvMatch) {
    received = parseInt(winRecvMatch[1], 10);
  }

  if (summaryMatch) {
    const avgMs = parseFloat(summaryMatch[1]);
    return {
      received: received > 0 ? received : 1,
      avgMs: Number.isFinite(avgMs) ? avgMs : 0,
    };
  }
  if (winAvgMatch) {
    const avgMs = parseFloat(winAvgMatch[1]);
    return {
      received: received > 0 ? received : 1,
      avgMs: Number.isFinite(avgMs) ? avgMs : 0,
    };
  }

  // Fallback: average individual "time=12.3 ms" / "time<1ms" lines
  const times: number[] = [];
  for (const m of stdout.matchAll(/time[=<]\s*([\d.]+)\s*ms/gi)) {
    const val = parseFloat(m[1]);
    if (Number.isFinite(val)) times.push(val);
  }
  if (times.length > 0) {
    const avgMs = times.reduce((a, b) => a + b, 0) / times.length;
    return { received: received > 0 ? received : times.length, avgMs };
  }

  return { received, avgMs: 0 };
}

export async function handleICMPPing(
  task: TaskRequest,
  config: ResolvedAgentConfig
): Promise<TaskResponse> {
  if (config.disable_send_query) {
    return {
      id: task.id,
      type: TaskType.ICMPPing,
      delay: 0,
      data: DISABLED_QUERY_MSG,
      successful: false,
    };
  }

  const target = task.data.trim();
  if (!target) {
    return {
      id: task.id,
      type: TaskType.ICMPPing,
      delay: 0,
      data: 'empty target host',
      successful: false,
    };
  }

  let resolvedIp = target;
  let family: 4 | 6 = 4;
  if (net.isIPv4(target)) {
    family = 4;
  } else if (net.isIPv6(target)) {
    family = 6;
  } else {
    try {
      const lookup = await dns.promises.lookup(target);
      resolvedIp = lookup.address;
      family = lookup.family === 6 ? 6 : 4;
    } catch (err) {
      return {
        id: task.id,
        type: TaskType.ICMPPing,
        delay: 0,
        data: err instanceof Error ? err.message : String(err),
        successful: false,
      };
    }
  }

  let cmd = 'ping';
  let args: string[];
  if (process.platform === 'win32') {
    args = ['-n', '5', '-w', '4000', resolvedIp];
  } else if (process.platform === 'darwin') {
    if (family === 6) {
      cmd = 'ping6';
      args = ['-c', '5', resolvedIp];
    } else {
      args = ['-c', '5', '-t', '20', resolvedIp];
    }
  } else {
    args = family === 6 ? ['-6', '-c', '5', '-W', '4', resolvedIp] : ['-c', '5', '-W', '4', resolvedIp];
  }

  let stdout = '';
  try {
    const res = await execFileAsync(cmd, args, {
      timeout: ICMP_TIMEOUT_MS,
      maxBuffer: 256 * 1024,
    });
    stdout = res.stdout ?? '';
  } catch (err: unknown) {
    const e = err as { stdout?: string; message?: string; code?: string };
    if (e.stdout) {
      stdout = e.stdout;
    } else {
      return {
        id: task.id,
        type: TaskType.ICMPPing,
        delay: 0,
        data: e.message ?? String(err),
        successful: false,
      };
    }
  }

  const parsed = parsePingAverageMs(stdout);
  if (parsed.received === 0) {
    return {
      id: task.id,
      type: TaskType.ICMPPing,
      delay: 0,
      data: 'pockets recv 0',
      successful: false,
    };
  }

  return {
    id: task.id,
    type: TaskType.ICMPPing,
    delay: parsed.avgMs,
    data: '',
    successful: true,
  };
}

export async function handleTCPPing(
  task: TaskRequest,
  config: ResolvedAgentConfig
): Promise<TaskResponse> {
  if (config.disable_send_query) {
    return {
      id: task.id,
      type: TaskType.TCPPing,
      delay: 0,
      data: DISABLED_QUERY_MSG,
      successful: false,
    };
  }

  let host: string;
  let port: number;
  try {
    ({ host, port } = splitHostPort(task.data));
  } catch (err) {
    return {
      id: task.id,
      type: TaskType.TCPPing,
      delay: 0,
      data: err instanceof Error ? err.message : String(err),
      successful: false,
    };
  }

  let ip = host;
  if (!net.isIP(host)) {
    try {
      const lookup = await dns.promises.lookup(host);
      ip = lookup.address;
    } catch (err) {
      return {
        id: task.id,
        type: TaskType.TCPPing,
        delay: 0,
        data: err instanceof Error ? err.message : String(err),
        successful: false,
      };
    }
  }

  const startNs = process.hrtime.bigint();
  return new Promise<TaskResponse>((resolve) => {
    let settled = false;
    const finish = (res: TaskResponse) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(res);
    };

    const socket = net.createConnection({ host: ip, port });
    const timer = setTimeout(() => {
      const delayMs = Number(process.hrtime.bigint() - startNs) / 1e6;
      finish({
        id: task.id,
        type: TaskType.TCPPing,
        delay: delayMs,
        data: 'TCP connection timed out',
        successful: false,
      });
    }, TCP_TIMEOUT_MS);

    socket.once('connect', () => {
      const delayMs = Number(process.hrtime.bigint() - startNs) / 1e6;
      finish({
        id: task.id,
        type: TaskType.TCPPing,
        delay: delayMs,
        data: '',
        successful: true,
      });
    });

    socket.once('error', (err) => {
      const delayMs = Number(process.hrtime.bigint() - startNs) / 1e6;
      finish({
        id: task.id,
        type: TaskType.TCPPing,
        delay: delayMs,
        data: err.message,
        successful: false,
      });
    });
  });
}

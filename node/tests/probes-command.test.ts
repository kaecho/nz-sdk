import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  TaskType,
  formatGoUtcTime,
  handleCommand,
  handleHTTPGet,
  handleICMPPing,
  handleTCPPing,
  parsePingAverageMs,
  validateConfig,
} from '../src/index.js';
import { generateSelfSignedCert } from './mock-server.js';

describe('Probes (HTTPGet, ICMPPing, TCPPing) and Command task', () => {
  const baseCfg = validateConfig({
    server: '127.0.0.1:8008',
    client_secret: 'secret',
  });

  let httpServer: http.Server;
  let httpPort = 0;
  let redirectTargetHits = 0;

  let httpsServer: https.Server;
  let httpsPort = 0;
  let certNotAfter: Date;

  let tcpServer: net.Server;
  let tcpPort = 0;

  beforeAll(async () => {
    httpServer = http.createServer((req, res) => {
      if (req.url === '/ok') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('ok');
      } else if (req.url === '/redirect') {
        res.writeHead(302, { Location: '/redirect-target' });
        res.end();
      } else if (req.url === '/redirect-target') {
        redirectTargetHits += 1;
        res.writeHead(200);
        res.end('should not be reached');
      } else if (req.url === '/err500') {
        res.writeHead(500);
        res.end('boom');
      } else {
        res.writeHead(404);
        res.end();
      }
    });
    await new Promise<void>((r) => httpServer.listen(0, '127.0.0.1', () => r()));
    httpPort = (httpServer.address() as net.AddressInfo).port;

    const certInfo = generateSelfSignedCert('TestNezhaIssuer');
    certNotAfter = certInfo.notAfter;
    httpsServer = https.createServer(
      { key: certInfo.key, cert: certInfo.cert },
      (_req, res) => {
        res.writeHead(200);
        res.end('secure ok');
      }
    );
    await new Promise<void>((r) => httpsServer.listen(0, '127.0.0.1', () => r()));
    httpsPort = (httpsServer.address() as net.AddressInfo).port;

    tcpServer = net.createServer((sock) => {
      sock.end();
    });
    await new Promise<void>((r) => tcpServer.listen(0, '127.0.0.1', () => r()));
    tcpPort = (tcpServer.address() as net.AddressInfo).port;
  });

  afterAll(async () => {
    await new Promise<void>((r) => httpServer.close(() => r()));
    await new Promise<void>((r) => httpsServer.close(() => r()));
    await new Promise<void>((r) => tcpServer.close(() => r()));
  });

  it('HTTPGet handles 200, 302 without following redirects, 500 error, and invalid schemes', async () => {
    const okRes = await handleHTTPGet(
      { id: 1n, type: TaskType.HTTPGet, data: `http://127.0.0.1:${httpPort}/ok` },
      baseCfg
    );
    expect(okRes.successful).toBe(true);
    expect(okRes.delay).toBeGreaterThanOrEqual(0);

    // Redirects MUST be disabled
    redirectTargetHits = 0;
    const redirRes = await handleHTTPGet(
      { id: 2n, type: TaskType.HTTPGet, data: `http://127.0.0.1:${httpPort}/redirect` },
      baseCfg
    );
    expect(redirRes.successful).toBe(true);
    expect(redirectTargetHits).toBe(0);

    const errRes = await handleHTTPGet(
      { id: 3n, type: TaskType.HTTPGet, data: `http://127.0.0.1:${httpPort}/err500` },
      baseCfg
    );
    expect(errRes.successful).toBe(false);
    expect(errRes.data).toBe('\n应用错误: 500');

    const badScheme = await handleHTTPGet(
      { id: 4n, type: TaskType.HTTPGet, data: 'ftp://127.0.0.1/file' },
      baseCfg
    );
    expect(badScheme.successful).toBe(false);
    expect(badScheme.data).toBe('invalid URL: only http and https schemes are supported');
  });

  it('HTTPGet HTTPS returns IssuerCN|NotAfter in exact Go UTC layout YYYY-MM-DD HH:MM:SS +0000 UTC', async () => {
    const res = await handleHTTPGet(
      { id: 5n, type: TaskType.HTTPGet, data: `https://127.0.0.1:${httpsPort}/` },
      baseCfg
    );
    expect(res.successful).toBe(true);
    expect(res.delay).toBeGreaterThanOrEqual(0);
    const parts = res.data.split('|');
    expect(parts.length).toBe(2);
    expect(parts[0]).toBe('TestNezhaIssuer');
    expect(parts[1]).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \+0000 UTC$/);
    expect(parts[1]).toBe(formatGoUtcTime(certNotAfter));
  });

  it('TCPPing succeeds on open port with ms delay and fails on closed port', async () => {
    const ok = await handleTCPPing(
      { id: 6n, type: TaskType.TCPPing, data: `127.0.0.1:${tcpPort}` },
      baseCfg
    );
    expect(ok.successful).toBe(true);
    expect(ok.delay).toBeGreaterThanOrEqual(0);

    // Find an unused port
    const closedSrv = net.createServer();
    await new Promise<void>((r) => closedSrv.listen(0, '127.0.0.1', () => r()));
    const unusedPort = (closedSrv.address() as net.AddressInfo).port;
    await new Promise<void>((r) => closedSrv.close(() => r()));

    const fail = await handleTCPPing(
      { id: 7n, type: TaskType.TCPPing, data: `127.0.0.1:${unusedPort}` },
      baseCfg
    );
    expect(fail.successful).toBe(false);
    expect(fail.data.length).toBeGreaterThan(0);
  });

  it('ICMPPing parses ping output formats and respects disable_send_query across all probes', async () => {
    const linuxOut = `PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.
5 packets transmitted, 5 received, 0% packet loss, time 4012ms
rtt min/avg/max/mdev = 0.030/0.055/0.090/0.020 ms`;
    expect(parsePingAverageMs(linuxOut)).toEqual({ received: 5, avgMs: 0.055 });

    const lossOut = `5 packets transmitted, 0 received, 100% packet loss`;
    expect(parsePingAverageMs(lossOut).received).toBe(0);

    const disabledCfg = validateConfig({
      server: '127.0.0.1:8008',
      client_secret: 'sec',
      disable_send_query: true,
    });
    for (const [fn, type, data] of [
      [handleHTTPGet, TaskType.HTTPGet, `http://127.0.0.1:${httpPort}/ok`],
      [handleICMPPing, TaskType.ICMPPing, '127.0.0.1'],
      [handleTCPPing, TaskType.TCPPing, `127.0.0.1:${tcpPort}`],
    ] as const) {
      const r = await fn({ id: 99n, type, data }, disabledCfg);
      expect(r.successful).toBe(false);
      expect(r.data).toBe('This server has disabled query sending');
    }
  });

  it('Command runs shell, captures stdout, sets delay in SECONDS, handles timeout and disable gate', async () => {
    const res = await handleCommand(
      { id: 10n, type: TaskType.Command, data: 'sleep 0.25 && printf hello_cmd' },
      baseCfg
    );
    expect(res.successful).toBe(true);
    expect(res.data).toBe('hello_cmd');
    // Delay MUST be in seconds (~0.25s), NOT milliseconds (~250)!
    expect(res.delay).toBeGreaterThanOrEqual(0.15);
    expect(res.delay).toBeLessThan(10);

    const failRes = await handleCommand(
      { id: 11n, type: TaskType.Command, data: 'echo oops && exit 2' },
      baseCfg
    );
    expect(failRes.successful).toBe(false);
    expect(failRes.data).toContain('oops');

    const timeoutRes = await handleCommand(
      { id: 12n, type: TaskType.Command, data: 'sleep 10' },
      baseCfg,
      { timeoutMs: 150 }
    );
    expect(timeoutRes.successful).toBe(false);
    expect(timeoutRes.data).toContain('任务执行超时');

    const disabledCfg = validateConfig({
      server: '127.0.0.1:8008',
      client_secret: 'sec',
      disable_command_execute: true,
    });
    const blocked = await handleCommand(
      { id: 13n, type: TaskType.Command, data: 'echo hi' },
      disabledCfg
    );
    expect(blocked.successful).toBe(false);
    expect(blocked.data).toBe('此 Agent 已禁止命令执行');
  });
});

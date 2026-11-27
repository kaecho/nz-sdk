import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import YAML from 'yaml';
import {
  ConfigReloadController,
  DEFAULT_DOH_SERVERS,
  DNS_TYPE_A,
  DNS_TYPE_AAAA,
  DNS_TYPE_HTTPS,
  DoHResolutionError,
  DoHResolver,
  NezhaAgent,
  TaskType,
  decodeDnsName,
  encodeDnsQuery,
  loadConfig,
  parseDnsResponse,
  saveConfig,
  shouldBypassDoH,
  toUpstreamConfig,
  validateConfig,
  type GeoIPInfo,
  type HostInfo,
  type HostState,
  type SystemCollector,
} from '../src/index.js';
import { MockNezhaServer } from './mock-server.js';

interface TestPki {
  caCert: Buffer;
  caKey: Buffer;
  signLeaf(cn: string, sanExt: string): { cert: Buffer; key: Buffer };
}

function createStrictTestPki(): TestPki {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nz-sdk-pki-'));
  const caKeyPath = path.join(dir, 'ca.key');
  const caCertPath = path.join(dir, 'ca.crt');
  const caConfPath = path.join(dir, 'ca.cnf');
  fs.writeFileSync(
    caConfPath,
    [
      '[req]',
      'distinguished_name=dn',
      'x509_extensions=v3_ca',
      'prompt=no',
      '[dn]',
      'CN=Nezha Stealth Test CA',
      '[v3_ca]',
      'basicConstraints=critical,CA:TRUE',
      'keyUsage=critical,keyCertSign,cRLSign',
      'subjectKeyIdentifier=hash',
      'authorityKeyIdentifier=keyid:always',
    ].join('\n')
  );
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-keyout',
      caKeyPath,
      '-out',
      caCertPath,
      '-days',
      '30',
      '-nodes',
      '-config',
      caConfPath,
    ],
    { stdio: 'pipe' }
  );
  const caCert = fs.readFileSync(caCertPath);
  const caKey = fs.readFileSync(caKeyPath);
  fs.rmSync(dir, { recursive: true, force: true });

  return {
    caCert,
    caKey,
    signLeaf(cn: string, sanExt: string) {
      const ldir = fs.mkdtempSync(path.join(os.tmpdir(), 'nz-sdk-leaf-'));
      try {
        const caC = path.join(ldir, 'ca.crt');
        const caK = path.join(ldir, 'ca.key');
        const keyP = path.join(ldir, 'leaf.key');
        const csrP = path.join(ldir, 'leaf.csr');
        const certP = path.join(ldir, 'leaf.crt');
        const extP = path.join(ldir, 'leaf.ext');
        fs.writeFileSync(caC, caCert);
        fs.writeFileSync(caK, caKey);
        fs.writeFileSync(
          extP,
          [
            'basicConstraints=CA:FALSE',
            'keyUsage=digitalSignature,keyEncipherment',
            'extendedKeyUsage=serverAuth',
            'subjectKeyIdentifier=hash',
            'authorityKeyIdentifier=keyid:always',
            `subjectAltName=${sanExt}`,
          ].join('\n')
        );
        execFileSync(
          'openssl',
          [
            'req',
            '-newkey',
            'rsa:2048',
            '-nodes',
            '-keyout',
            keyP,
            '-out',
            csrP,
            '-subj',
            `/CN=${cn}`,
          ],
          { stdio: 'pipe' }
        );
        execFileSync(
          'openssl',
          [
            'x509',
            '-req',
            '-in',
            csrP,
            '-CA',
            caC,
            '-CAkey',
            caK,
            '-CAcreateserial',
            '-out',
            certP,
            '-days',
            '30',
            '-extfile',
            extP,
          ],
          { stdio: 'pipe' }
        );
        return {
          cert: fs.readFileSync(certP),
          key: fs.readFileSync(keyP),
        };
      } finally {
        fs.rmSync(ldir, { recursive: true, force: true });
      }
    },
  };
}

/**
 * Parses a raw TLS ClientHello record to inspect extension 0x0000 (server_name / SNI).
 */
function parseClientHelloSni(data: Buffer): { hasSniExt: boolean; serverName: string | null } {
  if (data.length < 5 || data[0] !== 0x16) {
    throw new Error(`Not a TLS handshake record (first byte: 0x${data[0]?.toString(16)})`);
  }
  const recordLen = data.readUInt16BE(3);
  const hs = data.subarray(5, 5 + recordLen);
  if (hs.length < 4 || hs[0] !== 0x01) {
    throw new Error(`Not a TLS ClientHello (handshake type: 0x${hs[0]?.toString(16)})`);
  }
  let off = 4; // handshake header (type + 3-byte len)
  off += 2; // client_version
  off += 32; // random
  const sessionIdLen = hs[off++];
  off += sessionIdLen;
  const cipherSuitesLen = hs.readUInt16BE(off);
  off += 2 + cipherSuitesLen;
  const compLen = hs[off++];
  off += compLen;

  if (off + 2 > hs.length) {
    return { hasSniExt: false, serverName: null };
  }
  const extTotalLen = hs.readUInt16BE(off);
  off += 2;
  const extEnd = Math.min(hs.length, off + extTotalLen);

  while (off + 4 <= extEnd) {
    const extType = hs.readUInt16BE(off);
    const extLen = hs.readUInt16BE(off + 2);
    off += 4;
    if (extType === 0x0000) {
      // server_name extension present!
      let serverName: string | null = null;
      if (extLen >= 5 && off + extLen <= extEnd) {
        const listLen = hs.readUInt16BE(off);
        if (listLen >= 3 && hs[off + 2] === 0x00) {
          const nameLen = hs.readUInt16BE(off + 3);
          serverName = hs.subarray(off + 5, off + 5 + nameLen).toString('utf8');
        }
      }
      return { hasSniExt: true, serverName };
    }
    off += extLen;
  }
  return { hasSniExt: false, serverName: null };
}

function buildMockDnsResponse(
  queryPacket: Buffer,
  records: { a?: string[]; aaaa?: string[]; rcode?: number; ttl?: number }
): Buffer {
  const qdcount = queryPacket.readUInt16BE(4);
  const qDecoded = decodeDnsName(queryPacket, 12);
  const qEnd = qDecoded.nextOffset + 4;
  const qtype = queryPacket.readUInt16BE(qDecoded.nextOffset);
  const questionSlice = queryPacket.subarray(12, qEnd);

  const ttl = records.ttl ?? 120;
  const rcode = records.rcode ?? 0;
  const answerBufs: Buffer[] = [];

  if (rcode === 0 && qtype === DNS_TYPE_A && records.a) {
    for (const ip of records.a) {
      const octets = ip.split('.').map((n) => Number(n));
      const rr = Buffer.alloc(16);
      rr.writeUInt16BE(0xc00c, 0); // compression pointer to QNAME at offset 12
      rr.writeUInt16BE(DNS_TYPE_A, 2);
      rr.writeUInt16BE(1, 4);
      rr.writeUInt32BE(ttl, 6);
      rr.writeUInt16BE(4, 10);
      rr[12] = octets[0];
      rr[13] = octets[1];
      rr[14] = octets[2];
      rr[15] = octets[3];
      answerBufs.push(rr);
    }
  } else if (rcode === 0 && qtype === DNS_TYPE_AAAA && records.aaaa) {
    for (const ip of records.aaaa) {
      const rr = Buffer.alloc(28);
      rr.writeUInt16BE(0xc00c, 0);
      rr.writeUInt16BE(DNS_TYPE_AAAA, 2);
      rr.writeUInt16BE(1, 4);
      rr.writeUInt32BE(ttl, 6);
      rr.writeUInt16BE(16, 10);
      // Simple support for ::1 in mock
      if (ip === '::1') {
        rr[27] = 1;
      }
      answerBufs.push(rr);
    }
  }

  const header = Buffer.alloc(12);
  header.writeUInt16BE(queryPacket.readUInt16BE(0), 0);
  header.writeUInt16BE(0x8180 | (rcode & 0x0f), 2); // QR=1, RD=1, RA=1
  header.writeUInt16BE(qdcount, 4);
  header.writeUInt16BE(answerBufs.length, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);

  return Buffer.concat([header, questionSlice, ...answerBufs]);
}

interface MockDohServer {
  url: string;
  hits: Array<{ hostname: string; qtype: number; contentType?: string; accept?: string }>;
  close(): Promise<void>;
}

async function startMockDohServer(
  cert: Buffer,
  key: Buffer,
  handler: (
    hostname: string,
    qtype: number,
    query: Buffer,
    res: import('node:http').ServerResponse
  ) => void
): Promise<MockDohServer> {
  const hits: MockDohServer['hits'] = [];
  const srv = https.createServer({ cert, key }, (req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      if (req.method !== 'POST' || req.url !== '/dns-query') {
        res.writeHead(404);
        res.end();
        return;
      }
      try {
        const dec = decodeDnsName(body, 12);
        const qtype = body.readUInt16BE(dec.nextOffset);
        hits.push({
          hostname: dec.name.toLowerCase(),
          qtype,
          contentType: req.headers['content-type'],
          accept: req.headers['accept'],
        });
        handler(dec.name.toLowerCase(), qtype, body, res);
      } catch {
        res.writeHead(400);
        res.end();
      }
    });
  });

  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const port = (srv.address() as net.AddressInfo).port;
  return {
    url: `https://127.0.0.1:${port}/dns-query`,
    hits,
    close: () => new Promise<void>((r) => srv.close(() => r())),
  };
}

interface ClientHelloSniffer {
  port: number;
  observations: Array<{ hasSniExt: boolean; serverName: string | null }>;
  close(): Promise<void>;
}

async function startClientHelloSniffer(
  targetPort: number,
  options: { requireSni?: string } = {}
): Promise<ClientHelloSniffer> {
  const observations: ClientHelloSniffer['observations'] = [];
  const sockets = new Set<net.Socket>();

  const srv = net.createServer((clientSock) => {
    sockets.add(clientSock);
    clientSock.on('close', () => sockets.delete(clientSock));
    clientSock.on('error', () => {});

    let headerBuf = Buffer.alloc(0);
    let inspected = false;

    const onData = (chunk: Buffer) => {
      if (inspected) return;
      headerBuf = Buffer.concat([headerBuf, chunk]);
      if (headerBuf.length < 5) return;
      const recLen = headerBuf.readUInt16BE(3);
      if (headerBuf.length < 5 + recLen) return;

      inspected = true;
      clientSock.off('data', onData);
      clientSock.pause();

      const parsed = parseClientHelloSni(headerBuf);
      observations.push(parsed);

      if (options.requireSni && parsed.serverName !== options.requireSni) {
        // Send fatal TLS 1.2 unrecognized_name alert (level=2, desc=112=0x70) and close
        clientSock.end(Buffer.from([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70]));
        return;
      }

      const upstream = net.createConnection({ host: '127.0.0.1', port: targetPort }, () => {
        upstream.write(headerBuf);
        clientSock.pipe(upstream);
        upstream.pipe(clientSock);
        clientSock.resume();
      });
      sockets.add(upstream);
      upstream.on('close', () => {
        sockets.delete(upstream);
        clientSock.destroy();
      });
      upstream.on('error', () => clientSock.destroy());
      clientSock.on('close', () => upstream.destroy());
    };

    clientSock.on('data', onData);
  });

  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const port = (srv.address() as net.AddressInfo).port;
  return {
    port,
    observations,
    close: async () => {
      for (const s of sockets) s.destroy();
      sockets.clear();
      await new Promise<void>((r) => srv.close(() => r()));
    },
  };
}

function createFastCollector(): SystemCollector {
  return {
    async collectHost(config): Promise<HostInfo> {
      return {
        platform: 'linux',
        platform_version: '6.0',
        cpu: ['Test CPU 2 Virtual Core'],
        mem_total: 4_000_000_000n,
        disk_total: 40_000_000_000n,
        swap_total: 0n,
        arch: 'x86_64',
        virtualization: 'kvm',
        boot_time: 1700000000n,
        version: config.agentVersion,
        gpu: [],
      };
    },
    async collectState(): Promise<HostState> {
      return {
        cpu: 1.0,
        mem_used: 1_000_000_000n,
        swap_used: 0n,
        disk_used: 5_000_000_000n,
        net_in_transfer: 100n,
        net_out_transfer: 100n,
        net_in_speed: 0n,
        net_out_speed: 0n,
        uptime: 100n,
        load1: 0.1,
        load5: 0.1,
        load15: 0.1,
        tcp_conn_count: 1n,
        udp_conn_count: 0n,
        process_count: 10n,
        temperatures: [],
        gpu: [],
        gpus: [],
      };
    },
    async collectGeoIP(): Promise<GeoIPInfo | null> {
      return { ipv4: '203.0.113.42', ipv6: '', use6: false };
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

const cleanups: Array<() => Promise<void> | void> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    await cleanups.pop()!();
  }
});

describe('RFC 8484 DoH wire codec and resolver', () => {
  it('encodes RFC 8484 A/AAAA/HTTPS queries and parses A, AAAA, CNAME, compression pointers, HTTPS ECH params, and rejects malformed/cyclic packets', () => {
    const qA = encodeDnsQuery('real.panel.test', DNS_TYPE_A);
    expect(qA.readUInt16BE(0)).toBe(0x0000); // ID=0
    expect(qA.readUInt16BE(2)).toBe(0x0100); // RD=1
    expect(qA.readUInt16BE(4)).toBe(1); // QDCOUNT=1
    const dec = decodeDnsName(qA, 12);
    expect(dec.name).toBe('real.panel.test');
    expect(qA.readUInt16BE(dec.nextOffset)).toBe(DNS_TYPE_A);

    const qAAAA = encodeDnsQuery('real.panel.test', DNS_TYPE_AAAA);
    expect(qAAAA.readUInt16BE(decodeDnsName(qAAAA, 12).nextOffset)).toBe(DNS_TYPE_AAAA);

    const qHttps = encodeDnsQuery('real.panel.test', DNS_TYPE_HTTPS);
    expect(qHttps.readUInt16BE(decodeDnsName(qHttps, 12).nextOffset)).toBe(DNS_TYPE_HTTPS);

    // Build response containing CNAME -> A + HTTPS(alpn=["h2"], ech=0xdeadbeef)
    const questionSlice = qA.subarray(12);
    const hdr = Buffer.alloc(12);
    hdr.writeUInt16BE(0x0000, 0);
    hdr.writeUInt16BE(0x8180, 2); // QR=1, RCODE=0
    hdr.writeUInt16BE(1, 4); // QD=1
    hdr.writeUInt16BE(3, 6); // AN=3 (CNAME + A + HTTPS)

    // CNAME RR pointing to target.example
    const cnameTarget = Buffer.from([6, ...Buffer.from('target'), 7, ...Buffer.from('example'), 0]);
    const cnameRr = Buffer.alloc(12 + cnameTarget.length);
    cnameRr.writeUInt16BE(0xc00c, 0);
    cnameRr.writeUInt16BE(5, 2);
    cnameRr.writeUInt16BE(1, 4);
    cnameRr.writeUInt32BE(300, 6);
    cnameRr.writeUInt16BE(cnameTarget.length, 10);
    cnameTarget.copy(cnameRr, 12);

    // A RR -> 198.51.100.7
    const aRr = Buffer.alloc(16);
    aRr.writeUInt16BE(0xc00c, 0);
    aRr.writeUInt16BE(DNS_TYPE_A, 2);
    aRr.writeUInt16BE(1, 4);
    aRr.writeUInt32BE(90, 6);
    aRr.writeUInt16BE(4, 10);
    aRr.set([198, 51, 100, 7], 12);

    // HTTPS RR (TYPE 65): prio=1, target=".", param 1 (alpn="h2"), param 5 (ech=0xdeadbeef)
    const alpnVal = Buffer.from([2, 0x68, 0x32]); // "h2"
    const echVal = Buffer.from([0xde, 0xad, 0xbe, 0xef]);
    const httpsRdata = Buffer.alloc(2 + 1 + 4 + alpnVal.length + 4 + echVal.length);
    let p = 0;
    httpsRdata.writeUInt16BE(1, p);
    p += 2;
    httpsRdata[p++] = 0x00; // target="."
    httpsRdata.writeUInt16BE(1, p); // key=1 (alpn)
    httpsRdata.writeUInt16BE(alpnVal.length, p + 2);
    alpnVal.copy(httpsRdata, p + 4);
    p += 4 + alpnVal.length;
    httpsRdata.writeUInt16BE(5, p); // key=5 (ech)
    httpsRdata.writeUInt16BE(echVal.length, p + 2);
    echVal.copy(httpsRdata, p + 4);

    const httpsRr = Buffer.alloc(12 + httpsRdata.length);
    httpsRr.writeUInt16BE(0xc00c, 0);
    httpsRr.writeUInt16BE(DNS_TYPE_HTTPS, 2);
    httpsRr.writeUInt16BE(1, 4);
    httpsRr.writeUInt32BE(180, 6);
    httpsRr.writeUInt16BE(httpsRdata.length, 10);
    httpsRdata.copy(httpsRr, 12);

    const parsed = parseDnsResponse(Buffer.concat([hdr, questionSlice, cnameRr, aRr, httpsRr]));
    expect(parsed.rcode).toBe(0);
    expect(parsed.answers).toEqual([{ type: DNS_TYPE_A, address: '198.51.100.7', ttl: 90 }]);
    expect(parsed.httpsRecords.length).toBe(1);
    expect(parsed.httpsRecords[0].alpn).toEqual(['h2']);
    expect(parsed.httpsRecords[0].ech?.toString('hex')).toBe('deadbeef');

    // Cyclic compression pointer rejected safely
    const cyclic = Buffer.alloc(16);
    cyclic.writeUInt16BE(0x8180, 2);
    cyclic.writeUInt16BE(1, 4);
    cyclic.writeUInt16BE(0xc00c, 12); // points to itself (offset 12)
    expect(() => parseDnsResponse(cyclic)).toThrow(/cyclic|hops/i);

    // Truncated packet rejected
    expect(() => parseDnsResponse(Buffer.alloc(8))).toThrow(/shorter/i);
  });

  it('resolves via local mock HTTPS DoH with zero system DNS calls, caches with TTL, bypasses IP/localhost, races failing servers, and enforces fallback policy', async () => {
    const pki = createStrictTestPki();
    const dohLeaf = pki.signLeaf('127.0.0.1', 'IP:127.0.0.1');

    const goodDoh = await startMockDohServer(dohLeaf.cert, dohLeaf.key, (host, _qtype, query, res) => {
      if (host === 'real.panel.test') {
        const resp = buildMockDnsResponse(query, { a: ['127.0.0.1'], aaaa: ['::1'], ttl: 120 });
        res.writeHead(200, { 'Content-Type': 'application/dns-message' });
        res.end(resp);
      } else {
        const resp = buildMockDnsResponse(query, { rcode: 3 });
        res.writeHead(200, { 'Content-Type': 'application/dns-message' });
        res.end(resp);
      }
    });
    cleanups.push(() => goodDoh.close());

    const failingDoh = await startMockDohServer(dohLeaf.cert, dohLeaf.key, (_h, _q, _query, res) => {
      res.writeHead(500);
      res.end('server error');
    });
    cleanups.push(() => failingDoh.close());

    let sysCalls = 0;
    const resolver = new DoHResolver({
      servers: [failingDoh.url, goodDoh.url],
      fallbackSystemDns: false,
      rootCertificates: pki.caCert,
      systemLookup: async () => {
        sysCalls += 1;
        return ['127.0.0.1'];
      },
    });

    // IP literals & localhost bypass DoH completely
    expect(shouldBypassDoH('127.0.0.1')).toBe(true);
    expect(shouldBypassDoH('::1')).toBe(true);
    expect(shouldBypassDoH('localhost')).toBe(true);
    expect(shouldBypassDoH('printer.local')).toBe(true);
    expect(await resolver.resolve('127.0.0.1')).toEqual(['127.0.0.1']);
    expect(await resolver.resolve('::1')).toEqual(['::1']);
    expect(goodDoh.hits.length).toBe(0);

    // Parallel race overcomes failing server #1 and resolves IPv4 first then IPv6
    const ips = await resolver.resolve('real.panel.test');
    expect(ips).toEqual(['127.0.0.1', '::1']);
    expect(sysCalls).toBe(0);
    expect(resolver.getStickyServer()).toBe(goodDoh.url);
    expect(goodDoh.hits.every((h) => h.contentType === 'application/dns-message')).toBe(true);
    expect(goodDoh.hits.every((h) => h.accept === 'application/dns-message')).toBe(true);

    // TTL cache prevents re-querying until invalidated
    const hitsBeforeCache = goodDoh.hits.length;
    expect(await resolver.resolve('real.panel.test')).toEqual(['127.0.0.1', '::1']);
    expect(goodDoh.hits.length).toBe(hitsBeforeCache);

    resolver.invalidate('real.panel.test');
    expect(await resolver.resolve('real.panel.test')).toEqual(['127.0.0.1', '::1']);
    expect(goodDoh.hits.length).toBeGreaterThan(hitsBeforeCache);

    // When all DoH fail & fallback=false -> throws DoHResolutionError with zero system DNS calls
    const strictFail = new DoHResolver({
      servers: [failingDoh.url],
      fallbackSystemDns: false,
      rootCertificates: pki.caCert,
      systemLookup: async () => {
        sysCalls += 1;
        return ['127.0.0.1'];
      },
    });
    await expect(strictFail.resolve('missing.panel.test')).rejects.toBeInstanceOf(DoHResolutionError);
    expect(sysCalls).toBe(0);

    // When all DoH fail & fallback=true -> logs warning and falls back to system DNS
    const warnings: string[] = [];
    const fallbackResolver = new DoHResolver({
      servers: [failingDoh.url],
      fallbackSystemDns: true,
      rootCertificates: pki.caCert,
      logger: {
        debug() {},
        info() {},
        warn(m) {
          warnings.push(m);
        },
        error() {},
      },
      systemLookup: async () => {
        sysCalls += 1;
        return ['127.0.0.2'];
      },
    });
    expect(await fallbackResolver.resolve('private.corp.internal')).toEqual(['127.0.0.2']);
    expect(sysCalls).toBe(1);
    expect(warnings.some((w) => w.includes('falling back to system DNS'))).toBe(true);
  });
});

describe('Hidden SNI, Decoy SNI, Strict X.509 Verification, and SNI Fallback over real gRPC', () => {
  const secret = 'stealth-secret';
  const uuid = '22222222-3333-4444-8555-666666666666';

  it('omits SNI (0x0000 absent) by default, preserves :authority, supports decoy SNI and hide_sni=false', async () => {
    const pki = createStrictTestPki();
    const dohLeaf = pki.signLeaf('127.0.0.1', 'IP:127.0.0.1');
    const serverLeaf = pki.signLeaf('real.panel.test', 'DNS:real.panel.test');

    const dohSrv = await startMockDohServer(dohLeaf.cert, dohLeaf.key, (_h, _q, query, res) => {
      res.writeHead(200, { 'Content-Type': 'application/dns-message' });
      res.end(buildMockDnsResponse(query, { a: ['127.0.0.1'] }));
    });
    cleanups.push(() => dohSrv.close());

    const grpcSrv = new MockNezhaServer({ expectedSecret: secret, expectedUuid: uuid });
    const grpcAddr = await grpcSrv.start({ cert: serverLeaf.cert, key: serverLeaf.key });
    cleanups.push(() => grpcSrv.stop());
    const grpcPort = Number(grpcAddr.split(':')[1]);

    const sniffer = await startClientHelloSniffer(grpcPort);
    cleanups.push(() => sniffer.close());

    // 1. Default hide_sni=true, sni="" -> NO 0x0000 extension, :authority == real.panel.test:<port>
    const agentHidden = new NezhaAgent(
      {
        server: `real.panel.test:${sniffer.port}`,
        client_secret: secret,
        uuid,
        tls: true,
        doh: true,
        doh_servers: [dohSrv.url],
        doh_fallback_system_dns: false,
        rootCertificates: pki.caCert,
        report_delay: 1,
        reconnectDelayMs: 100,
      },
      { collector: createFastCollector() }
    );
    cleanups.push(() => agentHidden.stop(2000));

    await agentHidden.start();
    await waitUntil(() => grpcSrv.receivedStates.length >= 1, 5000);
    expect(sniffer.observations.length).toBeGreaterThanOrEqual(1);
    expect(sniffer.observations[0].hasSniExt).toBe(false);
    expect(sniffer.observations[0].serverName).toBeNull();
    expect(grpcSrv.authLogs[0].host).toBe(`real.panel.test:${sniffer.port}`);
    expect(dohSrv.hits.length).toBeGreaterThanOrEqual(1);
    await agentHidden.stop(2000);

    // 2. Decoy sni="decoy.example" -> 0x0000 equals "decoy.example", cert still verified against real.panel.test, :authority == real.panel.test:<port>
    sniffer.observations.length = 0;
    const prevAuthCount = grpcSrv.authLogs.length;
    const agentDecoy = new NezhaAgent(
      {
        server: `real.panel.test:${sniffer.port}`,
        client_secret: secret,
        uuid,
        tls: true,
        doh: true,
        doh_servers: [dohSrv.url],
        doh_fallback_system_dns: false,
        sni: 'decoy.example',
        rootCertificates: pki.caCert,
        report_delay: 1,
        reconnectDelayMs: 100,
      },
      { collector: createFastCollector() }
    );
    cleanups.push(() => agentDecoy.stop(2000));

    await agentDecoy.start();
    await waitUntil(() => grpcSrv.authLogs.length > prevAuthCount, 5000);
    expect(sniffer.observations[0].hasSniExt).toBe(true);
    expect(sniffer.observations[0].serverName).toBe('decoy.example');
    expect(grpcSrv.authLogs[prevAuthCount].host).toBe(`real.panel.test:${sniffer.port}`);
    await agentDecoy.stop(2000);

    // 3. hide_sni=false, sni="" -> 0x0000 equals "real.panel.test"
    sniffer.observations.length = 0;
    const prevAuthCount2 = grpcSrv.authLogs.length;
    const agentPlainSni = new NezhaAgent(
      {
        server: `real.panel.test:${sniffer.port}`,
        client_secret: secret,
        uuid,
        tls: true,
        doh: true,
        doh_servers: [dohSrv.url],
        doh_fallback_system_dns: false,
        hide_sni: false,
        rootCertificates: pki.caCert,
        report_delay: 1,
        reconnectDelayMs: 100,
      },
      { collector: createFastCollector() }
    );
    cleanups.push(() => agentPlainSni.stop(2000));

    await agentPlainSni.start();
    await waitUntil(() => grpcSrv.authLogs.length > prevAuthCount2, 5000);
    expect(sniffer.observations[0].hasSniExt).toBe(true);
    expect(sniffer.observations[0].serverName).toBe('real.panel.test');
    await agentPlainSni.stop(2000);
  });

  it('rejects untrusted CA and wrong SAN under hide_sni=true, supports wildcard SAN, and allows insecure_tls=true with hidden SNI', async () => {
    const trustedPki = createStrictTestPki();
    const untrustedPki = createStrictTestPki();
    const dohLeaf = trustedPki.signLeaf('127.0.0.1', 'IP:127.0.0.1');

    const dohSrv = await startMockDohServer(dohLeaf.cert, dohLeaf.key, (_h, _q, query, res) => {
      res.writeHead(200, { 'Content-Type': 'application/dns-message' });
      res.end(buildMockDnsResponse(query, { a: ['127.0.0.1'] }));
    });
    cleanups.push(() => dohSrv.close());

    // A. Untrusted CA -> MUST reject before forwarding any HTTP/2 byte
    const untrustedLeaf = untrustedPki.signLeaf('real.panel.test', 'DNS:real.panel.test');
    const untrustedSrv = new MockNezhaServer({ expectedSecret: secret, expectedUuid: uuid });
    const untrustedAddr = await untrustedSrv.start({
      cert: untrustedLeaf.cert,
      key: untrustedLeaf.key,
    });
    cleanups.push(() => untrustedSrv.stop());
    const untrustedPort = Number(untrustedAddr.split(':')[1]);
    const untrustedSniffer = await startClientHelloSniffer(untrustedPort);
    cleanups.push(() => untrustedSniffer.close());

    const errorsA: Error[] = [];
    const agentUntrusted = new NezhaAgent(
      {
        server: `real.panel.test:${untrustedSniffer.port}`,
        client_secret: secret,
        uuid,
        tls: true,
        hide_sni: true,
        sni_fallback: true, // MUST NOT fall back on untrusted CA!
        doh: true,
        doh_servers: [dohSrv.url],
        doh_fallback_system_dns: false,
        rootCertificates: trustedPki.caCert,
        reconnectDelayMs: 500,
      },
      { collector: createFastCollector() }
    );
    cleanups.push(() => agentUntrusted.stop(2000));
    agentUntrusted.on('error', (e) => errorsA.push(e));
    await agentUntrusted.start();
    await waitUntil(() => errorsA.length >= 1, 5000);
    expect(untrustedSrv.receivedHosts.length).toBe(0);
    // Verify sni_fallback did NOT retry with real SNI on untrusted CA!
    expect(untrustedSniffer.observations.every((o) => !o.hasSniExt)).toBe(true);
    await agentUntrusted.stop(2000);

    // B. Trusted CA with wrong SAN (other.panel.test) -> MUST reject
    const wrongSanLeaf = trustedPki.signLeaf('other.panel.test', 'DNS:other.panel.test');
    const wrongSrv = new MockNezhaServer({ expectedSecret: secret, expectedUuid: uuid });
    const wrongAddr = await wrongSrv.start({ cert: wrongSanLeaf.cert, key: wrongSanLeaf.key });
    cleanups.push(() => wrongSrv.stop());
    const wrongPort = Number(wrongAddr.split(':')[1]);

    const errorsB: Error[] = [];
    const agentWrongSan = new NezhaAgent(
      {
        server: `real.panel.test:${wrongPort}`,
        client_secret: secret,
        uuid,
        tls: true,
        hide_sni: true,
        sni_fallback: false,
        doh: true,
        doh_servers: [dohSrv.url],
        doh_fallback_system_dns: false,
        rootCertificates: trustedPki.caCert,
        reconnectDelayMs: 500,
      },
      { collector: createFastCollector() }
    );
    cleanups.push(() => agentWrongSan.stop(2000));
    agentWrongSan.on('error', (e) => errorsB.push(e));
    await agentWrongSan.start();
    await waitUntil(() => errorsB.length >= 1, 5000);
    expect(wrongSrv.receivedHosts.length).toBe(0);
    await agentWrongSan.stop(2000);

    // C. Wildcard SAN (*.panel.test) matches api.panel.test and rejects a.b.panel.test & panel.test
    const wildcardLeaf = trustedPki.signLeaf('*.panel.test', 'DNS:*.panel.test');
    const wildSrv = new MockNezhaServer({ expectedSecret: secret, expectedUuid: uuid });
    const wildAddr = await wildSrv.start({ cert: wildcardLeaf.cert, key: wildcardLeaf.key });
    cleanups.push(() => wildSrv.stop());
    const wildPort = Number(wildAddr.split(':')[1]);

    const wildOk = new NezhaAgent(
      {
        server: `api.panel.test:${wildPort}`,
        client_secret: secret,
        uuid,
        tls: true,
        hide_sni: true,
        doh: true,
        doh_servers: [dohSrv.url],
        doh_fallback_system_dns: false,
        rootCertificates: trustedPki.caCert,
        report_delay: 1,
      },
      { collector: createFastCollector() }
    );
    cleanups.push(() => wildOk.stop(2000));
    await wildOk.start();
    await waitUntil(() => wildSrv.receivedHosts.length >= 1, 5000);
    await wildOk.stop(2000);

    for (const badHost of ['a.b.panel.test', 'panel.test']) {
      const prevHosts = wildSrv.receivedHosts.length;
      const errs: Error[] = [];
      const badAgent = new NezhaAgent(
        {
          server: `${badHost}:${wildPort}`,
          client_secret: secret,
          uuid,
          tls: true,
          hide_sni: true,
          doh: true,
          doh_servers: [dohSrv.url],
          doh_fallback_system_dns: false,
          rootCertificates: trustedPki.caCert,
          reconnectDelayMs: 500,
        },
        { collector: createFastCollector() }
      );
      cleanups.push(() => badAgent.stop(2000));
      badAgent.on('error', (e) => errs.push(e));
      await badAgent.start();
      await waitUntil(() => errs.length >= 1, 5000);
      expect(wildSrv.receivedHosts.length).toBe(prevHosts);
      await badAgent.stop(2000);
    }

    // D. hide_sni=true, insecure_tls=true succeeds against untrusted cert with hasSniExt=false
    untrustedSniffer.observations.length = 0;
    const agentInsecure = new NezhaAgent(
      {
        server: `real.panel.test:${untrustedSniffer.port}`,
        client_secret: secret,
        uuid,
        tls: true,
        insecure_tls: true,
        hide_sni: true,
        doh: true,
        doh_servers: [dohSrv.url],
        doh_fallback_system_dns: false,
        rootCertificates: trustedPki.caCert,
        report_delay: 1,
      },
      { collector: createFastCollector() }
    );
    cleanups.push(() => agentInsecure.stop(2000));
    await agentInsecure.start();
    await waitUntil(() => untrustedSrv.receivedHosts.length >= 1, 5000);
    expect(untrustedSniffer.observations[0].hasSniExt).toBe(false);
    await agentInsecure.stop(2000);
  });

  it('enforces fail-closed default (sni_fallback=false) and retries with real SNI when sni_fallback=true on unrecognized_name alert', async () => {
    const pki = createStrictTestPki();
    const dohLeaf = pki.signLeaf('127.0.0.1', 'IP:127.0.0.1');
    const serverLeaf = pki.signLeaf('real.panel.test', 'DNS:real.panel.test');

    const dohSrv = await startMockDohServer(dohLeaf.cert, dohLeaf.key, (_h, _q, query, res) => {
      res.writeHead(200, { 'Content-Type': 'application/dns-message' });
      res.end(buildMockDnsResponse(query, { a: ['127.0.0.1'] }));
    });
    cleanups.push(() => dohSrv.close());

    const grpcSrv = new MockNezhaServer({ expectedSecret: secret, expectedUuid: uuid });
    const grpcAddr = await grpcSrv.start({ cert: serverLeaf.cert, key: serverLeaf.key });
    cleanups.push(() => grpcSrv.stop());
    const grpcPort = Number(grpcAddr.split(':')[1]);

    // Sniffer rejects SNI-less ClientHello with fatal unrecognized_name alert
    const strictSniSniffer = await startClientHelloSniffer(grpcPort, {
      requireSni: 'real.panel.test',
    });
    cleanups.push(() => strictSniSniffer.close());

    // 1. sni_fallback=false (default): MUST fail closed and NEVER send real SNI!
    const failErrs: Error[] = [];
    const loggedErrors: string[] = [];
    const failClosedAgent = new NezhaAgent(
      {
        server: `real.panel.test:${strictSniSniffer.port}`,
        client_secret: secret,
        uuid,
        tls: true,
        hide_sni: true,
        sni_fallback: false,
        doh: true,
        doh_servers: [dohSrv.url],
        doh_fallback_system_dns: false,
        rootCertificates: pki.caCert,
        reconnectDelayMs: 500,
      },
      {
        collector: createFastCollector(),
        logger: {
          debug() {},
          info() {},
          warn() {},
          error(m) {
            loggedErrors.push(m);
          },
        },
      }
    );
    cleanups.push(() => failClosedAgent.stop(2000));
    failClosedAgent.on('error', (e) => failErrs.push(e));

    await failClosedAgent.start();
    await waitUntil(() => failErrs.length >= 1, 5000);
    expect(grpcSrv.receivedHosts.length).toBe(0);
    expect(strictSniSniffer.observations.length).toBeGreaterThanOrEqual(1);
    expect(strictSniSniffer.observations.every((o) => !o.hasSniExt)).toBe(true);
    expect(loggedErrors.some((m) => m.includes('--sni-fallback'))).toBe(true);
    await failClosedAgent.stop(2000);

    // 2. sni_fallback=true: attempts SNI-less first, sees alert, retries with real SNI and SUCCEEDS!
    strictSniSniffer.observations.length = 0;
    const fallbackAgent = new NezhaAgent(
      {
        server: `real.panel.test:${strictSniSniffer.port}`,
        client_secret: secret,
        uuid,
        tls: true,
        hide_sni: true,
        sni_fallback: true,
        doh: true,
        doh_servers: [dohSrv.url],
        doh_fallback_system_dns: false,
        rootCertificates: pki.caCert,
        report_delay: 1,
      },
      { collector: createFastCollector() }
    );
    cleanups.push(() => fallbackAgent.stop(2000));

    await fallbackAgent.start();
    await waitUntil(() => grpcSrv.receivedHosts.length >= 1, 5000);
    expect(strictSniSniffer.observations.length).toBeGreaterThanOrEqual(2);
    expect(strictSniSniffer.observations[0].hasSniExt).toBe(false);
    expect(strictSniSniffer.observations[1].hasSniExt).toBe(true);
    expect(strictSniSniffer.observations[1].serverName).toBe('real.panel.test');
    await fallbackAgent.stop(2000);
  });
});

describe('Stealth config defaults, env overlay, validation, and upstream isolation', () => {
  it('applies exact defaults, validates doh_servers and sni, overlays NZ_* env, and isolates upstream config', async () => {
    const def = validateConfig({ server: 'panel.example.com:443', client_secret: 'sec' });
    expect(def.doh).toBe(true);
    expect(def.doh_servers).toEqual([...DEFAULT_DOH_SERVERS]);
    expect(def.doh_fallback_system_dns).toBe(true);
    expect(def.hide_sni).toBe(true);
    expect(def.sni).toBe('');
    expect(def.sni_fallback).toBe(false);

    // Validation failures
    expect(() =>
      validateConfig({
        server: 'panel.example.com:443',
        client_secret: 'sec',
        doh_servers: ['http://1.1.1.1/dns-query'],
      })
    ).toThrow(/https/i);
    expect(() =>
      validateConfig({
        server: 'panel.example.com:443',
        client_secret: 'sec',
        sni: '1.2.3.4',
      })
    ).toThrow(/sni/i);
    expect(() =>
      validateConfig({
        server: 'panel.example.com:443',
        client_secret: 'sec',
        sni: 'decoy.example:443',
      })
    ).toThrow(/sni/i);
    expect(() =>
      validateConfig({
        server: 'panel.example.com:443',
        client_secret: 'sec',
        sni: 'https://decoy.example',
      })
    ).toThrow(/sni/i);

    // Upstream dict contains ZERO stealth keys
    const upstream = toUpstreamConfig(def) as unknown as Record<string, unknown>;
    for (const k of [
      'doh',
      'doh_servers',
      'doh_fallback_system_dns',
      'hide_sni',
      'sni',
      'sni_fallback',
    ]) {
      expect(upstream[k]).toBeUndefined();
    }

    // NZ_* env overlay + YAML persistence
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nz-sdk-stealth-cfg-'));
    cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));

    // Saving default config writes ONLY the 25 upstream keys
    const defPath = path.join(dir, 'default.yml');
    saveConfig(def, defPath);
    const parsedDefYaml = YAML.parse(fs.readFileSync(defPath, 'utf8')) as Record<string, unknown>;
    expect(parsedDefYaml.doh).toBeUndefined();
    expect(parsedDefYaml.hide_sni).toBeUndefined();

    // Env overlay loads all 6 stealth keys and saving custom config preserves non-default stealth keys
    const customPath = path.join(dir, 'custom.yml');
    const customCfg = loadConfig(customPath, {
      autoSave: true,
      env: {
        NZ_SERVER: 'panel.example.com:443',
        NZ_CLIENT_SECRET: 'sec',
        NZ_DOH: 'false',
        NZ_DOH_SERVERS: 'https://1.1.1.1/dns-query',
        NZ_DOH_FALLBACK_SYSTEM_DNS: 'false',
        NZ_HIDE_SNI: 'false',
        NZ_SNI: 'decoy.front.test',
        NZ_SNI_FALLBACK: 'true',
      },
    });
    expect(customCfg.doh).toBe(false);
    expect(customCfg.doh_servers).toEqual(['https://1.1.1.1/dns-query']);
    expect(customCfg.doh_fallback_system_dns).toBe(false);
    expect(customCfg.hide_sni).toBe(false);
    expect(customCfg.sni).toBe('decoy.front.test');
    expect(customCfg.sni_fallback).toBe(true);

    const parsedCustomYaml = YAML.parse(fs.readFileSync(customPath, 'utf8')) as Record<string, unknown>;
    expect(parsedCustomYaml.doh).toBe(false);
    expect(parsedCustomYaml.sni).toBe('decoy.front.test');
    expect(parsedCustomYaml.sni_fallback).toBe(true);

    // ReportConfig leaks zero stealth keys; ApplyConfig preserves active stealth fields!
    const ctrl = new ConfigReloadController({
      initialConfig: validateConfig({ ...customCfg, reloadDelayMs: 40 }),
    });
    const rep = ctrl.handleReportConfig({ id: 1n, type: TaskType.ReportConfig, data: '' });
    expect(rep.successful).toBe(true);
    const repJson = JSON.parse(rep.data) as Record<string, unknown>;
    expect(repJson.doh).toBeUndefined();
    expect(repJson.hide_sni).toBeUndefined();
    expect(repJson.sni).toBeUndefined();

    const apply = ctrl.handleApplyConfig({
      id: 2n,
      type: TaskType.ApplyConfig,
      data: JSON.stringify({ debug: true }),
    });
    expect(apply.successful).toBe(true);
    await new Promise((r) => setTimeout(r, 80));
    const afterApply = ctrl.getConfig();
    expect(afterApply.debug).toBe(true);
    expect(afterApply.doh).toBe(false);
    expect(afterApply.doh_servers).toEqual(['https://1.1.1.1/dns-query']);
    expect(afterApply.doh_fallback_system_dns).toBe(false);
    expect(afterApply.hide_sni).toBe(false);
    expect(afterApply.sni).toBe('decoy.front.test');
    expect(afterApply.sni_fallback).toBe(true);
  });
});

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import YAML from 'yaml';
import {
  ConfigReloadController,
  ECH_EXTENSION_TYPE,
  ECH_VERSION_RFC9849,
  EchRejectionError,
  HPKE_AEAD_AES_128_GCM,
  HPKE_AEAD_AES_256_GCM,
  HPKE_AEAD_CHACHA20_POLY1305,
  HPKE_AEAD_EXPORT_ONLY,
  HPKE_KDF_SHA256,
  HPKE_KDF_SHA384,
  HPKE_KDF_SHA512,
  HPKE_KEM_X25519_SHA256,
  TaskType,
  Tls13CertificateTrustError,
  Tls13HostnameMismatchError,
  buildEchClientHelloPair,
  buildEchHpkeInfo,
  connectTls13Ech,
  decodeEchConfigBase64,
  generateX25519KeyPair,
  hkdfExtract,
  loadConfig,
  padEncodedClientHelloInner,
  parseEchConfigList,
  pickEchConfig,
  saveConfig,
  setupBaseReceiver,
  setupBaseSender,
  tls13ExpandLabel,
  toUpstreamConfig,
  validateConfig,
  verifyCertificateVerifySignature,
  verifyX509Chain,
  x25519DiffieHellman,
  xorNonce,
} from '../src/index.js';

function buildEchConfigEntry(opts: {
  version?: number;
  configId?: number;
  kemId?: number;
  publicKey?: Buffer;
  cipherSuites?: Array<{ kdfId: number; aeadId: number }>;
  maxNameLength?: number;
  publicName?: string;
  extensions?: Array<{ type: number; data: Buffer }>;
}): Buffer {
  const version = opts.version ?? ECH_VERSION_RFC9849;
  const configId = opts.configId ?? 45;
  const kemId = opts.kemId ?? HPKE_KEM_X25519_SHA256;
  const pubKey = opts.publicKey ?? crypto.randomBytes(32);
  const suites = opts.cipherSuites ?? [
    { kdfId: HPKE_KDF_SHA256, aeadId: HPKE_AEAD_AES_128_GCM },
  ];
  const maxNameLen = opts.maxNameLength ?? 0;
  const publicName = Buffer.from(opts.publicName ?? 'cloudflare-ech.com', 'ascii');
  const exts = opts.extensions ?? [];

  const csBuf = Buffer.alloc(suites.length * 4);
  for (let i = 0; i < suites.length; i++) {
    csBuf.writeUInt16BE(suites[i].kdfId, i * 4);
    csBuf.writeUInt16BE(suites[i].aeadId, i * 4 + 2);
  }

  const extParts: Buffer[] = [];
  for (const e of exts) {
    const hdr = Buffer.alloc(4);
    hdr.writeUInt16BE(e.type, 0);
    hdr.writeUInt16BE(e.data.length, 2);
    extParts.push(hdr, e.data);
  }
  const extsBuf = Buffer.concat(extParts);

  const contents = Buffer.alloc(
    1 + 2 + 2 + pubKey.length + 2 + csBuf.length + 1 + 1 + publicName.length + 2 + extsBuf.length
  );
  let p = 0;
  contents[p++] = configId;
  contents.writeUInt16BE(kemId, p);
  p += 2;
  contents.writeUInt16BE(pubKey.length, p);
  p += 2;
  pubKey.copy(contents, p);
  p += pubKey.length;
  contents.writeUInt16BE(csBuf.length, p);
  p += 2;
  csBuf.copy(contents, p);
  p += csBuf.length;
  contents[p++] = maxNameLen;
  contents[p++] = publicName.length;
  publicName.copy(contents, p);
  p += publicName.length;
  contents.writeUInt16BE(extsBuf.length, p);
  p += 2;
  extsBuf.copy(contents, p);

  const hdr = Buffer.alloc(4);
  hdr.writeUInt16BE(version, 0);
  hdr.writeUInt16BE(contents.length, 2);
  return Buffer.concat([hdr, contents]);
}

function wrapEchConfigList(entries: Buffer[]): Buffer {
  const body = Buffer.concat(entries);
  const len = Buffer.alloc(2);
  len.writeUInt16BE(body.length, 0);
  return Buffer.concat([len, body]);
}

interface TestPki {
  caCert: Buffer;
  caKey: Buffer;
  caX509: crypto.X509Certificate;
  signLeaf(
    cn: string,
    sanExt: string,
    keyAlgo?: 'rsa' | 'ec' | 'ed25519',
    days?: number
  ): { cert: Buffer; certDer: Buffer; key: Buffer; x509: crypto.X509Certificate };
}

function createTestPki(): TestPki {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nz-sdk-ech-pki-'));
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
      'CN=Nezha ECH Test CA',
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
    caX509: new crypto.X509Certificate(caCert),
    signLeaf(cn, sanExt, keyAlgo = 'ec', days = 30) {
      const ldir = fs.mkdtempSync(path.join(os.tmpdir(), 'nz-sdk-ech-leaf-'));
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
            'keyUsage=digitalSignature',
            'extendedKeyUsage=serverAuth',
            'subjectKeyIdentifier=hash',
            'authorityKeyIdentifier=keyid:always',
            `subjectAltName=${sanExt}`,
          ].join('\n')
        );

        if (keyAlgo === 'ec') {
          execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', keyP], {
            stdio: 'pipe',
          });
        } else if (keyAlgo === 'ed25519') {
          execFileSync('openssl', ['genpkey', '-algorithm', 'ED25519', '-out', keyP], {
            stdio: 'pipe',
          });
        } else {
          execFileSync('openssl', ['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', keyP], {
            stdio: 'pipe',
          });
        }

        execFileSync(
          'openssl',
          ['req', '-new', '-key', keyP, '-out', csrP, '-subj', `/CN=${cn}`],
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
            String(days),
            '-extfile',
            extP,
          ],
          { stdio: 'pipe' }
        );
        const cert = fs.readFileSync(certP);
        const key = fs.readFileSync(keyP);
        const x509 = new crypto.X509Certificate(cert);
        return { cert, certDer: Buffer.from(x509.raw), key, x509 };
      } finally {
        fs.rmSync(ldir, { recursive: true, force: true });
      }
    },
  };
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length > 0) {
    await cleanups.pop()!();
  }
});

describe('RFC 9180 HPKE Base Mode (pure node:crypto)', () => {
  it('matches official RFC 9180 Appendix A.1.1 vector bit-for-bit', () => {
    const ikmE = Buffer.from(
      '7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234',
      'hex'
    );
    const pkRm = Buffer.from(
      '3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d',
      'hex'
    );
    const info = Buffer.from('4f6465206f6e2061204772656369616e2055726e', 'hex');

    const sender = setupBaseSender(
      pkRm,
      info,
      HPKE_KDF_SHA256,
      HPKE_AEAD_AES_128_GCM,
      ikmE
    );

    expect(sender.enc.toString('hex')).toBe(
      '37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431'
    );
    expect(sender.sharedSecret.toString('hex')).toBe(
      'fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc'
    );
    expect(sender.key.toString('hex')).toBe('4531685d41d65f03dc48f6b8302c05b0');
    expect(sender.baseNonce.toString('hex')).toBe('56d890e5accaaf011cff4b7d');

    const pt = Buffer.from(
      '4265617574792069732074727574682c20747275746820626561757479',
      'hex'
    );
    const aad0 = Buffer.from('436f756e742d30', 'hex');
    const aad1 = Buffer.from('436f756e742d31', 'hex');

    const ct0 = sender.seal(aad0, pt);
    const ct1 = sender.seal(aad1, pt);

    expect(ct0.toString('hex')).toBe(
      'f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a'
    );
    expect(ct1.toString('hex')).toBe(
      'af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84'
    );
  });

  it('round-trips across all supported KDF (SHA-256/384/512) and AEAD (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305) suites', () => {
    const kpR = generateX25519KeyPair();
    const info = Buffer.from('tls ech\x00test-config', 'ascii');
    const pt = Buffer.from('Secret ClientHelloInner payload');
    const aad = Buffer.from('ClientHelloOuterAAD');

    for (const kdfId of [HPKE_KDF_SHA256, HPKE_KDF_SHA384, HPKE_KDF_SHA512]) {
      for (const aeadId of [
        HPKE_AEAD_AES_128_GCM,
        HPKE_AEAD_AES_256_GCM,
        HPKE_AEAD_CHACHA20_POLY1305,
      ]) {
        const sender = setupBaseSender(kpR.publicKey, info, kdfId, aeadId);
        const receiver = setupBaseReceiver(kpR.privateKey, sender.enc, info, kdfId, aeadId);
        const ct0 = sender.seal(aad, pt);
        expect(receiver.open(aad, ct0).equals(pt)).toBe(true);
        const ct1 = sender.seal(Buffer.from('aad-1'), Buffer.from('second'));
        expect(receiver.open(Buffer.from('aad-1'), ct1).toString('utf8')).toBe('second');
      }
    }
  });
});

describe('RFC 9849 ECHConfigList parser, selector, padding & ClientHelloOuter wire inspection', () => {
  it('parses Cloudflare-style 71-byte ECHConfigList, skips unsupported/mandatory-ext/export-only entries, and pads to 32-byte multiples', () => {
    const cfConfig = buildEchConfigEntry({
      configId: 45,
      publicName: 'cloudflare-ech.com',
      maxNameLength: 0,
    });
    const cfList = wrapEchConfigList([cfConfig]);
    expect(cfList.length).toBe(71);

    const parsed = parseEchConfigList(cfList);
    expect(parsed.length).toBe(1);
    expect(parsed[0].version).toBe(ECH_VERSION_RFC9849);
    expect(parsed[0].configId).toBe(45);
    expect(parsed[0].publicName).toBe('cloudflare-ech.com');

    // Selection skips: (1) unknown version, (2) mandatory extension 0x8001, (3) export-only AEAD 0xFFFF
    const skippedVer = buildEchConfigEntry({ version: 0xfe0c, configId: 1 });
    const skippedMandExt = buildEchConfigEntry({
      configId: 2,
      extensions: [{ type: 0x8001, data: Buffer.from([1, 2]) }],
    });
    const skippedExportOnly = buildEchConfigEntry({
      configId: 3,
      cipherSuites: [{ kdfId: HPKE_KDF_SHA256, aeadId: HPKE_AEAD_EXPORT_ONLY }],
    });
    const goodEntry = buildEchConfigEntry({
      configId: 99,
      publicName: 'public.ech.test',
      cipherSuites: [
        { kdfId: HPKE_KDF_SHA256, aeadId: HPKE_AEAD_EXPORT_ONLY },
        { kdfId: HPKE_KDF_SHA256, aeadId: HPKE_AEAD_CHACHA20_POLY1305 },
      ],
    });

    const mixedList = wrapEchConfigList([
      skippedVer,
      skippedMandExt,
      skippedExportOnly,
      goodEntry,
    ]);
    const picked = pickEchConfig(mixedList);
    expect(picked).not.toBeNull();
    expect(picked!.config.configId).toBe(99);
    expect(picked!.config.publicName).toBe('public.ech.test');
    expect(picked!.aeadId).toBe(HPKE_AEAD_CHACHA20_POLY1305);

    // Padding invariants: always a multiple of 32 bytes
    for (const maxLen of [0, 32, 64]) {
      for (const sni of ['a.test', 'real.panel.example.com', null]) {
        for (const bodyLen of [1, 31, 32, 33, 127, 200]) {
          const padded = padEncodedClientHelloInner(Buffer.alloc(bodyLen, 0x41), sni, maxLen);
          expect(padded.length % 32).toBe(0);
          expect(padded.length).toBeGreaterThanOrEqual(bodyLen);
        }
      }
    }

    // Base64 decode validation
    expect(decodeEchConfigBase64(cfList.toString('base64')).equals(cfList)).toBe(true);
    expect(() => decodeEchConfigBase64('not!valid!b64')).toThrow();
    expect(() =>
      decodeEchConfigBase64(wrapEchConfigList([skippedExportOnly]).toString('base64'))
    ).toThrow();
  });

  it('seals ClientHelloInner into ClientHelloOuter with outer public_name and decryptable ECH payload', () => {
    const echKey = generateX25519KeyPair();
    const list = wrapEchConfigList([
      buildEchConfigEntry({
        configId: 7,
        publicKey: echKey.publicKey,
        publicName: 'public.ech.test',
        maxNameLength: 64,
      }),
    ]);
    const selected = pickEchConfig(list)!;
    const hpkeSender = setupBaseSender(
      selected.config.publicKey,
      buildEchHpkeInfo(selected.config.rawConfig),
      selected.kdfId,
      selected.aeadId
    );
    const ksKp = generateX25519KeyPair();
    const pair = buildEchClientHelloPair({
      selectedEch: selected,
      hpkeSender,
      realHost: 'secret.panel.test',
      innerRandom: crypto.randomBytes(32),
      outerRandom: crypto.randomBytes(32),
      sessionId: crypto.randomBytes(32),
      keyShare: {
        group: 0x001d,
        publicKey: ksKp.publicKey,
        computeSharedSecret: () => Buffer.alloc(32),
      },
      alpn: ['h2'],
      includeEnc: true,
    });

    // Outer plaintext must contain public.ech.test and NEVER secret.panel.test!
    expect(pair.outerFull.includes(Buffer.from('public.ech.test', 'ascii'))).toBe(true);
    expect(pair.outerFull.includes(Buffer.from('secret.panel.test', 'ascii'))).toBe(false);

    // Parse ClientHelloOuter extensions to locate 0xfe0d, zero payload to reconstruct AAD, and decrypt!
    const body = pair.outerFull.subarray(4);
    let p = 2 + 32; // version + random
    const sidLen = body[p++];
    p += sidLen;
    const csLen = body.readUInt16BE(p);
    p += 2 + csLen;
    const compLen = body[p++];
    p += compLen;
    const extsLen = body.readUInt16BE(p);
    p += 2;
    const extsEnd = p + extsLen;

    let echPayloadOffset = -1;
    let echPayloadLen = 0;
    let enc = Buffer.alloc(0);
    while (p < extsEnd) {
      const et = body.readUInt16BE(p);
      const el = body.readUInt16BE(p + 2);
      p += 4;
      if (et === ECH_EXTENSION_TYPE) {
        expect(body[p]).toBe(0x00); // outer
        const encLen = body.readUInt16BE(p + 6);
        enc = Buffer.from(body.subarray(p + 8, p + 8 + encLen));
        echPayloadLen = body.readUInt16BE(p + 8 + encLen);
        echPayloadOffset = p + 10 + encLen;
      }
      p += el;
    }

    expect(echPayloadOffset).toBeGreaterThan(0);
    const ct = Buffer.from(body.subarray(echPayloadOffset, echPayloadOffset + echPayloadLen));
    const aad = Buffer.from(body);
    aad.fill(0, echPayloadOffset, echPayloadOffset + echPayloadLen);

    const receiver = setupBaseReceiver(
      echKey.privateKey,
      enc,
      buildEchHpkeInfo(selected.config.rawConfig),
      selected.kdfId,
      selected.aeadId
    );
    const decryptedInner = receiver.open(aad, ct);
    expect(decryptedInner.equals(pair.encodedInner)).toBe(true);
    expect(decryptedInner.includes(Buffer.from('secret.panel.test', 'ascii'))).toBe(true);
  });
});

describe('TLS 1.3 X.509 Chain & CertificateVerify verification (RSA-PSS, ECDSA P-256, Ed25519)', () => {
  it('verifies valid RSA/ECDSA/Ed25519 certs and rejects untrusted CA, wrong SAN, expired cert, and tampered signatures', () => {
    const trusted = createTestPki();
    const untrusted = createTestPki();

    // 1. Verify ECDSA P-256, RSA-PSS SHA-256, and Ed25519
    for (const [algo, scheme] of [
      ['ec', 0x0403],
      ['rsa', 0x0804],
      ['ed25519', 0x0807],
    ] as const) {
      const leaf = trusted.signLeaf('real.panel.test', 'DNS:real.panel.test', algo);
      const verified = verifyX509Chain([leaf.certDer], 'real.panel.test', [trusted.caX509]);
      expect(verified.fingerprint256).toBe(leaf.x509.fingerprint256);

      const transcriptHash = crypto.createHash('sha256').update('transcript').digest();
      const signedContent = Buffer.concat([
        Buffer.alloc(64, 0x20),
        Buffer.from('TLS 1.3, server CertificateVerify\x00', 'ascii'),
        transcriptHash,
      ]);

      const privKey = crypto.createPrivateKey(leaf.key);
      let sig: Buffer;
      if (algo === 'ec') {
        sig = crypto.sign('sha256', signedContent, privKey);
      } else if (algo === 'rsa') {
        sig = crypto.sign('sha256', signedContent, {
          key: privKey,
          padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
          saltLength: 32,
        });
      } else {
        sig = crypto.sign(null, signedContent, privKey);
      }

      expect(() =>
        verifyCertificateVerifySignature(verified, scheme, sig, transcriptHash)
      ).not.toThrow();

      // Tampered signature MUST fail
      const badSig = Buffer.from(sig);
      badSig[badSig.length - 1] ^= 0xff;
      expect(() =>
        verifyCertificateVerifySignature(verified, scheme, badSig, transcriptHash)
      ).toThrow(/invalid/i);
    }

    // 2. Untrusted CA rejected
    const badCaLeaf = untrusted.signLeaf('real.panel.test', 'DNS:real.panel.test', 'ec');
    expect(() =>
      verifyX509Chain([badCaLeaf.certDer], 'real.panel.test', [trusted.caX509])
    ).toThrow(Tls13CertificateTrustError);

    // 3. Wrong SAN rejected
    const wrongSanLeaf = trusted.signLeaf('other.panel.test', 'DNS:other.panel.test', 'ec');
    expect(() =>
      verifyX509Chain([wrongSanLeaf.certDer], 'real.panel.test', [trusted.caX509])
    ).toThrow(Tls13HostnameMismatchError);

    // 4. Wildcard SAN rules
    const wildLeaf = trusted.signLeaf('*.panel.test', 'DNS:*.panel.test', 'ec');
    expect(() =>
      verifyX509Chain([wildLeaf.certDer], 'api.panel.test', [trusted.caX509])
    ).not.toThrow();
    expect(() =>
      verifyX509Chain([wildLeaf.certDer], 'a.b.panel.test', [trusted.caX509])
    ).toThrow(Tls13HostnameMismatchError);
    expect(() =>
      verifyX509Chain([wildLeaf.certDer], 'panel.test', [trusted.caX509])
    ).toThrow(Tls13HostnameMismatchError);

    // 5. Expired cert rejected (simulate future timestamp beyond 30d validity)
    const futureMs = Date.now() + 60 * 86400_000;
    expect(() =>
      verifyX509Chain([wildLeaf.certDer], 'api.panel.test', [trusted.caX509], futureMs)
    ).toThrow(Tls13CertificateTrustError);
  });
});

// --- Minimal In-Process Mock TLS 1.3 ECH Server for HRR, KeyUpdate, 64KiB Fragmentation, Finished Tamper & RetryConfigs ---

function encryptMockTls13(
  key: Buffer,
  iv: Buffer,
  seqRef: { seq: bigint },
  innerType: number,
  plaintext: Buffer
): Buffer {
  const inner = Buffer.concat([plaintext, Buffer.from([innerType])]);
  const encLen = inner.length + 16;
  const hdr = Buffer.from([0x17, 0x03, 0x03, (encLen >> 8) & 0xff, encLen & 0xff]);
  const nonce = xorNonce(iv, seqRef.seq);
  seqRef.seq += 1n;
  const c = crypto.createCipheriv('aes-128-gcm', key, nonce);
  c.setAAD(hdr);
  const ct = Buffer.concat([c.update(inner), c.final()]);
  return Buffer.concat([hdr, ct, c.getAuthTag()]);
}

function decryptMockTls13(
  key: Buffer,
  iv: Buffer,
  seqRef: { seq: bigint },
  hdr: Buffer,
  payload: Buffer
): { innerType: number; content: Buffer } {
  const ct = payload.subarray(0, payload.length - 16);
  const tag = payload.subarray(payload.length - 16);
  const nonce = xorNonce(iv, seqRef.seq);
  seqRef.seq += 1n;
  const d = crypto.createDecipheriv('aes-128-gcm', key, nonce);
  d.setAAD(hdr);
  d.setAuthTag(tag);
  const inner = Buffer.concat([d.update(ct), d.final()]);
  let end = inner.length;
  while (end > 0 && inner[end - 1] === 0) end -= 1;
  return { innerType: inner[end - 1], content: inner.subarray(0, end - 1) };
}

function wrapHs(type: number, body: Buffer): Buffer {
  return Buffer.concat([
    Buffer.from([type, (body.length >> 16) & 0xff, (body.length >> 8) & 0xff, body.length & 0xff]),
    body,
  ]);
}

function parseChExtensions(body: Buffer): {
  random: Buffer;
  sessionId: Buffer;
  keyShareGroup: number;
  keySharePub: Buffer;
  echEnc: Buffer;
  echPayloadOffset: number;
  echPayloadLen: number;
} {
  const random = body.subarray(2, 34);
  let p = 34;
  const sidLen = body[p++];
  const sessionId = body.subarray(p, p + sidLen);
  p += sidLen;
  const csLen = body.readUInt16BE(p);
  p += 2 + csLen;
  const compLen = body[p++];
  p += compLen;
  const extsLen = body.readUInt16BE(p);
  p += 2;
  const end = p + extsLen;

  let keyShareGroup = 0;
  let keySharePub = Buffer.alloc(0);
  let echEnc = Buffer.alloc(0);
  let echPayloadOffset = -1;
  let echPayloadLen = 0;

  while (p < end) {
    const et = body.readUInt16BE(p);
    const el = body.readUInt16BE(p + 2);
    p += 4;
    if (et === 0x0033 && el >= 6) {
      keyShareGroup = body.readUInt16BE(p + 2);
      const kl = body.readUInt16BE(p + 4);
      keySharePub = Buffer.from(body.subarray(p + 6, p + 6 + kl));
    } else if (et === ECH_EXTENSION_TYPE) {
      const encLen = body.readUInt16BE(p + 6);
      echEnc = Buffer.from(body.subarray(p + 8, p + 8 + encLen));
      echPayloadLen = body.readUInt16BE(p + 8 + encLen);
      echPayloadOffset = p + 10 + encLen;
    }
    p += el;
  }

  return {
    random,
    sessionId,
    keyShareGroup,
    keySharePub,
    echEnc,
    echPayloadOffset,
    echPayloadLen,
  };
}

async function startMockTls13EchServer(opts: {
  echPrivKey: Buffer;
  echRawConfig: Buffer;
  innerCertDer: Buffer;
  innerPrivKeyPem: Buffer;
  outerCertDer: Buffer;
  outerPrivKeyPem: Buffer;
  acceptEch: boolean;
  retryConfigs?: Buffer;
  triggerHrrP256?: boolean;
  tamperFinished?: boolean;
  sendTrailingAfterFinished?: boolean;
  sendNewSessionTicketAndKeyUpdate?: boolean;
}): Promise<{ port: number; close(): Promise<void> }> {
  const sockets = new Set<net.Socket>();

  const srv = net.createServer((sock) => {
    sockets.add(sock);
    sock.on('close', () => sockets.delete(sock));
    sock.on('error', () => {});

    let buf: Buffer = Buffer.alloc(0);
    let waiter: (() => void) | null = null;
    sock.on('data', (c: Buffer) => {
      buf = buf.length === 0 ? c : Buffer.concat([buf, c]);
      if (waiter) {
        const w = waiter;
        waiter = null;
        w();
      }
    });

    const readRec = async (): Promise<{ type: number; hdr: Buffer; payload: Buffer }> => {
      while (buf.length < 5) {
        if (sock.destroyed) throw new Error('closed');
        await new Promise<void>((r) => {
          waiter = r;
        });
      }
      const hdr = Buffer.from(buf.subarray(0, 5));
      const len = hdr.readUInt16BE(3);
      while (buf.length < 5 + len) {
        if (sock.destroyed) throw new Error('closed');
        await new Promise<void>((r) => {
          waiter = r;
        });
      }
      const payload = Buffer.from(buf.subarray(5, 5 + len));
      buf = buf.subarray(5 + len);
      return { type: hdr[0], hdr, payload };
    };

    const readCh = async (): Promise<Buffer> => {
      while (true) {
        const rec = await readRec();
        if (rec.type === 0x14) continue;
        return rec.payload;
      }
    };

    void (async () => {
      try {
        const ch1Full = await readCh();
        const ch1Body = ch1Full.subarray(4);
        const ch1Info = parseChExtensions(ch1Body);

        const hpkeInfo = buildEchHpkeInfo(opts.echRawConfig);
        let hpkeRecv: ReturnType<typeof setupBaseReceiver> | null = null;

        const decryptInner = (outerFull: Buffer, info: ReturnType<typeof parseChExtensions>): Buffer => {
          const b = outerFull.subarray(4);
          const ct = Buffer.from(b.subarray(info.echPayloadOffset, info.echPayloadOffset + info.echPayloadLen));
          const aad = Buffer.from(b);
          aad.fill(0, info.echPayloadOffset, info.echPayloadOffset + info.echPayloadLen);
          if (!hpkeRecv) {
            hpkeRecv = setupBaseReceiver(
              opts.echPrivKey,
              info.echEnc,
              hpkeInfo,
              HPKE_KDF_SHA256,
              HPKE_AEAD_AES_128_GCM
            );
          }
          const encInner = hpkeRecv.open(aad, ct);
          // Unpad: compute exact length of inner ClientHello body (with empty sessionId = 0x00)
          let q = 2 + 32;
          q += 1 + encInner[q]; // sidLen (0)
          q += 2 + encInner.readUInt16BE(q); // cs
          q += 1 + encInner[q]; // comp
          const extLen = encInner.readUInt16BE(q);
          const unpadded = encInner.subarray(0, q + 2 + extLen);
          // Reconstruct ClientHelloInner by inserting outer legacy_session_id
          const reconstructedBody = Buffer.concat([
            unpadded.subarray(0, 34),
            Buffer.from([info.sessionId.length]),
            info.sessionId,
            unpadded.subarray(35),
          ]);
          return wrapHs(0x01, reconstructedBody);
        };

        let activeTranscript: Buffer[] = [];
        let innerRandom: Buffer = Buffer.alloc(32);
        let finalKsGroup = ch1Info.keyShareGroup;
        let finalKsPub = ch1Info.keySharePub;
        let finalSessionId = ch1Info.sessionId;

        if (opts.acceptEch) {
          const ch1Inner = decryptInner(ch1Full, ch1Info);
          innerRandom = ch1Inner.subarray(6, 38);
          activeTranscript = [ch1Inner];
        } else {
          activeTranscript = [ch1Full];
        }

        // Optional HelloRetryRequest forcing P-256 + cookie (works for both accepted & rejected ECH!)
        if (opts.triggerHrrP256) {
          const h1 = crypto.createHash('sha256').update(activeTranscript[0]).digest();
          activeTranscript = [wrapHs(0xfe, h1)];

          const hrrMagic = Buffer.from(
            'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c',
            'hex'
          );
          const svExt = Buffer.from([0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
          const ksExt = Buffer.from([0x00, 0x33, 0x00, 0x02, 0x00, 0x17]); // secp256r1
          const cookieExt = Buffer.from([0x00, 0x2c, 0x00, 0x04, 0xca, 0xfe, 0xba, 0xbe]);
          const hrrExtsList: Buffer[] = [svExt, ksExt, cookieExt];
          if (opts.acceptEch) {
            hrrExtsList.push(
              Buffer.concat([Buffer.from([0xfe, 0x0d, 0x00, 0x08]), Buffer.alloc(8)])
            );
          }
          const hrrExts = Buffer.concat(hrrExtsList);
          const hrrBody = Buffer.concat([
            Buffer.from([0x03, 0x03]),
            hrrMagic,
            Buffer.from([finalSessionId.length]),
            finalSessionId,
            Buffer.from([0x13, 0x01, 0x00]),
            Buffer.from([(hrrExts.length >> 8) & 0xff, hrrExts.length & 0xff]),
            hrrExts,
          ]);
          const hrrZeroed = wrapHs(0x02, hrrBody);
          const hrrFinal = Buffer.from(hrrZeroed);
          if (opts.acceptEch) {
            const prk = hkdfExtract('sha256', Buffer.alloc(0), innerRandom);
            const hrrHash = crypto
              .createHash('sha256')
              .update(Buffer.concat([...activeTranscript, hrrZeroed]))
              .digest();
            const hrrConfirm = tls13ExpandLabel(
              'sha256',
              prk,
              'hrr ech accept confirmation',
              hrrHash,
              8
            );
            hrrConfirm.copy(hrrFinal, hrrFinal.length - 8);
          }
          activeTranscript.push(hrrFinal);

          sock.write(
            Buffer.concat([
              Buffer.from([0x16, 0x03, 0x03, (hrrFinal.length >> 8) & 0xff, hrrFinal.length & 0xff]),
              hrrFinal,
            ])
          );

          // Receive ClientHelloOuter2
          const ch2Full = await readCh();
          const ch2Info = parseChExtensions(ch2Full.subarray(4));
          if (opts.acceptEch) {
            const ch2Inner = decryptInner(ch2Full, ch2Info);
            activeTranscript.push(ch2Inner);
          } else {
            // Outer-only CH2 MUST keep CH1's non-empty enc per RFC 9849 §7.1!
            if (ch2Info.echEnc.length !== 32) {
              throw new Error(`Expected outer-only CH2 to preserve 32-byte enc, got ${ch2Info.echEnc.length}`);
            }
            activeTranscript.push(ch2Full);
          }
          finalKsGroup = ch2Info.keyShareGroup;
          finalKsPub = ch2Info.keySharePub;
          finalSessionId = ch2Info.sessionId;
        }

        // Compute server ECDHE key_share
        let serverPub: Buffer;
        let sharedDhe: Buffer;
        if (finalKsGroup === 0x0017) {
          const ecdh = crypto.createECDH('prime256v1');
          ecdh.generateKeys();
          serverPub = ecdh.getPublicKey();
          sharedDhe = ecdh.computeSecret(finalKsPub);
        } else {
          const kp = generateX25519KeyPair();
          serverPub = kp.publicKey;
          sharedDhe = x25519DiffieHellman(kp.privateKey, finalKsPub);
        }

        // Build ServerHello (with ECH confirm if accepted)
        const shRand = crypto.randomBytes(32);
        const svExt = Buffer.from([0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        const ksData = Buffer.alloc(4 + serverPub.length);
        ksData.writeUInt16BE(finalKsGroup, 0);
        ksData.writeUInt16BE(serverPub.length, 2);
        serverPub.copy(ksData, 4);
        const ksExt = Buffer.concat([
          Buffer.from([0x00, 0x33, (ksData.length >> 8) & 0xff, ksData.length & 0xff]),
          ksData,
        ]);
        const shExts = Buffer.concat([svExt, ksExt]);
        const shBody = Buffer.concat([
          Buffer.from([0x03, 0x03]),
          shRand,
          Buffer.from([finalSessionId.length]),
          finalSessionId,
          Buffer.from([0x13, 0x01, 0x00]),
          Buffer.from([(shExts.length >> 8) & 0xff, shExts.length & 0xff]),
          shExts,
        ]);
        const shRaw = wrapHs(0x02, shBody);
        if (opts.acceptEch) {
          const shZeroed = Buffer.from(shRaw);
          shZeroed.fill(0, 30, 38);
          const prk = hkdfExtract('sha256', Buffer.alloc(0), innerRandom);
          const confHash = crypto
            .createHash('sha256')
            .update(Buffer.concat([...activeTranscript, shZeroed]))
            .digest();
          const confirm = tls13ExpandLabel(
            'sha256',
            prk,
            'ech accept confirmation',
            confHash,
            8
          );
          confirm.copy(shRaw, 30);
        }
        activeTranscript.push(shRaw);

        // Send ServerHello + dummy CCS
        sock.write(
          Buffer.concat([
            Buffer.from([0x16, 0x03, 0x03, (shRaw.length >> 8) & 0xff, shRaw.length & 0xff]),
            shRaw,
            Buffer.from([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
          ])
        );

        // Derive handshake keys
        const zero32 = Buffer.alloc(32);
        const emptyHash = crypto.createHash('sha256').digest();
        const early = hkdfExtract('sha256', zero32, zero32);
        const d1 = tls13ExpandLabel('sha256', early, 'derived', emptyHash, 32);
        const hsSecret = hkdfExtract('sha256', d1, sharedDhe);
        const chShHash = crypto.createHash('sha256').update(Buffer.concat(activeTranscript)).digest();
        const cHsSec = tls13ExpandLabel('sha256', hsSecret, 'c hs traffic', chShHash, 32);
        const sHsSec = tls13ExpandLabel('sha256', hsSecret, 's hs traffic', chShHash, 32);
        const sHsKey = tls13ExpandLabel('sha256', sHsSec, 'key', Buffer.alloc(0), 16);
        const sHsIv = tls13ExpandLabel('sha256', sHsSec, 'iv', Buffer.alloc(0), 12);
        const cHsKey = tls13ExpandLabel('sha256', cHsSec, 'key', Buffer.alloc(0), 16);
        const cHsIv = tls13ExpandLabel('sha256', cHsSec, 'iv', Buffer.alloc(0), 12);
        const sHsSeq = { seq: 0n };
        const cHsSeq = { seq: 0n };

        // EncryptedExtensions (ALPN h2 + optional retry_configs when !acceptEch)
        const eeExtList: Buffer[] = [
          Buffer.from([0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 0x68, 0x32]), // alpn "h2"
        ];
        if (!opts.acceptEch && opts.retryConfigs) {
          const rc = opts.retryConfigs;
          eeExtList.push(
            Buffer.concat([
              Buffer.from([0xfe, 0x0d, (rc.length >> 8) & 0xff, rc.length & 0xff]),
              rc,
            ])
          );
        }
        const eeExtsConcat = Buffer.concat(eeExtList);
        const eeMsg = wrapHs(
          0x08,
          Buffer.concat([
            Buffer.from([(eeExtsConcat.length >> 8) & 0xff, eeExtsConcat.length & 0xff]),
            eeExtsConcat,
          ])
        );
        activeTranscript.push(eeMsg);

        // Certificate
        const certDer = opts.acceptEch ? opts.innerCertDer : opts.outerCertDer;
        const privPem = opts.acceptEch ? opts.innerPrivKeyPem : opts.outerPrivKeyPem;
        const certEntry = Buffer.concat([
          Buffer.from([
            (certDer.length >> 16) & 0xff,
            (certDer.length >> 8) & 0xff,
            certDer.length & 0xff,
          ]),
          certDer,
          Buffer.from([0x00, 0x00]),
        ]);
        const certMsg = wrapHs(
          0x0b,
          Buffer.concat([
            Buffer.from([
              0x00,
              (certEntry.length >> 16) & 0xff,
              (certEntry.length >> 8) & 0xff,
              certEntry.length & 0xff,
            ]),
            certEntry,
          ])
        );
        activeTranscript.push(certMsg);

        // CertificateVerify (ECDSA P-256 SHA-256)
        const cvHash = crypto.createHash('sha256').update(Buffer.concat(activeTranscript)).digest();
        const cvContent = Buffer.concat([
          Buffer.alloc(64, 0x20),
          Buffer.from('TLS 1.3, server CertificateVerify\x00', 'ascii'),
          cvHash,
        ]);
        const cvSig = crypto.sign('sha256', cvContent, crypto.createPrivateKey(privPem));
        const cvMsg = wrapHs(
          0x0f,
          Buffer.concat([
            Buffer.from([0x04, 0x03, (cvSig.length >> 8) & 0xff, cvSig.length & 0xff]),
            cvSig,
          ])
        );
        activeTranscript.push(cvMsg);

        // Server Finished
        const sFinKey = tls13ExpandLabel('sha256', sHsSec, 'finished', Buffer.alloc(0), 32);
        const sFinHash = crypto.createHash('sha256').update(Buffer.concat(activeTranscript)).digest();
        const sVerify = crypto.createHmac('sha256', sFinKey).update(sFinHash).digest();
        if (opts.tamperFinished) {
          sVerify[0] ^= 0xff;
        }
        const sFinMsg = wrapHs(0x14, sVerify);
        activeTranscript.push(sFinMsg);

        const hsFlight = opts.sendTrailingAfterFinished
          ? Buffer.concat([eeMsg, certMsg, cvMsg, sFinMsg, wrapHs(0x04, Buffer.alloc(8, 0xbb))])
          : Buffer.concat([eeMsg, certMsg, cvMsg, sFinMsg]);
        sock.write(encryptMockTls13(sHsKey, sHsIv, sHsSeq, 0x16, hsFlight));

        // Derive Application keys
        const sfHash = crypto.createHash('sha256').update(Buffer.concat(activeTranscript)).digest();
        const d2 = tls13ExpandLabel('sha256', hsSecret, 'derived', emptyHash, 32);
        const master = hkdfExtract('sha256', d2, zero32);
        let cAppSec = tls13ExpandLabel('sha256', master, 'c ap traffic', sfHash, 32);
        let sAppSec = tls13ExpandLabel('sha256', master, 's ap traffic', sfHash, 32);
        let cAppKey = tls13ExpandLabel('sha256', cAppSec, 'key', Buffer.alloc(0), 16);
        let cAppIv = tls13ExpandLabel('sha256', cAppSec, 'iv', Buffer.alloc(0), 12);
        let sAppKey = tls13ExpandLabel('sha256', sAppSec, 'key', Buffer.alloc(0), 16);
        let sAppIv = tls13ExpandLabel('sha256', sAppSec, 'iv', Buffer.alloc(0), 12);
        let cAppSeq = { seq: 0n };
        let sAppSeq = { seq: 0n };

        // Read Client CCS + Client Finished
        while (true) {
          const rec = await readRec();
          if (rec.type === 0x14) continue;
          const dec = decryptMockTls13(cHsKey, cHsIv, cHsSeq, rec.hdr, rec.payload);
          if (dec.innerType === 0x16 && dec.content[0] === 0x14) break;
        }

        if (!opts.acceptEch) {
          // Wait briefly for client ech_required alert then close
          await readRec().catch(() => {});
          sock.destroy();
          return;
        }

        // Optional NewSessionTicket + KeyUpdate(request_update=1) before echo!
        if (opts.sendNewSessionTicketAndKeyUpdate) {
          const nst = wrapHs(0x04, Buffer.alloc(16, 0xaa));
          const kuReq = wrapHs(0x18, Buffer.from([0x01]));
          sock.write(encryptMockTls13(sAppKey, sAppIv, sAppSeq, 0x16, Buffer.concat([nst, kuReq])));
          // Rotate server app key immediately after sending KeyUpdate
          sAppSec = tls13ExpandLabel('sha256', sAppSec, 'traffic upd', Buffer.alloc(0), 32);
          sAppKey = tls13ExpandLabel('sha256', sAppSec, 'key', Buffer.alloc(0), 16);
          sAppIv = tls13ExpandLabel('sha256', sAppSec, 'iv', Buffer.alloc(0), 12);
          sAppSeq = { seq: 0n };
        }

        // Echo application data loop (handles client KeyUpdate(0) rotation seamlessly!)
        while (!sock.destroyed) {
          const rec = await readRec();
          if (rec.type === 0x14) continue;
          const dec = decryptMockTls13(cAppKey, cAppIv, cAppSeq, rec.hdr, rec.payload);
          if (dec.innerType === 0x16 && dec.content[0] === 0x18) {
            // Client replied KeyUpdate(0) -> rotate client app decryption keys!
            cAppSec = tls13ExpandLabel('sha256', cAppSec, 'traffic upd', Buffer.alloc(0), 32);
            cAppKey = tls13ExpandLabel('sha256', cAppSec, 'key', Buffer.alloc(0), 16);
            cAppIv = tls13ExpandLabel('sha256', cAppSec, 'iv', Buffer.alloc(0), 12);
            cAppSeq = { seq: 0n };
            continue;
          }
          if (dec.innerType === 0x15) {
            // close_notify
            sock.write(encryptMockTls13(sAppKey, sAppIv, sAppSeq, 0x15, Buffer.from([0x01, 0x00])));
            sock.end();
            return;
          }
          if (dec.innerType === 0x17) {
            sock.write(encryptMockTls13(sAppKey, sAppIv, sAppSeq, 0x17, dec.content));
          }
        }
      } catch {
        sock.destroy();
      }
    })();
  });

  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const port = (srv.address() as net.AddressInfo).port;
  return {
    port,
    close: async () => {
      for (const s of sockets) s.destroy();
      sockets.clear();
      await new Promise<void>((r) => srv.close(() => r()));
    },
  };
}

describe('TLS 1.3 ECH client protocol mechanics (64KiB fragmentation, NewSessionTicket, KeyUpdate, HRR, Finished tamper, retry_configs)', () => {
  it('completes ECH handshake, ignores NewSessionTicket, rotates keys on KeyUpdate, and fragments 64KiB payloads cleanly', async () => {
    const pki = createTestPki();
    const innerLeaf = pki.signLeaf('real.panel.test', 'DNS:real.panel.test', 'ec');
    const outerLeaf = pki.signLeaf('public.ech.test', 'DNS:public.ech.test', 'ec');
    const echKp = generateX25519KeyPair();
    const echEntry = buildEchConfigEntry({
      configId: 12,
      publicKey: echKp.publicKey,
      publicName: 'public.ech.test',
    });
    const echList = wrapEchConfigList([echEntry]);

    const srv = await startMockTls13EchServer({
      echPrivKey: echKp.privateKey,
      echRawConfig: echEntry,
      innerCertDer: innerLeaf.certDer,
      innerPrivKeyPem: innerLeaf.key,
      outerCertDer: outerLeaf.certDer,
      outerPrivKeyPem: outerLeaf.key,
      acceptEch: true,
      sendNewSessionTicketAndKeyUpdate: true,
    });
    cleanups.push(() => srv.close());

    const sock = await connectTls13Ech({
      host: '127.0.0.1',
      port: srv.port,
      realHost: 'real.panel.test',
      echConfigList: echList,
      alpn: ['h2'],
      rootCertificates: pki.caCert,
    });
    cleanups.push(() => {
      sock.destroy();
    });

    expect(sock.echAccepted).toBe(true);
    expect(sock.negotiatedAlpn).toBe('h2');

    // Wait briefly for server's NewSessionTicket + KeyUpdate(1) to arrive and rotate keys
    await new Promise((r) => setTimeout(r, 80));

    // Send 64 KiB payload (> 4 * 16384 byte records) and verify exact byte-for-byte echo!
    const bigPayload = crypto.randomBytes(65536);
    const received = new Promise<Buffer>((resolve, reject) => {
      const chunks: Buffer[] = [];
      let total = 0;
      sock.on('data', (c: Buffer) => {
        chunks.push(c);
        total += c.length;
        if (total >= bigPayload.length) {
          resolve(Buffer.concat(chunks));
        }
      });
      sock.once('error', reject);
    });

    sock.write(bigPayload);
    const echoed = await received;
    expect(echoed.equals(bigPayload)).toBe(true);
    sock.end();
  });

  it('handles HelloRetryRequest (P-256 + cookie + hrr ech accept confirmation + empty enc CH2)', async () => {
    const pki = createTestPki();
    const innerLeaf = pki.signLeaf('real.panel.test', 'DNS:real.panel.test', 'ec');
    const outerLeaf = pki.signLeaf('public.ech.test', 'DNS:public.ech.test', 'ec');
    const echKp = generateX25519KeyPair();
    const echEntry = buildEchConfigEntry({
      configId: 13,
      publicKey: echKp.publicKey,
      publicName: 'public.ech.test',
    });
    const echList = wrapEchConfigList([echEntry]);

    const srv = await startMockTls13EchServer({
      echPrivKey: echKp.privateKey,
      echRawConfig: echEntry,
      innerCertDer: innerLeaf.certDer,
      innerPrivKeyPem: innerLeaf.key,
      outerCertDer: outerLeaf.certDer,
      outerPrivKeyPem: outerLeaf.key,
      acceptEch: true,
      triggerHrrP256: true,
    });
    cleanups.push(() => srv.close());

    const sock = await connectTls13Ech({
      host: '127.0.0.1',
      port: srv.port,
      realHost: 'real.panel.test',
      echConfigList: echList,
      alpn: ['h2'],
      rootCertificates: pki.caCert,
    });
    cleanups.push(() => {
      sock.destroy();
    });

    expect(sock.echAccepted).toBe(true);
    const echoPromise = new Promise<Buffer>((r) => sock.once('data', r));
    sock.write(Buffer.from('after-hrr-ok'));
    expect((await echoPromise).toString('utf8')).toBe('after-hrr-ok');

    // Also verify HRR-rejected CH2 completes outer handshake cleanly and recovers retry_configs (RFC 9849 §7.1)!
    const freshList = wrapEchConfigList([
      buildEchConfigEntry({
        configId: 88,
        publicKey: generateX25519KeyPair().publicKey,
        publicName: 'public.ech.test',
      }),
    ]);
    const hrrRejSrv = await startMockTls13EchServer({
      echPrivKey: echKp.privateKey,
      echRawConfig: echEntry,
      innerCertDer: innerLeaf.certDer,
      innerPrivKeyPem: innerLeaf.key,
      outerCertDer: outerLeaf.certDer,
      outerPrivKeyPem: outerLeaf.key,
      acceptEch: false,
      triggerHrrP256: true,
      retryConfigs: freshList,
    });
    cleanups.push(() => hrrRejSrv.close());

    let hrrErr: unknown;
    try {
      await connectTls13Ech({
        host: '127.0.0.1',
        port: hrrRejSrv.port,
        realHost: 'real.panel.test',
        echConfigList: echList,
        alpn: ['h2'],
        rootCertificates: pki.caCert,
      });
    } catch (e) {
      hrrErr = e;
    }
    expect(hrrErr).toBeInstanceOf(EchRejectionError);
    expect((hrrErr as EchRejectionError).retryConfigs?.equals(freshList)).toBe(true);

    // Verify RFC 8446 §5.1 key-epoch boundary check rejects trailing handshake bytes after Server Finished!
    const trailingSrv = await startMockTls13EchServer({
      echPrivKey: echKp.privateKey,
      echRawConfig: echEntry,
      innerCertDer: innerLeaf.certDer,
      innerPrivKeyPem: innerLeaf.key,
      outerCertDer: outerLeaf.certDer,
      outerPrivKeyPem: outerLeaf.key,
      acceptEch: true,
      sendTrailingAfterFinished: true,
    });
    cleanups.push(() => trailingSrv.close());

    await expect(
      connectTls13Ech({
        host: '127.0.0.1',
        port: trailingSrv.port,
        realHost: 'real.panel.test',
        echConfigList: echList,
        alpn: ['h2'],
        rootCertificates: pki.caCert,
      })
    ).rejects.toThrow(/key-change boundary/i);
  });

  it('rejects tampered Server Finished MAC and recovers authenticated retry_configs on ECH rejection', async () => {
    const pki = createTestPki();
    const untrustedPki = createTestPki();
    const innerLeaf = pki.signLeaf('real.panel.test', 'DNS:real.panel.test', 'ec');
    const outerLeaf = pki.signLeaf('public.ech.test', 'DNS:public.ech.test', 'ec');
    const untrustedOuterLeaf = untrustedPki.signLeaf('public.ech.test', 'DNS:public.ech.test', 'ec');

    const echKp = generateX25519KeyPair();
    const echEntry = buildEchConfigEntry({
      configId: 14,
      publicKey: echKp.publicKey,
      publicName: 'public.ech.test',
    });
    const echList = wrapEchConfigList([echEntry]);

    const freshKp = generateX25519KeyPair();
    const freshList = wrapEchConfigList([
      buildEchConfigEntry({
        configId: 15,
        publicKey: freshKp.publicKey,
        publicName: 'public.ech.test',
      }),
    ]);

    // 1. Tampered Server Finished MAC MUST fail
    const tamperSrv = await startMockTls13EchServer({
      echPrivKey: echKp.privateKey,
      echRawConfig: echEntry,
      innerCertDer: innerLeaf.certDer,
      innerPrivKeyPem: innerLeaf.key,
      outerCertDer: outerLeaf.certDer,
      outerPrivKeyPem: outerLeaf.key,
      acceptEch: true,
      tamperFinished: true,
    });
    cleanups.push(() => tamperSrv.close());

    await expect(
      connectTls13Ech({
        host: '127.0.0.1',
        port: tamperSrv.port,
        realHost: 'real.panel.test',
        echConfigList: echList,
        rootCertificates: pki.caCert,
      })
    ).rejects.toThrow(/Finished/i);

    // 2. Authenticated ECH rejection returns retry_configs
    const rejSrv = await startMockTls13EchServer({
      echPrivKey: echKp.privateKey,
      echRawConfig: echEntry,
      innerCertDer: innerLeaf.certDer,
      innerPrivKeyPem: innerLeaf.key,
      outerCertDer: outerLeaf.certDer,
      outerPrivKeyPem: outerLeaf.key,
      acceptEch: false,
      retryConfigs: freshList,
    });
    cleanups.push(() => rejSrv.close());

    let caughtErr: unknown;
    try {
      await connectTls13Ech({
        host: '127.0.0.1',
        port: rejSrv.port,
        realHost: 'real.panel.test',
        echConfigList: echList,
        rootCertificates: pki.caCert,
      });
    } catch (e) {
      caughtErr = e;
    }
    expect(caughtErr).toBeInstanceOf(EchRejectionError);
    expect((caughtErr as EchRejectionError).retryConfigs?.equals(freshList)).toBe(true);

    // 3. Unauthenticated outer cert on ECH rejection MUST reject without trusting retry_configs!
    const mitmRejSrv = await startMockTls13EchServer({
      echPrivKey: echKp.privateKey,
      echRawConfig: echEntry,
      innerCertDer: innerLeaf.certDer,
      innerPrivKeyPem: innerLeaf.key,
      outerCertDer: untrustedOuterLeaf.certDer,
      outerPrivKeyPem: untrustedOuterLeaf.key,
      acceptEch: false,
      retryConfigs: freshList,
    });
    cleanups.push(() => mitmRejSrv.close());

    await expect(
      connectTls13Ech({
        host: '127.0.0.1',
        port: mitmRejSrv.port,
        realHost: 'real.panel.test',
        echConfigList: echList,
        rootCertificates: pki.caCert,
      })
    ).rejects.toBeInstanceOf(Tls13CertificateTrustError);
  });
});

describe('ECH config defaults, NZ_* env, validation & upstream isolation', () => {
  it('enforces ech=true and ech_config="" defaults, validates base64, overlays env, and keeps ReportConfig clean', async () => {
    const validListB64 = wrapEchConfigList([
      buildEchConfigEntry({ configId: 77, publicName: 'public.ech.test' }),
    ]).toString('base64');

    const def = validateConfig({ server: 'panel.example.com:443', client_secret: 'sec' });
    expect(def.ech).toBe(true);
    expect(def.ech_config).toBe('');

    // Invalid ech_config fails validation
    expect(() =>
      validateConfig({
        server: 'panel.example.com:443',
        client_secret: 'sec',
        ech_config: 'not-valid-base64!!!',
      })
    ).toThrow(/ech_config/i);

    // Upstream config excludes ech & ech_config
    const up = toUpstreamConfig(def) as unknown as Record<string, unknown>;
    expect(up.ech).toBeUndefined();
    expect(up.ech_config).toBeUndefined();

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nz-sdk-ech-cfg-'));
    cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));

    // Default save omits ech & ech_config
    const defPath = path.join(dir, 'def.yml');
    saveConfig(def, defPath);
    const defYaml = YAML.parse(fs.readFileSync(defPath, 'utf8')) as Record<string, unknown>;
    expect(defYaml.ech).toBeUndefined();
    expect(defYaml.ech_config).toBeUndefined();

    // Env overlay loads NZ_ECH & NZ_ECH_CONFIG and saveConfig preserves customized values
    const customPath = path.join(dir, 'custom.yml');
    const custom = loadConfig(customPath, {
      autoSave: true,
      env: {
        NZ_SERVER: 'panel.example.com:443',
        NZ_CLIENT_SECRET: 'sec',
        NZ_ECH: 'false',
        NZ_ECH_CONFIG: validListB64,
      },
    });
    expect(custom.ech).toBe(false);
    expect(custom.ech_config).toBe(validListB64);

    const customYaml = YAML.parse(fs.readFileSync(customPath, 'utf8')) as Record<string, unknown>;
    expect(customYaml.ech).toBe(false);
    expect(customYaml.ech_config).toBe(validListB64);

    // ReportConfig leaks zero ECH keys; ApplyConfig preserves ech & ech_config
    const ctrl = new ConfigReloadController({
      initialConfig: validateConfig({ ...custom, reloadDelayMs: 40 }),
    });
    const rep = ctrl.handleReportConfig({ id: 1n, type: TaskType.ReportConfig, data: '' });
    expect(rep.successful).toBe(true);
    const repObj = JSON.parse(rep.data) as Record<string, unknown>;
    expect(repObj.ech).toBeUndefined();
    expect(repObj.ech_config).toBeUndefined();

    const apply = ctrl.handleApplyConfig({
      id: 2n,
      type: TaskType.ApplyConfig,
      data: JSON.stringify({ debug: true }),
    });
    expect(apply.successful).toBe(true);
    await new Promise((r) => setTimeout(r, 80));
    const after = ctrl.getConfig();
    expect(after.debug).toBe(true);
    expect(after.ech).toBe(false);
    expect(after.ech_config).toBe(validListB64);
  });
});

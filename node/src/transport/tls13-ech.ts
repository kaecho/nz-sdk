import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import { Duplex } from 'node:stream';
import tls from 'node:tls';
import {
  ECH_EXTENSION_TYPE,
  buildEchHpkeInfo,
  padEncodedClientHelloInner,
  pickEchConfig,
  type SelectedEchConfig,
} from './ech-config.js';
import {
  generateX25519KeyPair,
  hkdfExtract,
  hkdfExpand,
  setupBaseSender,
  x25519DiffieHellman,
  xorNonce,
  type HpkeSenderContext,
} from './hpke.js';

// TLS 1.3 constants (RFC 8446)
const RECORD_CHANGE_CIPHER_SPEC = 0x14;
const RECORD_ALERT = 0x15;
const RECORD_HANDSHAKE = 0x16;
const RECORD_APPLICATION_DATA = 0x17;

const HS_CLIENT_HELLO = 0x01;
const HS_SERVER_HELLO = 0x02;
const HS_NEW_SESSION_TICKET = 0x04;
const HS_ENCRYPTED_EXTENSIONS = 0x08;
const HS_CERTIFICATE = 0x0b;
const HS_CERTIFICATE_VERIFY = 0x0f;
const HS_FINISHED = 0x14;
const HS_KEY_UPDATE = 0x18;
const HS_MESSAGE_HASH = 0xfe;

const EXT_SERVER_NAME = 0x0000;
const EXT_SUPPORTED_GROUPS = 0x000a;
const EXT_SIGNATURE_ALGORITHMS = 0x000d;
const EXT_ALPN = 0x0010;
const EXT_SUPPORTED_VERSIONS = 0x002b;
const EXT_COOKIE = 0x002c;
const EXT_KEY_SHARE = 0x0033;

const GROUP_X25519 = 0x001d;
const GROUP_SECP256R1 = 0x0017;

const CIPHER_AES_128_GCM_SHA256 = 0x1301;
const CIPHER_AES_256_GCM_SHA384 = 0x1302;
const CIPHER_CHACHA20_POLY1305_SHA256 = 0x1303;

const SIG_ECDSA_SECP256R1_SHA256 = 0x0403;
const SIG_ECDSA_SECP384R1_SHA384 = 0x0503;
const SIG_ECDSA_SECP521R1_SHA512 = 0x0603;
const SIG_RSA_PSS_RSAE_SHA256 = 0x0804;
const SIG_RSA_PSS_RSAE_SHA384 = 0x0805;
const SIG_RSA_PSS_RSAE_SHA512 = 0x0806;
const SIG_ED25519 = 0x0807;

const OFFERED_CIPHER_SUITES = [
  CIPHER_AES_128_GCM_SHA256,
  CIPHER_AES_256_GCM_SHA384,
  CIPHER_CHACHA20_POLY1305_SHA256,
];

const OFFERED_GROUPS = [GROUP_X25519, GROUP_SECP256R1];

const OFFERED_SIG_ALGS = [
  SIG_ECDSA_SECP256R1_SHA256,
  SIG_ECDSA_SECP384R1_SHA384,
  SIG_ECDSA_SECP521R1_SHA512,
  SIG_RSA_PSS_RSAE_SHA256,
  SIG_RSA_PSS_RSAE_SHA384,
  SIG_RSA_PSS_RSAE_SHA512,
  SIG_ED25519,
];

const HRR_MAGIC_RANDOM = Buffer.from(
  'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c',
  'hex'
);

const DUMMY_CCS_RECORD = Buffer.from([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
const MAX_TLS_PLAINTEXT_LEN = 16384; // 0x4000
const MAX_TLS_CIPHERTEXT_LEN = 16384 + 256; // RFC 8446 §5.2

export class Tls13EchError extends Error {
  public readonly code: string;

  constructor(message: string, code = 'ERR_TLS13_ECH') {
    super(message);
    this.name = 'Tls13EchError';
    this.code = code;
  }
}

export class EchRejectionError extends Tls13EchError {
  public readonly retryConfigs: Buffer | null;

  constructor(message: string, retryConfigs: Buffer | null = null) {
    super(message, 'ERR_ECH_REJECTED');
    this.name = 'EchRejectionError';
    this.retryConfigs = retryConfigs;
  }
}

export class Tls13CertificateTrustError extends Tls13EchError {
  constructor(message: string, code = 'UNABLE_TO_VERIFY_LEAF_SIGNATURE') {
    super(message, code);
    this.name = 'Tls13CertificateTrustError';
  }
}

export class Tls13HostnameMismatchError extends Tls13EchError {
  constructor(message: string) {
    super(message, 'ERR_TLS_CERT_ALTNAME_INVALID');
    this.name = 'Tls13HostnameMismatchError';
  }
}

interface TlsCipherSuiteParams {
  id: number;
  hashAlg: 'sha256' | 'sha384';
  nh: number;
  keyLen: number;
  cipher: 'aes-128-gcm' | 'aes-256-gcm' | 'chacha20-poly1305';
}

function getTlsCipherSuite(id: number): TlsCipherSuiteParams {
  switch (id) {
    case CIPHER_AES_128_GCM_SHA256:
      return {
        id,
        hashAlg: 'sha256',
        nh: 32,
        keyLen: 16,
        cipher: 'aes-128-gcm',
      };
    case CIPHER_AES_256_GCM_SHA384:
      return {
        id,
        hashAlg: 'sha384',
        nh: 48,
        keyLen: 32,
        cipher: 'aes-256-gcm',
      };
    case CIPHER_CHACHA20_POLY1305_SHA256:
      return {
        id,
        hashAlg: 'sha256',
        nh: 32,
        keyLen: 32,
        cipher: 'chacha20-poly1305',
      };
    default:
      throw new Tls13EchError(`Unsupported TLS 1.3 cipher suite: 0x${id.toString(16)}`);
  }
}

function hashTranscript(hashAlg: 'sha256' | 'sha384', messages: Buffer[]): Buffer {
  const h = crypto.createHash(hashAlg);
  for (const m of messages) h.update(m);
  return h.digest();
}

export function tls13ExpandLabel(
  hashAlg: 'sha256' | 'sha384',
  secret: Buffer,
  label: string,
  context: Buffer,
  length: number
): Buffer {
  const fullLabel = Buffer.from(`tls13 ${label}`, 'ascii');
  const hkdfLabel = Buffer.alloc(2 + 1 + fullLabel.length + 1 + context.length);
  hkdfLabel.writeUInt16BE(length, 0);
  hkdfLabel[2] = fullLabel.length;
  fullLabel.copy(hkdfLabel, 3);
  hkdfLabel[3 + fullLabel.length] = context.length;
  context.copy(hkdfLabel, 4 + fullLabel.length);
  return hkdfExpand(hashAlg, secret, hkdfLabel, length);
}

interface TrafficKeys {
  secret: Buffer;
  key: Buffer;
  iv: Buffer;
  seq: bigint;
  cipher: 'aes-128-gcm' | 'aes-256-gcm' | 'chacha20-poly1305';
}

function deriveTrafficKeys(
  suite: TlsCipherSuiteParams,
  secret: Buffer
): TrafficKeys {
  const key = tls13ExpandLabel(suite.hashAlg, secret, 'key', Buffer.alloc(0), suite.keyLen);
  const iv = tls13ExpandLabel(suite.hashAlg, secret, 'iv', Buffer.alloc(0), 12);
  return { secret, key, iv, seq: 0n, cipher: suite.cipher };
}

function encryptTls13Record(
  keys: TrafficKeys,
  innerType: number,
  plaintext: Buffer
): Buffer {
  const inner = Buffer.concat([plaintext, Buffer.from([innerType])]);
  const encLen = inner.length + 16;
  const header = Buffer.alloc(5);
  header[0] = RECORD_APPLICATION_DATA;
  header[1] = 0x03;
  header[2] = 0x03;
  header.writeUInt16BE(encLen, 3);

  const nonce = xorNonce(keys.iv, keys.seq);
  keys.seq += 1n;

  const cipher =
    keys.cipher === 'chacha20-poly1305'
      ? crypto.createCipheriv('chacha20-poly1305', keys.key, nonce, {
          authTagLength: 16,
        })
      : crypto.createCipheriv(keys.cipher, keys.key, nonce);

  cipher.setAAD(header, { plaintextLength: inner.length });
  const ct = Buffer.concat([cipher.update(inner), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([header, ct, tag]);
}

function decryptTls13Record(
  keys: TrafficKeys,
  header: Buffer,
  payload: Buffer
): { innerType: number; content: Buffer } {
  if (payload.length < 17 || payload.length > MAX_TLS_CIPHERTEXT_LEN) {
    throw new Tls13EchError(`Invalid TLS 1.3 ciphertext record length: ${payload.length}`);
  }
  const ct = payload.subarray(0, payload.length - 16);
  const tag = payload.subarray(payload.length - 16);
  const nonce = xorNonce(keys.iv, keys.seq);
  keys.seq += 1n;

  const decipher =
    keys.cipher === 'chacha20-poly1305'
      ? crypto.createDecipheriv('chacha20-poly1305', keys.key, nonce, {
          authTagLength: 16,
        })
      : crypto.createDecipheriv(keys.cipher, keys.key, nonce);

  decipher.setAAD(header, { plaintextLength: ct.length });
  decipher.setAuthTag(tag);
  let inner: Buffer;
  try {
    inner = Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    throw new Tls13EchError('TLS 1.3 record decryption failed (bad_record_mac)', 'ERR_TLS_BAD_RECORD_MAC');
  }

  // Strip trailing zero padding per RFC 8446 §5.4
  let end = inner.length;
  while (end > 0 && inner[end - 1] === 0) {
    end -= 1;
  }
  if (end === 0) {
    throw new Tls13EchError('TLS 1.3 inner plaintext contains no content type');
  }
  const innerType = inner[end - 1];
  const content = inner.subarray(0, end - 1);
  return { innerType, content };
}

// --- X.509 Chain & CertificateVerify Verification ---

const PEM_CERT_RE = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

function extractPemCerts(input: Buffer | string): crypto.X509Certificate[] {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : input;
  const matches = text.match(PEM_CERT_RE) ?? [];
  const certs: crypto.X509Certificate[] = [];
  for (const block of matches) {
    try {
      certs.push(new crypto.X509Certificate(block));
    } catch {
      // Skip malformed entry in bundle
    }
  }
  return certs;
}

export function loadTrustAnchors(
  rootCertificates?: Buffer | string | ReadonlyArray<Buffer | string>
): crypto.X509Certificate[] {
  const byFp = new Map<string, crypto.X509Certificate>();
  const addCerts = (list: crypto.X509Certificate[]) => {
    for (const c of list) {
      byFp.set(c.fingerprint256, c);
    }
  };

  if (rootCertificates !== undefined) {
    const items = Array.isArray(rootCertificates) ? rootCertificates : [rootCertificates];
    for (const item of items) {
      addCerts(extractPemCerts(item as Buffer | string));
    }
    return Array.from(byFp.values());
  }

  // Built-in Node root CA bundle
  for (const pem of tls.rootCertificates) {
    try {
      const c = new crypto.X509Certificate(pem);
      byFp.set(c.fingerprint256, c);
    } catch {
      // ignore
    }
  }

  // Honor NODE_EXTRA_CA_CERTS (critical for custom CA & Go interop tests)
  const extraCaPath = process.env.NODE_EXTRA_CA_CERTS;
  if (extraCaPath) {
    try {
      const pem = fs.readFileSync(extraCaPath, 'utf8');
      addCerts(extractPemCerts(pem));
    } catch {
      // ignore unreadable NODE_EXTRA_CA_CERTS
    }
  }

  return Array.from(byFp.values());
}

function isCertValidAt(cert: crypto.X509Certificate, nowMs: number): boolean {
  const notBefore = Date.parse(cert.validFrom);
  const notAfter = Date.parse(cert.validTo);
  if (Number.isNaN(notBefore) || Number.isNaN(notAfter)) return false;
  return nowMs >= notBefore && nowMs <= notAfter;
}

function isIssuedAndSignedBy(
  child: crypto.X509Certificate,
  issuer: crypto.X509Certificate
): boolean {
  try {
    return child.checkIssued(issuer) && child.verify(issuer.publicKey);
  } catch {
    return false;
  }
}

export function verifyX509Chain(
  derList: Buffer[],
  expectedHost: string,
  trustAnchors: crypto.X509Certificate[],
  nowMs = Date.now()
): crypto.X509Certificate {
  if (derList.length === 0) {
    throw new Tls13CertificateTrustError('Server sent empty certificate list');
  }

  const certs = derList.map((der) => {
    try {
      return new crypto.X509Certificate(der);
    } catch (err) {
      throw new Tls13CertificateTrustError(
        `Invalid server X.509 certificate: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  });

  const leaf = certs[0];
  if (!isCertValidAt(leaf, nowMs)) {
    throw new Tls13CertificateTrustError(
      'Server certificate has expired or is not yet valid',
      'CERT_HAS_EXPIRED'
    );
  }

  const anchorByFp = new Map<string, crypto.X509Certificate>();
  const validCaAnchors: crypto.X509Certificate[] = [];
  for (const a of trustAnchors) {
    if (!isCertValidAt(a, nowMs)) continue;
    anchorByFp.set(a.fingerprint256, a);
    if (a.ca) {
      validCaAnchors.push(a);
    }
  }

  const intermediates = certs.slice(1);
  const visited = new Set<string>([leaf.fingerprint256]);

  const reachesTrustedAnchor = (current: crypto.X509Certificate, depth: number): boolean => {
    if (depth > 10) return false;
    // Direct trust match (pinned self-signed or trusted anchor)
    if (anchorByFp.has(current.fingerprint256)) {
      return true;
    }
    // Check if signed by any trusted CA anchor
    for (const anchor of validCaAnchors) {
      if (isIssuedAndSignedBy(current, anchor)) {
        return true;
      }
    }
    // Walk valid CA intermediates
    for (const inter of intermediates) {
      if (visited.has(inter.fingerprint256)) continue;
      if (!inter.ca || !isCertValidAt(inter, nowMs)) continue;
      if (isIssuedAndSignedBy(current, inter)) {
        visited.add(inter.fingerprint256);
        if (reachesTrustedAnchor(inter, depth + 1)) {
          return true;
        }
        visited.delete(inter.fingerprint256);
      }
    }
    return false;
  };

  if (!reachesTrustedAnchor(leaf, 0)) {
    throw new Tls13CertificateTrustError(
      'unable to verify the first certificate against trusted roots',
      'UNABLE_TO_VERIFY_LEAF_SIGNATURE'
    );
  }

  // RFC 6125 hostname / IP verification against real expectedHost
  const cleanHost = expectedHost.replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (net.isIP(cleanHost) !== 0) {
    if (!leaf.checkIP(cleanHost)) {
      throw new Tls13HostnameMismatchError(
        `Hostname/IP does not match certificate's altnames: IP: ${cleanHost}`
      );
    }
  } else {
    const matched = leaf.checkHost(cleanHost, {
      subject: 'default',
      wildcards: true,
      partialWildcards: false,
      multiLabelWildcards: false,
      singleLabelSubdomains: false,
    });
    if (!matched) {
      throw new Tls13HostnameMismatchError(
        `Hostname/IP does not match certificate's altnames: Host: ${cleanHost}`
      );
    }
  }

  return leaf;
}

export function verifyCertificateVerifySignature(
  leaf: crypto.X509Certificate,
  scheme: number,
  signature: Buffer,
  transcriptHash: Buffer
): void {
  const signedContent = Buffer.concat([
    Buffer.alloc(64, 0x20),
    Buffer.from('TLS 1.3, server CertificateVerify\x00', 'ascii'),
    transcriptHash,
  ]);

  const pubKey = leaf.publicKey;
  let valid = false;

  try {
    switch (scheme) {
      case SIG_ECDSA_SECP256R1_SHA256:
        if (pubKey.asymmetricKeyType !== 'ec') break;
        if (pubKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1') break;
        valid = crypto.verify('sha256', signedContent, pubKey, signature);
        break;
      case SIG_ECDSA_SECP384R1_SHA384:
        if (pubKey.asymmetricKeyType !== 'ec') break;
        if (pubKey.asymmetricKeyDetails?.namedCurve !== 'secp384r1') break;
        valid = crypto.verify('sha384', signedContent, pubKey, signature);
        break;
      case SIG_ECDSA_SECP521R1_SHA512:
        if (pubKey.asymmetricKeyType !== 'ec') break;
        if (pubKey.asymmetricKeyDetails?.namedCurve !== 'secp521r1') break;
        valid = crypto.verify('sha512', signedContent, pubKey, signature);
        break;
      case SIG_RSA_PSS_RSAE_SHA256:
        if (pubKey.asymmetricKeyType !== 'rsa') break;
        valid = crypto.verify(
          'sha256',
          signedContent,
          {
            key: pubKey,
            padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 32,
          },
          signature
        );
        break;
      case SIG_RSA_PSS_RSAE_SHA384:
        if (pubKey.asymmetricKeyType !== 'rsa') break;
        valid = crypto.verify(
          'sha384',
          signedContent,
          {
            key: pubKey,
            padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 48,
          },
          signature
        );
        break;
      case SIG_RSA_PSS_RSAE_SHA512:
        if (pubKey.asymmetricKeyType !== 'rsa') break;
        valid = crypto.verify(
          'sha512',
          signedContent,
          {
            key: pubKey,
            padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 64,
          },
          signature
        );
        break;
      case SIG_ED25519:
        if (pubKey.asymmetricKeyType !== 'ed25519') break;
        valid = crypto.verify(null, signedContent, pubKey, signature);
        break;
      default:
        throw new Tls13EchError(
          `Unsupported CertificateVerify signature scheme: 0x${scheme.toString(16)}`
        );
    }
  } catch (err) {
    if (err instanceof Tls13EchError) throw err;
    valid = false;
  }

  if (!valid) {
    throw new Tls13EchError(
      `Server CertificateVerify signature invalid (scheme 0x${scheme.toString(16)})`,
      'ERR_TLS_CERT_VERIFY_FAILED'
    );
  }
}

// --- ClientHello / Extension Encoding Helpers ---

function wrapExt(extType: number, body: Buffer): Buffer {
  const buf = Buffer.alloc(4 + body.length);
  buf.writeUInt16BE(extType, 0);
  buf.writeUInt16BE(body.length, 2);
  body.copy(buf, 4);
  return buf;
}

function encodeSniExt(hostname: string): Buffer {
  const nameBytes = Buffer.from(hostname, 'ascii');
  const body = Buffer.alloc(2 + 1 + 2 + nameBytes.length);
  body.writeUInt16BE(1 + 2 + nameBytes.length, 0);
  body[2] = 0x00; // host_name
  body.writeUInt16BE(nameBytes.length, 3);
  nameBytes.copy(body, 5);
  return wrapExt(EXT_SERVER_NAME, body);
}

function encodeUint16ListExt(extType: number, values: number[]): Buffer {
  const body = Buffer.alloc(2 + values.length * 2);
  body.writeUInt16BE(values.length * 2, 0);
  for (let i = 0; i < values.length; i++) {
    body.writeUInt16BE(values[i], 2 + i * 2);
  }
  return wrapExt(extType, body);
}

function encodeAlpnExt(protocols: string[]): Buffer {
  const parts: Buffer[] = [];
  for (const proto of protocols) {
    const b = Buffer.from(proto, 'ascii');
    parts.push(Buffer.from([b.length]), b);
  }
  const list = Buffer.concat(parts);
  const body = Buffer.alloc(2 + list.length);
  body.writeUInt16BE(list.length, 0);
  list.copy(body, 2);
  return wrapExt(EXT_ALPN, body);
}

function encodeSupportedVersionsExt(): Buffer {
  // TLS 1.3 ONLY (0x0304): RFC 9849 §5.1 forbids TLS <= 1.2 in ClientHelloInner
  return wrapExt(EXT_SUPPORTED_VERSIONS, Buffer.from([0x02, 0x03, 0x04]));
}

function encodeKeyShareExt(group: number, pubKey: Buffer): Buffer {
  const entryLen = 2 + 2 + pubKey.length;
  const body = Buffer.alloc(2 + entryLen);
  body.writeUInt16BE(entryLen, 0);
  body.writeUInt16BE(group, 2);
  body.writeUInt16BE(pubKey.length, 4);
  pubKey.copy(body, 6);
  return wrapExt(EXT_KEY_SHARE, body);
}

function encodeOuterEchExt(
  kdfId: number,
  aeadId: number,
  configId: number,
  enc: Buffer,
  payload: Buffer
): Buffer {
  const body = Buffer.alloc(1 + 2 + 2 + 1 + 2 + enc.length + 2 + payload.length);
  let p = 0;
  body[p++] = 0x00; // ECHClientHelloType.outer
  body.writeUInt16BE(kdfId, p);
  p += 2;
  body.writeUInt16BE(aeadId, p);
  p += 2;
  body[p++] = configId & 0xff;
  body.writeUInt16BE(enc.length, p);
  p += 2;
  enc.copy(body, p);
  p += enc.length;
  body.writeUInt16BE(payload.length, p);
  p += 2;
  payload.copy(body, p);
  return wrapExt(ECH_EXTENSION_TYPE, body);
}

function wrapHandshakeMsg(hsType: number, body: Buffer): Buffer {
  const hdr = Buffer.alloc(4);
  hdr[0] = hsType;
  hdr[1] = (body.length >> 16) & 0xff;
  hdr[2] = (body.length >> 8) & 0xff;
  hdr[3] = body.length & 0xff;
  return Buffer.concat([hdr, body]);
}

function wrapPlaintextRecord(recordType: number, payload: Buffer, legacyVerMinor = 0x03): Buffer {
  const hdr = Buffer.alloc(5);
  hdr[0] = recordType;
  hdr[1] = 0x03;
  hdr[2] = legacyVerMinor;
  hdr.writeUInt16BE(payload.length, 3);
  return Buffer.concat([hdr, payload]);
}

function buildClientHelloBody(
  random: Buffer,
  sessionId: Buffer,
  extensions: Buffer[]
): Buffer {
  const csLen = OFFERED_CIPHER_SUITES.length * 2;
  const csBuf = Buffer.alloc(2 + csLen);
  csBuf.writeUInt16BE(csLen, 0);
  for (let i = 0; i < OFFERED_CIPHER_SUITES.length; i++) {
    csBuf.writeUInt16BE(OFFERED_CIPHER_SUITES[i], 2 + i * 2);
  }

  const extsConcat = Buffer.concat(extensions);
  const extsLenBuf = Buffer.alloc(2);
  extsLenBuf.writeUInt16BE(extsConcat.length, 0);

  return Buffer.concat([
    Buffer.from([0x03, 0x03]), // legacy_version = TLS 1.2
    random,
    Buffer.from([sessionId.length]),
    sessionId,
    csBuf,
    Buffer.from([0x01, 0x00]), // legacy_compression_methods = [null]
    extsLenBuf,
    extsConcat,
  ]);
}

interface KeyShareState {
  group: number;
  publicKey: Buffer;
  computeSharedSecret(serverPubKey: Buffer): Buffer;
}

function createX25519KeyShare(): KeyShareState {
  const kp = generateX25519KeyPair();
  return {
    group: GROUP_X25519,
    publicKey: kp.publicKey,
    computeSharedSecret(serverPubKey: Buffer): Buffer {
      return x25519DiffieHellman(kp.privateKey, serverPubKey);
    },
  };
}

function createP256KeyShare(): KeyShareState {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return {
    group: GROUP_SECP256R1,
    publicKey: ecdh.getPublicKey(),
    computeSharedSecret(serverPubKey: Buffer): Buffer {
      return ecdh.computeSecret(serverPubKey);
    },
  };
}

export interface BuiltEchClientHelloPair {
  innerFull: Buffer;
  outerFull: Buffer;
  encodedInner: Buffer;
  outerEchExt: Buffer;
}

function buildOuterOnlyClientHello(params: {
  publicName: string;
  outerRandom: Buffer;
  sessionId: Buffer;
  keyShare: KeyShareState;
  alpn: string[];
  cookie?: Buffer;
  outerEchExt: Buffer;
}): Buffer {
  const exts: Buffer[] = [
    encodeSniExt(params.publicName),
    encodeUint16ListExt(EXT_SUPPORTED_GROUPS, OFFERED_GROUPS),
    encodeUint16ListExt(EXT_SIGNATURE_ALGORITHMS, OFFERED_SIG_ALGS),
    ...(params.alpn.length > 0 ? [encodeAlpnExt(params.alpn)] : []),
    encodeSupportedVersionsExt(),
    encodeKeyShareExt(params.keyShare.group, params.keyShare.publicKey),
    ...(params.cookie ? [wrapExt(EXT_COOKIE, params.cookie)] : []),
    params.outerEchExt,
  ];
  return wrapHandshakeMsg(
    HS_CLIENT_HELLO,
    buildClientHelloBody(params.outerRandom, params.sessionId, exts)
  );
}

/**
 * Builds ClientHelloInner, EncodedClientHelloInner (padded), and ClientHelloOuter (sealed with HPKE).
 */
export function buildEchClientHelloPair(params: {
  selectedEch: SelectedEchConfig;
  hpkeSender: HpkeSenderContext;
  realHost: string;
  innerRandom: Buffer;
  outerRandom: Buffer;
  sessionId: Buffer;
  keyShare: KeyShareState;
  alpn: string[];
  cookie?: Buffer;
  includeEnc: boolean;
}): BuiltEchClientHelloPair {
  const {
    selectedEch,
    hpkeSender,
    realHost,
    innerRandom,
    outerRandom,
    sessionId,
    keyShare,
    alpn,
    cookie,
    includeEnc,
  } = params;

  const isIp = net.isIP(realHost.replace(/^\[|\]$/g, '')) !== 0;
  const innerSni = isIp ? null : realHost;

  const sharedExts: Buffer[] = [
    encodeUint16ListExt(EXT_SUPPORTED_GROUPS, OFFERED_GROUPS),
    encodeUint16ListExt(EXT_SIGNATURE_ALGORITHMS, OFFERED_SIG_ALGS),
    ...(alpn.length > 0 ? [encodeAlpnExt(alpn)] : []),
    encodeSupportedVersionsExt(),
    encodeKeyShareExt(keyShare.group, keyShare.publicKey),
    ...(cookie ? [wrapExt(EXT_COOKIE, cookie)] : []),
  ];

  // Inner extensions: real SNI (if DNS) + shared exts + ECH inner indicator (0xfe0d = 0x01)
  const innerExts: Buffer[] = [
    ...(innerSni ? [encodeSniExt(innerSni)] : []),
    ...sharedExts,
    wrapExt(ECH_EXTENSION_TYPE, Buffer.from([0x01])),
  ];

  // ClientHelloInner (for inner transcript): WITH 32-byte legacy_session_id
  const innerBodyFull = buildClientHelloBody(innerRandom, sessionId, innerExts);
  const innerFull = wrapHandshakeMsg(HS_CLIENT_HELLO, innerBodyFull);

  // EncodedClientHelloInner (HPKE plaintext): WITHOUT 4-byte header AND EMPTY legacy_session_id
  const encodedInnerUnpadded = buildClientHelloBody(innerRandom, Buffer.alloc(0), innerExts);
  const encodedInner = padEncodedClientHelloInner(
    encodedInnerUnpadded,
    innerSni,
    selectedEch.config.maximumNameLength
  );

  // Outer ECH extension: enc is 32 bytes on CH1, 0 bytes (empty) on CH2 after HRR
  const encBytes = includeEnc ? hpkeSender.enc : Buffer.alloc(0);
  const ctLen = encodedInner.length + hpkeSender.aead.nt;

  const outerBaseExts: Buffer[] = [
    encodeSniExt(selectedEch.config.publicName),
    ...sharedExts,
  ];

  // ClientHelloOuterAAD: payload zeroed, WITHOUT 4-byte handshake header
  const outerAadExts = [
    ...outerBaseExts,
    encodeOuterEchExt(
      selectedEch.kdfId,
      selectedEch.aeadId,
      selectedEch.config.configId,
      encBytes,
      Buffer.alloc(ctLen)
    ),
  ];
  const outerAad = buildClientHelloBody(outerRandom, sessionId, outerAadExts);

  // Seal EncodedClientHelloInner with HPKE
  const ciphertext = hpkeSender.seal(outerAad, encodedInner);
  if (ciphertext.length !== ctLen) {
    throw new Tls13EchError('Unexpected HPKE ciphertext length');
  }

  const outerEchExt = encodeOuterEchExt(
    selectedEch.kdfId,
    selectedEch.aeadId,
    selectedEch.config.configId,
    encBytes,
    ciphertext
  );
  const outerFinalExts = [...outerBaseExts, outerEchExt];
  const outerBody = buildClientHelloBody(outerRandom, sessionId, outerFinalExts);
  const outerFull = wrapHandshakeMsg(HS_CLIENT_HELLO, outerBody);

  return { innerFull, outerFull, encodedInner, outerEchExt };
}

// --- ServerHello & Handshake Message Parsers ---

interface ParsedServerHello {
  raw: Buffer;
  random: Buffer;
  isHrr: boolean;
  sessionId: Buffer;
  cipherSuite: number;
  supportedVersion: number;
  keyShareGroup: number;
  keySharePubKey: Buffer | null;
  cookie: Buffer | null;
  echExtOffset: number; // byte offset of ECH ext data within `raw`, or -1
  echExtData: Buffer | null;
}

function parseServerHello(raw: Buffer): ParsedServerHello {
  if (raw.length < 4 + 2 + 32 + 1 + 2 + 1 + 2 || raw[0] !== HS_SERVER_HELLO) {
    throw new Tls13EchError('Invalid ServerHello message');
  }
  let p = 4;
  const legacyVersion = raw.readUInt16BE(p);
  p += 2;
  if (legacyVersion !== 0x0303) {
    throw new Tls13EchError(`Unexpected ServerHello legacy_version: 0x${legacyVersion.toString(16)}`);
  }
  const random = raw.subarray(p, p + 32);
  p += 32;
  const isHrr = random.equals(HRR_MAGIC_RANDOM);

  const sidLen = raw[p++];
  if (p + sidLen + 5 > raw.length) {
    throw new Tls13EchError('Truncated ServerHello');
  }
  const sessionId = raw.subarray(p, p + sidLen);
  p += sidLen;

  const cipherSuite = raw.readUInt16BE(p);
  p += 2;
  const compression = raw[p++];
  if (compression !== 0) {
    throw new Tls13EchError(`Invalid ServerHello compression method: ${compression}`);
  }

  const extsLen = raw.readUInt16BE(p);
  p += 2;
  if (p + extsLen !== raw.length) {
    throw new Tls13EchError('ServerHello extensions length mismatch');
  }

  let supportedVersion = 0;
  let keyShareGroup = 0;
  let keySharePubKey: Buffer | null = null;
  let cookie: Buffer | null = null;
  let echExtOffset = -1;
  let echExtData: Buffer | null = null;

  const extsEnd = p + extsLen;
  while (p < extsEnd) {
    if (p + 4 > extsEnd) throw new Tls13EchError('Truncated ServerHello extension');
    const extType = raw.readUInt16BE(p);
    const extLen = raw.readUInt16BE(p + 2);
    p += 4;
    if (p + extLen > extsEnd) throw new Tls13EchError('Truncated ServerHello extension data');
    const data = raw.subarray(p, p + extLen);

    if (extType === EXT_SUPPORTED_VERSIONS && extLen === 2) {
      supportedVersion = data.readUInt16BE(0);
    } else if (extType === EXT_KEY_SHARE) {
      if (isHrr && extLen === 2) {
        keyShareGroup = data.readUInt16BE(0);
      } else if (!isHrr && extLen >= 4) {
        keyShareGroup = data.readUInt16BE(0);
        const kLen = data.readUInt16BE(2);
        if (4 + kLen === extLen) {
          keySharePubKey = Buffer.from(data.subarray(4));
        }
      }
    } else if (extType === EXT_COOKIE) {
      cookie = Buffer.from(data);
    } else if (extType === ECH_EXTENSION_TYPE) {
      echExtOffset = p;
      echExtData = Buffer.from(data);
    }

    p += extLen;
  }

  return {
    raw,
    random,
    isHrr,
    sessionId,
    cipherSuite,
    supportedVersion,
    keyShareGroup,
    keySharePubKey,
    cookie,
    echExtOffset,
    echExtData,
  };
}

function parseEncryptedExtensions(raw: Buffer): {
  alpn: string | null;
  echRetryConfigs: Buffer | null;
} {
  if (raw.length < 6 || raw[0] !== HS_ENCRYPTED_EXTENSIONS) {
    throw new Tls13EchError('Invalid EncryptedExtensions message');
  }
  const extsLen = raw.readUInt16BE(4);
  if (6 + extsLen !== raw.length) {
    throw new Tls13EchError('EncryptedExtensions length mismatch');
  }
  let p = 6;
  const end = 6 + extsLen;
  let alpn: string | null = null;
  let echRetryConfigs: Buffer | null = null;

  while (p < end) {
    if (p + 4 > end) throw new Tls13EchError('Truncated EncryptedExtensions entry');
    const extType = raw.readUInt16BE(p);
    const extLen = raw.readUInt16BE(p + 2);
    p += 4;
    if (p + extLen > end) throw new Tls13EchError('Truncated EncryptedExtensions data');
    const data = raw.subarray(p, p + extLen);

    if (extType === EXT_ALPN && extLen >= 3) {
      const listLen = data.readUInt16BE(0);
      if (2 + listLen === extLen && listLen >= 2) {
        const protoLen = data[2];
        if (3 + protoLen <= extLen) {
          alpn = data.subarray(3, 3 + protoLen).toString('ascii');
        }
      }
    } else if (extType === ECH_EXTENSION_TYPE) {
      echRetryConfigs = Buffer.from(data);
    }
    p += extLen;
  }

  return { alpn, echRetryConfigs };
}

function parseCertificateMessage(raw: Buffer): Buffer[] {
  if (raw.length < 8 || raw[0] !== HS_CERTIFICATE) {
    throw new Tls13EchError('Invalid Certificate message');
  }
  let p = 4;
  const ctxLen = raw[p++];
  if (ctxLen !== 0) {
    throw new Tls13EchError('Non-empty certificate_request_context in server Certificate');
  }
  const listLen = (raw[p] << 16) | (raw[p + 1] << 8) | raw[p + 2];
  p += 3;
  if (p + listLen !== raw.length) {
    throw new Tls13EchError('Certificate list length mismatch');
  }

  const end = p + listLen;
  const ders: Buffer[] = [];
  while (p < end) {
    if (p + 3 > end) throw new Tls13EchError('Truncated Certificate entry');
    const certLen = (raw[p] << 16) | (raw[p + 1] << 8) | raw[p + 2];
    p += 3;
    if (p + certLen + 2 > end) throw new Tls13EchError('Truncated Certificate DER');
    ders.push(Buffer.from(raw.subarray(p, p + certLen)));
    p += certLen;
    const extLen = raw.readUInt16BE(p);
    p += 2 + extLen;
    if (p > end) throw new Tls13EchError('Truncated Certificate entry extensions');
  }
  return ders;
}

function parseCertificateVerify(raw: Buffer): { scheme: number; signature: Buffer } {
  if (raw.length < 8 || raw[0] !== HS_CERTIFICATE_VERIFY) {
    throw new Tls13EchError('Invalid CertificateVerify message');
  }
  const scheme = raw.readUInt16BE(4);
  const sigLen = raw.readUInt16BE(6);
  if (8 + sigLen !== raw.length) {
    throw new Tls13EchError('CertificateVerify signature length mismatch');
  }
  return { scheme, signature: Buffer.from(raw.subarray(8)) };
}

// --- Buffered TCP Record Reader (preserves leftover bytes seamlessly across handshake -> app data) ---

class BufferedTcpReader {
  private buf: Buffer = Buffer.alloc(0);
  private ended = false;
  private error: Error | null = null;
  private waiter: (() => void) | null = null;
  private active = true;

  private readonly onData = (chunk: Buffer) => {
    if (!this.active) return;
    this.buf = this.buf.length === 0 ? chunk : Buffer.concat([this.buf, chunk]);
    this.wake();
  };

  private readonly onEnd = () => {
    this.ended = true;
    this.wake();
  };

  private readonly onClose = () => {
    this.ended = true;
    this.wake();
  };

  private readonly onError = (err: Error) => {
    this.error = err;
    this.ended = true;
    this.wake();
  };

  constructor(private readonly socket: net.Socket) {
    socket.on('data', this.onData);
    socket.once('end', this.onEnd);
    socket.once('close', this.onClose);
    socket.once('error', this.onError);
  }

  private wake(): void {
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      w();
    }
  }

  private async ensure(n: number): Promise<void> {
    while (this.buf.length < n) {
      if (this.error) throw this.error;
      if (this.ended) {
        throw new Tls13EchError('Remote socket closed unexpectedly during TLS 1.3 handshake');
      }
      await new Promise<void>((resolve) => {
        this.waiter = resolve;
      });
    }
  }

  async readRecord(): Promise<{ type: number; header: Buffer; payload: Buffer }> {
    await this.ensure(5);
    const header = Buffer.from(this.buf.subarray(0, 5));
    const type = header[0];
    const len = header.readUInt16BE(3);
    if (len > MAX_TLS_CIPHERTEXT_LEN + 256) {
      throw new Tls13EchError(`TLS record exceeds max length: ${len}`);
    }
    await this.ensure(5 + len);
    const payload = Buffer.from(this.buf.subarray(5, 5 + len));
    this.buf = this.buf.subarray(5 + len);
    return { type, header, payload };
  }

  /** Detaches listeners and returns any unconsumed bytes already buffered on the TCP socket. */
  detach(): Buffer {
    this.active = false;
    this.socket.off('data', this.onData);
    this.socket.off('end', this.onEnd);
    this.socket.off('close', this.onClose);
    this.socket.off('error', this.onError);
    const leftover = this.buf;
    this.buf = Buffer.alloc(0);
    return leftover;
  }
}

function writeSocketAsync(socket: net.Socket, data: Buffer): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    if (socket.destroyed) {
      reject(new Tls13EchError('Socket destroyed before write'));
      return;
    }
    socket.write(data, (err) => {
      if (err) reject(err);
      else resolve();
    });
  });
}

// --- Post-Handshake TLS 1.3 Application Duplex Stream ---

export class Tls13EchSocket extends Duplex {
  public readonly echAccepted: boolean;
  public readonly negotiatedAlpn: string | null;
  public readonly peerCertificate: crypto.X509Certificate;
  public readonly cipherSuiteId: number;

  private readonly socket: net.Socket;
  private readonly suite: TlsCipherSuiteParams;
  private clientApp: TrafficKeys;
  private serverApp: TrafficKeys;

  private rawBuf: Buffer;
  private postHsBuf: Buffer = Buffer.alloc(0);
  private closeNotifySent = false;
  private eofPushed = false;

  constructor(params: {
    socket: net.Socket;
    suite: TlsCipherSuiteParams;
    clientApp: TrafficKeys;
    serverApp: TrafficKeys;
    leftoverRaw: Buffer;
    echAccepted: boolean;
    negotiatedAlpn: string | null;
    peerCertificate: crypto.X509Certificate;
  }) {
    super();
    this.socket = params.socket;
    this.suite = params.suite;
    this.clientApp = params.clientApp;
    this.serverApp = params.serverApp;
    this.rawBuf = params.leftoverRaw;
    this.echAccepted = params.echAccepted;
    this.negotiatedAlpn = params.negotiatedAlpn;
    this.peerCertificate = params.peerCertificate;
    this.cipherSuiteId = params.suite.id;

    this.socket.on('data', (chunk: Buffer) => {
      this.rawBuf = this.rawBuf.length === 0 ? chunk : Buffer.concat([this.rawBuf, chunk]);
      this.processIncomingRecords();
    });

    this.socket.once('end', () => {
      if (!this.eofPushed) {
        this.eofPushed = true;
        this.push(null);
      }
    });

    this.socket.once('close', () => {
      if (!this.eofPushed) {
        this.eofPushed = true;
        this.push(null);
      }
      if (!this.destroyed) {
        this.destroy();
      }
    });

    this.socket.once('error', (err) => {
      this.destroy(err);
    });

    // Process any coalesced application/post-handshake records (encrypted under serverAppKeys)
    if (this.rawBuf.length > 0) {
      setImmediate(() => {
        if (!this.destroyed) {
          try {
            this.processIncomingRecords();
          } catch (err) {
            this.destroy(err instanceof Error ? err : new Error(String(err)));
          }
        }
      });
    }
  }

  setNoDelay(noDelay = true): void {
    this.socket.setNoDelay(noDelay);
  }

  private rotateServerAppKeys(): void {
    const nextSecret = tls13ExpandLabel(
      this.suite.hashAlg,
      this.serverApp.secret,
      'traffic upd',
      Buffer.alloc(0),
      this.suite.nh
    );
    this.serverApp = deriveTrafficKeys(this.suite, nextSecret);
  }

  private rotateClientAppKeys(): void {
    const nextSecret = tls13ExpandLabel(
      this.suite.hashAlg,
      this.clientApp.secret,
      'traffic upd',
      Buffer.alloc(0),
      this.suite.nh
    );
    this.clientApp = deriveTrafficKeys(this.suite, nextSecret);
  }

  private processPostHandshakeBuffer(): void {
    while (this.postHsBuf.length >= 4) {
      const hsType = this.postHsBuf[0];
      const msgLen =
        (this.postHsBuf[1] << 16) | (this.postHsBuf[2] << 8) | this.postHsBuf[3];
      if (this.postHsBuf.length < 4 + msgLen) break;
      const body = this.postHsBuf.subarray(4, 4 + msgLen);
      this.postHsBuf = this.postHsBuf.subarray(4 + msgLen);

      if (hsType === HS_NEW_SESSION_TICKET) {
        // Ignore NewSessionTicket
        continue;
      }
      if (hsType === HS_KEY_UPDATE) {
        if (body.length !== 1 || (body[0] !== 0 && body[0] !== 1)) {
          this.destroy(new Tls13EchError('Malformed TLS 1.3 KeyUpdate message'));
          return;
        }
        const requestUpdate = body[0];
        this.rotateServerAppKeys();
        if (requestUpdate === 1 && !this.socket.destroyed) {
          // Send KeyUpdate(update_not_requested=0) under current client key, then rotate client key
          const kuMsg = Buffer.from([HS_KEY_UPDATE, 0x00, 0x00, 0x01, 0x00]);
          const rec = encryptTls13Record(this.clientApp, RECORD_HANDSHAKE, kuMsg);
          this.socket.write(rec);
          this.rotateClientAppKeys();
        }
        continue;
      }
      // Ignore unrecognized non-fatal post-handshake messages or fail on invalid handshake msg
      throw new Tls13EchError(
        `Unexpected post-handshake TLS message type: 0x${hsType.toString(16)}`
      );
    }
  }

  private processIncomingRecords(): void {
    try {
      while (this.rawBuf.length >= 5 && !this.destroyed) {
        const type = this.rawBuf[0];
        const len = this.rawBuf.readUInt16BE(3);
        if (len > MAX_TLS_CIPHERTEXT_LEN + 256) {
          throw new Tls13EchError(`Incoming TLS record exceeds maximum length: ${len}`);
        }
        if (this.rawBuf.length < 5 + len) break;

        const header = Buffer.from(this.rawBuf.subarray(0, 5));
        const payload = Buffer.from(this.rawBuf.subarray(5, 5 + len));
        this.rawBuf = this.rawBuf.subarray(5 + len);

        if (type === RECORD_CHANGE_CIPHER_SPEC) {
          continue;
        }
        if (type === RECORD_ALERT) {
          const desc = payload.length >= 2 ? payload[1] : 0;
          if (desc === 0) {
            if (!this.eofPushed) {
              this.eofPushed = true;
              this.push(null);
            }
            return;
          }
          throw new Tls13EchError(`Received plaintext TLS alert description=${desc}`);
        }
        if (type !== RECORD_APPLICATION_DATA) {
          throw new Tls13EchError(`Unexpected TLS record type in application phase: 0x${type.toString(16)}`);
        }

        const { innerType, content } = decryptTls13Record(this.serverApp, header, payload);
        if (innerType === RECORD_APPLICATION_DATA) {
          if (content.length > 0) {
            const ok = this.push(content);
            if (!ok) {
              this.socket.pause();
              break;
            }
          }
        } else if (innerType === RECORD_HANDSHAKE) {
          this.postHsBuf =
            this.postHsBuf.length === 0 ? content : Buffer.concat([this.postHsBuf, content]);
          this.processPostHandshakeBuffer();
        } else if (innerType === RECORD_ALERT) {
          const level = content.length >= 1 ? content[0] : 2;
          const desc = content.length >= 2 ? content[1] : 0;
          if (desc === 0) {
            if (!this.eofPushed) {
              this.eofPushed = true;
              this.push(null);
            }
            return;
          }
          if (level === 2) {
            throw new Tls13EchError(`Received fatal TLS alert (desc=${desc})`);
          }
        }
      }
    } catch (err) {
      this.destroy(err instanceof Error ? err : new Error(String(err)));
    }
  }

  override _read(): void {
    if (this.socket.isPaused()) {
      this.socket.resume();
    }
    if (this.rawBuf.length >= 5) {
      this.processIncomingRecords();
    }
  }

  override _write(
    chunk: Buffer | string,
    encoding: BufferEncoding,
    callback: (error?: Error | null) => void
  ): void {
    if (this.socket.destroyed) {
      callback(new Tls13EchError('Underlying TCP socket is closed'));
      return;
    }
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding);
    try {
      const records: Buffer[] = [];
      for (let off = 0; off < buf.length; off += MAX_TLS_PLAINTEXT_LEN) {
        const slice = buf.subarray(off, off + MAX_TLS_PLAINTEXT_LEN);
        records.push(encryptTls13Record(this.clientApp, RECORD_APPLICATION_DATA, slice));
      }
      if (records.length === 0) {
        callback();
        return;
      }
      const combined = records.length === 1 ? records[0] : Buffer.concat(records);
      this.socket.write(combined, (err) => callback(err ?? null));
    } catch (err) {
      callback(err instanceof Error ? err : new Error(String(err)));
    }
  }

  override _final(callback: (error?: Error | null) => void): void {
    if (!this.closeNotifySent && !this.socket.destroyed) {
      this.closeNotifySent = true;
      try {
        const alertRec = encryptTls13Record(
          this.clientApp,
          RECORD_ALERT,
          Buffer.from([0x01, 0x00]) // warning close_notify
        );
        this.socket.write(alertRec, () => {
          this.socket.end();
          callback();
        });
        return;
      } catch {
        // best-effort close_notify
      }
    }
    if (!this.socket.destroyed) {
      this.socket.end();
    }
    callback();
  }

  override _destroy(err: Error | null, callback: (error?: Error | null) => void): void {
    if (!err && !this.closeNotifySent && !this.socket.destroyed && this.socket.writable) {
      this.closeNotifySent = true;
      try {
        const alertRec = encryptTls13Record(
          this.clientApp,
          RECORD_ALERT,
          Buffer.from([0x01, 0x00])
        );
        this.socket.write(alertRec);
      } catch {
        // best-effort
      }
    }
    if (!this.socket.destroyed) {
      this.socket.destroy();
    }
    callback(err);
  }
}

export interface ConnectTls13EchOptions {
  host: string;
  port: number;
  realHost: string;
  echConfigList: Buffer;
  alpn?: string[];
  insecureTls?: boolean;
  rootCertificates?: Buffer | string | ReadonlyArray<Buffer | string>;
  timeoutMs?: number;
}

/**
 * Performs a complete RFC 8446 TLS 1.3 + RFC 9849 ECH client handshake over TCP and returns
 * an encrypted Duplex stream (`Tls13EchSocket`).
 *
 * Security invariants:
 * - Verifies ECH acceptance confirmation (and HRR ECH confirmation if HelloRetryRequest occurs).
 * - On ECH acceptance: verifies CA chain, validity dates, RFC 6125 real-host SAN/CN, CertificateVerify,
 *   and Finished MAC before returning!
 * - On ECH rejection: verifies outer server cert against `ech_cfg.public_name`, CertificateVerify,
 *   and Finished MAC BEFORE trusting `retry_configs`, sends fatal `ech_required` alert, closes socket,
 *   and throws `EchRejectionError(retryConfigs)`.
 */
export async function connectTls13Ech(
  options: ConnectTls13EchOptions
): Promise<Tls13EchSocket> {
  const {
    host,
    port,
    realHost,
    echConfigList,
    alpn = ['h2'],
    insecureTls = false,
    rootCertificates,
    timeoutMs = 10_000,
  } = options;

  const selectedEch = pickEchConfig(echConfigList);
  if (!selectedEch) {
    throw new Tls13EchError('No supported RFC 9849 (0xfe0d) ECHConfig in ECHConfigList');
  }

  // Open raw TCP connection with timeout
  const socket = await new Promise<net.Socket>((resolve, reject) => {
    let settled = false;
    const sock = net.createConnection({ host, port });
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      sock.destroy();
      const err = new Error(`TCP connect timed out after ${timeoutMs}ms`);
      (err as { code?: string }).code = 'ETIMEDOUT';
      reject(err);
    }, timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();

    sock.once('connect', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.setNoDelay(true);
      resolve(sock);
    });
    sock.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.destroy();
      reject(err);
    });
  });

  const handshakeTimer = setTimeout(() => {
    socket.destroy(new Tls13EchError(`TLS 1.3 ECH handshake timed out after ${timeoutMs}ms`));
  }, timeoutMs);
  if (typeof handshakeTimer.unref === 'function') handshakeTimer.unref();

  const reader = new BufferedTcpReader(socket);

  try {
    const hpkeInfo = buildEchHpkeInfo(selectedEch.config.rawConfig);
    const hpkeSender = setupBaseSender(
      selectedEch.config.publicKey,
      hpkeInfo,
      selectedEch.kdfId,
      selectedEch.aeadId
    );

    const innerRandom = crypto.randomBytes(32);
    const outerRandom = crypto.randomBytes(32);
    const sessionId = crypto.randomBytes(32);
    let keyShare = createX25519KeyShare();

    // 1. Build & send ClientHelloOuter1
    const ch1 = buildEchClientHelloPair({
      selectedEch,
      hpkeSender,
      realHost,
      innerRandom,
      outerRandom,
      sessionId,
      keyShare,
      alpn,
      includeEnc: true,
    });

    let outerTranscript: Buffer[] = [ch1.outerFull];
    let innerTranscript: Buffer[] = [ch1.innerFull];

    await writeSocketAsync(socket, wrapPlaintextRecord(RECORD_HANDSHAKE, ch1.outerFull, 0x01));

    // Helper: read next plaintext handshake message (ignoring ChangeCipherSpec)
    let plainHsBuf: Buffer = Buffer.alloc(0);
    const readPlaintextHandshakeMsg = async (): Promise<Buffer> => {
      while (true) {
        if (plainHsBuf.length >= 4) {
          const msgLen = (plainHsBuf[1] << 16) | (plainHsBuf[2] << 8) | plainHsBuf[3];
          if (plainHsBuf.length >= 4 + msgLen) {
            const msg = Buffer.from(plainHsBuf.subarray(0, 4 + msgLen));
            plainHsBuf = plainHsBuf.subarray(4 + msgLen);
            return msg;
          }
        }
        const rec = await reader.readRecord();
        if (rec.type === RECORD_CHANGE_CIPHER_SPEC) continue;
        if (rec.type === RECORD_ALERT) {
          const desc = rec.payload.length >= 2 ? rec.payload[1] : 0;
          throw new Tls13EchError(
            `Server sent plaintext TLS alert during handshake (desc=${desc})`,
            `ERR_TLS_ALERT_${desc}`
          );
        }
        if (rec.type !== RECORD_HANDSHAKE) {
          throw new Tls13EchError(
            `Expected TLS handshake record, got type 0x${rec.type.toString(16)}`
          );
        }
        plainHsBuf = plainHsBuf.length === 0 ? rec.payload : Buffer.concat([plainHsBuf, rec.payload]);
      }
    };

    // 2. Read ServerHello (or HelloRetryRequest)
    let shRaw = await readPlaintextHandshakeMsg();
    let sh = parseServerHello(shRaw);

    if (sh.supportedVersion !== 0x0304) {
      throw new Tls13EchError(
        `Server did not negotiate TLS 1.3 (supported_versions=0x${sh.supportedVersion.toString(16)})`
      );
    }
    if (!sh.sessionId.equals(sessionId)) {
      throw new Tls13EchError('ServerHello legacy_session_id mismatch');
    }
    const suite = getTlsCipherSuite(sh.cipherSuite);

    // 3. Handle HelloRetryRequest (Case A) if present
    let hrrEchAccepted: boolean | null = null;
    if (sh.isHrr) {
      // Replace both transcripts with synthetic message_hash (RFC 8446 §4.4.1)
      const outerCh1Hash = hashTranscript(suite.hashAlg, outerTranscript);
      const innerCh1Hash = hashTranscript(suite.hashAlg, innerTranscript);
      outerTranscript = [wrapHandshakeMsg(HS_MESSAGE_HASH, outerCh1Hash)];
      innerTranscript = [wrapHandshakeMsg(HS_MESSAGE_HASH, innerCh1Hash)];

      // Check HRR ECH acceptance confirmation (RFC 9849 §7.2.1)
      if (sh.echExtData && sh.echExtData.length === 8 && sh.echExtOffset >= 0) {
        const hrrZeroed = Buffer.from(shRaw);
        hrrZeroed.fill(0, sh.echExtOffset, sh.echExtOffset + 8);
        const prk = hkdfExtract(suite.hashAlg, Buffer.alloc(0), innerRandom);
        const hrrHash = hashTranscript(suite.hashAlg, [...innerTranscript, hrrZeroed]);
        const expected = tls13ExpandLabel(
          suite.hashAlg,
          prk,
          'hrr ech accept confirmation',
          hrrHash,
          8
        );
        hrrEchAccepted = crypto.timingSafeEqual(expected, sh.echExtData);
      } else {
        hrrEchAccepted = false;
      }

      outerTranscript.push(shRaw);
      innerTranscript.push(shRaw);

      // Update key_share if requested
      if (sh.keyShareGroup === GROUP_SECP256R1) {
        keyShare = createP256KeyShare();
      } else if (sh.keyShareGroup === GROUP_X25519) {
        keyShare = createX25519KeyShare();
      } else if (sh.keyShareGroup !== 0) {
        throw new Tls13EchError(
          `HRR requested unsupported key_share group: 0x${sh.keyShareGroup.toString(16)}`
        );
      }

      // Send dummy ChangeCipherSpec + ClientHelloOuter2
      await writeSocketAsync(socket, DUMMY_CCS_RECORD);

      let outerCh2Full: Buffer;
      if (hrrEchAccepted) {
        // RFC 9849 §7.2.1: re-seal CH2 using the SAME hpkeSender (seq=1) with empty enc
        const ch2 = buildEchClientHelloPair({
          selectedEch,
          hpkeSender,
          realHost,
          innerRandom,
          outerRandom,
          sessionId,
          keyShare,
          alpn,
          cookie: sh.cookie ?? undefined,
          includeEnc: false,
        });
        outerCh2Full = ch2.outerFull;
        outerTranscript.push(ch2.outerFull);
        innerTranscript.push(ch2.innerFull);
      } else {
        // RFC 9849 §5.1 / §7.1: HRR rejected ECH -> send outer-only CH2 reusing CH1's outer 0xfe0d
        // without advancing hpkeSender or innerTranscript so outer handshake completes for retry_configs.
        outerCh2Full = buildOuterOnlyClientHello({
          publicName: selectedEch.config.publicName,
          outerRandom,
          sessionId,
          keyShare,
          alpn,
          cookie: sh.cookie ?? undefined,
          outerEchExt: ch1.outerEchExt,
        });
        outerTranscript.push(outerCh2Full);
      }

      await writeSocketAsync(socket, wrapPlaintextRecord(RECORD_HANDSHAKE, outerCh2Full, 0x03));

      // Read actual ServerHello after HRR
      shRaw = await readPlaintextHandshakeMsg();
      sh = parseServerHello(shRaw);
      if (sh.isHrr) {
        throw new Tls13EchError('Received second HelloRetryRequest');
      }
      if (sh.supportedVersion !== 0x0304) {
        throw new Tls13EchError('Post-HRR ServerHello did not negotiate TLS 1.3');
      }
      if (!sh.sessionId.equals(sessionId)) {
        throw new Tls13EchError('Post-HRR ServerHello session_id mismatch');
      }
      if (sh.cipherSuite !== suite.id) {
        throw new Tls13EchError('Post-HRR ServerHello changed cipher suite');
      }
    }

    if (plainHsBuf.length > 0) {
      throw new Tls13EchError(
        'Unexpected trailing plaintext handshake bytes after ServerHello across key-change boundary'
      );
    }

    // 4. Case B: ServerHello ECH acceptance confirmation (RFC 9849 §7.2)
    if (!sh.keySharePubKey || sh.keyShareGroup !== keyShare.group) {
      throw new Tls13EchError(
        `ServerHello key_share group mismatch (got 0x${sh.keyShareGroup.toString(16)})`
      );
    }

    const shConf = Buffer.from(shRaw);
    shConf.fill(0, 30, 38); // last 8 bytes of ServerHello.random (offset 4+2+24 = 30..38)

    const confirmPrk = hkdfExtract(suite.hashAlg, Buffer.alloc(0), innerRandom);
    const confirmHash = hashTranscript(suite.hashAlg, [...innerTranscript, shConf]);
    const expectedConfirm = tls13ExpandLabel(
      suite.hashAlg,
      confirmPrk,
      'ech accept confirmation',
      confirmHash,
      8
    );
    const echAccepted = crypto.timingSafeEqual(expectedConfirm, shRaw.subarray(30, 38));

    if (hrrEchAccepted !== null && hrrEchAccepted !== echAccepted) {
      throw new Tls13EchError(
        'Inconsistent ECH acceptance between HelloRetryRequest and ServerHello'
      );
    }

    if (echAccepted && sh.echExtData !== null) {
      throw new Tls13EchError(
        'ServerHello illegally included 0xfe0d extension after accepting ECH',
        'ERR_TLS_UNSUPPORTED_EXTENSION'
      );
    }

    const activeTranscript: Buffer[] = echAccepted
      ? [...innerTranscript, shRaw]
      : [...outerTranscript, shRaw];
    const expectedCertHost = echAccepted ? realHost : selectedEch.config.publicName;

    // 5. Derive Handshake Traffic Keys (RFC 8446 §7.1)
    const sharedDhe = keyShare.computeSharedSecret(sh.keySharePubKey);
    const zeroNh = Buffer.alloc(suite.nh);
    const emptyHash = crypto.createHash(suite.hashAlg).digest();

    const earlySecret = hkdfExtract(suite.hashAlg, zeroNh, zeroNh);
    const derived1 = tls13ExpandLabel(
      suite.hashAlg,
      earlySecret,
      'derived',
      emptyHash,
      suite.nh
    );
    const handshakeSecret = hkdfExtract(suite.hashAlg, derived1, sharedDhe);

    const chShHash = hashTranscript(suite.hashAlg, activeTranscript);
    const clientHsSecret = tls13ExpandLabel(
      suite.hashAlg,
      handshakeSecret,
      'c hs traffic',
      chShHash,
      suite.nh
    );
    const serverHsSecret = tls13ExpandLabel(
      suite.hashAlg,
      handshakeSecret,
      's hs traffic',
      chShHash,
      suite.nh
    );

    const clientHsKeys = deriveTrafficKeys(suite, clientHsSecret);
    const serverHsKeys = deriveTrafficKeys(suite, serverHsSecret);

    // Helper: read next encrypted handshake message under serverHsKeys
    let encHsBuf: Buffer = Buffer.alloc(0);
    const readEncryptedHandshakeMsg = async (): Promise<Buffer> => {
      while (true) {
        if (encHsBuf.length >= 4) {
          const msgLen = (encHsBuf[1] << 16) | (encHsBuf[2] << 8) | encHsBuf[3];
          if (encHsBuf.length >= 4 + msgLen) {
            const msg = Buffer.from(encHsBuf.subarray(0, 4 + msgLen));
            encHsBuf = encHsBuf.subarray(4 + msgLen);
            return msg;
          }
        }
        const rec = await reader.readRecord();
        if (rec.type === RECORD_CHANGE_CIPHER_SPEC) continue;
        if (rec.type === RECORD_ALERT) {
          const desc = rec.payload.length >= 2 ? rec.payload[1] : 0;
          throw new Tls13EchError(`Server sent TLS alert (desc=${desc})`, `ERR_TLS_ALERT_${desc}`);
        }
        if (rec.type !== RECORD_APPLICATION_DATA) {
          throw new Tls13EchError(
            `Expected encrypted TLS record, got type 0x${rec.type.toString(16)}`
          );
        }
        const { innerType, content } = decryptTls13Record(serverHsKeys, rec.header, rec.payload);
        if (innerType === RECORD_ALERT) {
          const desc = content.length >= 2 ? content[1] : 0;
          throw new Tls13EchError(
            `Server sent encrypted TLS alert (desc=${desc})`,
            `ERR_TLS_ALERT_${desc}`
          );
        }
        if (innerType !== RECORD_HANDSHAKE) {
          throw new Tls13EchError(
            `Expected inner handshake content, got 0x${innerType.toString(16)}`
          );
        }
        encHsBuf = encHsBuf.length === 0 ? content : Buffer.concat([encHsBuf, content]);
      }
    };

    // 6. EncryptedExtensions (0x08)
    const eeRaw = await readEncryptedHandshakeMsg();
    const ee = parseEncryptedExtensions(eeRaw);
    if (echAccepted && ee.echRetryConfigs !== null) {
      throw new Tls13EchError(
        'EncryptedExtensions illegally included 0xfe0d retry_configs after accepting ECH',
        'ERR_TLS_UNSUPPORTED_EXTENSION'
      );
    }
    if (ee.alpn !== null && alpn.length > 0 && !alpn.includes(ee.alpn)) {
      throw new Tls13EchError(`Server negotiated unexpected ALPN: ${ee.alpn}`);
    }
    activeTranscript.push(eeRaw);

    // 7. Certificate (0x0b)
    const certRaw = await readEncryptedHandshakeMsg();
    const certDers = parseCertificateMessage(certRaw);
    if (certDers.length === 0) {
      throw new Tls13CertificateTrustError('Server sent empty certificate chain');
    }

    let leafCert: crypto.X509Certificate;
    let outerCertVerifiedForRetry = false;

    if (!insecureTls) {
      const trustAnchors = loadTrustAnchors(rootCertificates);
      leafCert = verifyX509Chain(certDers, expectedCertHost, trustAnchors);
      outerCertVerifiedForRetry = true;
    } else if (!echAccepted && ee.echRetryConfigs) {
      // Even when insecureTls=true, verify outer server cert against public_name BEFORE trusting retry_configs!
      leafCert = new crypto.X509Certificate(certDers[0]);
      try {
        const trustAnchors = loadTrustAnchors(rootCertificates);
        verifyX509Chain(certDers, expectedCertHost, trustAnchors);
        outerCertVerifiedForRetry = true;
      } catch {
        outerCertVerifiedForRetry = false;
      }
    } else {
      leafCert = new crypto.X509Certificate(certDers[0]);
    }
    activeTranscript.push(certRaw);

    // 8. CertificateVerify (0x0f)
    const cvRaw = await readEncryptedHandshakeMsg();
    const cv = parseCertificateVerify(cvRaw);
    const cvTranscriptHash = hashTranscript(suite.hashAlg, activeTranscript);
    verifyCertificateVerifySignature(leafCert, cv.scheme, cv.signature, cvTranscriptHash);
    activeTranscript.push(cvRaw);

    // 9. Server Finished (0x14)
    const sFinRaw = await readEncryptedHandshakeMsg();
    if (sFinRaw[0] !== HS_FINISHED || sFinRaw.length !== 4 + suite.nh) {
      throw new Tls13EchError('Invalid server Finished message');
    }
    const serverFinKey = tls13ExpandLabel(
      suite.hashAlg,
      serverHsSecret,
      'finished',
      Buffer.alloc(0),
      suite.nh
    );
    const sFinTranscriptHash = hashTranscript(suite.hashAlg, activeTranscript);
    const expectedServerVerify = crypto
      .createHmac(suite.hashAlg, serverFinKey)
      .update(sFinTranscriptHash)
      .digest();
    if (!crypto.timingSafeEqual(expectedServerVerify, sFinRaw.subarray(4))) {
      throw new Tls13EchError('Server Finished MAC verification failed', 'ERR_TLS_FINISHED_FAILED');
    }
    if (encHsBuf.length > 0) {
      throw new Tls13EchError(
        'Unexpected trailing handshake bytes after Server Finished across key-change boundary',
        'ERR_TLS_UNEXPECTED_MESSAGE'
      );
    }
    activeTranscript.push(sFinRaw);

    // 10. Derive Application Traffic Keys & Send Client Finished
    const sfHash = hashTranscript(suite.hashAlg, activeTranscript);
    const derived2 = tls13ExpandLabel(
      suite.hashAlg,
      handshakeSecret,
      'derived',
      emptyHash,
      suite.nh
    );
    const masterSecret = hkdfExtract(suite.hashAlg, derived2, zeroNh);
    const clientAppSecret = tls13ExpandLabel(
      suite.hashAlg,
      masterSecret,
      'c ap traffic',
      sfHash,
      suite.nh
    );
    const serverAppSecret = tls13ExpandLabel(
      suite.hashAlg,
      masterSecret,
      's ap traffic',
      sfHash,
      suite.nh
    );

    const clientAppKeys = deriveTrafficKeys(suite, clientAppSecret);
    const serverAppKeys = deriveTrafficKeys(suite, serverAppSecret);

    const clientFinKey = tls13ExpandLabel(
      suite.hashAlg,
      clientHsSecret,
      'finished',
      Buffer.alloc(0),
      suite.nh
    );
    const clientVerifyData = crypto
      .createHmac(suite.hashAlg, clientFinKey)
      .update(sfHash)
      .digest();
    const clientFinMsg = wrapHandshakeMsg(HS_FINISHED, clientVerifyData);
    const clientFinRec = encryptTls13Record(clientHsKeys, RECORD_HANDSHAKE, clientFinMsg);

    await writeSocketAsync(socket, Buffer.concat([DUMMY_CCS_RECORD, clientFinRec]));

    // 11. If ECH was rejected, send fatal ech_required (0x02 0x79) alert and return retry_configs
    if (!echAccepted) {
      const echReqAlert = encryptTls13Record(
        clientAppKeys,
        RECORD_ALERT,
        Buffer.from([0x02, 0x79]) // fatal ech_required (alert 121)
      );
      await writeSocketAsync(socket, echReqAlert).catch(() => {});
      reader.detach();
      socket.destroy();

      const trustedRetryConfigs =
        outerCertVerifiedForRetry && ee.echRetryConfigs && ee.echRetryConfigs.length > 0
          ? ee.echRetryConfigs
          : null;

      throw new EchRejectionError(
        trustedRetryConfigs
          ? `Server rejected ECH for ${realHost} and supplied authenticated retry_configs`
          : `Server rejected ECH for ${realHost} without usable retry_configs`,
        trustedRetryConfigs
      );
    }

    // 12. ECH accepted & fully authenticated -> transition to encrypted Duplex stream!
    clearTimeout(handshakeTimer);
    const leftoverRaw = reader.detach();
    return new Tls13EchSocket({
      socket,
      suite,
      clientApp: clientAppKeys,
      serverApp: serverAppKeys,
      leftoverRaw,
      echAccepted: true,
      negotiatedAlpn: ee.alpn,
      peerCertificate: leafCert,
    });
  } catch (err) {
    clearTimeout(handshakeTimer);
    reader.detach();
    if (!socket.destroyed) {
      socket.destroy();
    }
    throw err;
  }
}

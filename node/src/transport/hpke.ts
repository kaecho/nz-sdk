import crypto from 'node:crypto';

export const HPKE_MODE_BASE = 0x00;

export const HPKE_KEM_X25519_SHA256 = 0x0020;

export const HPKE_KDF_SHA256 = 0x0001;
export const HPKE_KDF_SHA384 = 0x0002;
export const HPKE_KDF_SHA512 = 0x0003;

export const HPKE_AEAD_AES_128_GCM = 0x0001;
export const HPKE_AEAD_AES_256_GCM = 0x0002;
export const HPKE_AEAD_CHACHA20_POLY1305 = 0x0003;
export const HPKE_AEAD_EXPORT_ONLY = 0xffff;

export const SUPPORTED_HPKE_KDF_IDS = new Set([
  HPKE_KDF_SHA256,
  HPKE_KDF_SHA384,
  HPKE_KDF_SHA512,
]);

export const SUPPORTED_HPKE_AEAD_IDS = new Set([
  HPKE_AEAD_AES_128_GCM,
  HPKE_AEAD_AES_256_GCM,
  HPKE_AEAD_CHACHA20_POLY1305,
]);

// RFC 8410 DER wrappers for raw 32-byte X25519 keys (OID 1.3.101.110 = 2b 65 6e)
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');

const HPKE_V1_LABEL = Buffer.from('HPKE-v1', 'ascii');
const KEM_SUITE_ID_X25519 = Buffer.from([0x4b, 0x45, 0x4d, 0x00, 0x20]); // "KEM" || 0x0020
const MAX_AEAD_SEQ = (1n << 64n) - 1n;

export interface KdfParams {
  hashAlg: 'sha256' | 'sha384' | 'sha512';
  nh: number;
}

export interface AeadParams {
  cipher: 'aes-128-gcm' | 'aes-256-gcm' | 'chacha20-poly1305';
  nk: number;
  nn: number;
  nt: number;
}

export function getKdfParams(kdfId: number): KdfParams {
  switch (kdfId) {
    case HPKE_KDF_SHA256:
      return { hashAlg: 'sha256', nh: 32 };
    case HPKE_KDF_SHA384:
      return { hashAlg: 'sha384', nh: 48 };
    case HPKE_KDF_SHA512:
      return { hashAlg: 'sha512', nh: 64 };
    default:
      throw new Error(`Unsupported HPKE KDF ID: 0x${kdfId.toString(16)}`);
  }
}

export function getAeadParams(aeadId: number): AeadParams {
  switch (aeadId) {
    case HPKE_AEAD_AES_128_GCM:
      return { cipher: 'aes-128-gcm', nk: 16, nn: 12, nt: 16 };
    case HPKE_AEAD_AES_256_GCM:
      return { cipher: 'aes-256-gcm', nk: 32, nn: 12, nt: 16 };
    case HPKE_AEAD_CHACHA20_POLY1305:
      return { cipher: 'chacha20-poly1305', nk: 32, nn: 12, nt: 16 };
    default:
      throw new Error(`Unsupported HPKE AEAD ID: 0x${aeadId.toString(16)}`);
  }
}

export function hkdfExtract(
  hashAlg: 'sha256' | 'sha384' | 'sha512',
  salt: Buffer,
  ikm: Buffer
): Buffer {
  const nh = hashAlg === 'sha256' ? 32 : hashAlg === 'sha384' ? 48 : 64;
  const effectiveSalt = salt.length > 0 ? salt : Buffer.alloc(nh);
  return crypto.createHmac(hashAlg, effectiveSalt).update(ikm).digest();
}

export function hkdfExpand(
  hashAlg: 'sha256' | 'sha384' | 'sha512',
  prk: Buffer,
  info: Buffer,
  length: number
): Buffer {
  const nh = hashAlg === 'sha256' ? 32 : hashAlg === 'sha384' ? 48 : 64;
  if (length < 0 || length > 255 * nh) {
    throw new Error(`Invalid HKDF-Expand length: ${length}`);
  }
  if (length === 0) return Buffer.alloc(0);

  const n = Math.ceil(length / nh);
  const out = Buffer.alloc(n * nh);
  let prev = Buffer.alloc(0);

  for (let i = 1; i <= n; i++) {
    const hmac = crypto.createHmac(hashAlg, prk);
    if (prev.length > 0) hmac.update(prev);
    if (info.length > 0) hmac.update(info);
    hmac.update(Buffer.from([i]));
    prev = hmac.digest();
    prev.copy(out, (i - 1) * nh);
  }

  return out.subarray(0, length);
}

export function labeledExtract(
  hashAlg: 'sha256' | 'sha384' | 'sha512',
  suiteId: Buffer,
  salt: Buffer,
  label: string,
  ikm: Buffer
): Buffer {
  const labeledIkm = Buffer.concat([
    HPKE_V1_LABEL,
    suiteId,
    Buffer.from(label, 'ascii'),
    ikm,
  ]);
  return hkdfExtract(hashAlg, salt, labeledIkm);
}

export function labeledExpand(
  hashAlg: 'sha256' | 'sha384' | 'sha512',
  suiteId: Buffer,
  prk: Buffer,
  label: string,
  info: Buffer,
  length: number
): Buffer {
  const lenBuf = Buffer.alloc(2);
  lenBuf.writeUInt16BE(length, 0);
  const labeledInfo = Buffer.concat([
    lenBuf,
    HPKE_V1_LABEL,
    suiteId,
    Buffer.from(label, 'ascii'),
    info,
  ]);
  return hkdfExpand(hashAlg, prk, labeledInfo, length);
}

export function x25519PublicKeyFromRaw(raw: Buffer): crypto.KeyObject {
  if (raw.length !== 32) {
    throw new Error(`X25519 raw public key must be 32 bytes, got ${raw.length}`);
  }
  return crypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
}

export function x25519PrivateKeyFromRaw(raw: Buffer): crypto.KeyObject {
  if (raw.length !== 32) {
    throw new Error(`X25519 raw private key must be 32 bytes, got ${raw.length}`);
  }
  return crypto.createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, raw]),
    format: 'der',
    type: 'pkcs8',
  });
}

export function x25519PublicFromPrivateRaw(rawPriv: Buffer): Buffer {
  const privObj = x25519PrivateKeyFromRaw(rawPriv);
  const pubObj = crypto.createPublicKey(privObj);
  const spki = pubObj.export({ format: 'der', type: 'spki' });
  return Buffer.from(spki.subarray(spki.length - 32));
}

export function generateX25519KeyPair(): { privateKey: Buffer; publicKey: Buffer } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  return {
    privateKey: Buffer.from(pkcs8.subarray(pkcs8.length - 32)),
    publicKey: Buffer.from(spki.subarray(spki.length - 32)),
  };
}

export function x25519DiffieHellman(rawPriv: Buffer, rawPub: Buffer): Buffer {
  const shared = crypto.diffieHellman({
    privateKey: x25519PrivateKeyFromRaw(rawPriv),
    publicKey: x25519PublicKeyFromRaw(rawPub),
  });
  // RFC 7748 §6.1: reject all-zero shared secret (low-order point)
  let acc = 0;
  for (let i = 0; i < shared.length; i++) {
    acc |= shared[i];
  }
  if (acc === 0) {
    throw new Error('X25519 produced an all-zero shared secret');
  }
  return shared;
}

/**
 * RFC 9180 §7.1.3 DeriveKeyPair(ikm) for DHKEM(X25519, HKDF-SHA256).
 */
export function deriveKeyPairX25519(ikm: Buffer): {
  privateKey: Buffer;
  publicKey: Buffer;
} {
  const dkpPrk = labeledExtract(
    'sha256',
    KEM_SUITE_ID_X25519,
    Buffer.alloc(0),
    'dkp_prk',
    ikm
  );
  const sk = labeledExpand(
    'sha256',
    KEM_SUITE_ID_X25519,
    dkpPrk,
    'sk',
    Buffer.alloc(0),
    32
  );
  const pk = x25519PublicFromPrivateRaw(sk);
  return { privateKey: sk, publicKey: pk };
}

function extractAndExpandX25519(dh: Buffer, kemContext: Buffer): Buffer {
  const eaePrk = labeledExtract(
    'sha256',
    KEM_SUITE_ID_X25519,
    Buffer.alloc(0),
    'eae_prk',
    dh
  );
  return labeledExpand(
    'sha256',
    KEM_SUITE_ID_X25519,
    eaePrk,
    'shared_secret',
    kemContext,
    32
  );
}

export function encapX25519(
  pkR: Buffer,
  ikmE?: Buffer
): { enc: Buffer; sharedSecret: Buffer } {
  if (pkR.length !== 32) {
    throw new Error(`Invalid recipient X25519 public key length: ${pkR.length}`);
  }
  const kp = ikmE ? deriveKeyPairX25519(ikmE) : generateX25519KeyPair();
  const dh = x25519DiffieHellman(kp.privateKey, pkR);
  const enc = kp.publicKey;
  const kemContext = Buffer.concat([enc, pkR]);
  const sharedSecret = extractAndExpandX25519(dh, kemContext);
  return { enc, sharedSecret };
}

export function decapX25519(enc: Buffer, skR: Buffer): Buffer {
  const pkR = x25519PublicFromPrivateRaw(skR);
  const dh = x25519DiffieHellman(skR, enc);
  const kemContext = Buffer.concat([enc, pkR]);
  return extractAndExpandX25519(dh, kemContext);
}

export function xorNonce(baseNonce: Buffer, seq: bigint): Buffer {
  const nonce = Buffer.from(baseNonce);
  const seqBuf = Buffer.alloc(8);
  seqBuf.writeBigUInt64BE(seq, 0);
  const offset = nonce.length - 8;
  for (let i = 0; i < 8; i++) {
    nonce[offset + i] ^= seqBuf[i];
  }
  return nonce;
}

function makeHpkeSuiteId(kemId: number, kdfId: number, aeadId: number): Buffer {
  const buf = Buffer.alloc(10);
  buf.write('HPKE', 0, 'ascii');
  buf.writeUInt16BE(kemId, 4);
  buf.writeUInt16BE(kdfId, 6);
  buf.writeUInt16BE(aeadId, 8);
  return buf;
}

function keyScheduleBase(
  sharedSecret: Buffer,
  info: Buffer,
  kdfId: number,
  aeadId: number
): { key: Buffer; baseNonce: Buffer; aead: AeadParams } {
  const kdf = getKdfParams(kdfId);
  const aead = getAeadParams(aeadId);
  const suiteId = makeHpkeSuiteId(HPKE_KEM_X25519_SHA256, kdfId, aeadId);

  const pskIdHash = labeledExtract(
    kdf.hashAlg,
    suiteId,
    Buffer.alloc(0),
    'psk_id_hash',
    Buffer.alloc(0)
  );
  const infoHash = labeledExtract(
    kdf.hashAlg,
    suiteId,
    Buffer.alloc(0),
    'info_hash',
    info
  );
  const ksContext = Buffer.concat([
    Buffer.from([HPKE_MODE_BASE]),
    pskIdHash,
    infoHash,
  ]);

  const secret = labeledExtract(
    kdf.hashAlg,
    suiteId,
    sharedSecret,
    'secret',
    Buffer.alloc(0)
  );
  const key = labeledExpand(kdf.hashAlg, suiteId, secret, 'key', ksContext, aead.nk);
  const baseNonce = labeledExpand(
    kdf.hashAlg,
    suiteId,
    secret,
    'base_nonce',
    ksContext,
    aead.nn
  );

  return { key, baseNonce, aead };
}

export class HpkeSenderContext {
  public readonly enc: Buffer;
  public readonly sharedSecret: Buffer;
  public readonly key: Buffer;
  public readonly baseNonce: Buffer;
  public readonly aead: AeadParams;
  private seq = 0n;

  constructor(params: {
    enc: Buffer;
    sharedSecret: Buffer;
    key: Buffer;
    baseNonce: Buffer;
    aead: AeadParams;
  }) {
    this.enc = params.enc;
    this.sharedSecret = params.sharedSecret;
    this.key = params.key;
    this.baseNonce = params.baseNonce;
    this.aead = params.aead;
  }

  seal(aad: Buffer, plaintext: Buffer): Buffer {
    if (this.seq >= MAX_AEAD_SEQ) {
      throw new Error('HPKE sequence number overflow');
    }
    const nonce = xorNonce(this.baseNonce, this.seq);
    this.seq += 1n;

    const cipher =
      this.aead.cipher === 'chacha20-poly1305'
        ? crypto.createCipheriv('chacha20-poly1305', this.key, nonce, {
            authTagLength: this.aead.nt,
          })
        : crypto.createCipheriv(this.aead.cipher, this.key, nonce);

    cipher.setAAD(aad, { plaintextLength: plaintext.length });
    const encPart = cipher.update(plaintext);
    const finalPart = cipher.final();
    const tag = cipher.getAuthTag();
    return Buffer.concat([encPart, finalPart, tag]);
  }
}

export class HpkeReceiverContext {
  public readonly sharedSecret: Buffer;
  public readonly key: Buffer;
  public readonly baseNonce: Buffer;
  public readonly aead: AeadParams;
  private seq = 0n;

  constructor(params: {
    sharedSecret: Buffer;
    key: Buffer;
    baseNonce: Buffer;
    aead: AeadParams;
  }) {
    this.sharedSecret = params.sharedSecret;
    this.key = params.key;
    this.baseNonce = params.baseNonce;
    this.aead = params.aead;
  }

  open(aad: Buffer, ciphertextWithTag: Buffer): Buffer {
    if (this.seq >= MAX_AEAD_SEQ) {
      throw new Error('HPKE sequence number overflow');
    }
    if (ciphertextWithTag.length < this.aead.nt) {
      throw new Error('HPKE ciphertext too short');
    }
    const nonce = xorNonce(this.baseNonce, this.seq);
    this.seq += 1n;

    const ct = ciphertextWithTag.subarray(0, ciphertextWithTag.length - this.aead.nt);
    const tag = ciphertextWithTag.subarray(ciphertextWithTag.length - this.aead.nt);

    const decipher =
      this.aead.cipher === 'chacha20-poly1305'
        ? crypto.createDecipheriv('chacha20-poly1305', this.key, nonce, {
            authTagLength: this.aead.nt,
          })
        : crypto.createDecipheriv(this.aead.cipher, this.key, nonce);

    decipher.setAAD(aad, { plaintextLength: ct.length });
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  }
}

export function setupBaseSender(
  pkR: Buffer,
  info: Buffer,
  kdfId: number,
  aeadId: number,
  ikmE?: Buffer
): HpkeSenderContext {
  const { enc, sharedSecret } = encapX25519(pkR, ikmE);
  const { key, baseNonce, aead } = keyScheduleBase(sharedSecret, info, kdfId, aeadId);
  return new HpkeSenderContext({ enc, sharedSecret, key, baseNonce, aead });
}

export function setupBaseReceiver(
  skR: Buffer,
  enc: Buffer,
  info: Buffer,
  kdfId: number,
  aeadId: number
): HpkeReceiverContext {
  const sharedSecret = decapX25519(enc, skR);
  const { key, baseNonce, aead } = keyScheduleBase(sharedSecret, info, kdfId, aeadId);
  return new HpkeReceiverContext({ sharedSecret, key, baseNonce, aead });
}

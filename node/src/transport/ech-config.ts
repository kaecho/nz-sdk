import net from 'node:net';
import {
  HPKE_AEAD_EXPORT_ONLY,
  HPKE_KEM_X25519_SHA256,
  SUPPORTED_HPKE_AEAD_IDS,
  SUPPORTED_HPKE_KDF_IDS,
} from './hpke.js';

export const ECH_VERSION_RFC9849 = 0xfe0d;
export const ECH_EXTENSION_TYPE = 0xfe0d;

export interface EchCipherSuite {
  kdfId: number;
  aeadId: number;
}

export interface EchExtension {
  type: number;
  data: Buffer;
}

export interface ParsedEchConfig {
  version: number;
  /** Exact 4-byte (version || length) + contents bytes used in HPKE info. */
  rawConfig: Buffer;
  configId: number;
  kemId: number;
  publicKey: Buffer;
  cipherSuites: EchCipherSuite[];
  maximumNameLength: number;
  publicName: string;
  extensions: EchExtension[];
}

export interface SelectedEchConfig {
  config: ParsedEchConfig;
  kdfId: number;
  aeadId: number;
}

export function isValidDnsPublicName(name: string): boolean {
  if (!name || name.length > 253) return false;
  if (/\s/.test(name) || name.includes('://') || name.includes(':')) return false;
  if (net.isIP(name) !== 0) return false;
  if (name.startsWith('.') || name.endsWith('.')) return false;
  const labels = name.split('.');
  for (const label of labels) {
    if (
      label.length < 1 ||
      label.length > 63 ||
      !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)
    ) {
      return false;
    }
  }
  return true;
}

/**
 * Parses an RFC 9849 §4 ECHConfigList wire blob.
 * Unknown ECHConfig versions are skipped cleanly; malformed lengths throw.
 */
export function parseEchConfigList(raw: Buffer): ParsedEchConfig[] {
  if (raw.length < 2) {
    throw new Error('ECHConfigList too short (< 2 bytes)');
  }
  const totalLen = raw.readUInt16BE(0);
  if (totalLen === 0 || 2 + totalLen !== raw.length) {
    throw new Error(
      `ECHConfigList length mismatch: declared ${totalLen}, actual ${raw.length - 2}`
    );
  }

  const configs: ParsedEchConfig[] = [];
  let off = 2;

  while (off < raw.length) {
    if (off + 4 > raw.length) {
      throw new Error('Truncated ECHConfig header');
    }
    const version = raw.readUInt16BE(off);
    const length = raw.readUInt16BE(off + 2);
    const entryEnd = off + 4 + length;
    if (entryEnd > raw.length) {
      throw new Error('Truncated ECHConfig contents');
    }

    if (version !== ECH_VERSION_RFC9849) {
      off = entryEnd;
      continue;
    }

    const rawConfig = Buffer.from(raw.subarray(off, entryEnd));
    let p = off + 4;

    if (p + 5 > entryEnd) {
      throw new Error('Truncated ECHConfig key_config header');
    }
    const configId = raw[p++];
    const kemId = raw.readUInt16BE(p);
    p += 2;
    const pkLen = raw.readUInt16BE(p);
    p += 2;
    if (pkLen === 0 || p + pkLen > entryEnd) {
      throw new Error('Invalid ECHConfig public_key length');
    }
    const publicKey = Buffer.from(raw.subarray(p, p + pkLen));
    p += pkLen;

    if (p + 2 > entryEnd) {
      throw new Error('Truncated ECHConfig cipher_suites length');
    }
    const csLen = raw.readUInt16BE(p);
    p += 2;
    if (csLen === 0 || csLen % 4 !== 0 || p + csLen > entryEnd) {
      throw new Error('Invalid ECHConfig cipher_suites length');
    }
    const cipherSuites: EchCipherSuite[] = [];
    for (let c = 0; c < csLen; c += 4) {
      const kdfId = raw.readUInt16BE(p + c);
      const aeadId = raw.readUInt16BE(p + c + 2);
      cipherSuites.push({ kdfId, aeadId });
    }
    p += csLen;

    if (p + 2 > entryEnd) {
      throw new Error('Truncated ECHConfig maximum_name_length / public_name_len');
    }
    const maximumNameLength = raw[p++];
    const publicNameLen = raw[p++];
    if (publicNameLen === 0 || p + publicNameLen > entryEnd) {
      throw new Error('Invalid ECHConfig public_name length');
    }
    const publicName = raw.subarray(p, p + publicNameLen).toString('ascii');
    p += publicNameLen;

    if (p + 2 > entryEnd) {
      throw new Error('Truncated ECHConfig extensions length');
    }
    const extTotalLen = raw.readUInt16BE(p);
    p += 2;
    if (p + extTotalLen !== entryEnd) {
      throw new Error('ECHConfig extensions length does not align with config boundary');
    }

    const extensions: EchExtension[] = [];
    while (p < entryEnd) {
      if (p + 4 > entryEnd) {
        throw new Error('Truncated ECHConfig extension header');
      }
      const extType = raw.readUInt16BE(p);
      const extLen = raw.readUInt16BE(p + 2);
      p += 4;
      if (p + extLen > entryEnd) {
        throw new Error('Truncated ECHConfig extension data');
      }
      extensions.push({
        type: extType,
        data: Buffer.from(raw.subarray(p, p + extLen)),
      });
      p += extLen;
    }

    configs.push({
      version,
      rawConfig,
      configId,
      kemId,
      publicKey,
      cipherSuites,
      maximumNameLength,
      publicName,
      extensions,
    });

    off = entryEnd;
  }

  return configs;
}

/**
 * Selects the first supported RFC 9849 (0xfe0d) ECHConfig and first supported (KDF, AEAD) suite.
 */
export function pickEchConfig(rawList: Buffer): SelectedEchConfig | null {
  let configs: ParsedEchConfig[];
  try {
    configs = parseEchConfigList(rawList);
  } catch {
    return null;
  }

  for (const cfg of configs) {
    if (cfg.version !== ECH_VERSION_RFC9849) continue;
    if (!isValidDnsPublicName(cfg.publicName)) continue;
    // Skip any config with an unrecognized mandatory extension (high bit set: 0x8000)
    if (cfg.extensions.some((ext) => (ext.type & 0x8000) !== 0)) continue;
    if (cfg.kemId !== HPKE_KEM_X25519_SHA256 || cfg.publicKey.length !== 32) continue;

    for (const suite of cfg.cipherSuites) {
      if (suite.aeadId === HPKE_AEAD_EXPORT_ONLY) continue;
      if (
        SUPPORTED_HPKE_KDF_IDS.has(suite.kdfId) &&
        SUPPORTED_HPKE_AEAD_IDS.has(suite.aeadId)
      ) {
        return { config: cfg, kdfId: suite.kdfId, aeadId: suite.aeadId };
      }
    }
  }

  return null;
}

/**
 * Decodes and validates a standard base64-encoded RFC 9849 ECHConfigList.
 */
export function decodeEchConfigBase64(b64: string): Buffer {
  const trimmed = b64.trim();
  if (!trimmed) {
    throw new Error('ech_config must not be empty');
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed) || trimmed.length % 4 !== 0) {
    throw new Error('ech_config must be valid standard base64');
  }
  const raw = Buffer.from(trimmed, 'base64');
  // Validate syntactic structure + presence of >= 1 supported 0xfe0d config
  const parsed = parseEchConfigList(raw);
  if (parsed.length === 0 || !pickEchConfig(raw)) {
    throw new Error('ech_config contains no supported RFC 9849 (0xfe0d) ECHConfig');
  }
  return raw;
}

/**
 * Appends RFC 9849 §6.1.3 zero-byte padding so EncodedClientHelloInner length is always a multiple of 32 bytes.
 */
export function padEncodedClientHelloInner(
  encodedBody: Buffer,
  innerServerName: string | null,
  maximumNameLength: number
): Buffer {
  let padLen: number;
  if (innerServerName && innerServerName.length > 0) {
    padLen = Math.max(0, maximumNameLength - Buffer.byteLength(innerServerName, 'ascii'));
  } else {
    padLen = maximumNameLength + 9;
  }
  padLen += 31 - ((encodedBody.length + padLen - 1) % 32);
  return Buffer.concat([encodedBody, Buffer.alloc(padLen)]);
}

/**
 * Builds the HPKE info string for RFC 9849 §5: b"tls ech\x00" || raw_config.
 */
export function buildEchHpkeInfo(rawConfig: Buffer): Buffer {
  return Buffer.concat([Buffer.from('tls ech\x00', 'ascii'), rawConfig]);
}

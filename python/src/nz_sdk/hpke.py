"""RFC 9180 HPKE Base mode and RFC 9849 ECHConfigList parser/selector."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import re
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

KEM_X25519_HKDF_SHA256 = 0x0020

KDF_HKDF_SHA256 = 0x0001
KDF_HKDF_SHA384 = 0x0002
KDF_HKDF_SHA512 = 0x0003

AEAD_AES_128_GCM = 0x0001
AEAD_AES_256_GCM = 0x0002
AEAD_CHACHA20_POLY1305 = 0x0003
AEAD_EXPORT_ONLY = 0xFFFF

ECH_VERSION_DRAFT18 = 0xFE0D

_KDF_HASH_MAP: dict[int, tuple[str, int]] = {
    KDF_HKDF_SHA256: ("sha256", 32),
    KDF_HKDF_SHA384: ("sha384", 48),
    KDF_HKDF_SHA512: ("sha512", 64),
}

_AEAD_PARAMS: dict[int, tuple[int, int]] = {
    # aead_id -> (Nk, Nn)
    AEAD_AES_128_GCM: (16, 12),
    AEAD_AES_256_GCM: (32, 12),
    AEAD_CHACHA20_POLY1305: (32, 12),
}

_HPKE_VERSION = b"HPKE-v1"
_KEM_SUITE_ID = b"KEM" + struct.pack("!H", KEM_X25519_HKDF_SHA256)
_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def hkdf_extract(salt: bytes, ikm: bytes, hash_name: str = "sha256") -> bytes:
    """RFC 5869 HKDF-Extract."""
    if not salt:
        salt = b"\x00" * hashlib.new(hash_name).digest_size
    return hmac.new(salt, ikm, hash_name).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int, hash_name: str = "sha256") -> bytes:
    """RFC 5869 HKDF-Expand."""
    hash_len = hashlib.new(hash_name).digest_size
    if length < 0 or length > 255 * hash_len:
        raise ValueError(f"invalid HKDF-Expand length: {length}")
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hash_name).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def labeled_extract(
    suite_id: bytes,
    salt: bytes,
    label: bytes,
    ikm: bytes,
    hash_name: str = "sha256",
) -> bytes:
    """RFC 9180 LabeledExtract."""
    labeled_ikm = _HPKE_VERSION + suite_id + label + ikm
    return hkdf_extract(salt, labeled_ikm, hash_name)


def labeled_expand(
    suite_id: bytes,
    prk: bytes,
    label: bytes,
    info: bytes,
    length: int,
    hash_name: str = "sha256",
) -> bytes:
    """RFC 9180 LabeledExpand."""
    labeled_info = struct.pack("!H", length) + _HPKE_VERSION + suite_id + label + info
    return hkdf_expand(prk, labeled_info, length, hash_name)


def derive_key_pair_x25519(ikm: bytes) -> tuple[X25519PrivateKey, bytes]:
    """RFC 9180 §7.1.3 DeriveKeyPair for DHKEM(X25519, HKDF-SHA256)."""
    dkp_prk = labeled_extract(_KEM_SUITE_ID, b"", b"dkp_prk", ikm, "sha256")
    sk_bytes = labeled_expand(_KEM_SUITE_ID, dkp_prk, b"sk", b"", 32, "sha256")
    sk = X25519PrivateKey.from_private_bytes(sk_bytes)
    pk_bytes = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return sk, pk_bytes


def _xor_nonce(base_nonce: bytes, seq: int) -> bytes:
    seq_bytes = seq.to_bytes(len(base_nonce), "big")
    return bytes(a ^ b for a, b in zip(base_nonce, seq_bytes, strict=True))


def _make_aead(aead_id: int, key: bytes) -> AESGCM | ChaCha20Poly1305:
    if aead_id in (AEAD_AES_128_GCM, AEAD_AES_256_GCM):
        return AESGCM(key)
    if aead_id == AEAD_CHACHA20_POLY1305:
        return ChaCha20Poly1305(key)
    raise ValueError(f"unsupported HPKE AEAD id: 0x{aead_id:04x}")


def _key_schedule_base(
    shared_secret: bytes,
    info: bytes,
    kdf_id: int,
    aead_id: int,
) -> tuple[bytes, bytes]:
    if kdf_id not in _KDF_HASH_MAP:
        raise ValueError(f"unsupported HPKE KDF id: 0x{kdf_id:04x}")
    if aead_id not in _AEAD_PARAMS:
        raise ValueError(f"unsupported HPKE AEAD id: 0x{aead_id:04x}")

    hash_name, _nh = _KDF_HASH_MAP[kdf_id]
    nk, nn = _AEAD_PARAMS[aead_id]

    hpke_suite_id = b"HPKE" + struct.pack("!HHH", KEM_X25519_HKDF_SHA256, kdf_id, aead_id)
    psk_id_hash = labeled_extract(hpke_suite_id, b"", b"psk_id_hash", b"", hash_name)
    info_hash = labeled_extract(hpke_suite_id, b"", b"info_hash", info, hash_name)
    ks_context = b"\x00" + psk_id_hash + info_hash

    secret = labeled_extract(hpke_suite_id, shared_secret, b"secret", b"", hash_name)
    key = labeled_expand(hpke_suite_id, secret, b"key", ks_context, nk, hash_name)
    base_nonce = labeled_expand(hpke_suite_id, secret, b"base_nonce", ks_context, nn, hash_name)
    return key, base_nonce


@dataclass
class HPKEContext:
    """RFC 9180 HPKE Base mode encryption/decryption context."""

    kdf_id: int
    aead_id: int
    enc: bytes
    shared_secret: bytes
    key: bytes
    base_nonce: bytes
    seq: int = 0

    def _next_nonce(self) -> bytes:
        if self.seq >= (1 << 64):
            raise OverflowError("HPKE sequence number exhausted")
        nonce = _xor_nonce(self.base_nonce, self.seq)
        self.seq += 1
        return nonce

    def seal(self, aad: bytes, plaintext: bytes) -> bytes:
        """Encrypt *plaintext* with *aad* and advance sequence counter."""
        aead = _make_aead(self.aead_id, self.key)
        nonce = self._next_nonce()
        return aead.encrypt(nonce, plaintext, aad)

    def open(self, aad: bytes, ciphertext: bytes) -> bytes:
        """Decrypt *ciphertext* with *aad* and advance sequence counter."""
        aead = _make_aead(self.aead_id, self.key)
        nonce = self._next_nonce()
        return aead.decrypt(nonce, ciphertext, aad)


def setup_base_s(
    pk_r: bytes,
    info: bytes,
    *,
    kdf_id: int = KDF_HKDF_SHA256,
    aead_id: int = AEAD_AES_128_GCM,
    ikm_e: bytes | None = None,
) -> HPKEContext:
    """RFC 9180 SetupBaseS for ``DHKEM(X25519, HKDF-SHA256)``."""
    if len(pk_r) != 32:
        raise ValueError(f"X25519 recipient public key must be 32 bytes, got {len(pk_r)}")

    if ikm_e is not None:
        sk_e, enc = derive_key_pair_x25519(ikm_e)
    else:
        sk_e = X25519PrivateKey.generate()
        enc = sk_e.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    recipient_pub = X25519PublicKey.from_public_bytes(pk_r)
    dh = sk_e.exchange(recipient_pub)
    if dh == b"\x00" * 32:
        raise ValueError("HPKE X25519 produced all-zero shared secret")

    kem_context = enc + pk_r
    eae_prk = labeled_extract(_KEM_SUITE_ID, b"", b"eae_prk", dh, "sha256")
    shared_secret = labeled_expand(_KEM_SUITE_ID, eae_prk, b"shared_secret", kem_context, 32, "sha256")

    key, base_nonce = _key_schedule_base(shared_secret, info, kdf_id, aead_id)
    return HPKEContext(
        kdf_id=kdf_id,
        aead_id=aead_id,
        enc=enc,
        shared_secret=shared_secret,
        key=key,
        base_nonce=base_nonce,
    )


def setup_base_r(
    enc: bytes,
    sk_r: X25519PrivateKey,
    info: bytes,
    *,
    kdf_id: int = KDF_HKDF_SHA256,
    aead_id: int = AEAD_AES_128_GCM,
) -> HPKEContext:
    """RFC 9180 SetupBaseR for ``DHKEM(X25519, HKDF-SHA256)`` (used for round-trip tests)."""
    if len(enc) != 32:
        raise ValueError(f"X25519 enc must be 32 bytes, got {len(enc)}")

    pk_r = sk_r.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    dh = sk_r.exchange(X25519PublicKey.from_public_bytes(enc))
    if dh == b"\x00" * 32:
        raise ValueError("HPKE X25519 produced all-zero shared secret")

    kem_context = enc + pk_r
    eae_prk = labeled_extract(_KEM_SUITE_ID, b"", b"eae_prk", dh, "sha256")
    shared_secret = labeled_expand(_KEM_SUITE_ID, eae_prk, b"shared_secret", kem_context, 32, "sha256")

    key, base_nonce = _key_schedule_base(shared_secret, info, kdf_id, aead_id)
    return HPKEContext(
        kdf_id=kdf_id,
        aead_id=aead_id,
        enc=enc,
        shared_secret=shared_secret,
        key=key,
        base_nonce=base_nonce,
    )


# ---------------------------------------------------------------------------
# RFC 9849 ECHConfigList Parser & Selector
# ---------------------------------------------------------------------------


def _is_valid_public_name(name: str) -> bool:
    if not name or len(name) > 253 or any(ch.isspace() for ch in name):
        return False
    if name.startswith(".") or name.endswith("."):
        return False
    try:
        ipaddress.ip_address(name.strip("[]"))
        return False
    except ValueError:
        pass
    return all(_DNS_LABEL_RE.match(label) for label in name.split("."))


@dataclass
class ECHConfig:
    """Parsed RFC 9849 ``ECHConfig``."""

    version: int
    raw_config: bytes
    config_id: int = 0
    kem_id: int = 0
    public_key: bytes = b""
    cipher_suites: list[tuple[int, int]] = field(default_factory=list)
    maximum_name_length: int = 0
    public_name: str = ""
    extensions: list[tuple[int, bytes]] = field(default_factory=list)
    selected_kdf_id: int = 0
    selected_aead_id: int = 0

    @property
    def hpke_info(self) -> bytes:
        return b"tls ech\x00" + self.raw_config


def parse_ech_config_list(data: bytes) -> list[ECHConfig]:
    """Parse an RFC 9849 ``ECHConfigList`` wire structure."""
    if len(data) < 2:
        raise ValueError("ECHConfigList shorter than 2-byte length prefix")
    total_len = struct.unpack("!H", data[:2])[0]
    if 2 + total_len != len(data):
        raise ValueError(
            f"ECHConfigList length mismatch: declared {total_len}, actual {len(data) - 2}"
        )

    configs: list[ECHConfig] = []
    pos = 2
    end = len(data)

    while pos < end:
        if pos + 4 > end:
            raise ValueError("truncated ECHConfig header")
        version, cfg_len = struct.unpack("!HH", data[pos : pos + 4])
        cfg_end = pos + 4 + cfg_len
        if cfg_end > end:
            raise ValueError("truncated ECHConfig body")

        raw_config = data[pos:cfg_end]
        body = data[pos + 4 : cfg_end]
        pos = cfg_end

        if version != ECH_VERSION_DRAFT18:
            configs.append(ECHConfig(version=version, raw_config=raw_config))
            continue

        bpos = 0
        blen = len(body)
        if bpos + 5 > blen:
            raise ValueError("truncated ECHConfigContents header")
        config_id = body[bpos]
        kem_id, pk_len = struct.unpack("!HH", body[bpos + 1 : bpos + 5])
        bpos += 5
        if bpos + pk_len + 2 > blen:
            raise ValueError("truncated ECHConfig public_key")
        public_key = body[bpos : bpos + pk_len]
        bpos += pk_len

        suites_len = struct.unpack("!H", body[bpos : bpos + 2])[0]
        bpos += 2
        if suites_len == 0 or suites_len % 4 != 0 or bpos + suites_len > blen:
            raise ValueError("invalid ECHConfig cipher_suites length")
        suites: list[tuple[int, int]] = []
        for s_off in range(bpos, bpos + suites_len, 4):
            kdf_id, aead_id = struct.unpack("!HH", body[s_off : s_off + 4])
            suites.append((kdf_id, aead_id))
        bpos += suites_len

        if bpos + 2 > blen:
            raise ValueError("truncated ECHConfig name fields")
        max_name_len = body[bpos]
        pub_name_len = body[bpos + 1]
        bpos += 2
        if pub_name_len == 0 or bpos + pub_name_len + 2 > blen:
            raise ValueError("invalid ECHConfig public_name")
        try:
            public_name = body[bpos : bpos + pub_name_len].decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("ECHConfig public_name is not valid ASCII") from exc
        bpos += pub_name_len

        exts_len = struct.unpack("!H", body[bpos : bpos + 2])[0]
        bpos += 2
        if bpos + exts_len != blen:
            raise ValueError("invalid ECHConfig extensions length")
        exts: list[tuple[int, bytes]] = []
        epos = bpos
        while epos < blen:
            if epos + 4 > blen:
                raise ValueError("truncated ECHConfig extension header")
            etype, elen = struct.unpack("!HH", body[epos : epos + 4])
            epos += 4
            if epos + elen > blen:
                raise ValueError("truncated ECHConfig extension data")
            exts.append((etype, body[epos : epos + elen]))
            epos += elen

        configs.append(
            ECHConfig(
                version=version,
                raw_config=raw_config,
                config_id=config_id,
                kem_id=kem_id,
                public_key=public_key,
                cipher_suites=suites,
                maximum_name_length=max_name_len,
                public_name=public_name,
                extensions=exts,
            )
        )

    return configs


def pick_ech_config(data: bytes) -> ECHConfig | None:
    """Select the first supported ``0xfe0d`` ECHConfig from an ``ECHConfigList``."""
    configs = parse_ech_config_list(data)
    for cfg in configs:
        if cfg.version != ECH_VERSION_DRAFT18:
            continue
        if not _is_valid_public_name(cfg.public_name):
            continue
        # Reject if any unknown extension has mandatory high bit set (RFC 9849 §4)
        if any((etype & 0x8000) != 0 for etype, _ in cfg.extensions):
            continue
        if cfg.kem_id != KEM_X25519_HKDF_SHA256 or len(cfg.public_key) != 32:
            continue
        for kdf_id, aead_id in cfg.cipher_suites:
            if (
                aead_id != AEAD_EXPORT_ONLY
                and kdf_id in _KDF_HASH_MAP
                and aead_id in _AEAD_PARAMS
            ):
                cfg.selected_kdf_id = kdf_id
                cfg.selected_aead_id = aead_id
                return cfg
    return None


def decode_ech_config_base64(b64_text: str) -> bytes:
    """Decode and validate a base64-encoded RFC 9849 ``ECHConfigList``."""
    cleaned = "".join(b64_text.split())
    if not cleaned:
        raise ValueError("ech_config base64 string is empty")
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise ValueError(f"ech_config is not valid base64: {exc}") from exc
    picked = pick_ech_config(raw)
    if picked is None:
        raise ValueError("ech_config contains no supported 0xfe0d ECHConfig")
    return raw

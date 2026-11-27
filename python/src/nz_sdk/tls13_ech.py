"""Self-contained RFC 8446 TLS 1.3 + RFC 9849 ECH client stream implementation."""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import hmac
import ipaddress
import logging
import os
import socket
import struct
import warnings
from collections.abc import Sequence
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.utils import CryptographyDeprecationWarning

from ._x509 import CertificateHostnameMismatchError, verify_cert_hostname
from .doh import build_verify_ssl_context, is_ip_literal
from .hpke import (
    ECH_VERSION_DRAFT18,
    ECHConfig,
    HPKEContext,
    hkdf_expand,
    hkdf_extract,
    pick_ech_config,
    setup_base_s,
)

logger = logging.getLogger(__name__)

# TLS Record Content Types
CONTENT_TYPE_CHANGE_CIPHER_SPEC = 0x14
CONTENT_TYPE_ALERT = 0x15
CONTENT_TYPE_HANDSHAKE = 0x16
CONTENT_TYPE_APPLICATION_DATA = 0x17

# TLS Handshake Types
HS_CLIENT_HELLO = 0x01
HS_SERVER_HELLO = 0x02
HS_NEW_SESSION_TICKET = 0x04
HS_ENCRYPTED_EXTENSIONS = 0x08
HS_CERTIFICATE = 0x0B
HS_CERTIFICATE_REQUEST = 0x0D
HS_CERTIFICATE_VERIFY = 0x0F
HS_FINISHED = 0x14
HS_KEY_UPDATE = 0x18
HS_MESSAGE_HASH = 0xFE

# TLS Extensions
EXT_SERVER_NAME = 0x0000
EXT_SUPPORTED_GROUPS = 0x000A
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_ALPN = 0x0010
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_COOKIE = 0x002C
EXT_KEY_SHARE = 0x0033
EXT_ECH = 0xFE0D

# TLS 1.3 Cipher Suites
TLS_AES_128_GCM_SHA256 = 0x1301
TLS_AES_256_GCM_SHA384 = 0x1302
TLS_CHACHA20_POLY1305_SHA256 = 0x1303

_CIPHER_SUITES: dict[int, tuple[str, int, int, str]] = {
    # suite_id -> (hash_name, hash_len, key_len, aead_kind)
    TLS_AES_128_GCM_SHA256: ("sha256", 32, 16, "aesgcm"),
    TLS_AES_256_GCM_SHA384: ("sha384", 48, 32, "aesgcm"),
    TLS_CHACHA20_POLY1305_SHA256: ("sha256", 32, 32, "chacha20"),
}

# Named Groups
GROUP_SECP256R1 = 0x0017
GROUP_X25519 = 0x001D

# Signature Schemes
SIG_ECDSA_SECP256R1_SHA256 = 0x0403
SIG_ECDSA_SECP384R1_SHA384 = 0x0503
SIG_ECDSA_SECP521R1_SHA512 = 0x0603
SIG_RSA_PSS_RSAE_SHA256 = 0x0804
SIG_RSA_PSS_RSAE_SHA384 = 0x0805
SIG_RSA_PSS_RSAE_SHA512 = 0x0806
SIG_ED25519 = 0x0807

_OFFERED_SIG_ALGS: tuple[int, ...] = (
    SIG_ECDSA_SECP256R1_SHA256,
    SIG_ECDSA_SECP384R1_SHA384,
    SIG_ECDSA_SECP521R1_SHA512,
    SIG_RSA_PSS_RSAE_SHA256,
    SIG_RSA_PSS_RSAE_SHA384,
    SIG_RSA_PSS_RSAE_SHA512,
    SIG_ED25519,
)

# RFC 8446 §4.1.3 HelloRetryRequest magic ServerHello.random
HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

_DUMMY_CCS = b"\x14\x03\x03\x00\x01\x01"
_MAX_RECORD_PLAINTEXT = 16_384  # 0x4000
_MAX_RECORD_CIPHERTEXT = 16_384 + 256


class TLS13Error(OSError):
    """Base TLS 1.3 handshake/record protocol error."""


class TLS13CertificateError(TLS13Error):
    """Certificate chain, expiry, or signature error (must NOT trigger SNI fallback)."""


class TLS13HostnameMismatchError(TLS13Error):
    """Peer certificate is CA-valid but does not match expected hostname."""


class ECHRejectedError(TLS13Error):
    """Server rejected ECH; carries authenticated ``retry_configs`` if provided."""

    def __init__(self, message: str, *, retry_configs: bytes | None = None) -> None:
        super().__init__(message)
        self.retry_configs = retry_configs


def tls13_expand_label(
    secret: bytes,
    label: bytes,
    context: bytes,
    length: int,
    hash_name: str,
) -> bytes:
    """RFC 8446 §7.1 HKDF-Expand-Label."""
    full_label = b"tls13 " + label
    hkdf_label = (
        struct.pack("!HB", length, len(full_label))
        + full_label
        + struct.pack("!B", len(context))
        + context
    )
    return hkdf_expand(secret, hkdf_label, length, hash_name)


def _hash_bytes(data: bytes, hash_name: str) -> bytes:
    return hashlib.new(hash_name, data).digest()


def _uint24_be(n: int) -> bytes:
    return struct.pack("!I", n)[1:]


def _wrap_handshake(msg_type: int, body: bytes) -> bytes:
    return bytes([msg_type]) + _uint24_be(len(body)) + body


def _pack_ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def _build_sni_ext(host: str) -> bytes:
    raw = host.encode("ascii")
    entry = b"\x00" + struct.pack("!H", len(raw)) + raw
    return _pack_ext(EXT_SERVER_NAME, struct.pack("!H", len(entry)) + entry)


def _build_alpn_ext(alpn_protocols: Sequence[str]) -> bytes:
    encoded = b"".join(
        bytes([len(proto.encode("ascii"))]) + proto.encode("ascii")
        for proto in alpn_protocols
    )
    return _pack_ext(EXT_ALPN, struct.pack("!H", len(encoded)) + encoded)


def _build_supported_groups_ext() -> bytes:
    groups = struct.pack("!HH", GROUP_X25519, GROUP_SECP256R1)
    return _pack_ext(EXT_SUPPORTED_GROUPS, struct.pack("!H", len(groups)) + groups)


def _build_sig_algs_ext() -> bytes:
    algs = b"".join(struct.pack("!H", a) for a in _OFFERED_SIG_ALGS)
    return _pack_ext(EXT_SIGNATURE_ALGORITHMS, struct.pack("!H", len(algs)) + algs)


def _build_supported_versions_ext() -> bytes:
    # TLS 1.3 ONLY per RFC 9849 §5.1
    return _pack_ext(EXT_SUPPORTED_VERSIONS, b"\x02\x03\x04")


def _build_key_share_ext(group_id: int, pub_bytes: bytes) -> bytes:
    entry = struct.pack("!HH", group_id, len(pub_bytes)) + pub_bytes
    return _pack_ext(EXT_KEY_SHARE, struct.pack("!H", len(entry)) + entry)


def _build_client_hello_body(
    *,
    random_bytes: bytes,
    session_id: bytes,
    extensions: bytes,
) -> bytes:
    ciphers = struct.pack(
        "!HHHH",
        6,
        TLS_AES_128_GCM_SHA256,
        TLS_AES_256_GCM_SHA384,
        TLS_CHACHA20_POLY1305_SHA256,
    )
    return (
        b"\x03\x03"
        + random_bytes
        + bytes([len(session_id)])
        + session_id
        + ciphers
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )


def pad_encoded_client_hello_inner(
    encoded_body: bytes,
    *,
    inner_sni: str,
    max_name_length: int,
) -> bytes:
    """Apply RFC 9849 §6.1.3 zero-byte padding (aligned to 32-byte multiple)."""
    if inner_sni:
        pad_len = max(0, max_name_length - len(inner_sni.encode("ascii")))
    else:
        pad_len = max_name_length + 9
    pad_len += 31 - ((len(encoded_body) + pad_len - 1) % 32)
    return encoded_body + (b"\x00" * pad_len)


def build_ech_client_hellos(
    *,
    real_host: str,
    ech_cfg: ECHConfig,
    hpke_sender: HPKEContext,
    inner_random: bytes,
    outer_random: bytes,
    session_id: bytes,
    key_share_group: int,
    key_share_pub: bytes,
    alpn_protocols: Sequence[str],
    cookie: bytes | None = None,
    include_enc: bool = True,
) -> tuple[bytes, bytes]:
    """Construct ``(client_hello_inner_full, client_hello_outer_full)`` per RFC 9849 §5.1."""
    inner_sni = "" if is_ip_literal(real_host) else real_host.strip().rstrip(".")
    try:
        inner_sni_ascii = inner_sni.encode("idna").decode("ascii") if inner_sni else ""
    except UnicodeError:
        inner_sni_ascii = inner_sni

    common_exts = bytearray()
    common_exts.extend(_build_supported_groups_ext())
    common_exts.extend(_build_sig_algs_ext())
    if alpn_protocols:
        common_exts.extend(_build_alpn_ext(alpn_protocols))
    common_exts.extend(_build_supported_versions_ext())
    common_exts.extend(_build_key_share_ext(key_share_group, key_share_pub))
    if cookie is not None:
        common_exts.extend(_pack_ext(EXT_COOKIE, struct.pack("!H", len(cookie)) + cookie))

    # ClientHelloInner extensions: real SNI + common + inner ECH marker (0x01)
    inner_exts = bytearray()
    if inner_sni_ascii:
        inner_exts.extend(_build_sni_ext(inner_sni_ascii))
    inner_exts.extend(common_exts)
    inner_exts.extend(_pack_ext(EXT_ECH, b"\x01"))

    inner_body = _build_client_hello_body(
        random_bytes=inner_random,
        session_id=session_id,
        extensions=bytes(inner_exts),
    )
    inner_ch_full = _wrap_handshake(HS_CLIENT_HELLO, inner_body)

    # EncodedClientHelloInner: NO 4-byte handshake header, EMPTY session_id (0x00), + RFC 9849 padding
    encoded_body = _build_client_hello_body(
        random_bytes=inner_random,
        session_id=b"",
        extensions=bytes(inner_exts),
    )
    encoded_inner = pad_encoded_client_hello_inner(
        encoded_body,
        inner_sni=inner_sni_ascii,
        max_name_length=ech_cfg.maximum_name_length,
    )

    # Outer ECH extension (0xfe0d): enc is 32B on CH1, empty b"" on CH2 after HRR!
    enc_field = hpke_sender.enc if include_enc else b""
    ct_len = len(encoded_inner) + 16
    ech_outer_prefix = (
        b"\x00"
        + struct.pack("!HHB", ech_cfg.selected_kdf_id, ech_cfg.selected_aead_id, ech_cfg.config_id)
        + struct.pack("!H", len(enc_field))
        + enc_field
        + struct.pack("!H", ct_len)
    )
    ech_ext_zeroed = _pack_ext(EXT_ECH, ech_outer_prefix + (b"\x00" * ct_len))

    outer_exts_prefix = _build_sni_ext(ech_cfg.public_name) + bytes(common_exts)
    outer_exts_zeroed = outer_exts_prefix + ech_ext_zeroed

    outer_aad = _build_client_hello_body(
        random_bytes=outer_random,
        session_id=session_id,
        extensions=outer_exts_zeroed,
    )

    ciphertext = hpke_sender.seal(outer_aad, encoded_inner)
    if len(ciphertext) != ct_len:
        raise TLS13Error("unexpected HPKE ciphertext length")

    ech_ext_sealed = _pack_ext(EXT_ECH, ech_outer_prefix + ciphertext)
    outer_body_sealed = _build_client_hello_body(
        random_bytes=outer_random,
        session_id=session_id,
        extensions=outer_exts_prefix + ech_ext_sealed,
    )
    outer_ch_full = _wrap_handshake(HS_CLIENT_HELLO, outer_body_sealed)
    return inner_ch_full, outer_ch_full


def _generate_key_share(group_id: int) -> tuple[X25519PrivateKey | ec.EllipticCurvePrivateKey, bytes]:
    if group_id == GROUP_X25519:
        priv = X25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return priv, pub
    if group_id == GROUP_SECP256R1:
        ec_priv = ec.generate_private_key(ec.SECP256R1())
        ec_pub = ec_priv.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        return ec_priv, ec_pub
    raise TLS13Error(f"unsupported key_share group: 0x{group_id:04x}")


def _compute_dhe(
    priv_key: X25519PrivateKey | ec.EllipticCurvePrivateKey,
    group_id: int,
    peer_pub_bytes: bytes,
) -> bytes:
    if group_id == GROUP_X25519 and isinstance(priv_key, X25519PrivateKey):
        if len(peer_pub_bytes) != 32:
            raise TLS13Error("invalid X25519 server key_share length")
        shared = priv_key.exchange(X25519PublicKey.from_public_bytes(peer_pub_bytes))
        if shared == b"\x00" * 32:
            raise TLS13Error("X25519 produced all-zero shared secret")
        return shared
    if group_id == GROUP_SECP256R1 and isinstance(priv_key, ec.EllipticCurvePrivateKey):
        peer_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer_pub_bytes)
        return priv_key.exchange(ec.ECDH(), peer_pub)
    raise TLS13Error(f"mismatched key_share group 0x{group_id:04x}")


@dataclass
class _TrafficCipher:
    cipher_suite: int
    hash_name: str
    hash_len: int
    key_len: int
    aead_kind: str
    secret: bytes
    key: bytes
    iv: bytes
    seq: int = 0

    @classmethod
    def from_secret(cls, cipher_suite: int, secret: bytes) -> _TrafficCipher:
        hash_name, hash_len, key_len, aead_kind = _CIPHER_SUITES[cipher_suite]
        key = tls13_expand_label(secret, b"key", b"", key_len, hash_name)
        iv = tls13_expand_label(secret, b"iv", b"", 12, hash_name)
        return cls(
            cipher_suite=cipher_suite,
            hash_name=hash_name,
            hash_len=hash_len,
            key_len=key_len,
            aead_kind=aead_kind,
            secret=secret,
            key=key,
            iv=iv,
            seq=0,
        )

    def rotate(self) -> None:
        """RFC 8446 §7.2 KeyUpdate traffic secret rotation."""
        self.secret = tls13_expand_label(
            self.secret, b"traffic upd", b"", self.hash_len, self.hash_name
        )
        self.key = tls13_expand_label(self.secret, b"key", b"", self.key_len, self.hash_name)
        self.iv = tls13_expand_label(self.secret, b"iv", b"", 12, self.hash_name)
        self.seq = 0

    def _aead(self) -> AESGCM | ChaCha20Poly1305:
        if self.aead_kind == "aesgcm":
            return AESGCM(self.key)
        return ChaCha20Poly1305(self.key)

    def _next_nonce(self) -> bytes:
        if self.seq >= (1 << 64):
            raise TLS13Error("TLS 1.3 record sequence number exhausted")
        seq_b = self.seq.to_bytes(12, "big")
        nonce = bytes(a ^ b for a, b in zip(self.iv, seq_b, strict=True))
        self.seq += 1
        return nonce

    def encrypt_record(self, inner_type: int, payload: bytes) -> bytes:
        inner_pt = payload + bytes([inner_type])
        aad = b"\x17\x03\x03" + struct.pack("!H", len(inner_pt) + 16)
        ct = self._aead().encrypt(self._next_nonce(), inner_pt, aad)
        return aad + ct

    def decrypt_record(self, record_header: bytes, ciphertext: bytes) -> tuple[int, bytes]:
        try:
            pt = self._aead().decrypt(self._next_nonce(), ciphertext, record_header)
        except Exception as exc:
            raise TLS13Error(f"TLS 1.3 record decryption failed: {exc}") from exc
        # Strip trailing zero padding (RFC 8446 §5.4)
        idx = len(pt) - 1
        while idx >= 0 and pt[idx] == 0:
            idx -= 1
        if idx < 0:
            raise TLS13Error("TLS 1.3 record inner plaintext missing content type")
        return pt[idx], pt[:idx]


# ---------------------------------------------------------------------------
# X.509 Chain Verification & CertificateVerify Signature Verification
# ---------------------------------------------------------------------------


def _load_trust_anchors(root_certificates: bytes | None) -> list[x509.Certificate]:
    if root_certificates is not None:
        certs = x509.load_pem_x509_certificates(root_certificates)
        if not certs:
            raise TLS13CertificateError("root_certificates contains no valid PEM certificates")
        return certs

    ssl_ctx = build_verify_ssl_context(None)
    ders = ssl_ctx.get_ca_certs(binary_form=True)
    anchors: list[x509.Certificate] = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        for der in ders:
            try:
                anchors.append(x509.load_der_x509_certificate(der))
            except Exception:
                continue
    return anchors


def _cert_not_before(cert: x509.Certificate) -> datetime.datetime:
    dt = getattr(cert, "not_valid_before_utc", None)
    if dt is not None:
        return dt
    return cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)


def _cert_not_after(cert: x509.Certificate) -> datetime.datetime:
    dt = getattr(cert, "not_valid_after_utc", None)
    if dt is not None:
        return dt
    return cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)


def _verify_chain_fallback_41(
    leaf: x509.Certificate,
    intermediates: list[x509.Certificate],
    anchors: list[x509.Certificate],
    now: datetime.datetime,
) -> None:
    """Fallback chain verification for ``cryptography 41.x`` (no ``x509.verification``)."""
    anchor_by_subject: dict[x509.Name, list[x509.Certificate]] = {}
    for a in anchors:
        anchor_by_subject.setdefault(a.subject, []).append(a)

    inter_by_subject: dict[x509.Name, list[x509.Certificate]] = {}
    for ic in intermediates:
        inter_by_subject.setdefault(ic.subject, []).append(ic)

    def _is_valid_time(c: x509.Certificate) -> bool:
        return _cert_not_before(c) <= now <= _cert_not_after(c)

    def _is_ca(c: x509.Certificate) -> bool:
        try:
            bc = c.extensions.get_extension_for_class(x509.BasicConstraints).value
            return bool(bc.ca)
        except x509.ExtensionNotFound:
            return False

    if not _is_valid_time(leaf):
        raise TLS13CertificateError("leaf certificate is expired or not yet valid")

    # Depth-first search from leaf to a trusted anchor (max chain depth 10)
    visited: set[bytes] = set()

    def _walk(current: x509.Certificate, depth: int) -> bool:
        if depth > 10:
            return False
        fp = current.fingerprint(hashes.SHA256())
        if fp in visited:
            return False
        visited.add(fp)

        # Check trusted anchors directly issuing current
        for anchor in anchor_by_subject.get(current.issuer, []):
            if not _is_valid_time(anchor):
                continue
            try:
                current.verify_directly_issued_by(anchor)
                return True
            except Exception:
                continue

        # Try intermediates
        for inter in inter_by_subject.get(current.issuer, []):
            if not _is_valid_time(inter) or not _is_ca(inter):
                continue
            try:
                current.verify_directly_issued_by(inter)
            except Exception:
                continue
            if _walk(inter, depth + 1):
                return True
        return False

    if not _walk(leaf, 0):
        raise TLS13CertificateError("certificate chain could not be verified against trusted CAs")


def verify_certificate_chain(
    cert_ders: Sequence[bytes],
    expected_host: str,
    *,
    root_certificates: bytes | None = None,
    now: datetime.datetime | None = None,
) -> x509.Certificate:
    """Verify server certificate chain, validity dates, and RFC 6125 hostname.

    Raises :class:`TLS13CertificateError` on CA/expiry/chain failure and
    :class:`TLS13HostnameMismatchError` if the chain is CA-valid but the leaf
    does not cover *expected_host*.
    """
    if not cert_ders:
        raise TLS13CertificateError("server presented empty certificate chain")

    try:
        leaf = x509.load_der_x509_certificate(cert_ders[0])
        intermediates = [x509.load_der_x509_certificate(d) for d in cert_ders[1:]]
    except Exception as exc:
        raise TLS13CertificateError(f"failed to parse server certificate: {exc}") from exc

    anchors = _load_trust_anchors(root_certificates)
    if not anchors:
        raise TLS13CertificateError("no trusted CA certificates available")

    check_time = now or datetime.datetime.now(datetime.timezone.utc)

    # First validate CA chain & validity dates (separating CA errors from hostname mismatch!)
    host_clean = expected_host.strip().strip("[]")
    used_policy_builder = False
    try:
        from cryptography.x509 import verification as x509_ver

        used_policy_builder = True
        store = x509_ver.Store(anchors)
        builder = x509_ver.PolicyBuilder().store(store).time(check_time)
        try:
            ip_obj = ipaddress.ip_address(host_clean)
            subject: x509_ver.Subject = x509.IPAddress(ip_obj)
        except ValueError:
            subject = x509.DNSName(host_clean.rstrip("."))

        verifier = builder.build_server_verifier(subject)
        try:
            verifier.verify(leaf, intermediates)
            # Also enforce our strict RFC 6125 check
            try:
                verify_cert_hostname(cert_ders[0], host_clean)
            except CertificateHostnameMismatchError as exc:
                raise TLS13HostnameMismatchError(str(exc)) from exc
            return leaf
        except x509_ver.VerificationError as exc:
            # Distinguish CA-valid hostname mismatch from CA/expiry/policy error
            # Check whether leaf+chain is CA-valid (via fallback walk) while ONLY hostname mismatched
            try:
                verify_cert_hostname(cert_ders[0], host_clean)
                hostname_ok = True
            except CertificateHostnameMismatchError:
                hostname_ok = False

            if not hostname_ok:
                # Verify if chain itself is CA-trusted so CA errors never look like hostname mismatch
                try:
                    _verify_chain_fallback_41(leaf, intermediates, anchors, check_time)
                except TLS13CertificateError as ca_exc:
                    raise TLS13CertificateError(f"certificate verification failed: {exc}") from ca_exc
                raise TLS13HostnameMismatchError(
                    f"certificate does not match expected host {host_clean!r}: {exc}"
                ) from exc
            raise TLS13CertificateError(f"certificate verification failed: {exc}") from exc
    except ImportError:
        used_policy_builder = False

    if not used_policy_builder:
        _verify_chain_fallback_41(leaf, intermediates, anchors, check_time)
        try:
            verify_cert_hostname(cert_ders[0], host_clean)
        except CertificateHostnameMismatchError as exc:
            raise TLS13HostnameMismatchError(str(exc)) from exc
    return leaf


def verify_certificate_verify(
    leaf_cert: x509.Certificate,
    scheme: int,
    signature: bytes,
    transcript_hash: bytes,
) -> None:
    """Verify TLS 1.3 ``CertificateVerify`` signature (RFC 8446 §4.4.3)."""
    signed_content = (
        (b"\x20" * 64) + b"TLS 1.3, server CertificateVerify\x00" + transcript_hash
    )
    pub = leaf_cert.public_key()
    try:
        if scheme == SIG_ECDSA_SECP256R1_SHA256:
            if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(
                pub.curve, ec.SECP256R1
            ):
                raise TLS13CertificateError(
                    "ecdsa_secp256r1_sha256 requires a P-256 EC public key"
                )
            pub.verify(signature, signed_content, ec.ECDSA(hashes.SHA256()))
        elif scheme == SIG_ECDSA_SECP384R1_SHA384:
            if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(
                pub.curve, ec.SECP384R1
            ):
                raise TLS13CertificateError(
                    "ecdsa_secp384r1_sha384 requires a P-384 EC public key"
                )
            pub.verify(signature, signed_content, ec.ECDSA(hashes.SHA384()))
        elif scheme == SIG_ECDSA_SECP521R1_SHA512:
            if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(
                pub.curve, ec.SECP521R1
            ):
                raise TLS13CertificateError(
                    "ecdsa_secp521r1_sha512 requires a P-521 EC public key"
                )
            pub.verify(signature, signed_content, ec.ECDSA(hashes.SHA512()))
        elif scheme == SIG_RSA_PSS_RSAE_SHA256:
            if not isinstance(pub, rsa.RSAPublicKey):
                raise TLS13CertificateError("RSA-PSS signature scheme with non-RSA public key")
            pub.verify(
                signature,
                signed_content,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=hashes.SHA256.digest_size),
                hashes.SHA256(),
            )
        elif scheme == SIG_RSA_PSS_RSAE_SHA384:
            if not isinstance(pub, rsa.RSAPublicKey):
                raise TLS13CertificateError("RSA-PSS signature scheme with non-RSA public key")
            pub.verify(
                signature,
                signed_content,
                padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=hashes.SHA384.digest_size),
                hashes.SHA384(),
            )
        elif scheme == SIG_RSA_PSS_RSAE_SHA512:
            if not isinstance(pub, rsa.RSAPublicKey):
                raise TLS13CertificateError("RSA-PSS signature scheme with non-RSA public key")
            pub.verify(
                signature,
                signed_content,
                padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=hashes.SHA512.digest_size),
                hashes.SHA512(),
            )
        elif scheme == SIG_ED25519:
            if not isinstance(pub, ed25519.Ed25519PublicKey):
                raise TLS13CertificateError("Ed25519 signature scheme with non-Ed25519 public key")
            pub.verify(signature, signed_content)
        else:
            raise TLS13CertificateError(f"unsupported CertificateVerify scheme: 0x{scheme:04x}")
    except InvalidSignature as exc:
        raise TLS13CertificateError("TLS 1.3 CertificateVerify signature invalid") from exc


# ---------------------------------------------------------------------------
# Handshake Message Parsers
# ---------------------------------------------------------------------------


@dataclass
class _ParsedServerHello:
    raw: bytes
    random: bytes
    session_id: bytes
    cipher_suite: int
    extensions: dict[int, bytes]
    ech_ext_value_span: tuple[int, int] | None


def _parse_server_hello(sh_raw: bytes) -> _ParsedServerHello:
    if len(sh_raw) < 42 or sh_raw[0] != HS_SERVER_HELLO:
        raise TLS13Error("invalid ServerHello message")
    pos = 4
    legacy_ver = struct.unpack("!H", sh_raw[pos : pos + 2])[0]
    if legacy_ver != 0x0303:
        raise TLS13Error(f"unexpected ServerHello legacy_version: 0x{legacy_ver:04x}")
    pos += 2
    sh_random = sh_raw[pos : pos + 32]
    pos += 32
    sid_len = sh_raw[pos]
    pos += 1
    if pos + sid_len + 3 > len(sh_raw):
        raise TLS13Error("truncated ServerHello session_id")
    session_id = sh_raw[pos : pos + sid_len]
    pos += sid_len
    cipher_suite = struct.unpack("!H", sh_raw[pos : pos + 2])[0]
    comp = sh_raw[pos + 2]
    pos += 3
    if comp != 0:
        raise TLS13Error(f"unexpected ServerHello compression_method: {comp}")

    extensions: dict[int, bytes] = {}
    ech_span: tuple[int, int] | None = None
    if pos + 2 <= len(sh_raw):
        ext_len = struct.unpack("!H", sh_raw[pos : pos + 2])[0]
        pos += 2
        ext_end = pos + ext_len
        if ext_end > len(sh_raw):
            raise TLS13Error("truncated ServerHello extensions")
        while pos < ext_end:
            if pos + 4 > ext_end:
                raise TLS13Error("truncated ServerHello extension header")
            etype, elen = struct.unpack("!HH", sh_raw[pos : pos + 4])
            pos += 4
            if pos + elen > ext_end:
                raise TLS13Error("truncated ServerHello extension body")
            if etype == EXT_ECH:
                ech_span = (pos, pos + elen)
            extensions[etype] = sh_raw[pos : pos + elen]
            pos += elen

    return _ParsedServerHello(
        raw=sh_raw,
        random=sh_random,
        session_id=session_id,
        cipher_suite=cipher_suite,
        extensions=extensions,
        ech_ext_value_span=ech_span,
    )


def _parse_extensions_map(data: bytes) -> dict[int, bytes]:
    if len(data) < 2:
        raise TLS13Error("truncated extensions block")
    ext_len = struct.unpack("!H", data[:2])[0]
    if 2 + ext_len != len(data):
        raise TLS13Error("extensions length mismatch")
    out: dict[int, bytes] = {}
    pos = 2
    while pos < len(data):
        if pos + 4 > len(data):
            raise TLS13Error("truncated extension header")
        etype, elen = struct.unpack("!HH", data[pos : pos + 4])
        pos += 4
        if pos + elen > len(data):
            raise TLS13Error("truncated extension value")
        out[etype] = data[pos : pos + elen]
        pos += elen
    return out


def _parse_certificate_msg(body: bytes) -> list[bytes]:
    if len(body) < 4:
        raise TLS13CertificateError("truncated Certificate message")
    ctx_len = body[0]
    if ctx_len != 0:
        raise TLS13CertificateError("unexpected non-empty certificate_request_context")
    pos = 1 + ctx_len
    list_len = int.from_bytes(body[pos : pos + 3], "big")
    pos += 3
    end = pos + list_len
    if end != len(body):
        raise TLS13CertificateError("Certificate list length mismatch")
    certs: list[bytes] = []
    while pos < end:
        if pos + 3 > end:
            raise TLS13CertificateError("truncated CertificateEntry")
        clen = int.from_bytes(body[pos : pos + 3], "big")
        pos += 3
        if pos + clen + 2 > end:
            raise TLS13CertificateError("truncated certificate DER")
        certs.append(body[pos : pos + clen])
        pos += clen
        ext_len = struct.unpack("!H", body[pos : pos + 2])[0]
        pos += 2 + ext_len
    return certs


# ---------------------------------------------------------------------------
# Async TLS 1.3 + ECH Connection
# ---------------------------------------------------------------------------


class TLS13ECHConnection:
    """Async bidirectional RFC 8446 TLS 1.3 + RFC 9849 ECH stream."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        client_cipher: _TrafficCipher,
        server_cipher: _TrafficCipher,
        ech_accepted: bool,
        alpn_protocol: str,
        peer_cert_der: bytes,
        outer_sni: str,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._client_cipher = client_cipher
        self._server_cipher = server_cipher
        self.ech_accepted = ech_accepted
        self.alpn_protocol = alpn_protocol
        self.peer_cert_der = peer_cert_der
        self.outer_sni = outer_sni
        self.cipher_suite = client_cipher.cipher_suite

        self._write_lock = asyncio.Lock()
        self._app_buf = bytearray()
        self._post_hs_buf = bytearray()
        self._eof = False
        self._closed = False

    async def _send_encrypted(self, inner_type: int, payload: bytes) -> None:
        async with self._write_lock:
            if self._closed:
                raise TLS13Error("cannot write to closed TLS 1.3 connection")
            rec = self._client_cipher.encrypt_record(inner_type, payload)
            self._writer.write(rec)
            await self._writer.drain()

    async def write(self, data: bytes) -> None:
        """Encrypt and transmit application data split across <= 16 KiB TLS 1.3 records."""
        if not data:
            return
        view = memoryview(data)
        offset = 0
        async with self._write_lock:
            if self._closed:
                raise TLS13Error("cannot write to closed TLS 1.3 connection")
            while offset < len(view):
                chunk = bytes(view[offset : offset + _MAX_RECORD_PLAINTEXT])
                self._writer.write(
                    self._client_cipher.encrypt_record(CONTENT_TYPE_APPLICATION_DATA, chunk)
                )
                offset += len(chunk)
            await self._writer.drain()

    async def _handle_post_handshake(self, payload: bytes) -> None:
        self._post_hs_buf.extend(payload)
        while len(self._post_hs_buf) >= 4:
            mtype = self._post_hs_buf[0]
            mlen = int.from_bytes(self._post_hs_buf[1:4], "big")
            if len(self._post_hs_buf) < 4 + mlen:
                return
            body = bytes(self._post_hs_buf[4 : 4 + mlen])
            del self._post_hs_buf[: 4 + mlen]

            if mtype == HS_NEW_SESSION_TICKET:
                continue
            if mtype == HS_KEY_UPDATE:
                if len(body) != 1 or body[0] not in (0, 1):
                    raise TLS13Error("invalid TLS 1.3 KeyUpdate payload")
                req_update = body[0]
                self._server_cipher.rotate()
                if req_update == 1:
                    ku_reply = _wrap_handshake(HS_KEY_UPDATE, b"\x00")
                    async with self._write_lock:
                        if not self._closed:
                            self._writer.write(
                                self._client_cipher.encrypt_record(
                                    CONTENT_TYPE_HANDSHAKE, ku_reply
                                )
                            )
                            await self._writer.drain()
                            self._client_cipher.rotate()
            else:
                logger.debug("Ignoring post-handshake TLS 1.3 message type 0x%02x", mtype)

    async def read(self, n: int = 65_536) -> bytes:
        """Read decrypted application data (returns ``b''`` on clean EOF / ``close_notify``)."""
        if self._app_buf:
            out = bytes(self._app_buf[:n])
            del self._app_buf[:n]
            return out
        if self._eof:
            return b""

        while True:
            try:
                header = await self._reader.readexactly(5)
            except asyncio.IncompleteReadError as exc:
                if len(exc.partial) == 0:
                    self._eof = True
                    return b""
                raise TLS13Error("truncated TLS 1.3 record header") from exc

            rec_type = header[0]
            rec_len = struct.unpack("!H", header[3:5])[0]
            if rec_len > _MAX_RECORD_CIPHERTEXT:
                raise TLS13Error(f"TLS 1.3 record too large: {rec_len}")
            try:
                body = await self._reader.readexactly(rec_len)
            except asyncio.IncompleteReadError as exc:
                raise TLS13Error("truncated TLS 1.3 record body") from exc

            if rec_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC:
                continue
            if rec_type == CONTENT_TYPE_ALERT:
                if len(body) >= 2 and body[1] == 0:
                    self._eof = True
                    return b""
                desc = body[1] if len(body) >= 2 else -1
                raise TLS13Error(f"received plaintext TLS alert description={desc}")
            if rec_type != CONTENT_TYPE_APPLICATION_DATA:
                raise TLS13Error(f"unexpected TLS 1.3 record content_type=0x{rec_type:02x}")

            inner_type, plaintext = self._server_cipher.decrypt_record(header, body)
            if inner_type == CONTENT_TYPE_APPLICATION_DATA:
                if not plaintext:
                    continue
                if len(plaintext) <= n:
                    return plaintext
                self._app_buf.extend(plaintext[n:])
                return plaintext[:n]
            if inner_type == CONTENT_TYPE_HANDSHAKE:
                await self._handle_post_handshake(plaintext)
                continue
            if inner_type == CONTENT_TYPE_ALERT:
                if len(plaintext) >= 2 and plaintext[1] == 0:
                    self._eof = True
                    return b""
                desc = plaintext[1] if len(plaintext) >= 2 else -1
                raise TLS13Error(f"received TLS 1.3 alert description={desc}")
            raise TLS13Error(f"unexpected TLS 1.3 inner content_type=0x{inner_type:02x}")

    async def close(self) -> None:
        """Best-effort send encrypted ``close_notify`` and close underlying TCP socket."""
        if self._closed:
            return
        try:
            async with self._write_lock:
                if not self._closed:
                    self._closed = True
                    try:
                        rec = self._client_cipher.encrypt_record(CONTENT_TYPE_ALERT, b"\x01\x00")
                        self._writer.write(rec)
                        await asyncio.wait_for(self._writer.drain(), timeout=0.5)
                    except Exception:
                        pass
        finally:
            self._closed = True
            try:
                self._writer.close()
                await asyncio.wait_for(self._writer.wait_closed(), timeout=1.0)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Handshake Driver
# ---------------------------------------------------------------------------


async def _read_tls_record(reader: asyncio.StreamReader) -> tuple[bytes, int, bytes]:
    try:
        header = await reader.readexactly(5)
    except asyncio.IncompleteReadError as exc:
        raise TLS13Error("EOF while reading TLS record header during handshake") from exc
    rec_type = header[0]
    rec_len = struct.unpack("!H", header[3:5])[0]
    if rec_len > _MAX_RECORD_CIPHERTEXT:
        raise TLS13Error(f"TLS handshake record too large: {rec_len}")
    try:
        body = await reader.readexactly(rec_len)
    except asyncio.IncompleteReadError as exc:
        raise TLS13Error("EOF while reading TLS record body during handshake") from exc
    return header, rec_type, body


async def _read_plaintext_handshake_msg(
    reader: asyncio.StreamReader,
    hs_buf: bytearray,
) -> bytes:
    while True:
        if len(hs_buf) >= 4:
            mlen = int.from_bytes(hs_buf[1:4], "big")
            if len(hs_buf) >= 4 + mlen:
                msg = bytes(hs_buf[: 4 + mlen])
                del hs_buf[: 4 + mlen]
                return msg
        _hdr, rec_type, body = await _read_tls_record(reader)
        if rec_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC:
            continue
        if rec_type == CONTENT_TYPE_ALERT:
            desc = body[1] if len(body) >= 2 else -1
            raise TLS13Error(f"TLS alert during handshake (description={desc})")
        if rec_type != CONTENT_TYPE_HANDSHAKE:
            raise TLS13Error(f"unexpected plaintext record type 0x{rec_type:02x}")
        hs_buf.extend(body)


async def _read_encrypted_handshake_msg(
    reader: asyncio.StreamReader,
    server_hs_cipher: _TrafficCipher,
    hs_buf: bytearray,
) -> bytes:
    while True:
        if len(hs_buf) >= 4:
            mlen = int.from_bytes(hs_buf[1:4], "big")
            if len(hs_buf) >= 4 + mlen:
                msg = bytes(hs_buf[: 4 + mlen])
                del hs_buf[: 4 + mlen]
                return msg
        hdr, rec_type, body = await _read_tls_record(reader)
        if rec_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC:
            continue
        if rec_type == CONTENT_TYPE_ALERT:
            desc = body[1] if len(body) >= 2 else -1
            raise TLS13Error(f"TLS plaintext alert during encrypted handshake (description={desc})")
        if rec_type != CONTENT_TYPE_APPLICATION_DATA:
            raise TLS13Error(f"unexpected record type 0x{rec_type:02x} during encrypted handshake")
        inner_type, pt = server_hs_cipher.decrypt_record(hdr, body)
        if inner_type == CONTENT_TYPE_ALERT:
            desc = pt[1] if len(pt) >= 2 else -1
            raise TLS13Error(f"TLS alert during encrypted handshake (description={desc})")
        if inner_type != CONTENT_TYPE_HANDSHAKE:
            raise TLS13Error(
                f"unexpected inner content type 0x{inner_type:02x} during encrypted handshake"
            )
        hs_buf.extend(pt)


async def open_tls13_ech_connection(
    connect_host: str,
    port: int,
    *,
    real_host: str,
    ech_config_list: bytes,
    alpn_protocols: Sequence[str] = ("h2",),
    insecure_tls: bool = False,
    root_certificates: bytes | None = None,
    timeout: float = 10.0,
) -> TLS13ECHConnection:
    """Establish a verified TLS 1.3 + ECH connection to ``(connect_host, port)``."""
    ech_cfg = pick_ech_config(ech_config_list)
    if ech_cfg is None:
        raise TLS13Error("no supported 0xfe0d ECHConfig in ECHConfigList")

    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(connect_host, port),
        timeout=timeout,
    )
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

    try:
        return await asyncio.wait_for(
            _perform_ech_handshake(
                reader,
                writer,
                real_host=real_host,
                ech_cfg=ech_cfg,
                alpn_protocols=alpn_protocols,
                insecure_tls=insecure_tls,
                root_certificates=root_certificates,
            ),
            timeout=timeout,
        )
    except BaseException:
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except Exception:
            pass
        raise


async def _perform_ech_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    real_host: str,
    ech_cfg: ECHConfig,
    alpn_protocols: Sequence[str],
    insecure_tls: bool,
    root_certificates: bytes | None,
) -> TLS13ECHConnection:
    inner_random = os.urandom(32)
    outer_random = os.urandom(32)
    session_id = os.urandom(32)

    key_share_group = GROUP_X25519
    priv_key, pub_bytes = _generate_key_share(key_share_group)

    hpke_sender = setup_base_s(
        ech_cfg.public_key,
        ech_cfg.hpke_info,
        kdf_id=ech_cfg.selected_kdf_id,
        aead_id=ech_cfg.selected_aead_id,
    )

    inner_ch1, outer_ch1 = build_ech_client_hellos(
        real_host=real_host,
        ech_cfg=ech_cfg,
        hpke_sender=hpke_sender,
        inner_random=inner_random,
        outer_random=outer_random,
        session_id=session_id,
        key_share_group=key_share_group,
        key_share_pub=pub_bytes,
        alpn_protocols=alpn_protocols,
        include_enc=True,
    )

    # Send ClientHelloOuter (TLSPlaintext legacy record version 0x0301)
    writer.write(b"\x16\x03\x01" + struct.pack("!H", len(outer_ch1)) + outer_ch1)
    await writer.drain()

    outer_transcript = bytearray(outer_ch1)
    inner_transcript = bytearray(inner_ch1)
    plain_hs_buf = bytearray()

    sh_msg = await _read_plaintext_handshake_msg(reader, plain_hs_buf)
    sh = _parse_server_hello(sh_msg)

    if sh.session_id != session_id:
        raise TLS13Error("ServerHello legacy_session_id mismatch")
    if sh.extensions.get(EXT_SUPPORTED_VERSIONS) != b"\x03\x04":
        raise TLS13Error("Server did not negotiate TLS 1.3")
    if sh.cipher_suite not in _CIPHER_SUITES:
        raise TLS13Error(f"Server selected unsupported cipher suite 0x{sh.cipher_suite:04x}")

    hash_name, hash_len, _key_len, _aead_kind = _CIPHER_SUITES[sh.cipher_suite]
    hrr_seen = False
    hrr_ech_accepted: bool | None = None

    # Case A: HelloRetryRequest
    if sh.random == HRR_RANDOM:
        hrr_seen = True
        outer_msg_hash = _wrap_handshake(HS_MESSAGE_HASH, _hash_bytes(bytes(outer_transcript), hash_name))
        inner_msg_hash = _wrap_handshake(HS_MESSAGE_HASH, _hash_bytes(bytes(inner_transcript), hash_name))
        outer_transcript = bytearray(outer_msg_hash)
        inner_transcript = bytearray(inner_msg_hash)

        hrr_ech_accepted = False
        hrr_ech_ext = sh.extensions.get(EXT_ECH)
        if hrr_ech_ext is not None:
            if len(hrr_ech_ext) != 8 or sh.ech_ext_value_span is None:
                raise TLS13Error("invalid HRR ECH confirmation extension length")
            s_start, s_end = sh.ech_ext_value_span
            hrr_zeroed = sh.raw[:s_start] + (b"\x00" * 8) + sh.raw[s_end:]
            prk = hkdf_extract(b"", inner_random, hash_name)
            expected_hrr = tls13_expand_label(
                prk,
                b"hrr ech accept confirmation",
                _hash_bytes(bytes(inner_transcript) + hrr_zeroed, hash_name),
                8,
                hash_name,
            )
            hrr_ech_accepted = hmac.compare_digest(expected_hrr, hrr_ech_ext)

        outer_transcript.extend(sh.raw)
        inner_transcript.extend(sh.raw)

        # Update key_share if requested
        ks_ext = sh.extensions.get(EXT_KEY_SHARE)
        if ks_ext is not None:
            if len(ks_ext) != 2:
                raise TLS13Error("invalid HRR key_share extension")
            selected_group = struct.unpack("!H", ks_ext)[0]
            key_share_group = selected_group
            priv_key, pub_bytes = _generate_key_share(key_share_group)

        cookie: bytes | None = None
        cookie_ext = sh.extensions.get(EXT_COOKIE)
        if cookie_ext is not None and len(cookie_ext) >= 2:
            clen = struct.unpack("!H", cookie_ext[:2])[0]
            if 2 + clen == len(cookie_ext):
                cookie = cookie_ext[2:]

        # Send dummy CCS + ClientHello2
        writer.write(_DUMMY_CCS)
        if hrr_ech_accepted:
            # Reuse SAME HPKE sender (seq=1) with empty enc=""
            inner_ch2, outer_ch2 = build_ech_client_hellos(
                real_host=real_host,
                ech_cfg=ech_cfg,
                hpke_sender=hpke_sender,
                inner_random=inner_random,
                outer_random=outer_random,
                session_id=session_id,
                key_share_group=key_share_group,
                key_share_pub=pub_bytes,
                alpn_protocols=alpn_protocols,
                cookie=cookie,
                include_enc=False,
            )
            inner_transcript.extend(inner_ch2)
            outer_transcript.extend(outer_ch2)
            writer.write(b"\x16\x03\x03" + struct.pack("!H", len(outer_ch2)) + outer_ch2)
        else:
            # Outer-only CH2 so we can complete outer handshake and retrieve authenticated retry_configs
            ch2_exts = bytearray()
            ch2_exts.extend(_build_sni_ext(ech_cfg.public_name))
            ch2_exts.extend(_build_supported_groups_ext())
            ch2_exts.extend(_build_sig_algs_ext())
            if alpn_protocols:
                ch2_exts.extend(_build_alpn_ext(alpn_protocols))
            ch2_exts.extend(_build_supported_versions_ext())
            ch2_exts.extend(_build_key_share_ext(key_share_group, pub_bytes))
            if cookie is not None:
                ch2_exts.extend(_pack_ext(EXT_COOKIE, struct.pack("!H", len(cookie)) + cookie))
            outer_ch2 = _wrap_handshake(
                HS_CLIENT_HELLO,
                _build_client_hello_body(
                    random_bytes=outer_random,
                    session_id=session_id,
                    extensions=bytes(ch2_exts),
                ),
            )
            outer_transcript.extend(outer_ch2)
            writer.write(b"\x16\x03\x03" + struct.pack("!H", len(outer_ch2)) + outer_ch2)
        await writer.drain()

        sh_msg = await _read_plaintext_handshake_msg(reader, plain_hs_buf)
        sh = _parse_server_hello(sh_msg)
        if sh.random == HRR_RANDOM:
            raise TLS13Error("unexpected second HelloRetryRequest")
        if sh.session_id != session_id:
            raise TLS13Error("ServerHello2 legacy_session_id mismatch")
        if sh.extensions.get(EXT_SUPPORTED_VERSIONS) != b"\x03\x04":
            raise TLS13Error("ServerHello2 did not negotiate TLS 1.3")
        if sh.cipher_suite not in _CIPHER_SUITES:
            raise TLS13Error(f"ServerHello2 unsupported cipher suite 0x{sh.cipher_suite:04x}")
        hash_name, hash_len, _key_len, _aead_kind = _CIPHER_SUITES[sh.cipher_suite]

    # Case B: Regular ServerHello ECH Accept Confirmation (RFC 9849 §7.2)
    sh_conf = sh.raw[:30] + (b"\x00" * 8) + sh.raw[38:]
    prk = hkdf_extract(b"", inner_random, hash_name)
    expected_conf = tls13_expand_label(
        prk,
        b"ech accept confirmation",
        _hash_bytes(bytes(inner_transcript) + sh_conf, hash_name),
        8,
        hash_name,
    )
    ech_accepted = hmac.compare_digest(expected_conf, sh.raw[30:38])

    if hrr_ech_accepted is not None and hrr_ech_accepted != ech_accepted:
        raise TLS13Error(
            f"inconsistent ECH acceptance between HRR ({hrr_ech_accepted}) "
            f"and ServerHello ({ech_accepted})"
        )

    if ech_accepted:
        if EXT_ECH in sh.extensions:
            raise TLS13Error("ServerHello unexpectedly carried 0xfe0d extension after ECH accept")
        active_transcript = bytearray(inner_transcript)
        active_transcript.extend(sh.raw)
        expected_cert_host = real_host
    else:
        active_transcript = bytearray(outer_transcript)
        active_transcript.extend(sh.raw)
        expected_cert_host = ech_cfg.public_name

    # Parse server key_share & compute ECDHE shared secret
    ks_val = sh.extensions.get(EXT_KEY_SHARE)
    if ks_val is None or len(ks_val) < 4:
        raise TLS13Error("ServerHello missing key_share extension")
    srv_group, srv_klen = struct.unpack("!HH", ks_val[:4])
    if srv_group != key_share_group or 4 + srv_klen != len(ks_val):
        raise TLS13Error(f"ServerHello key_share group/length mismatch (group=0x{srv_group:04x})")
    shared_dhe = _compute_dhe(priv_key, srv_group, ks_val[4:])

    # RFC 8446 §7.1 Handshake Key Schedule
    zeros = b"\x00" * hash_len
    early_secret = hkdf_extract(zeros, zeros, hash_name)
    derived1 = tls13_expand_label(
        early_secret, b"derived", _hash_bytes(b"", hash_name), hash_len, hash_name
    )
    handshake_secret = hkdf_extract(derived1, shared_dhe, hash_name)

    ch_sh_hash = _hash_bytes(bytes(active_transcript), hash_name)
    client_hs_secret = tls13_expand_label(
        handshake_secret, b"c hs traffic", ch_sh_hash, hash_len, hash_name
    )
    server_hs_secret = tls13_expand_label(
        handshake_secret, b"s hs traffic", ch_sh_hash, hash_len, hash_name
    )

    client_hs_cipher = _TrafficCipher.from_secret(sh.cipher_suite, client_hs_secret)
    server_hs_cipher = _TrafficCipher.from_secret(sh.cipher_suite, server_hs_secret)
    enc_hs_buf = bytearray()

    # 1. EncryptedExtensions (0x08)
    ee_raw = await _read_encrypted_handshake_msg(reader, server_hs_cipher, enc_hs_buf)
    if ee_raw[0] != HS_ENCRYPTED_EXTENSIONS:
        raise TLS13Error(f"expected EncryptedExtensions, got 0x{ee_raw[0]:02x}")
    ee_exts = _parse_extensions_map(ee_raw[4:])

    negotiated_alpn = ""
    if EXT_ALPN in ee_exts:
        alpn_val = ee_exts[EXT_ALPN]
        if len(alpn_val) >= 3:
            plen = alpn_val[2]
            negotiated_alpn = alpn_val[3 : 3 + plen].decode("ascii", errors="replace")
            if alpn_protocols and negotiated_alpn not in alpn_protocols:
                raise TLS13Error(f"server negotiated unexpected ALPN {negotiated_alpn!r}")

    retry_configs: bytes | None = None
    if EXT_ECH in ee_exts:
        if ech_accepted:
            raise TLS13Error("EncryptedExtensions contained 0xfe0d despite ECH accepted")
        retry_configs = ee_exts[EXT_ECH]

    active_transcript.extend(ee_raw)

    # 2. Certificate (0x0b) (skip optional CertificateRequest 0x0d if ever encountered)
    cert_raw = await _read_encrypted_handshake_msg(reader, server_hs_cipher, enc_hs_buf)
    if cert_raw[0] == HS_CERTIFICATE_REQUEST:
        active_transcript.extend(cert_raw)
        cert_raw = await _read_encrypted_handshake_msg(reader, server_hs_cipher, enc_hs_buf)
    if cert_raw[0] != HS_CERTIFICATE:
        raise TLS13Error(f"expected Certificate, got 0x{cert_raw[0]:02x}")
    cert_ders = _parse_certificate_msg(cert_raw[4:])
    if not cert_ders:
        raise TLS13CertificateError("server sent empty certificate list")

    # ALWAYS authenticate outer cert when ECH rejected (before trusting retry_configs!),
    # and authenticate inner cert whenever insecure_tls=False.
    must_verify_cert = (not insecure_tls) or (not ech_accepted and retry_configs is not None)
    if must_verify_cert:
        leaf_cert = verify_certificate_chain(
            cert_ders,
            expected_cert_host,
            root_certificates=root_certificates,
        )
    else:
        try:
            leaf_cert = x509.load_der_x509_certificate(cert_ders[0])
        except Exception as exc:
            raise TLS13CertificateError(f"failed to parse server certificate: {exc}") from exc

    active_transcript.extend(cert_raw)

    # 3. CertificateVerify (0x0f)
    cv_raw = await _read_encrypted_handshake_msg(reader, server_hs_cipher, enc_hs_buf)
    if cv_raw[0] != HS_CERTIFICATE_VERIFY:
        raise TLS13Error(f"expected CertificateVerify, got 0x{cv_raw[0]:02x}")
    cv_body = cv_raw[4:]
    if len(cv_body) < 4:
        raise TLS13CertificateError("truncated CertificateVerify")
    sig_scheme, sig_len = struct.unpack("!HH", cv_body[:4])
    if 4 + sig_len != len(cv_body):
        raise TLS13CertificateError("CertificateVerify signature length mismatch")
    verify_certificate_verify(
        leaf_cert,
        sig_scheme,
        cv_body[4:],
        _hash_bytes(bytes(active_transcript), hash_name),
    )
    active_transcript.extend(cv_raw)

    # 4. Server Finished (0x14)
    sf_raw = await _read_encrypted_handshake_msg(reader, server_hs_cipher, enc_hs_buf)
    if sf_raw[0] != HS_FINISHED:
        raise TLS13Error(f"expected server Finished, got 0x{sf_raw[0]:02x}")
    server_fin_key = tls13_expand_label(
        server_hs_secret, b"finished", b"", hash_len, hash_name
    )
    expected_sf = hmac.new(
        server_fin_key,
        _hash_bytes(bytes(active_transcript), hash_name),
        hash_name,
    ).digest()
    if not hmac.compare_digest(expected_sf, sf_raw[4:]):
        raise TLS13Error("server Finished MAC verification failed")
    if enc_hs_buf:
        raise TLS13Error("unexpected trailing handshake bytes after server Finished across key boundary")
    active_transcript.extend(sf_raw)

    # 5. Derive Application Traffic Secrets & Send Client Finished
    sf_hash = _hash_bytes(bytes(active_transcript), hash_name)
    derived2 = tls13_expand_label(
        handshake_secret, b"derived", _hash_bytes(b"", hash_name), hash_len, hash_name
    )
    master_secret = hkdf_extract(derived2, zeros, hash_name)
    client_app_secret = tls13_expand_label(
        master_secret, b"c ap traffic", sf_hash, hash_len, hash_name
    )
    server_app_secret = tls13_expand_label(
        master_secret, b"s ap traffic", sf_hash, hash_len, hash_name
    )

    if not ech_accepted:
        # RFC 9849 §7.1: send fatal ech_required (121 = 0x79) alert under client_hs_cipher
        try:
            if not hrr_seen:
                writer.write(_DUMMY_CCS)
            writer.write(client_hs_cipher.encrypt_record(CONTENT_TYPE_ALERT, b"\x02\x79"))
            await asyncio.wait_for(writer.drain(), timeout=0.5)
        except Exception:
            pass
        raise ECHRejectedError(
            f"server rejected ECH for {real_host!r} (outer SNI={ech_cfg.public_name!r})",
            retry_configs=retry_configs,
        )

    client_fin_key = tls13_expand_label(
        client_hs_secret, b"finished", b"", hash_len, hash_name
    )
    client_fin_verify = hmac.new(client_fin_key, sf_hash, hash_name).digest()
    client_fin_msg = _wrap_handshake(HS_FINISHED, client_fin_verify)

    if not hrr_seen:
        writer.write(_DUMMY_CCS)
    writer.write(client_hs_cipher.encrypt_record(CONTENT_TYPE_HANDSHAKE, client_fin_msg))
    await writer.drain()

    return TLS13ECHConnection(
        reader,
        writer,
        client_cipher=_TrafficCipher.from_secret(sh.cipher_suite, client_app_secret),
        server_cipher=_TrafficCipher.from_secret(sh.cipher_suite, server_app_secret),
        ech_accepted=True,
        alpn_protocol=negotiated_alpn,
        peer_cert_der=cert_ders[0],
        outer_sni=ech_cfg.public_name,
    )


__all__ = [
    "ECHRejectedError",
    "ECH_VERSION_DRAFT18",
    "TLS13CertificateError",
    "TLS13ECHConnection",
    "TLS13Error",
    "TLS13HostnameMismatchError",
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "build_ech_client_hellos",
    "open_tls13_ech_connection",
    "pad_encoded_client_hello_inner",
    "tls13_expand_label",
    "verify_certificate_chain",
    "verify_certificate_verify",
]

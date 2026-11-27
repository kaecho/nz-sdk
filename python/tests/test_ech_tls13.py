"""Comprehensive unit & local integration tests for RFC 9180 HPKE and RFC 9849 TLS 1.3 ECH."""

from __future__ import annotations

import asyncio
import base64
import datetime
import hashlib
import hmac
import json
import os
import struct
from pathlib import Path

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from nz_sdk import (
    STEALTH_CONFIG_KEYS,
    UPSTREAM_CONFIG_KEYS,
    AgentConfig,
    ConfigValidationError,
    DoHResolver,
    ECHRejectedError,
    TaskRequest,
    TaskType,
    TLS13CertificateError,
    TLS13Error,
    TLS13HostnameMismatchError,
    decode_ech_config_base64,
    generate_uuid,
    load_config,
    open_tls13_ech_connection,
    parse_ech_config_list,
    pick_ech_config,
    save_config,
)
from nz_sdk.cli import build_parser, resolve_cli_config
from nz_sdk.hpke import (
    AEAD_AES_128_GCM,
    AEAD_AES_256_GCM,
    AEAD_CHACHA20_POLY1305,
    AEAD_EXPORT_ONLY,
    ECH_VERSION_DRAFT18,
    KDF_HKDF_SHA256,
    KDF_HKDF_SHA384,
    KDF_HKDF_SHA512,
    KEM_X25519_HKDF_SHA256,
    hkdf_extract,
    setup_base_r,
    setup_base_s,
)
from nz_sdk.tasks.config_ops import ConfigReloadManager
from nz_sdk.tls13_ech import (
    CONTENT_TYPE_ALERT,
    CONTENT_TYPE_APPLICATION_DATA,
    CONTENT_TYPE_CHANGE_CIPHER_SPEC,
    CONTENT_TYPE_HANDSHAKE,
    EXT_ALPN,
    EXT_COOKIE,
    EXT_ECH,
    EXT_KEY_SHARE,
    EXT_SUPPORTED_VERSIONS,
    GROUP_SECP256R1,
    GROUP_X25519,
    HRR_RANDOM,
    HS_CERTIFICATE,
    HS_CERTIFICATE_VERIFY,
    HS_ENCRYPTED_EXTENSIONS,
    HS_FINISHED,
    HS_KEY_UPDATE,
    HS_MESSAGE_HASH,
    HS_NEW_SESSION_TICKET,
    HS_SERVER_HELLO,
    SIG_ECDSA_SECP256R1_SHA256,
    SIG_ED25519,
    SIG_RSA_PSS_RSAE_SHA256,
    TLS_AES_128_GCM_SHA256,
    TLS_AES_256_GCM_SHA384,
    TLS_CHACHA20_POLY1305_SHA256,
    _TrafficCipher,
    _verify_chain_fallback_41,
    _wrap_handshake,
    build_ech_client_hellos,
    pad_encoded_client_hello_inner,
    tls13_expand_label,
    verify_certificate_chain,
    verify_certificate_verify,
)

from .conftest import generate_ca_and_leaf_cert
from .test_stealth_doh_sni import parse_client_hello_sni

# ---------------------------------------------------------------------------
# Helpers: Build ECHConfigList & Test Certificates
# ---------------------------------------------------------------------------


def build_ech_config(
    *,
    config_id: int = 45,
    public_key: bytes | None = None,
    public_name: str = "cloudflare-ech.com",
    suites: tuple[tuple[int, int], ...] = ((KDF_HKDF_SHA256, AEAD_AES_128_GCM),),
    max_name_length: int = 0,
    version: int = ECH_VERSION_DRAFT18,
    kem_id: int = KEM_X25519_HKDF_SHA256,
    extensions: tuple[tuple[int, bytes], ...] = (),
) -> tuple[bytes, X25519PrivateKey]:
    sk = X25519PrivateKey.generate()
    pk = (
        public_key
        if public_key is not None
        else sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    suites_bytes = b"".join(struct.pack("!HH", k, a) for k, a in suites)
    pub_name_b = public_name.encode("ascii")
    exts_bytes = b"".join(struct.pack("!HH", et, len(ed)) + ed for et, ed in extensions)
    contents = (
        bytes([config_id])
        + struct.pack("!HH", kem_id, len(pk))
        + pk
        + struct.pack("!H", len(suites_bytes))
        + suites_bytes
        + bytes([max_name_length, len(pub_name_b)])
        + pub_name_b
        + struct.pack("!H", len(exts_bytes))
        + exts_bytes
    )
    raw_cfg = struct.pack("!HH", version, len(contents)) + contents
    return raw_cfg, sk


def wrap_ech_config_list(*raw_configs: bytes) -> bytes:
    joined = b"".join(raw_configs)
    return struct.pack("!H", len(joined)) + joined


def _make_signed_leaf(
    *,
    key_kind: str = "ecdsa",
    dns_name: str = "ech.panel.test",
    expired: bool = False,
) -> tuple[bytes, bytes, bytes, ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey | ed25519.Ed25519PrivateKey]:
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ECH Unit Test CA")])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=2))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ca_ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey | ed25519.Ed25519PrivateKey
    if key_kind == "rsa":
        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif key_kind == "ed25519":
        leaf_key = ed25519.Ed25519PrivateKey.generate()
    else:
        leaf_key = ec.generate_private_key(ec.SECP256R1())

    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_name)])
    leaf_ski = x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key())
    nb = now - datetime.timedelta(days=10) if expired else now - datetime.timedelta(hours=1)
    na = now - datetime.timedelta(days=1) if expired else now + datetime.timedelta(days=30)

    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=key_kind == "rsa",
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
        .add_extension(leaf_ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return (
        ca_cert.public_bytes(serialization.Encoding.PEM),
        leaf_cert.public_bytes(serialization.Encoding.DER),
        leaf_cert.public_bytes(serialization.Encoding.PEM),
        leaf_key,
    )


# ---------------------------------------------------------------------------
# 1. RFC 9180 Appendix A.1.1 Official HPKE Vector & Multi-Suite Roundtrip
# ---------------------------------------------------------------------------


def test_hpke_rfc9180_appendix_a11_vector_and_all_suites() -> None:
    ikm_e = bytes.fromhex("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234")
    pk_rm = bytes.fromhex("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d")
    info = bytes.fromhex("4f6465206f6e2061204772656369616e2055726e")

    ctx = setup_base_s(
        pk_rm,
        info,
        kdf_id=KDF_HKDF_SHA256,
        aead_id=AEAD_AES_128_GCM,
        ikm_e=ikm_e,
    )
    assert ctx.enc.hex() == "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431"
    assert (
        ctx.shared_secret.hex()
        == "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc"
    )
    assert ctx.key.hex() == "4531685d41d65f03dc48f6b8302c05b0"
    assert ctx.base_nonce.hex() == "56d890e5accaaf011cff4b7d"

    pt = bytes.fromhex("4265617574792069732074727574682c20747275746820626561757479")
    aad0 = bytes.fromhex("436f756e742d30")
    aad1 = bytes.fromhex("436f756e742d31")

    ct0 = ctx.seal(aad0, pt)
    ct1 = ctx.seal(aad1, pt)
    assert (
        ct0.hex()
        == "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a"
    )
    assert (
        ct1.hex()
        == "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84"
    )

    # Roundtrip across all KDF x AEAD combinations
    sk_r = X25519PrivateKey.generate()
    pk_r = sk_r.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    for kdf_id in (KDF_HKDF_SHA256, KDF_HKDF_SHA384, KDF_HKDF_SHA512):
        for aead_id in (AEAD_AES_128_GCM, AEAD_AES_256_GCM, AEAD_CHACHA20_POLY1305):
            sender = setup_base_s(pk_r, b"tls ech\x00test", kdf_id=kdf_id, aead_id=aead_id)
            receiver = setup_base_r(sender.enc, sk_r, b"tls ech\x00test", kdf_id=kdf_id, aead_id=aead_id)
            c0 = sender.seal(b"aad-0", b"hello-hpke-0")
            c1 = sender.seal(b"aad-1", b"hello-hpke-1")
            assert receiver.open(b"aad-0", c0) == b"hello-hpke-0"
            assert receiver.open(b"aad-1", c1) == b"hello-hpke-1"


# ---------------------------------------------------------------------------
# 2. ECHConfigList Parsing, Selection, Padding & ClientHelloOuter Inspection
# ---------------------------------------------------------------------------


def test_ech_config_list_parsing_selection_padding_and_wire_hello() -> None:
    # Real Cloudflare 71-byte shape (2B list len + 69B ECHConfig)
    cf_cfg, cf_sk = build_ech_config(
        config_id=45,
        public_name="cloudflare-ech.com",
        suites=((KDF_HKDF_SHA256, AEAD_AES_128_GCM),),
        max_name_length=0,
    )
    cf_list = wrap_ech_config_list(cf_cfg)
    assert len(cf_list) == 71

    # Unknown version + mandatory unknown ext + export-only AEAD skipped in favor of valid config
    unknown_ver, _ = build_ech_config(version=0xFE0C)
    mandatory_ext, _ = build_ech_config(extensions=((0x8001, b"\x01"),))
    export_only, _ = build_ech_config(suites=((KDF_HKDF_SHA256, AEAD_EXPORT_ONLY),))
    mixed_list = wrap_ech_config_list(unknown_ver, mandatory_ext, export_only, cf_cfg)

    all_parsed = parse_ech_config_list(mixed_list)
    assert len(all_parsed) == 4
    picked = pick_ech_config(mixed_list)
    assert picked is not None
    assert picked.config_id == 45
    assert picked.public_name == "cloudflare-ech.com"
    assert picked.selected_kdf_id == KDF_HKDF_SHA256
    assert picked.selected_aead_id == AEAD_AES_128_GCM

    # Padding always aligns EncodedClientHelloInner to multiple of 32 bytes
    for max_nl in (0, 16, 64):
        for sni in ("a.test", "status.818999.xyz", ""):
            for body_len in (100, 127, 128, 129, 211):
                padded = pad_encoded_client_hello_inner(
                    b"x" * body_len, inner_sni=sni, max_name_length=max_nl
                )
                assert len(padded) % 32 == 0
                assert len(padded) >= body_len

    # Inspect raw ClientHelloOuter wire bytes: outer SNI == cloudflare-ech.com, 0xfe0d present,
    # real host NEVER appears in plaintext outer bytes, and HPKE decrypt recovers inner SNI!
    sender = setup_base_s(
        picked.public_key,
        picked.hpke_info,
        kdf_id=picked.selected_kdf_id,
        aead_id=picked.selected_aead_id,
    )
    _inner_ch, outer_ch = build_ech_client_hellos(
        real_host="status.818999.xyz",
        ech_cfg=picked,
        hpke_sender=sender,
        inner_random=os.urandom(32),
        outer_random=os.urandom(32),
        session_id=os.urandom(32),
        key_share_group=GROUP_X25519,
        key_share_pub=os.urandom(32),
        alpn_protocols=("h2",),
    )
    assert b"status.818999.xyz" not in outer_ch
    outer_record = b"\x16\x03\x01" + struct.pack("!H", len(outer_ch)) + outer_ch
    has_sni, outer_sni = parse_client_hello_sni(outer_record)
    assert has_sni is True
    assert outer_sni == "cloudflare-ech.com"
    assert struct.pack("!H", EXT_ECH) in outer_ch

    # Decrypt 0xfe0d payload using cf_sk to prove AAD & ciphertext match RFC 9849!
    # Locate 0xfe0d extension in outer_ch[4:]
    outer_body = outer_ch[4:]
    # Parse extensions from outer_body
    sid_len = outer_body[34]
    cs_pos = 35 + sid_len
    cs_len = struct.unpack("!H", outer_body[cs_pos : cs_pos + 2])[0]
    comp_pos = cs_pos + 2 + cs_len
    comp_len = outer_body[comp_pos]
    ext_pos = comp_pos + 1 + comp_len + 2
    payload_offset = -1
    enc_bytes = b""
    ct_bytes = b""
    while ext_pos < len(outer_body):
        et, el = struct.unpack("!HH", outer_body[ext_pos : ext_pos + 4])
        ev_start = ext_pos + 4
        if et == EXT_ECH:
            enc_len = struct.unpack("!H", outer_body[ev_start + 6 : ev_start + 8])[0]
            enc_bytes = outer_body[ev_start + 8 : ev_start + 8 + enc_len]
            p_len_off = ev_start + 8 + enc_len
            p_len = struct.unpack("!H", outer_body[p_len_off : p_len_off + 2])[0]
            payload_offset = p_len_off + 2
            ct_bytes = outer_body[payload_offset : payload_offset + p_len]
            break
        ext_pos = ev_start + el
    assert payload_offset > 0
    aad = (
        outer_body[:payload_offset]
        + (b"\x00" * len(ct_bytes))
        + outer_body[payload_offset + len(ct_bytes) :]
    )
    receiver = setup_base_r(
        enc_bytes,
        cf_sk,
        picked.hpke_info,
        kdf_id=picked.selected_kdf_id,
        aead_id=picked.selected_aead_id,
    )
    decrypted_inner = receiver.open(aad, ct_bytes)
    assert b"status.818999.xyz" in decrypted_inner
    assert decrypted_inner[34] == 0  # empty legacy_session_id in EncodedClientHelloInner


# ---------------------------------------------------------------------------
# 3. Certificate Chain & CertificateVerify Tests (RSA-PSS, ECDSA, Ed25519)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("key_kind,scheme", [
    ("ecdsa", SIG_ECDSA_SECP256R1_SHA256),
    ("rsa", SIG_RSA_PSS_RSAE_SHA256),
    ("ed25519", SIG_ED25519),
])
def test_tls13_cert_chain_and_certificate_verify_all_key_types(
    key_kind: str,
    scheme: int,
) -> None:
    ca_pem, leaf_der, _leaf_pem, leaf_key = _make_signed_leaf(
        key_kind=key_kind, dns_name="ech.panel.test"
    )
    leaf = verify_certificate_chain([leaf_der], "ech.panel.test", root_certificates=ca_pem)
    assert leaf is not None

    # Also test cryptography 41.x fallback verifier directly
    ca_obj = x509.load_pem_x509_certificate(ca_pem)
    _verify_chain_fallback_41(
        leaf, [], [ca_obj], datetime.datetime.now(datetime.timezone.utc)
    )

    # Wrong hostname under trusted CA -> TLS13HostnameMismatchError
    with pytest.raises(TLS13HostnameMismatchError):
        verify_certificate_chain([leaf_der], "other.panel.test", root_certificates=ca_pem)

    # Untrusted CA -> TLS13CertificateError
    other_ca, _, _ = generate_ca_and_leaf_cert(common_name="untrusted.test")
    with pytest.raises(TLS13CertificateError):
        verify_certificate_chain([leaf_der], "ech.panel.test", root_certificates=other_ca)

    # Expired cert -> TLS13CertificateError
    exp_ca, exp_der, _, _ = _make_signed_leaf(
        key_kind=key_kind, dns_name="ech.panel.test", expired=True
    )
    with pytest.raises(TLS13CertificateError):
        verify_certificate_chain([exp_der], "ech.panel.test", root_certificates=exp_ca)

    # CertificateVerify valid + tampered signature
    transcript_hash = hashlib.sha256(b"handshake-transcript").digest()
    signed_content = (b"\x20" * 64) + b"TLS 1.3, server CertificateVerify\x00" + transcript_hash
    if isinstance(leaf_key, ec.EllipticCurvePrivateKey):
        sig = leaf_key.sign(signed_content, ec.ECDSA(hashes.SHA256()))
    elif isinstance(leaf_key, rsa.RSAPrivateKey):
        sig = leaf_key.sign(
            signed_content,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )
    else:
        sig = leaf_key.sign(signed_content)

    verify_certificate_verify(leaf, scheme, sig, transcript_hash)
    tampered = bytes([sig[0] ^ 0xFF]) + sig[1:]
    with pytest.raises(TLS13CertificateError):
        verify_certificate_verify(leaf, scheme, tampered, transcript_hash)

    # RFC 8446 §4.2.3: ECDSA P-256 key MUST be rejected if paired with ecdsa_secp384r1_sha384
    if key_kind == "ecdsa":
        from nz_sdk.tls13_ech import SIG_ECDSA_SECP384R1_SHA384

        with pytest.raises(TLS13CertificateError, match="P-384"):
            verify_certificate_verify(leaf, SIG_ECDSA_SECP384R1_SHA384, sig, transcript_hash)

    # ECH hostname mismatch MUST NOT be eligible for cleartext SNI fallback
    from nz_sdk.stealth_bridge import _is_sni_fallback_eligible_error

    assert _is_sni_fallback_eligible_error(TLS13HostnameMismatchError("mismatch")) is False
    assert _is_sni_fallback_eligible_error(TLS13CertificateError("ca err")) is False


# ---------------------------------------------------------------------------
# 4. In-Process TLS 1.3 + ECH Server Simulator (HRR, retry_configs, KeyUpdate,
#    >16KiB fragmentation, NewSessionTicket, tampered Finished/CertificateVerify)
# ---------------------------------------------------------------------------


def _extract_ch_fields(
    ch_body: bytes,
) -> tuple[bytes, bytes, dict[int, tuple[bytes, int, int]]]:
    rnd = ch_body[2:34]
    sid_len = ch_body[34]
    sid = ch_body[35 : 35 + sid_len]
    pos = 35 + sid_len
    cs_len = struct.unpack("!H", ch_body[pos : pos + 2])[0]
    pos += 2 + cs_len
    comp_len = ch_body[pos]
    pos += 1 + comp_len
    ext_len = struct.unpack("!H", ch_body[pos : pos + 2])[0]
    pos += 2
    ext_end = pos + ext_len
    exts: dict[int, tuple[bytes, int, int]] = {}
    while pos < ext_end:
        et, el = struct.unpack("!HH", ch_body[pos : pos + 4])
        val_start = pos + 4
        exts[et] = (ch_body[val_start : val_start + el], val_start, val_start + el)
        pos = val_start + el
    return rnd, sid, exts


class MockTLS13ECHServer:
    """Minimal RFC 8446 + RFC 9849 server simulator for testing HRR, KeyUpdate, retry_configs, etc."""

    def __init__(
        self,
        *,
        ech_sk: X25519PrivateKey,
        ech_cfg_raw: bytes,
        inner_cert_der: bytes,
        inner_key: ec.EllipticCurvePrivateKey,
        outer_cert_der: bytes,
        outer_key: ec.EllipticCurvePrivateKey,
        cipher_suite: int = TLS_AES_128_GCM_SHA256,
        force_hrr_p256: bool = False,
        reject_ech_with_retry: bytes | None = None,
        tamper_cert_verify: bool = False,
        tamper_finished: bool = False,
        send_nst_and_key_update: bool = False,
    ) -> None:
        self.ech_sk = ech_sk
        self.ech_cfg_raw = ech_cfg_raw
        self.inner_cert_der = inner_cert_der
        self.inner_key = inner_key
        self.outer_cert_der = outer_cert_der
        self.outer_key = outer_key
        self.cipher_suite = cipher_suite
        self.force_hrr_p256 = force_hrr_p256
        self.reject_ech_with_retry = reject_ech_with_retry
        self.tamper_cert_verify = tamper_cert_verify
        self.tamper_finished = tamper_finished
        self.send_nst_and_key_update = send_nst_and_key_update
        self.server: asyncio.Server | None = None
        self.port: int = 0

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        assert self.server.sockets
        self.port = int(self.server.sockets[0].getsockname()[1])
        return self.port

    async def close(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()

    def _try_decrypt_ech(
        self,
        ch_body: bytes,
        hpke_ctx: object | None,
    ) -> tuple[bytes | None, object | None]:
        if self.reject_ech_with_retry is not None:
            return None, None
        _rnd, sid, exts = _extract_ch_fields(ch_body)
        if EXT_ECH not in exts:
            return None, None
        ech_val, vstart, _vend = exts[EXT_ECH]
        kdf_id, aead_id, _cfg_id = struct.unpack("!HHB", ech_val[1:6])
        enc_len = struct.unpack("!H", ech_val[6:8])[0]
        enc = ech_val[8 : 8 + enc_len]
        plen_off = 8 + enc_len
        plen = struct.unpack("!H", ech_val[plen_off : plen_off + 2])[0]
        ct = ech_val[plen_off + 2 : plen_off + 2 + plen]
        p_abs = vstart + plen_off + 2
        aad = ch_body[:p_abs] + (b"\x00" * plen) + ch_body[p_abs + plen :]
        if hpke_ctx is None:
            hpke_ctx = setup_base_r(
                enc, self.ech_sk, b"tls ech\x00" + self.ech_cfg_raw, kdf_id=kdf_id, aead_id=aead_id
            )
        encoded_inner = hpke_ctx.open(aad, ct)  # type: ignore[attr-defined]
        # Strip padding by parsing EncodedClientHelloInner length and restoring session_id
        _ir, _isid, _iexts = _extract_ch_fields(encoded_inner)
        # Recompute exact end of extensions in encoded_inner
        cs_pos = 35 + encoded_inner[34]
        cs_len = struct.unpack("!H", encoded_inner[cs_pos : cs_pos + 2])[0]
        comp_pos = cs_pos + 2 + cs_len
        ext_len_pos = comp_pos + 1 + encoded_inner[comp_pos]
        ext_len = struct.unpack("!H", encoded_inner[ext_len_pos : ext_len_pos + 2])[0]
        raw_inner_body = encoded_inner[: ext_len_pos + 2 + ext_len]
        # Substitute outer session_id into inner body
        reconstructed_body = raw_inner_body[:34] + bytes([len(sid)]) + sid + raw_inner_body[35:]
        return _wrap_handshake(0x01, reconstructed_body), hpke_ctx

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        hash_name = "sha384" if self.cipher_suite == TLS_AES_256_GCM_SHA384 else "sha256"
        hash_len = 48 if hash_name == "sha384" else 32
        try:
            # Read CH1
            hdr = await reader.readexactly(5)
            rlen = struct.unpack("!H", hdr[3:5])[0]
            ch1_raw = await reader.readexactly(rlen)
            ch1_body = ch1_raw[4:]
            _ornd, sid, oexts = _extract_ch_fields(ch1_body)

            inner_ch1, hpke_ctx = self._try_decrypt_ech(ch1_body, None)
            ech_accepted = inner_ch1 is not None
            active_transcript = bytearray(inner_ch1 if inner_ch1 is not None else ch1_raw)
            inner_rnd = inner_ch1[6:38] if inner_ch1 is not None else b""
            active_exts = _extract_ch_fields(inner_ch1[4:])[2] if inner_ch1 is not None else oexts

            # Optional HelloRetryRequest forcing P-256 + cookie
            selected_group = GROUP_X25519
            if self.force_hrr_p256:
                selected_group = GROUP_SECP256R1
                active_transcript = bytearray(
                    _wrap_handshake(
                        HS_MESSAGE_HASH, hashlib.new(hash_name, bytes(active_transcript)).digest()
                    )
                )
                hrr_exts = (
                    struct.pack("!HHH", EXT_SUPPORTED_VERSIONS, 2, 0x0304)
                    + struct.pack("!HHH", EXT_KEY_SHARE, 2, GROUP_SECP256R1)
                    + struct.pack("!HHH", EXT_COOKIE, 6, 4)
                    + b"ck01"
                )
                if ech_accepted:
                    hrr_zero_ext = struct.pack("!HH", EXT_ECH, 8) + (b"\x00" * 8)
                    hrr_zero_body = (
                        b"\x03\x03"
                        + HRR_RANDOM
                        + bytes([len(sid)])
                        + sid
                        + struct.pack("!HB", self.cipher_suite, 0)
                        + struct.pack("!H", len(hrr_exts) + len(hrr_zero_ext))
                        + hrr_exts
                        + hrr_zero_ext
                    )
                    hrr_zero_raw = _wrap_handshake(HS_SERVER_HELLO, hrr_zero_body)
                    prk = hkdf_extract(b"", inner_rnd, hash_name)
                    conf = tls13_expand_label(
                        prk,
                        b"hrr ech accept confirmation",
                        hashlib.new(hash_name, bytes(active_transcript) + hrr_zero_raw).digest(),
                        8,
                        hash_name,
                    )
                    hrr_raw = hrr_zero_raw[:-8] + conf
                else:
                    hrr_body = (
                        b"\x03\x03"
                        + HRR_RANDOM
                        + bytes([len(sid)])
                        + sid
                        + struct.pack("!HB", self.cipher_suite, 0)
                        + struct.pack("!H", len(hrr_exts))
                        + hrr_exts
                    )
                    hrr_raw = _wrap_handshake(HS_SERVER_HELLO, hrr_body)
                active_transcript.extend(hrr_raw)
                writer.write(b"\x16\x03\x03" + struct.pack("!H", len(hrr_raw)) + hrr_raw)
                await writer.drain()

                # Read CCS (skip) + CH2
                while True:
                    h2 = await reader.readexactly(5)
                    b2 = await reader.readexactly(struct.unpack("!H", h2[3:5])[0])
                    if h2[0] == CONTENT_TYPE_CHANGE_CIPHER_SPEC:
                        continue
                    ch2_raw = b2
                    break
                inner_ch2, _ = self._try_decrypt_ech(ch2_raw[4:], hpke_ctx)
                assert inner_ch2 is not None
                active_transcript.extend(inner_ch2)
                active_exts = _extract_ch_fields(inner_ch2[4:])[2]

            # Parse client key_share
            ks_val = active_exts[EXT_KEY_SHARE][0]
            c_group, c_klen = struct.unpack("!HH", ks_val[2:6])
            c_pub = ks_val[6 : 6 + c_klen]
            assert c_group == selected_group

            if selected_group == GROUP_X25519:
                s_priv = X25519PrivateKey.generate()
                s_pub = s_priv.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw
                )
                shared = s_priv.exchange(X25519PublicKey.from_public_bytes(c_pub))
            else:
                ec_priv = ec.generate_private_key(ec.SECP256R1())
                s_pub = ec_priv.public_key().public_bytes(
                    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
                )
                shared = ec_priv.exchange(
                    ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), c_pub)
                )

            sh_exts = (
                struct.pack("!HHH", EXT_SUPPORTED_VERSIONS, 2, 0x0304)
                + struct.pack("!HHHH", EXT_KEY_SHARE, 4 + len(s_pub), selected_group, len(s_pub))
                + s_pub
            )
            srv_rnd_prefix = os.urandom(24)
            sh_conf_body = (
                b"\x03\x03"
                + srv_rnd_prefix
                + (b"\x00" * 8)
                + bytes([len(sid)])
                + sid
                + struct.pack("!HB", self.cipher_suite, 0)
                + struct.pack("!H", len(sh_exts))
                + sh_exts
            )
            sh_conf_raw = _wrap_handshake(HS_SERVER_HELLO, sh_conf_body)
            if ech_accepted:
                prk = hkdf_extract(b"", inner_rnd, hash_name)
                conf8 = tls13_expand_label(
                    prk,
                    b"ech accept confirmation",
                    hashlib.new(hash_name, bytes(active_transcript) + sh_conf_raw).digest(),
                    8,
                    hash_name,
                )
                sh_raw = sh_conf_raw[:30] + conf8 + sh_conf_raw[38:]
            else:
                sh_raw = sh_conf_raw[:30] + os.urandom(8) + sh_conf_raw[38:]

            active_transcript.extend(sh_raw)
            writer.write(b"\x16\x03\x03" + struct.pack("!H", len(sh_raw)) + sh_raw)
            writer.write(b"\x14\x03\x03\x00\x01\x01")

            zeros = b"\x00" * hash_len
            early = hkdf_extract(zeros, zeros, hash_name)
            d1 = tls13_expand_label(
                early, b"derived", hashlib.new(hash_name, b"").digest(), hash_len, hash_name
            )
            hs_sec = hkdf_extract(d1, shared, hash_name)
            ch_sh_h = hashlib.new(hash_name, bytes(active_transcript)).digest()
            c_hs = _TrafficCipher.from_secret(
                self.cipher_suite,
                tls13_expand_label(hs_sec, b"c hs traffic", ch_sh_h, hash_len, hash_name),
            )
            s_hs = _TrafficCipher.from_secret(
                self.cipher_suite,
                tls13_expand_label(hs_sec, b"s hs traffic", ch_sh_h, hash_len, hash_name),
            )

            # EncryptedExtensions
            ee_exts = bytearray()
            alpn_b = b"\x00\x03\x02h2"
            ee_exts.extend(struct.pack("!HH", EXT_ALPN, len(alpn_b)) + alpn_b)
            if not ech_accepted and self.reject_ech_with_retry is not None:
                ee_exts.extend(
                    struct.pack("!HH", EXT_ECH, len(self.reject_ech_with_retry))
                    + self.reject_ech_with_retry
                )
            ee_raw = _wrap_handshake(HS_ENCRYPTED_EXTENSIONS, struct.pack("!H", len(ee_exts)) + bytes(ee_exts))
            active_transcript.extend(ee_raw)

            # Certificate
            cert_der = self.inner_cert_der if ech_accepted else self.outer_cert_der
            sign_key = self.inner_key if ech_accepted else self.outer_key
            cert_entry = len(cert_der).to_bytes(3, "big") + cert_der + b"\x00\x00"
            cert_body = b"\x00" + len(cert_entry).to_bytes(3, "big") + cert_entry
            cert_raw = _wrap_handshake(HS_CERTIFICATE, cert_body)
            active_transcript.extend(cert_raw)

            # CertificateVerify
            cv_content = (
                (b"\x20" * 64)
                + b"TLS 1.3, server CertificateVerify\x00"
                + hashlib.new(hash_name, bytes(active_transcript)).digest()
            )
            sig = sign_key.sign(cv_content, ec.ECDSA(hashes.SHA256()))
            if self.tamper_cert_verify:
                sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
            cv_raw = _wrap_handshake(
                HS_CERTIFICATE_VERIFY,
                struct.pack("!HH", SIG_ECDSA_SECP256R1_SHA256, len(sig)) + sig,
            )
            active_transcript.extend(cv_raw)

            # Finished
            s_fin_key = tls13_expand_label(s_hs.secret, b"finished", b"", hash_len, hash_name)
            sf_mac = hmac.new(
                s_fin_key, hashlib.new(hash_name, bytes(active_transcript)).digest(), hash_name
            ).digest()
            if self.tamper_finished:
                sf_mac = bytes([sf_mac[0] ^ 0xFF]) + sf_mac[1:]
            sf_raw = _wrap_handshake(HS_FINISHED, sf_mac)
            active_transcript.extend(sf_raw)

            writer.write(s_hs.encrypt_record(CONTENT_TYPE_HANDSHAKE, ee_raw + cert_raw + cv_raw + sf_raw))
            await writer.drain()

            sf_hash = hashlib.new(hash_name, bytes(active_transcript)).digest()
            d2 = tls13_expand_label(
                hs_sec, b"derived", hashlib.new(hash_name, b"").digest(), hash_len, hash_name
            )
            master = hkdf_extract(d2, zeros, hash_name)
            c_app = _TrafficCipher.from_secret(
                self.cipher_suite,
                tls13_expand_label(master, b"c ap traffic", sf_hash, hash_len, hash_name),
            )
            s_app = _TrafficCipher.from_secret(
                self.cipher_suite,
                tls13_expand_label(master, b"s ap traffic", sf_hash, hash_len, hash_name),
            )

            # Read client Finished (or ech_required alert)
            while True:
                rh = await reader.readexactly(5)
                rb = await reader.readexactly(struct.unpack("!H", rh[3:5])[0])
                if rh[0] == CONTENT_TYPE_CHANGE_CIPHER_SPEC:
                    continue
                itype, pt = c_hs.decrypt_record(rh, rb)
                if itype == CONTENT_TYPE_ALERT:
                    return
                assert itype == CONTENT_TYPE_HANDSHAKE and pt[0] == HS_FINISHED
                break

            if self.send_nst_and_key_update:
                nst = _wrap_handshake(HS_NEW_SESSION_TICKET, b"\x00\x00\x00\x3c\x00\x00\x00\x01\x01a\x00\x04tick\x00\x00")
                ku = _wrap_handshake(HS_KEY_UPDATE, b"\x01")
                writer.write(s_app.encrypt_record(CONTENT_TYPE_HANDSHAKE, nst + ku))
                await writer.drain()
                s_app.rotate()

            # Echo application data (handling client KeyUpdate reply cleanly!)
            while True:
                rh = await reader.readexactly(5)
                rb = await reader.readexactly(struct.unpack("!H", rh[3:5])[0])
                itype, pt = c_app.decrypt_record(rh, rb)
                if itype == CONTENT_TYPE_HANDSHAKE and pt[0] == HS_KEY_UPDATE:
                    c_app.rotate()
                    continue
                if itype == CONTENT_TYPE_ALERT:
                    return
                if itype == CONTENT_TYPE_APPLICATION_DATA:
                    writer.write(s_app.encrypt_record(CONTENT_TYPE_APPLICATION_DATA, pt))
                    await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()


@pytest.mark.asyncio
async def test_tls13_ech_hrr_keyupdate_fragmentation_and_security() -> None:
    inner_ca, inner_der, _, inner_key = _make_signed_leaf(key_kind="ecdsa", dns_name="ech.panel.test")
    outer_ca, outer_der, _, outer_key = _make_signed_leaf(key_kind="ecdsa", dns_name="public.ech.test")
    assert isinstance(inner_key, ec.EllipticCurvePrivateKey)
    assert isinstance(outer_key, ec.EllipticCurvePrivateKey)
    combined_ca = inner_ca + b"\n" + outer_ca

    ech_raw, ech_sk = build_ech_config(config_id=7, public_name="public.ech.test")
    ech_list = wrap_ech_config_list(ech_raw)

    # 1. HRR (P-256 + cookie + HPKE seq=1, enc="") + AES-256-GCM-SHA384 + NewSessionTicket + KeyUpdate + 64 KiB payload
    srv_hrr = MockTLS13ECHServer(
        ech_sk=ech_sk,
        ech_cfg_raw=ech_raw,
        inner_cert_der=inner_der,
        inner_key=inner_key,
        outer_cert_der=outer_der,
        outer_key=outer_key,
        cipher_suite=TLS_AES_256_GCM_SHA384,
        force_hrr_p256=True,
        send_nst_and_key_update=True,
    )
    port_hrr = await srv_hrr.start()
    try:
        conn = await open_tls13_ech_connection(
            "127.0.0.1",
            port_hrr,
            real_host="ech.panel.test",
            ech_config_list=ech_list,
            root_certificates=combined_ca,
        )
        try:
            assert conn.ech_accepted is True
            assert conn.alpn_protocol == "h2"
            assert conn.cipher_suite == TLS_AES_256_GCM_SHA384
            # Send 64 KiB (> 4 records of 16 KiB) across KeyUpdate boundary!
            big_payload = os.urandom(65_536)
            await conn.write(big_payload)
            received = bytearray()
            while len(received) < len(big_payload):
                chunk = await asyncio.wait_for(conn.read(16_384), timeout=5.0)
                assert chunk
                received.extend(chunk)
            assert bytes(received) == big_payload
        finally:
            await conn.close()
    finally:
        await srv_hrr.close()

    # 2. ChaCha20-Poly1305 + ECH rejection returning authenticated retry_configs
    fresh_raw, _fresh_sk = build_ech_config(config_id=9, public_name="public.ech.test")
    fresh_list = wrap_ech_config_list(fresh_raw)
    srv_rej = MockTLS13ECHServer(
        ech_sk=ech_sk,
        ech_cfg_raw=ech_raw,
        inner_cert_der=inner_der,
        inner_key=inner_key,
        outer_cert_der=outer_der,
        outer_key=outer_key,
        cipher_suite=TLS_CHACHA20_POLY1305_SHA256,
        reject_ech_with_retry=fresh_list,
    )
    port_rej = await srv_rej.start()
    try:
        with pytest.raises(ECHRejectedError) as exc_info:
            await open_tls13_ech_connection(
                "127.0.0.1",
                port_rej,
                real_host="ech.panel.test",
                ech_config_list=ech_list,
                root_certificates=combined_ca,
            )
        assert exc_info.value.retry_configs == fresh_list

        # Untrusted outer CA MUST fail with TLS13CertificateError (NEVER trust retry_configs!)
        untrusted_ca, _, _, _ = _make_signed_leaf(key_kind="ecdsa", dns_name="other.test")
        with pytest.raises(TLS13CertificateError):
            await open_tls13_ech_connection(
                "127.0.0.1",
                port_rej,
                real_host="ech.panel.test",
                ech_config_list=ech_list,
                root_certificates=untrusted_ca,
            )
    finally:
        await srv_rej.close()

    # 3. Tampered CertificateVerify & Tampered Finished MAC MUST fail
    srv_bad_cv = MockTLS13ECHServer(
        ech_sk=ech_sk,
        ech_cfg_raw=ech_raw,
        inner_cert_der=inner_der,
        inner_key=inner_key,
        outer_cert_der=outer_der,
        outer_key=outer_key,
        tamper_cert_verify=True,
    )
    p_cv = await srv_bad_cv.start()
    try:
        with pytest.raises(TLS13CertificateError):
            await open_tls13_ech_connection(
                "127.0.0.1",
                p_cv,
                real_host="ech.panel.test",
                ech_config_list=ech_list,
                root_certificates=combined_ca,
            )
    finally:
        await srv_bad_cv.close()

    srv_bad_fin = MockTLS13ECHServer(
        ech_sk=ech_sk,
        ech_cfg_raw=ech_raw,
        inner_cert_der=inner_der,
        inner_key=inner_key,
        outer_cert_der=outer_der,
        outer_key=outer_key,
        tamper_finished=True,
    )
    p_fin = await srv_bad_fin.start()
    try:
        with pytest.raises(TLS13Error, match="Finished"):
            await open_tls13_ech_connection(
                "127.0.0.1",
                p_fin,
                real_host="ech.panel.test",
                ech_config_list=ech_list,
                root_certificates=combined_ca,
            )
    finally:
        await srv_bad_fin.close()


# ---------------------------------------------------------------------------
# 5. Config, Env, CLI, DoH ECH Cache & Upstream Isolation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ech_config_env_cli_doh_cache_and_upstream_isolation(tmp_path: Path) -> None:
    uid = generate_uuid()
    ech_raw, _ = build_ech_config(config_id=12, public_name="cloudflare-ech.com")
    ech_b64 = base64.b64encode(wrap_ech_config_list(ech_raw)).decode("ascii")

    # Defaults
    cfg = AgentConfig(server="status.818999.xyz:443", client_secret="sec", uuid=uid)
    cfg.validate()
    assert cfg.ech is True
    assert cfg.ech_config == ""

    # Invalid ech_config rejected
    for bad in ("not-base64!!!", base64.b64encode(b"\x00\x02\xaa\xbb").decode("ascii")):
        bad_cfg = AgentConfig(server="a.test:443", client_secret="sec", uuid=uid, ech_config=bad)
        with pytest.raises(ConfigValidationError):
            bad_cfg.validate()

    assert decode_ech_config_base64(ech_b64) == wrap_ech_config_list(ech_raw)

    # Env overlay
    env_cfg = AgentConfig.from_env(
        env={
            "NZ_SERVER": "status.818999.xyz:443",
            "NZ_CLIENT_SECRET": "sec",
            "NZ_UUID": uid,
            "NZ_ECH": "false",
            "NZ_ECH_CONFIG": ech_b64,
        }
    )
    assert env_cfg.ech is False
    assert env_cfg.ech_config == ech_b64

    # CLI flags
    parser = build_parser()
    args = parser.parse_args(
        [
            "--server",
            "status.818999.xyz:443",
            "--secret",
            "sec",
            "--uuid",
            uid,
            "--no-ech",
            "--ech-config",
            ech_b64,
        ]
    )
    cli_cfg = resolve_cli_config(args)
    assert cli_cfg.ech is False
    assert cli_cfg.ech_config == ech_b64

    # Upstream isolation: zero ECH keys in to_upstream_dict() and ReportConfig
    up = cli_cfg.to_upstream_dict()
    assert set(up.keys()) == set(UPSTREAM_CONFIG_KEYS)
    assert "ech" not in up and "ech_config" not in up
    assert "ech" in STEALTH_CONFIG_KEYS and "ech_config" in STEALTH_CONFIG_KEYS

    # Local save omits default ech/ech_config, preserves custom ones
    def_yml = tmp_path / "def.yml"
    save_config(cfg, def_yml)
    loaded_def = yaml.safe_load(def_yml.read_text(encoding="utf-8"))
    assert "ech" not in loaded_def and "ech_config" not in loaded_def

    cust_yml = tmp_path / "cust.yml"
    save_config(cli_cfg, cust_yml)
    loaded_cust = yaml.safe_load(cust_yml.read_text(encoding="utf-8"))
    assert loaded_cust["ech"] is False
    assert loaded_cust["ech_config"] == ech_b64
    reloaded = load_config(cust_yml, env={})
    assert reloaded.ech is False and reloaded.ech_config == ech_b64

    # ApplyConfig preserves ech & ech_config
    active = cli_cfg.clone()
    active.reload_delay = 0.05

    async def _noop_save(_c: AgentConfig) -> None:
        pass

    async def _swap(nc: AgentConfig) -> None:
        nonlocal active
        active = nc

    mgr = ConfigReloadManager(lambda: active, _noop_save, _swap)
    rep = await mgr.handle_report_config(TaskRequest(id=1, type=TaskType.REPORT_CONFIG))
    assert rep.successful is True
    rep_obj = json.loads(rep.data)
    assert "ech" not in rep_obj and "ech_config" not in rep_obj

    ap = await mgr.handle_apply_config(
        TaskRequest(
            id=2,
            type=TaskType.APPLY_CONFIG,
            data=json.dumps({"report_delay": 2, "ech": True, "ech_config": ""}),
        )
    )
    assert ap.successful is True
    await asyncio.sleep(0.12)
    assert active.report_delay == 2
    assert active.ech is False
    assert active.ech_config == ech_b64

    # DoHResolver bypass & update_ech_config_cache / invalidate
    res = DoHResolver()
    assert await res.resolve_ech_config("127.0.0.1") is None
    assert await res.resolve_ech_config("localhost") is None
    res.update_ech_config_cache("ech.panel.test", wrap_ech_config_list(ech_raw))
    assert await res.resolve_ech_config("ech.panel.test") == wrap_ech_config_list(ech_raw)
    res.invalidate("ech.panel.test")
    assert "ech.panel.test" not in res._ech_override_cache

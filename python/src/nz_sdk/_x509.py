"""Minimal zero-dependency ASN.1 DER X.509 certificate parser.

Used for:
- Extracting ``Issuer.CommonName`` and ``NotAfter`` UTC timestamp for ``HTTPGet``
  even when inspecting self-signed or expired TLS certificates.
- Extracting DNS/IP SANs or Subject CN for ``insecure_tls`` gRPC target override.
"""

from __future__ import annotations

import ipaddress
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone

_OID_COMMON_NAME = "2.5.4.3"
_OID_SAN = "2.5.29.17"


class CertificateHostnameMismatchError(ssl.SSLCertVerificationError):
    """Raised when a peer certificate does not match the expected real hostname/IP."""


@dataclass
class ParsedCertInfo:
    issuer_cn: str = ""
    subject_cn: str = ""
    not_after: datetime | None = None
    dns_sans: list[str] = field(default_factory=list)
    ip_sans: list[str] = field(default_factory=list)


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("unexpected end of DER data")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("truncated DER length")
    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_bytes = first_len & 0x7F
        if num_bytes == 0 or offset + num_bytes > len(data):
            raise ValueError("invalid DER length encoding")
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        offset += num_bytes
    end = offset + length
    if end > len(data):
        raise ValueError("DER value extends past end of buffer")
    return tag, data[offset:end], end


def _iter_children(data: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(data):
        tag, val, pos = _read_tlv(data, pos)
        out.append((tag, val))
    return out


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    first = raw[0]
    parts = [first // 40, first % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def _extract_cn_from_name(name_der: bytes) -> str:
    for rdn_tag, rdn_val in _iter_children(name_der):
        if rdn_tag != 0x31:  # SET
            continue
        for atv_tag, atv_val in _iter_children(rdn_val):
            if atv_tag != 0x30:  # SEQUENCE
                continue
            children = _iter_children(atv_val)
            if len(children) >= 2 and children[0][0] == 0x06:
                oid = _decode_oid(children[0][1])
                if oid == _OID_COMMON_NAME:
                    val_tag, val_bytes = children[1]
                    if val_tag == 0x1E:  # BMPString (UTF-16BE)
                        return val_bytes.decode("utf-16-be", errors="replace")
                    return val_bytes.decode("utf-8", errors="replace")
    return ""


def _decode_asn1_time(tag: int, raw: bytes) -> datetime | None:
    text = raw.decode("ascii", errors="replace").strip()
    if tag == 0x17:  # UTCTime: YYMMDDHHMMSSZ
        if text.endswith("Z") and len(text) == 13:
            yy = int(text[0:2], 10)
            year = 2000 + yy if yy < 50 else 1900 + yy
            return datetime(
                year,
                int(text[2:4], 10),
                int(text[4:6], 10),
                int(text[6:8], 10),
                int(text[8:10], 10),
                int(text[10:12], 10),
                tzinfo=timezone.utc,
            )
    elif tag == 0x18 and text.endswith("Z") and len(text) >= 15:  # GeneralizedTime: YYYYMMDDHHMMSSZ
        return datetime(
            int(text[0:4], 10),
            int(text[4:6], 10),
            int(text[6:8], 10),
            int(text[8:10], 10),
            int(text[10:12], 10),
            int(text[12:14], 10),
            tzinfo=timezone.utc,
        )
    return None


def _extract_sans(extensions_der: bytes) -> tuple[list[str], list[str]]:
    dns_sans: list[str] = []
    ip_sans: list[str] = []
    outer = _iter_children(extensions_der)
    if not outer or outer[0][0] != 0x30:
        return dns_sans, ip_sans
    for ext_tag, ext_val in _iter_children(outer[0][1]):
        if ext_tag != 0x30:
            continue
        fields = _iter_children(ext_val)
        if len(fields) < 2 or fields[0][0] != 0x06:
            continue
        if _decode_oid(fields[0][1]) != _OID_SAN:
            continue
        # extnValue is OCTET STRING (may be index 1 or 2 if critical BOOLEAN is present)
        octet_bytes = None
        for f_tag, f_val in fields[1:]:
            if f_tag == 0x04:
                octet_bytes = f_val
                break
        if octet_bytes is None:
            continue
        san_seq = _iter_children(octet_bytes)
        if not san_seq or san_seq[0][0] != 0x30:
            continue
        for gn_tag, gn_val in _iter_children(san_seq[0][1]):
            if gn_tag == 0x82:  # dNSName [2] IA5String
                dns_sans.append(gn_val.decode("ascii", errors="replace"))
            elif gn_tag == 0x87 and len(gn_val) in (4, 16):  # iPAddress [7] OCTET STRING
                ip_sans.append(str(ipaddress.ip_address(gn_val)))
    return dns_sans, ip_sans


def parse_der_certificate(der_bytes: bytes) -> ParsedCertInfo:
    """Parse Issuer CN, Subject CN, NotAfter UTC, and SANs from an X.509 DER cert."""
    info = ParsedCertInfo()
    try:
        top_tag, cert_val, _ = _read_tlv(der_bytes, 0)
        if top_tag != 0x30:
            return info
        cert_children = _iter_children(cert_val)
        if not cert_children or cert_children[0][0] != 0x30:
            return info
        tbs_children = _iter_children(cert_children[0][1])
        idx = 0
        # Optional [0] EXPLICIT version
        if idx < len(tbs_children) and tbs_children[idx][0] == 0xA0:
            idx += 1
        # serialNumber, signature, issuer, validity, subject
        # offsets from idx: 0=serial, 1=sigAlg, 2=issuer, 3=validity, 4=subject
        if idx + 4 >= len(tbs_children):
            return info

        issuer_tag, issuer_val = tbs_children[idx + 2]
        if issuer_tag == 0x30:
            info.issuer_cn = _extract_cn_from_name(issuer_val)

        validity_tag, validity_val = tbs_children[idx + 3]
        if validity_tag == 0x30:
            val_items = _iter_children(validity_val)
            if len(val_items) >= 2:
                info.not_after = _decode_asn1_time(val_items[1][0], val_items[1][1])

        subject_tag, subject_val = tbs_children[idx + 4]
        if subject_tag == 0x30:
            info.subject_cn = _extract_cn_from_name(subject_val)

        # Look for [3] EXPLICIT extensions
        for ext_tag, ext_val in tbs_children[idx + 5 :]:
            if ext_tag == 0xA3:
                info.dns_sans, info.ip_sans = _extract_sans(ext_val)
                break
    except Exception:
        pass
    return info


def format_go_utc_time(dt: datetime) -> str:
    """Format a datetime in exact Go ``time.Time.UTC().String()`` layout.

    Nezha server parses ``NotAfter`` strictly with Go layout
    ``"2006-01-02 15:04:05 -0700 MST"``.
    """
    utc_dt = dt.astimezone(timezone.utc)
    return utc_dt.strftime("%Y-%m-%d %H:%M:%S +0000 UTC")


def _normalize_dns_name(name: str) -> str:
    stripped = name.strip().rstrip(".")
    if not stripped:
        return ""
    try:
        return stripped.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return stripped.lower()


def _dnsname_matches(pattern: str, hostname: str) -> bool:
    """Match a DNS SAN/CN *pattern* against normalized *hostname* per RFC 6125."""
    pat = _normalize_dns_name(pattern)
    host = _normalize_dns_name(hostname)
    if not pat or not host:
        return False
    if "*" not in pat:
        return pat == host

    # RFC 6125 wildcard rules:
    # - Only a single '*' occupying the entire leftmost label ('*.domain.tld')
    # - Pattern must have at least 3 labels (never '*' or '*.tld')
    # - Matches exactly one non-empty leftmost label
    if not pat.startswith("*.") or pat.count("*") != 1:
        return False
    pat_labels = pat.split(".")
    host_labels = host.split(".")
    if len(pat_labels) < 3 or len(host_labels) != len(pat_labels):
        return False
    return bool(host_labels[0]) and host_labels[1:] == pat_labels[1:]


def verify_cert_hostname(der_bytes: bytes, expected_host: str) -> None:
    """Verify peer certificate DER against *expected_host* per RFC 6125.

    Raises :class:`CertificateHostnameMismatchError` if the certificate does not
    cover *expected_host*.
    """
    if not der_bytes:
        raise CertificateHostnameMismatchError("peer certificate is empty")
    host = expected_host.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host:
        raise CertificateHostnameMismatchError("expected hostname is empty")

    info = parse_der_certificate(der_bytes)

    # IP literal: match ONLY against IP SANs (never CN)
    try:
        expected_ip = ipaddress.ip_address(host)
    except ValueError:
        expected_ip = None

    if expected_ip is not None:
        for ip_san in info.ip_sans:
            try:
                if ipaddress.ip_address(ip_san) == expected_ip:
                    return
            except ValueError:
                continue
        raise CertificateHostnameMismatchError(
            f"certificate IP SANs {info.ip_sans!r} do not match expected IP {host!r}"
        )

    # DNS hostname: if DNS SANs exist, match ONLY against DNS SANs (RFC 6125)
    if info.dns_sans:
        for dns_san in info.dns_sans:
            if _dnsname_matches(dns_san, host):
                return
        raise CertificateHostnameMismatchError(
            f"certificate DNS SANs {info.dns_sans!r} do not match expected host {host!r}"
        )

    # If IP SANs exist without DNS SANs, do not fall back to CN for a DNS name
    if info.ip_sans:
        raise CertificateHostnameMismatchError(
            f"certificate has only IP SANs {info.ip_sans!r} and no DNS SAN for {host!r}"
        )

    # Fallback to Subject CommonName only when no SAN entries exist
    if info.subject_cn and _dnsname_matches(info.subject_cn, host):
        return

    raise CertificateHostnameMismatchError(
        f"certificate subject CN {info.subject_cn!r} does not match expected host {host!r}"
    )

"""Pure-Python stdlib ASN.1 DER X.509 certificate parser for TLS inspection."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

_OID_DN_LABELS: Dict[str, str] = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
}

_OID_SIG_ALGS: Dict[str, str] = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassaPss",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

_OID_EC_CURVE_BITS: Dict[str, int] = {
    "1.2.840.10045.3.1.7": 256,  # prime256v1 / secp256r1
    "1.3.132.0.34": 384,         # secp384r1
    "1.3.132.0.35": 521,         # secp521r1
}

_WEAK_SIG_ALGS = frozenset(
    {
        "md5WithRSAEncryption",
        "sha1WithRSAEncryption",
        "ecdsa-with-SHA1",
    }
)


@dataclass
class Asn1Node:
    tag_class: int
    constructed: bool
    tag_number: int
    raw_value: bytes
    children: List["Asn1Node"] = field(default_factory=list)


@dataclass
class ParsedCertificate:
    version: int
    serial_number: str
    signature_algorithm: str
    weak_signature: bool
    issuer: str
    issuer_fields: Dict[str, str]
    subject: str
    subject_fields: Dict[str, str]
    is_self_signed: bool
    not_before: datetime
    not_after: datetime
    days_remaining: int
    is_expired: bool
    public_key_algorithm: str
    public_key_bits: Optional[int]
    san_dns_names: List[str]
    ocsp_urls: List[str]
    ca_issuer_urls: List[str]
    sha256_fingerprint: str


def _parse_tlv(data: bytes, offset: int = 0) -> Tuple[Asn1Node, int]:
    if offset >= len(data):
        raise ValueError("Truncated ASN.1 DER data")

    first = data[offset]
    tag_class = (first >> 6) & 0x03
    constructed = bool(first & 0x20)
    tag_number = first & 0x1F
    idx = offset + 1

    if tag_number == 0x1F:
        tag_number = 0
        while True:
            if idx >= len(data):
                raise ValueError("Truncated ASN.1 high-tag-number")
            b = data[idx]
            idx += 1
            tag_number = (tag_number << 7) | (b & 0x7F)
            if not (b & 0x80):
                break

    if idx >= len(data):
        raise ValueError("Truncated ASN.1 length")
    len_byte = data[idx]
    idx += 1

    if len_byte < 0x80:
        length = len_byte
    else:
        num_octets = len_byte & 0x7F
        if num_octets == 0 or idx + num_octets > len(data):
            raise ValueError("Unsupported or truncated ASN.1 length")
        length = int.from_bytes(data[idx : idx + num_octets], "big")
        idx += num_octets

    end = idx + length
    if end > len(data):
        raise ValueError("ASN.1 value exceeds buffer")

    raw_value = data[idx:end]
    children: List[Asn1Node] = []
    if constructed:
        pos = 0
        while pos < len(raw_value):
            child, pos = _parse_tlv(raw_value, pos)
            children.append(child)

    return Asn1Node(tag_class, constructed, tag_number, raw_value, children), end


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    first = raw[0]
    arcs = [first // 40, first % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(val)
            val = 0
    return ".".join(str(a) for a in arcs)


def _decode_text(node: Asn1Node) -> str:
    if node.tag_number == 30:  # BMPString
        return node.raw_value.decode("utf-16-be", errors="replace")
    return node.raw_value.decode("utf-8", errors="replace")


def _decode_name(name_node: Asn1Node) -> Tuple[Dict[str, str], str]:
    fields: Dict[str, str] = {}
    parts: List[str] = []
    for rdn in name_node.children:
        for atv in rdn.children:
            if len(atv.children) < 2:
                continue
            oid = _decode_oid(atv.children[0].raw_value)
            val = _decode_text(atv.children[1]).strip()
            label = _OID_DN_LABELS.get(oid, oid)
            fields[label] = val
            parts.append(f"{label}={val}")
    return fields, ", ".join(parts)


def _decode_asn1_time(node: Asn1Node) -> datetime:
    text = node.raw_value.decode("ascii", errors="strict").strip()
    if node.tag_number == 23:  # UTCTime
        yy = int(text[0:2])
        year = 1900 + yy if yy >= 50 else 2000 + yy
        rest = text[2:]
        if rest.endswith("Z"):
            rest = rest[:-1]
        fmt = "%m%d%H%M%S" if len(rest) == 10 else "%m%d%H%M"
        parsed = datetime.strptime(rest, fmt).replace(year=year, tzinfo=timezone.utc)
        return parsed
    if node.tag_number == 24:  # GeneralizedTime
        clean = text.rstrip("Z")
        if "." in clean:
            clean = clean.split(".", 1)[0]
        return datetime.strptime(clean, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    raise ValueError(f"Unsupported ASN.1 time tag {node.tag_number}")


def _decode_public_key_info(spki: Asn1Node) -> Tuple[str, Optional[int]]:
    if len(spki.children) < 2:
        return "UNKNOWN", None
    alg_seq = spki.children[0]
    alg_oid = _decode_oid(alg_seq.children[0].raw_value) if alg_seq.children else ""
    bit_str = spki.children[1].raw_value
    key_bytes = bit_str[1:] if len(bit_str) > 1 else b""

    if alg_oid == "1.2.840.113549.1.1.1":  # RSA
        try:
            rsa_seq, _ = _parse_tlv(key_bytes, 0)
            modulus_bytes = rsa_seq.children[0].raw_value
            modulus_int = int.from_bytes(modulus_bytes, "big")
            return "RSA", modulus_int.bit_length()
        except Exception:
            return "RSA", None

    if alg_oid == "1.2.840.10045.2.1":  # EC
        bits: Optional[int] = None
        if len(alg_seq.children) >= 2 and alg_seq.children[1].tag_number == 6:
            curve_oid = _decode_oid(alg_seq.children[1].raw_value)
            bits = _OID_EC_CURVE_BITS.get(curve_oid)
        if bits is None and key_bytes:
            # Uncompressed EC point: 0x04 || X || Y
            if key_bytes[0] == 0x04 and len(key_bytes) > 1:
                coord_len = (len(key_bytes) - 1) // 2
                bits = coord_len * 8
        return "EC", bits

    if alg_oid == "1.3.101.112":
        return "Ed25519", 256
    if alg_oid == "1.3.101.113":
        return "Ed448", 448

    return alg_oid or "UNKNOWN", None


def _parse_extensions(
    ext_wrapper: Asn1Node,
) -> Tuple[List[str], List[str], List[str]]:
    san_dns: List[str] = []
    ocsp_urls: List[str] = []
    ca_issuer_urls: List[str] = []

    if not ext_wrapper.children:
        return san_dns, ocsp_urls, ca_issuer_urls
    ext_seq = ext_wrapper.children[0]
    for ext in ext_seq.children:
        if len(ext.children) < 2:
            continue
        oid = _decode_oid(ext.children[0].raw_value)
        octets_node = ext.children[-1]
        if octets_node.tag_number != 4:
            continue
        if oid == "2.5.29.17":  # SubjectAltName
            try:
                san_seq, _ = _parse_tlv(octets_node.raw_value, 0)
                for item in san_seq.children:
                    # Context-specific tag [2] = dNSName
                    if item.tag_class == 2 and item.tag_number == 2:
                        name = item.raw_value.decode("ascii", errors="replace").strip().lower()
                        if name and name not in san_dns:
                            san_dns.append(name)
            except Exception:
                pass
        elif oid == "1.3.6.1.5.5.7.1.1":  # AuthorityInfoAccess
            try:
                aia_seq, _ = _parse_tlv(octets_node.raw_value, 0)
                for access_desc in aia_seq.children:
                    if len(access_desc.children) < 2:
                        continue
                    method_oid = _decode_oid(access_desc.children[0].raw_value)
                    loc_node = access_desc.children[1]
                    if loc_node.tag_class == 2 and loc_node.tag_number == 6:
                        uri = loc_node.raw_value.decode("ascii", errors="replace").strip()
                        if method_oid == "1.3.6.1.5.5.7.48.1" and uri not in ocsp_urls:
                            ocsp_urls.append(uri)
                        elif method_oid == "1.3.6.1.5.5.7.48.2" and uri not in ca_issuer_urls:
                            ca_issuer_urls.append(uri)
            except Exception:
                pass

    return san_dns, ocsp_urls, ca_issuer_urls


def parse_x509_der(
    der_bytes: bytes,
    now: Optional[datetime] = None,
) -> ParsedCertificate:
    """Parse an X.509 DER-encoded certificate into structured security metadata."""
    if not der_bytes:
        raise ValueError("Empty certificate DER bytes")

    root, _ = _parse_tlv(der_bytes, 0)
    if len(root.children) < 3:
        raise ValueError("Invalid X.509 Certificate structure")

    tbs = root.children[0]
    sig_alg_node = root.children[1]
    sig_oid = _decode_oid(sig_alg_node.children[0].raw_value) if sig_alg_node.children else ""
    sig_alg = _OID_SIG_ALGS.get(sig_oid, sig_oid or "UNKNOWN")
    weak_sig = sig_alg in _WEAK_SIG_ALGS or "md5" in sig_alg.lower() or "sha1" in sig_alg.lower()

    idx = 0
    version = 1
    if tbs.children and tbs.children[0].tag_class == 2 and tbs.children[0].tag_number == 0:
        ver_int = int.from_bytes(tbs.children[0].children[0].raw_value, "big")
        version = ver_int + 1
        idx = 1

    serial_bytes = tbs.children[idx].raw_value
    serial_number = serial_bytes.hex().upper()
    idx += 2  # skip serial + tbs.signature

    issuer_fields, issuer_str = _decode_name(tbs.children[idx])
    idx += 1

    validity_node = tbs.children[idx]
    not_before = _decode_asn1_time(validity_node.children[0])
    not_after = _decode_asn1_time(validity_node.children[1])
    idx += 1

    subject_fields, subject_str = _decode_name(tbs.children[idx])
    idx += 1

    pk_alg, pk_bits = _decode_public_key_info(tbs.children[idx])
    idx += 1

    san_dns: List[str] = []
    ocsp_urls: List[str] = []
    ca_issuer_urls: List[str] = []
    for extra in tbs.children[idx:]:
        if extra.tag_class == 2 and extra.tag_number == 3:
            san_dns, ocsp_urls, ca_issuer_urls = _parse_extensions(extra)

    ref_now = now or datetime.now(timezone.utc)
    delta_seconds = (not_after - ref_now).total_seconds()
    days_remaining = int(delta_seconds // 86400)
    is_expired = ref_now > not_after or ref_now < not_before
    is_self_signed = bool(issuer_str and subject_str and issuer_str == subject_str)

    fingerprint = hashlib.sha256(der_bytes).hexdigest().upper()

    return ParsedCertificate(
        version=version,
        serial_number=serial_number,
        signature_algorithm=sig_alg,
        weak_signature=weak_sig,
        issuer=issuer_str,
        issuer_fields=issuer_fields,
        subject=subject_str,
        subject_fields=subject_fields,
        is_self_signed=is_self_signed,
        not_before=not_before.isoformat(),
        not_after=not_after.isoformat(),
        days_remaining=days_remaining,
        is_expired=is_expired,
        public_key_algorithm=pk_alg,
        public_key_bits=pk_bits,
        san_dns_names=san_dns,
        ocsp_urls=ocsp_urls,
        ca_issuer_urls=ca_issuer_urls,
        sha256_fingerprint=fingerprint,
    )

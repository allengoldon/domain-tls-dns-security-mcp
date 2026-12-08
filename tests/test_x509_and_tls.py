"""Unit tests for pure-Python ASN.1 DER X.509 parser and TLS socket probe."""

from __future__ import annotations

import ssl
import unittest
from datetime import datetime, timezone
from unittest import mock

from src.tls_probe import probe_tls_socket
from src.x509 import parse_x509_der


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(payload)) + payload


def _seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def _set(*items: bytes) -> bytes:
    return _tlv(0x31, b"".join(items))


def _oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for arc in parts[2:]:
        if arc == 0:
            out.append(0)
        else:
            chunks = []
            while arc:
                chunks.append(arc & 0x7F)
                arc >>= 7
            chunks.reverse()
            for i, c in enumerate(chunks):
                out.append(c | (0x80 if i < len(chunks) - 1 else 0))
    return _tlv(0x06, bytes(out))


def _utf8(text: str) -> bytes:
    return _tlv(0x0C, text.encode("utf-8"))


def _utctime(ts: str) -> bytes:
    return _tlv(0x17, ts.encode("ascii"))


def _integer(val: int) -> bytes:
    if val == 0:
        return _tlv(0x02, b"\x00")
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _tlv(0x02, raw)


def _bit_string(payload: bytes) -> bytes:
    return _tlv(0x03, b"\x00" + payload)


def _octet_string(payload: bytes) -> bytes:
    return _tlv(0x04, payload)


def build_synthetic_x509_der(
    cn: str = "example.com",
    issuer_cn: str = "DigiCert Global G2",
    issuer_org: str = "Example CA Org",
    subject_org: str = "Example Corp",
    not_before: str = "260101000000Z",
    not_after: str = "270601000000Z",
    san_names: tuple = ("example.com", "www.example.com"),
    sig_oid: str = "1.2.840.113549.1.1.11",
) -> bytes:
    """Build a valid synthetic X.509 v3 DER certificate using pure Python."""
    version_ctx = _tlv(0xA0, _integer(2))  # v3
    serial = _integer(0x123456789ABCDEF)
    sig_alg = _seq(_oid(sig_oid), _tlv(0x05, b""))

    issuer = _seq(
        _set(_seq(_oid("2.5.4.10"), _utf8(issuer_org))),
        _set(_seq(_oid("2.5.4.3"), _utf8(issuer_cn))),
    )
    validity = _seq(_utctime(not_before), _utctime(not_after))
    subject = _seq(
        _set(_seq(_oid("2.5.4.10"), _utf8(subject_org))),
        _set(_seq(_oid("2.5.4.3"), _utf8(cn))),
    )

    # RSA-2048 SubjectPublicKeyInfo (2048-bit modulus)
    modulus_2048 = (1 << 2047) | 12345
    rsa_pub = _seq(_integer(modulus_2048), _integer(65537))
    spki = _seq(_seq(_oid("1.2.840.113549.1.1.1"), _tlv(0x05, b"")), _bit_string(rsa_pub))

    # SAN extension (2.5.29.17)
    san_items = b"".join(_tlv(0x82, name.encode("ascii")) for name in san_names)
    san_ext = _seq(_oid("2.5.29.17"), _octet_string(_seq(san_items)))

    # AIA extension (1.3.6.1.5.5.7.1.1) with OCSP
    ocsp_desc = _seq(
        _oid("1.3.6.1.5.5.7.48.1"),
        _tlv(0x86, b"http://ocsp.example-ca.test"),
    )
    aia_ext = _seq(_oid("1.3.6.1.5.5.7.1.1"), _octet_string(_seq(ocsp_desc)))

    extensions_ctx = _tlv(0xA3, _seq(san_ext, aia_ext))

    tbs = _seq(
        version_ctx,
        serial,
        sig_alg,
        issuer,
        validity,
        subject,
        spki,
        extensions_ctx,
    )
    return _seq(tbs, sig_alg, _bit_string(b"\xAA\xBB\xCC\xDD"))


class _FakeSSLSocket:
    def __init__(self, der: bytes, version: str = "TLSv1.3", cipher=("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)) -> None:
        self._der = der
        self._version = version
        self._cipher = cipher

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def version(self) -> str:
        return self._version

    def cipher(self):
        return self._cipher

    def selected_alpn_protocol(self) -> str:
        return "h2"

    def getpeercert(self, binary_form: bool = False):
        if binary_form:
            return self._der
        return {}


class _FakeRawSocket:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def settimeout(self, t):
        pass


class TestX509AndTlsProbe(unittest.TestCase):
    def test_parse_synthetic_x509_der(self) -> None:
        der = build_synthetic_x509_der()
        now = datetime(2026, 12, 8, 0, 0, 0, tzinfo=timezone.utc)
        parsed = parse_x509_der(der, now=now)

        self.assertEqual(parsed.version, 3)
        self.assertEqual(parsed.serial_number, "0123456789ABCDEF")
        self.assertEqual(parsed.signature_algorithm, "sha256WithRSAEncryption")
        self.assertFalse(parsed.weak_signature)
        self.assertIn("CN=DigiCert Global G2", parsed.issuer)
        self.assertIn("CN=example.com", parsed.subject)
        self.assertFalse(parsed.is_self_signed)
        self.assertFalse(parsed.is_expired)
        self.assertGreater(parsed.days_remaining, 150)
        self.assertEqual(parsed.public_key_algorithm, "RSA")
        self.assertEqual(parsed.public_key_bits, 2048)
        self.assertEqual(parsed.san_dns_names, ["example.com", "www.example.com"])
        self.assertEqual(parsed.ocsp_urls, ["http://ocsp.example-ca.test"])
        self.assertEqual(len(parsed.sha256_fingerprint), 64)

    def test_parse_expired_self_signed_weak_sig_cert(self) -> None:
        der = build_synthetic_x509_der(
            cn="self.example.com",
            issuer_cn="self.example.com",
            issuer_org="Self Org",
            subject_org="Self Org",
            not_before="240101000000Z",
            not_after="250101000000Z",
            sig_oid="1.2.840.113549.1.1.5",  # sha1WithRSAEncryption
        )
        now = datetime(2026, 12, 8, 0, 0, 0, tzinfo=timezone.utc)
        parsed = parse_x509_der(der, now=now)
        self.assertTrue(parsed.is_self_signed)
        self.assertTrue(parsed.is_expired)
        self.assertLess(parsed.days_remaining, 0)
        self.assertTrue(parsed.weak_signature)
        self.assertEqual(parsed.signature_algorithm, "sha1WithRSAEncryption")

    def test_probe_tls_socket_verified_and_untrusted_fallback(self) -> None:
        der_valid = build_synthetic_x509_der()
        now = datetime(2026, 12, 8, 0, 0, 0, tzinfo=timezone.utc)

        class VerifiedCtx:
            def wrap_socket(self, sock, server_hostname=None):
                return _FakeSSLSocket(der_valid)

        with mock.patch("src.tls_probe._build_verified_ssl_context", return_value=VerifiedCtx()):
            res = probe_tls_socket(
                "example.com",
                ["93.184.216.34"],
                now=now,
                socket_connector=lambda addr, timeout=None: _FakeRawSocket(),
            )

        self.assertTrue(res.reachable)
        self.assertTrue(res.chain_verified)
        self.assertTrue(res.hostname_matched)
        self.assertEqual(res.tls_version, "TLSv1.3")
        self.assertEqual(res.cipher_suite, "TLS_AES_256_GCM_SHA384")
        self.assertEqual(res.cipher_bits, 256)
        self.assertEqual(res.alpn_protocol, "h2")
        self.assertEqual(res.connected_ip, "93.184.216.34")

        # Now simulate SSLCertVerificationError -> fallback inspects expired cert
        der_expired = build_synthetic_x509_der(
            not_before="230101000000Z",
            not_after="240101000000Z",
        )

        class FailingVerifiedCtx:
            def wrap_socket(self, sock, server_hostname=None):
                raise ssl.SSLCertVerificationError("certificate has expired")

        class UnverifiedCtx:
            def wrap_socket(self, sock, server_hostname=None):
                return _FakeSSLSocket(der_expired, version="TLSv1.2")

        with mock.patch("src.tls_probe._build_verified_ssl_context", return_value=FailingVerifiedCtx()):
            with mock.patch("src.tls_probe._build_unverified_ssl_context", return_value=UnverifiedCtx()):
                res2 = probe_tls_socket(
                    "example.com",
                    ["93.184.216.34"],
                    now=now,
                    socket_connector=lambda addr, timeout=None: _FakeRawSocket(),
                )

        self.assertTrue(res2.reachable)
        self.assertFalse(res2.chain_verified)
        self.assertTrue(res2.is_expired)
        self.assertIn("expired", res2.verify_error or "")
        self.assertEqual(res2.tls_version, "TLSv1.2")


if __name__ == "__main__":
    unittest.main()

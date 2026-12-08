"""Unit tests for DoH DNS client (SPF/DMARC/DKIM/BIMI/CAA/MX) and HTTP header probe."""

from __future__ import annotations

import urllib.parse
import unittest

from src.doh_client import DoHClient, parse_caa_rdata, parse_mx_rdata, parse_txt_rdata
from src.http_headers import probe_http_security_headers


class _FakeHttpResponse:
    def __init__(self, status: int, headers: list) -> None:
        self.status = status
        self._headers = headers

    def getheaders(self):
        return self._headers

    def read(self, n: int = -1) -> bytes:
        return b"ok"


class _FakeHttpsConn:
    def __init__(self, responses):
        self._responses = responses
        self._last_req = None

    def request(self, method, path, headers=None):
        self._last_req = (method, path, headers)

    def getresponse(self):
        return self._responses.pop(0)

    def close(self):
        pass


class TestDnsAndHttpHeaders(unittest.TestCase):
    def test_txt_mx_and_caa_parsers(self) -> None:
        self.assertEqual(
            parse_txt_rdata('"v=DKIM1; k=rsa; " "p=MIIBIjAN"'),
            "v=DKIM1; k=rsa; p=MIIBIjAN",
        )
        self.assertEqual(
            parse_mx_rdata("10 aspmx.l.google.com."),
            {"priority": 10, "exchange": "aspmx.l.google.com"},
        )
        self.assertEqual(
            parse_caa_rdata('0 issue "letsencrypt.org"'),
            {"flags": 0, "tag": "issue", "value": "letsencrypt.org"},
        )
        # RFC 3597 wire hex for: flags=0, tag='issue' (5), val='pki.goog'
        wire = bytes([0, 5]) + b"issue" + b"pki.goog"
        rfc3597 = f"\\# {len(wire)} {wire.hex()}"
        self.assertEqual(
            parse_caa_rdata(rfc3597),
            {"flags": 0, "tag": "issue", "value": "pki.goog"},
        )

    def test_doh_client_failover_and_full_record_parsing(self) -> None:
        def fake_get_json(url: str):
            parsed = urllib.parse.urlparse(url)
            qs = urllib.parse.parse_qs(parsed.query)
            qname = qs["name"][0]
            qtype = qs["type"][0]

            if parsed.hostname == "cloudflare-dns.com":
                raise RuntimeError("Simulated Cloudflare DoH transient 503")

            if qname == "example.com" and qtype == "A":
                return {"Status": 0, "AD": True, "Answer": [{"type": 1, "data": "93.184.216.34"}]}
            if qname == "example.com" and qtype == "AAAA":
                return {"Status": 0, "AD": True, "Answer": [{"type": 28, "data": "2606:2800:220:1:248:1893:25c8:1946"}]}
            if qname == "example.com" and qtype == "MX":
                return {"Status": 0, "AD": True, "Answer": [{"type": 15, "data": "10 mail.example.com."}]}
            if qname == "example.com" and qtype == "TXT":
                return {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": '"v=spf1 include:_spf.example.com -all"'}]}
            if qname == "example.com" and qtype == "CAA":
                return {"Status": 0, "AD": True, "Answer": [{"type": 257, "data": '0 issue "digicert.com"'}]}
            if qname == "_dmarc.example.com" and qtype == "TXT":
                return {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": '"v=DMARC1; p=reject; rua=mailto:dmarc@security.example.com"'}]}
            if qname == "default._bimi.example.com" and qtype == "TXT":
                return {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": '"v=BIMI1; l=https://example.com/logo.svg"'}]}
            if qname == "google._domainkey.example.com" and qtype == "TXT":
                return {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": '"v=DKIM1; k=rsa; p=ABC123"'}]}
            if qname == "s1._domainkey.example.com" and qtype == "TXT":
                return {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": '"v=DKIM1; p="'}]}
            return {"Status": 3, "AD": True}

        client = DoHClient(
            primary_provider="cloudflare",
            dns_resolver=lambda h, p: ["8.8.8.8"],
            http_get_json=fake_get_json,
        )
        dns_res = client.probe_domain_dns("example.com", dkim_selectors=("google", "s1"))

        self.assertEqual(dns_res.doh_provider_used, "google")
        self.assertTrue(dns_res.dnssec_ad)
        self.assertEqual(dns_res.a_records, ["93.184.216.34"])
        self.assertEqual(dns_res.spf_records, ["v=spf1 include:_spf.example.com -all"])
        self.assertEqual(dns_res.dmarc_records, ["v=DMARC1; p=reject; rua=mailto:dmarc@security.example.com"])
        self.assertEqual(dns_res.bimi_records, ["v=BIMI1; l=https://example.com/logo.svg"])
        self.assertEqual(dns_res.caa_records, [{"flags": 0, "tag": "issue", "value": "digicert.com"}])
        self.assertEqual(len(dns_res.dkim_records), 2)
        self.assertTrue(dns_res.dkim_records[0]["has_public_key"])
        self.assertTrue(dns_res.dkim_records[1]["revoked"])

    def test_http_headers_probe_and_ssrf_redirect_block(self) -> None:
        responses = [
            _FakeHttpResponse(301, [("Location", "https://www.example.com/")]),
            _FakeHttpResponse(
                200,
                [
                    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload"),
                    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("X-Frame-Options", "DENY"),
                    ("Referrer-Policy", "strict-origin-when-cross-origin"),
                    ("Permissions-Policy", "geolocation=()"),
                ],
            ),
        ]

        res = probe_http_security_headers(
            "example.com",
            ["93.184.216.34"],
            dns_resolver=lambda h, p: ["93.184.216.34"],
            connection_factory=lambda host, ip, port, timeout, ctx: _FakeHttpsConn(responses),
        )
        self.assertTrue(res.reachable)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.final_url, "https://www.example.com/")
        self.assertIn("strict-transport-security", res.headers)

        # Redirect to AWS/cloud IMDS metadata must be blocked
        evil_responses = [
            _FakeHttpResponse(302, [("Location", "https://169.254.169.254/latest/meta-data/")])
        ]
        res_evil = probe_http_security_headers(
            "example.com",
            ["93.184.216.34"],
            dns_resolver=lambda h, p: ["93.184.216.34"],
            connection_factory=lambda host, ip, port, timeout, ctx: _FakeHttpsConn(evil_responses),
        )
        self.assertFalse(res_evil.reachable)
        self.assertIn("SSRF blocked redirect", res_evil.error or "")


if __name__ == "__main__":
    unittest.main()

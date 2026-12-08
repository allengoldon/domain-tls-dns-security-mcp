"""Unit tests for 0-100 security posture scoring, Zero-PII, and DomainSecurityEngine."""

from __future__ import annotations

import unittest

from src.analyzer import analyze_dmarc, score_domain_posture
from src.engine import DomainSecurityEngine
from src.models import (
    AuditConfig,
    DnsProbeResult,
    HttpHeaderProbeResult,
    TlsProbeResult,
)


class _StubDoHClient:
    def __init__(self, dns_map):
        self._dns_map = dns_map

    def probe_domain_dns(self, domain: str, dkim_selectors=()):
        return self._dns_map[domain]


class TestScoringAndEngine(unittest.TestCase):
    def test_zero_pii_dmarc_rua_domain_only(self) -> None:
        info = analyze_dmarc(
            ["v=DMARC1; p=reject; rua=mailto:alice.sec@corp.example.com,mailto:ops@vendor.example.net"]
        )
        self.assertEqual(info["policy"], "reject")
        self.assertTrue(info["rua_configured"])
        self.assertEqual(info["rua_domains"], ["corp.example.com", "vendor.example.net"])
        self.assertNotIn("alice.sec", str(info))

    def test_perfect_score_100_and_critical_overrides(self) -> None:
        tls_ok = TlsProbeResult(
            checked=True,
            reachable=True,
            chain_verified=True,
            hostname_matched=True,
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            cipher_bits=256,
            days_remaining=90,
            is_expired=False,
            weak_signature=False,
        )
        dns_ok = DnsProbeResult(
            checked=True,
            dnssec_ad=True,
            a_records=["93.184.216.34"],
            mx_records=[{"priority": 10, "exchange": "mail.example.com"}],
            spf_records=["v=spf1 include:_spf.example.com -all"],
            dmarc_records=["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
            caa_records=[{"flags": 0, "tag": "issue", "value": "digicert.com"}],
            dkim_records=[{"selector": "google", "has_public_key": True, "revoked": False}],
            bimi_records=["v=BIMI1; l=https://example.com/logo.svg"],
        )
        http_ok = HttpHeaderProbeResult(
            checked=True,
            reachable=True,
            status_code=200,
            headers={
                "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
                "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                "x-content-type-options": "nosniff",
                "x-frame-options": "DENY",
                "referrer-policy": "strict-origin-when-cross-origin",
                "permissions-policy": "camera=(), microphone=()",
            },
        )
        score, grade, risk, breakdown, _, _, findings = score_domain_posture(
            "example.com", tls_ok, dns_ok, http_ok
        )
        self.assertEqual(score, 100)
        self.assertEqual(grade, "A+")
        self.assertEqual(risk, "LOW")
        self.assertEqual(breakdown["tls"], 40)
        self.assertEqual(breakdown["dns_email"], 35)
        self.assertEqual(breakdown["http_headers"], 25)
        self.assertEqual(findings, [])

        # Expired TLS forces CRITICAL risk tier even if DNS/HTTP headers are good
        tls_expired = TlsProbeResult(
            checked=True,
            reachable=True,
            chain_verified=False,
            hostname_matched=True,
            tls_version="TLSv1.2",
            cipher_suite="TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            cipher_bits=128,
            days_remaining=-5,
            is_expired=True,
            weak_signature=False,
        )
        score2, grade2, risk2, _, _, _, findings2 = score_domain_posture(
            "expired.example.com", tls_expired, dns_ok, http_ok
        )
        self.assertEqual(risk2, "CRITICAL")
        self.assertIn(grade2, ("D", "F"))
        self.assertTrue(any(f.code == "TLS_UNTRUSTED_OR_EXPIRED" for f in findings2))

    def test_engine_batch_ssrf_blocking_and_budget_cap(self) -> None:
        dns_map = {
            "good.example.com": DnsProbeResult(
                checked=True,
                a_records=["93.184.216.34"],
                spf_records=["v=spf1 -all"],
                dmarc_records=["v=DMARC1; p=reject"],
                caa_records=[{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}],
            ),
            "second.example.com": DnsProbeResult(
                checked=True,
                a_records=["93.184.216.35"],
                spf_records=["v=spf1 +all"],
            ),
        }

        engine = DomainSecurityEngine(
            doh_client_factory=lambda cfg: _StubDoHClient(dns_map),
            tls_prober=lambda dom, ips, t: TlsProbeResult(
                checked=True,
                reachable=True,
                chain_verified=True,
                hostname_matched=True,
                tls_version="TLSv1.3",
                cipher_suite="TLS_AES_256_GCM_SHA384",
                cipher_bits=256,
                days_remaining=60,
            ),
            http_prober=lambda dom, ips, t: HttpHeaderProbeResult(
                checked=True,
                reachable=True,
                status_code=200,
                final_url=f"https://{dom}/",
                headers={
                    "strict-transport-security": "max-age=31536000",
                    "x-content-type-options": "nosniff",
                },
            ),
            dns_resolver=lambda h, p: ["93.184.216.34"],
        )

        # Budget $0.016 = actor-start ($0.005) + 1 domain ($0.006) + brief ($0.005)
        cfg = AuditConfig.from_input(
            {
                "domains": ["127.0.0.1", "good.example.com", "second.example.com"],
                "maxBudgetUsd": 0.016,
            }
        )
        res = engine.run(cfg)

        self.assertEqual(res.total_ssrf_blocked, 1)
        self.assertEqual(res.total_domains_audited, 1)
        self.assertTrue(res.billing["budget_stopped"])
        self.assertEqual(res.billing["total_usd"], 0.016)
        self.assertIn("# SECURITY_POSTURE_BRIEF", res.markdown_brief)
        self.assertIn("good.example.com", res.markdown_brief)
        self.assertIn("SSRF BLOCKED", res.markdown_brief)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for SSRF protection, domain normalization, and anti-DNS-rebinding."""

from __future__ import annotations

import unittest

from src.ssrf import (
    SSRFBlockedError,
    is_non_public_ip,
    normalize_public_domain,
    resolve_and_validate_public_ips,
    validate_doh_url,
    validate_public_ips,
)


class TestSSRFProtection(unittest.TestCase):
    def test_non_public_ip_detection(self) -> None:
        blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.10",
            "100.64.0.5",
            "169.254.169.254",
            "169.254.170.2",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "not-an-ip",
        ]
        for ip_addr in blocked:
            with self.subTest(ip=ip_addr):
                self.assertTrue(is_non_public_ip(ip_addr))

        allowed = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"]
        for ip_addr in allowed:
            with self.subTest(ip=ip_addr):
                self.assertFalse(is_non_public_ip(ip_addr))

    def test_normalize_public_domain_accepts_valid(self) -> None:
        self.assertEqual(normalize_public_domain("Example.COM."), "example.com")
        self.assertEqual(
            normalize_public_domain("https://sub.github.com/org/repo?x=1"),
            "sub.github.com",
        )
        self.assertEqual(
            normalize_public_domain("cloudflare.com:443"), "cloudflare.com"
        )

    def test_normalize_public_domain_blocks_ssrf_targets(self) -> None:
        bad_inputs = [
            "",
            "   ",
            "localhost",
            "http://localhost/admin",
            "127.0.0.1",
            "http://169.254.169.254/latest/meta-data/",
            "[::1]",
            "2130706433",
            "0x7f000001",
            "internal.local",
            "metadata.google.internal",
            "printer.lan",
            "db.corp",
            "ftp://example.com",
            "https://user:pass@example.com",
            "https://example.com:8443",
            "example.com:22",
            "singlelabel",
        ]
        for raw in bad_inputs:
            with self.subTest(raw=raw):
                with self.assertRaises(SSRFBlockedError):
                    normalize_public_domain(raw)

    def test_anti_dns_rebinding_rejects_mixed_private_ips(self) -> None:
        with self.assertRaises(SSRFBlockedError):
            validate_public_ips("evil.example.com", ["93.184.216.34", "127.0.0.1"])

        with self.assertRaises(SSRFBlockedError):
            resolve_and_validate_public_ips(
                "evil.example.com",
                443,
                dns_resolver=lambda h, p: ["10.10.0.5"],
            )

        ips = resolve_and_validate_public_ips(
            "example.com",
            443,
            dns_resolver=lambda h, p: ["2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34"],
        )
        # IPv4 prioritized first, both validated
        self.assertEqual(ips[0], "93.184.216.34")
        self.assertEqual(len(ips), 2)

    def test_doh_url_allowlist(self) -> None:
        ok = validate_doh_url(
            "https://cloudflare-dns.com/dns-json?name=example.com&type=A",
            dns_resolver=lambda h, p: ["104.16.248.249"],
        )
        self.assertIn("cloudflare-dns.com", ok)

        for bad in (
            "http://cloudflare-dns.com/dns-json",
            "https://evil-doh.example.com/dns-query",
            "https://cloudflare-dns.com:8443/dns-json",
        ):
            with self.assertRaises(SSRFBlockedError):
                validate_doh_url(bad, dns_resolver=lambda h, p: ["1.1.1.1"])


if __name__ == "__main__":
    unittest.main()

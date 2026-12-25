"""Boundary contract tests: uvx pyproject entrypoint, SSRF vectors, empty/429 degradation, MCP JSON-RPC."""

from __future__ import annotations

import contextlib
import io
import unittest
from pathlib import Path
from typing import Any

from src.doh_client import DoHClient
from src.engine import DomainSecurityEngine
from src.main import main as cli_main
from src.mcp_server import DomainSecurityMcpServer
from src.models import AuditConfig, DnsProbeResult, HttpHeaderProbeResult, TlsProbeResult
from src.ssrf import (
    SSRFBlockedError,
    normalize_public_domain,
    resolve_and_validate_public_ips,
    validate_doh_url,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class _FailingDohClient:
    def probe_domain_dns(self, domain: str, **_kwargs: Any) -> DnsProbeResult:
        return DnsProbeResult(checked=True, errors=["HTTP 429 rate limited"])


class TestBoundaryContracts(unittest.TestCase):
    def test_pyproject_uvx_entrypoint_and_clean_metadata(self) -> None:
        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("[project.scripts]", pyproject)
        self.assertIn('domain-tls-dns-security-mcp = "src.main:main"', pyproject)
        for rel in ("README.md", "pyproject.toml", ".actor/actor.json"):
            self.assertNotIn("captcha", (REPO_ROOT / rel).read_text(encoding="utf-8").lower())

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                cli_main(["--help"])
        self.assertEqual(ctx.exception.code, 0)

    def test_ssrf_boundary_vectors_blocked(self) -> None:
        for bad_target in (
            "127.0.0.1",
            "169.254.169.254",
            "localhost",
            "internal.local",
            "https://user:pass@example.com",
            "https://example.com:8443",
        ):
            with self.assertRaises(SSRFBlockedError, msg=bad_target):
                normalize_public_domain(bad_target)

        for private_ip in ("127.0.0.1", "169.254.169.254", "100.64.0.1", "::ffff:127.0.0.1"):
            with self.assertRaises(SSRFBlockedError, msg=private_ip):
                resolve_and_validate_public_ips(
                    "example.com",
                    443,
                    dns_resolver=lambda _h, _p, ip=private_ip: [ip],
                )

        with self.assertRaises(SSRFBlockedError):
            validate_doh_url("http://cloudflare-dns.com/dns-json")
        with self.assertRaises(SSRFBlockedError):
            validate_doh_url("https://evil.example.com/dns-json")

    def test_empty_input_and_probe_failure_graceful_degradation(self) -> None:
        engine = DomainSecurityEngine(
            doh_client_factory=lambda *_a, **_kw: _FailingDohClient(),
            tls_prober=lambda *_a, **_kw: TlsProbeResult(checked=True, reachable=False, verify_error="timeout"),
            http_prober=lambda *_a, **_kw: HttpHeaderProbeResult(checked=True, reachable=False, error="HTTP 429"),
            dns_resolver=lambda _h, _p: ["93.184.216.34"],
        )
        empty_cfg = AuditConfig.from_input({"domains": []})
        empty_res = engine.run(empty_cfg)
        self.assertEqual(empty_res.total_domains_requested, 0)
        self.assertIsInstance(empty_res.billing, dict)

        degraded_cfg = AuditConfig.from_input({"domains": ["example.com"]})
        degraded_res = engine.run(degraded_cfg)
        self.assertEqual(len(degraded_res.domain_reports), 1)
        self.assertIsInstance(degraded_res.billing, dict)

    def test_mcp_jsonrpc_initialize_tools_list_and_errors(self) -> None:
        server = DomainSecurityMcpServer(engine=DomainSecurityEngine())
        init = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "clientInfo": {"name": "audit", "version": "1.0"}},
            }
        )
        self.assertEqual(init["jsonrpc"], "2.0")
        self.assertEqual(init["id"], 1)
        self.assertTrue(init["result"].get("protocolVersion"))
        self.assertTrue(init["result"]["serverInfo"].get("name"))
        self.assertIsInstance(init["result"].get("capabilities"), dict)

        self.assertIsNone(server.handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}))

        listed = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tools = listed["result"]["tools"]
        self.assertGreaterEqual(len(tools), 1)
        for tool in tools:
            self.assertTrue(tool.get("name"))
            self.assertTrue(tool.get("description"))
            self.assertEqual(tool.get("inputSchema", {}).get("type"), "object")

        unknown_method = server.handle_request({"jsonrpc": "2.0", "id": 3, "method": "unknown/method"})
        self.assertEqual(unknown_method["error"]["code"], -32601)

        unknown_tool = server.handle_request(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "does_not_exist", "arguments": {}}}
        )
        self.assertTrue("error" in unknown_tool or unknown_tool.get("result", {}).get("isError") is True)

    def test_doh_sticky_failover_avoids_repeated_dead_primary_calls(self) -> None:
        calls: list[str] = []

        def _stub_get(url: str) -> dict[str, Any]:
            calls.append(url)
            if "cloudflare-dns.com" in url:
                raise RuntimeError("Simulated Cloudflare DoH timeout")
            return {"Status": 0, "AD": True, "Answer": [{"type": 1, "data": "93.184.216.34"}]}

        client = DoHClient(
            primary_provider="cloudflare",
            dns_resolver=lambda _h, _p: ["1.1.1.1"],
            http_get_json=_stub_get,
        )
        res = client.probe_domain_dns("example.com", dkim_selectors=("google", "default"))
        self.assertEqual(res.doh_provider_used, "google")
        self.assertEqual(res.a_records, ["93.184.216.34"])
        cf_calls = [u for u in calls if "cloudflare-dns.com" in u]
        # Primary fails once on warm-up A query, then sticky failover routes all remaining queries straight to google
        self.assertEqual(len(cf_calls), 1)


if __name__ == "__main__":
    unittest.main()

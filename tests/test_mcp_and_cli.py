"""Unit tests for JSON-RPC 2.0 stdio MCP Server and local CLI entrypoint."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.engine import DomainSecurityEngine
from src.main import run_cli
from src.mcp_server import DomainSecurityMcpServer
from src.models import DnsProbeResult, HttpHeaderProbeResult, TlsProbeResult


def _build_stub_engine() -> DomainSecurityEngine:
    class _StubDoH:
        def probe_domain_dns(self, domain: str, dkim_selectors=()):
            return DnsProbeResult(
                checked=True,
                doh_provider_used="cloudflare",
                dnssec_ad=True,
                a_records=["93.184.216.34"],
                mx_records=[{"priority": 10, "exchange": f"mail.{domain}"}],
                spf_records=["v=spf1 -all"],
                dmarc_records=["v=DMARC1; p=reject"],
                caa_records=[{"flags": 0, "tag": "issue", "value": "digicert.com"}],
            )

    return DomainSecurityEngine(
        doh_client_factory=lambda cfg: _StubDoH(),
        tls_prober=lambda dom, ips, t: TlsProbeResult(
            checked=True,
            reachable=True,
            chain_verified=True,
            hostname_matched=True,
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            cipher_bits=256,
            days_remaining=120,
        ),
        http_prober=lambda dom, ips, t: HttpHeaderProbeResult(
            checked=True,
            reachable=True,
            status_code=200,
            final_url=f"https://{dom}/",
            headers={
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "content-security-policy": "default-src 'self'",
                "x-content-type-options": "nosniff",
                "x-frame-options": "DENY",
            },
        ),
        dns_resolver=lambda h, p: ["93.184.216.34"],
    )


class TestMcpAndCli(unittest.TestCase):
    def test_mcp_stdio_protocol_roundtrip(self) -> None:
        server = DomainSecurityMcpServer(engine=_build_stub_engine())
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "resources/list"},
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "resources/read",
                "params": {"uri": "domain-security://pricing"},
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "list_security_checks", "arguments": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "audit_domains",
                    "arguments": {"domains": ["example.com"]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "generate_security_posture_brief",
                    "arguments": {"domains": ["example.com"]},
                },
            },
        ]
        stdin = io.StringIO(
            "\n".join(json.dumps(r) for r in requests) + "\n{invalid json\n"
        )
        stdout = io.StringIO()
        server.serve_stdio(stdin=stdin, stdout=stdout)

        lines = [json.loads(line) for line in stdout.getvalue().strip().splitlines()]
        # 8 valid requests with id + 1 parse error (notification produces no output)
        self.assertEqual(len(lines), 9)
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "domain-tls-dns-security-mcp")
        self.assertEqual(len(lines[2]["result"]["tools"]), 3)
        self.assertEqual(len(lines[3]["result"]["resources"]), 2)
        self.assertIn("PAY_PER_EVENT", lines[4]["result"]["contents"][0]["text"])
        self.assertIn("scoring_rubric", lines[5]["result"]["structuredContent"])
        self.assertEqual(
            lines[6]["result"]["structuredContent"]["total_domains_audited"], 1
        )
        self.assertIn(
            "# SECURITY_POSTURE_BRIEF",
            lines[7]["result"]["content"][0]["text"],
        )
        self.assertEqual(lines[8]["error"]["code"], -32700)

    def test_cli_outputs_json_and_markdown_files(self) -> None:
        engine = _build_stub_engine()
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "audit.json"
            out_md = Path(tmp) / "SECURITY_POSTURE_BRIEF.md"
            stdout = io.StringIO()
            with mock.patch("sys.stdout", stdout):
                code = run_cli(
                    [
                        "--domains",
                        "example.com",
                        "--format",
                        "markdown",
                        "--output-json",
                        str(out_json),
                        "--output-md",
                        str(out_md),
                    ],
                    engine=engine,
                )
            self.assertEqual(code, 0)
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_md.is_file())
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["total_domains_audited"], 1)
            self.assertIn("# SECURITY_POSTURE_BRIEF", out_md.read_text(encoding="utf-8"))
            self.assertIn("# SECURITY_POSTURE_BRIEF", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()

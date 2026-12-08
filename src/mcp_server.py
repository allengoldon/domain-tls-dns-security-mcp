"""JSON-RPC 2.0 stdio Model Context Protocol (MCP) Server for Domain TLS/DNS Security Radar."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, IO, List, Mapping, Optional

from src import __version__
from src.engine import DomainSecurityEngine
from src.models import DEFAULT_DKIM_SELECTORS, SUPPORTED_DOH_PROVIDERS, AuditConfig

MCP_PROTOCOL_VERSION: str = "2024-11-05"
PACKAGE_ROOT: Path = Path(__file__).resolve().parent.parent


def _load_pricing_plan() -> Dict[str, Any]:
    plan_path = PACKAGE_ROOT / ".actor" / "pay_per_event_plan.json"
    if plan_path.is_file():
        return json.loads(plan_path.read_text(encoding="utf-8"))
    return {"pricingModel": "PAY_PER_EVENT", "events": []}


def get_supported_checks_catalog() -> Dict[str, Any]:
    return {
        "doh_providers": {
            "cloudflare": "https://cloudflare-dns.com/dns-json",
            "google": "https://dns.google/resolve",
        },
        "default_dkim_selectors": list(DEFAULT_DKIM_SELECTORS),
        "scoring_rubric": {
            "total_max": 100,
            "tls_ssl": {
                "max_points": 40,
                "checks": [
                    "chain_trust_and_hostname_match (15)",
                    "certificate_expiry_runway (10)",
                    "tls_protocol_version (8)",
                    "cipher_suite_and_signature_strength (7)",
                ],
            },
            "dns_and_email_auth": {
                "max_points": 35,
                "checks": [
                    "dmarc_policy (12)",
                    "spf_policy_and_lookup_hygiene (10)",
                    "caa_record (6)",
                    "dkim_selector_presence (4)",
                    "bimi_dnssec_ad_mx (3)",
                ],
            },
            "http_security_headers": {
                "max_points": 25,
                "checks": [
                    "strict_transport_security (7)",
                    "content_security_policy (6)",
                    "x_content_type_options_nosniff (4)",
                    "x_frame_options_or_frame_ancestors (4)",
                    "referrer_policy (2)",
                    "permissions_policy (2)",
                ],
            },
        },
        "ssrf_policy": {
            "blocks_private_loopback_cgnat_metadata_ips": True,
            "blocks_ip_literals_and_internal_suffixes": True,
            "dns_pinned_sockets": True,
            "allowlisted_doh_hosts": ["cloudflare-dns.com", "one.one.one.one", "dns.google"],
        },
    }


TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "audit_domains",
        "description": (
            "Batch audit public domains for TLS/SSL certificates (chain trust, expiry days, "
            "cipher suite, SANs), DoH DNS records (SPF, DMARC, DKIM, BIMI, CAA, MX, DNSSEC AD), "
            "and HTTP security response headers (HSTS, CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy), "
            "returning a 0-100 security posture score and prioritized remediation findings."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Public domains or HTTPS URLs to audit (max 100).",
                },
                "doh_provider": {
                    "type": "string",
                    "enum": list(SUPPORTED_DOH_PROVIDERS),
                    "default": "cloudflare",
                },
                "dkim_selectors": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "DKIM selector prefixes to probe.",
                },
                "check_tls": {"type": "boolean", "default": True},
                "check_dns": {"type": "boolean", "default": True},
                "check_http_headers": {"type": "boolean", "default": True},
                "expiry_warning_days": {"type": "integer", "default": 30},
                "max_budget_usd": {"type": "number"},
            },
            "required": ["domains"],
        },
    },
    {
        "name": "generate_security_posture_brief",
        "description": (
            "Audit public domains and compile an executive Markdown SECURITY_POSTURE_BRIEF.md "
            "with domain posture score matrix, TLS expiry summary, DNS/email auth gaps, and fixes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Public domains or HTTPS URLs to audit.",
                },
                "doh_provider": {
                    "type": "string",
                    "enum": list(SUPPORTED_DOH_PROVIDERS),
                    "default": "cloudflare",
                },
                "expiry_warning_days": {"type": "integer", "default": 30},
            },
            "required": ["domains"],
        },
    },
    {
        "name": "list_security_checks",
        "description": (
            "List supported TLS, DoH DNS (SPF/DMARC/DKIM/BIMI/CAA/MX), HTTP security header checks, "
            "0-100 scoring rubric, and SSRF protection guarantees."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]

RESOURCE_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "uri": "domain-security://checks",
        "name": "Supported TLS, DNS & Header Security Checks",
        "description": "DoH endpoints, scoring rubric (0-100), and SSRF enforcement policy.",
        "mimeType": "application/json",
    },
    {
        "uri": "domain-security://pricing",
        "name": "Pay-Per-Event Pricing Plan",
        "description": "Apify Pay-Per-Event (PPE) event definitions and micro-USD rates.",
        "mimeType": "application/json",
    },
]


class DomainSecurityMcpServer:
    """Stateless JSON-RPC 2.0 stdio MCP server wrapping DomainSecurityEngine."""

    def __init__(self, engine: Optional[DomainSecurityEngine] = None) -> None:
        self._engine = engine or DomainSecurityEngine()

    def handle_request(self, request: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(request, Mapping):
            return self._error(None, -32600, "Invalid Request: expected JSON object.")

        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") if isinstance(request.get("params"), Mapping) else {}

        if not isinstance(method, str) or not method:
            return self._error(req_id, -32600, "Invalid Request: missing method.")

        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            return self._result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {
                        "name": "domain-tls-dns-security-mcp",
                        "version": __version__,
                    },
                },
            )

        if method == "ping":
            return self._result(req_id, {})

        if method == "tools/list":
            return self._result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            return self._handle_tool_call(req_id, params)

        if method == "resources/list":
            return self._result(req_id, {"resources": RESOURCE_DEFINITIONS})

        if method == "resources/read":
            return self._handle_resource_read(req_id, params)

        return self._error(req_id, -32601, f"Method not found: {method}")

    def _handle_tool_call(
        self, req_id: Any, params: Mapping[str, Any]
    ) -> Dict[str, Any]:
        tool_name = str(params.get("name") or "").strip()
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, Mapping):
            return self._error(req_id, -32602, "Tool arguments must be a JSON object.")

        if tool_name == "list_security_checks":
            payload = get_supported_checks_catalog()
            return self._result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, indent=2, ensure_ascii=True),
                        }
                    ],
                    "structuredContent": payload,
                    "isError": False,
                },
            )

        if tool_name == "audit_domains":
            config = AuditConfig.from_input(arguments)
            result = self._engine.run(config)
            summary = result.to_summary_dict()
            return self._result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(summary, indent=2, ensure_ascii=True),
                        }
                    ],
                    "structuredContent": summary,
                    "isError": False,
                },
            )

        if tool_name == "generate_security_posture_brief":
            config = AuditConfig.from_input(arguments)
            result = self._engine.run(config)
            return self._result(
                req_id,
                {
                    "content": [{"type": "text", "text": result.markdown_brief}],
                    "structuredContent": {
                        "run_timestamp": result.run_timestamp,
                        "total_domains_audited": result.total_domains_audited,
                        "average_security_score": result.average_security_score,
                        "risk_breakdown": result.risk_breakdown,
                        "billing": result.billing,
                        "markdown_brief": result.markdown_brief,
                    },
                    "isError": False,
                },
            )

        return self._error(req_id, -32602, f"Unknown tool: {tool_name}")

    def _handle_resource_read(
        self, req_id: Any, params: Mapping[str, Any]
    ) -> Dict[str, Any]:
        uri = str(params.get("uri") or "").strip()
        if uri == "domain-security://checks":
            text = json.dumps(get_supported_checks_catalog(), indent=2, ensure_ascii=True)
            return self._result(
                req_id,
                {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]},
            )
        if uri == "domain-security://pricing":
            text = json.dumps(_load_pricing_plan(), indent=2, ensure_ascii=True)
            return self._result(
                req_id,
                {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]},
            )
        return self._error(req_id, -32602, f"Unknown resource URI: {uri}")

    def serve_stdio(
        self,
        stdin: Optional[IO[str]] = None,
        stdout: Optional[IO[str]] = None,
    ) -> None:
        """Serve newline-delimited JSON-RPC 2.0 MCP traffic over stdio."""
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = self._error(None, -32700, f"Parse error: {exc}")
                out_stream.write(json.dumps(resp, ensure_ascii=True) + "\n")
                out_stream.flush()
                continue

            response = self.handle_request(request)
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=True) + "\n")
                out_stream.flush()

    @staticmethod
    def _result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }


def run_mcp_stdio(engine: Optional[DomainSecurityEngine] = None) -> int:
    server = DomainSecurityMcpServer(engine=engine)
    server.serve_stdio()
    return 0

"""Apify Actor and local CLI / MCP entrypoint for Domain TLS/SSL, DNS & Security Headers Radar."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from src.engine import DomainSecurityEngine
from src.mcp_server import run_mcp_stdio
from src.models import DEFAULT_DKIM_SELECTORS, SUPPORTED_DOH_PROVIDERS, AuditConfig


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="domain-tls-dns-security-mcp",
        description=(
            "Audit public domains for TLS/SSL certificate chain/expiry/ciphers, "
            "DoH DNS security records (SPF/DMARC/DKIM/BIMI/CAA/MX), and HTTP security headers."
        ),
    )
    parser.add_argument(
        "--domains",
        type=str,
        default=None,
        help="Comma-separated public domains or HTTPS URLs to audit.",
    )
    parser.add_argument(
        "--doh-provider",
        choices=SUPPORTED_DOH_PROVIDERS,
        default="cloudflare",
        help="Primary DNS-over-HTTPS resolver (cloudflare or google).",
    )
    parser.add_argument(
        "--dkim-selectors",
        type=str,
        default=",".join(DEFAULT_DKIM_SELECTORS),
        help="Comma-separated DKIM selectors to probe.",
    )
    parser.add_argument(
        "--no-tls",
        action="store_true",
        help="Skip TLS socket inspection.",
    )
    parser.add_argument(
        "--no-dns",
        action="store_true",
        help="Skip DoH DNS inspection.",
    )
    parser.add_argument(
        "--no-http-headers",
        action="store_true",
        help="Skip HTTPS security header inspection.",
    )
    parser.add_argument(
        "--expiry-warning-days",
        type=int,
        default=30,
        help="Days remaining threshold to warn about expiring certificates.",
    )
    parser.add_argument(
        "--max-concurrency",
        type=int,
        default=4,
        help="Maximum concurrent domain audits (1-10).",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=10.0,
        help="Per-probe network timeout in seconds (2-30).",
    )
    parser.add_argument(
        "--max-budget-usd",
        type=float,
        default=None,
        help="Optional finite PPE budget cap in USD.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Stdout format for local CLI execution.",
    )
    parser.add_argument(
        "--output-json",
        type=str,
        default=None,
        help="Optional file path to write the full JSON audit report.",
    )
    parser.add_argument(
        "--output-md",
        type=str,
        default=None,
        help="Optional file path to write SECURITY_POSTURE_BRIEF.md.",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help="Run as a JSON-RPC 2.0 stdio Model Context Protocol (MCP) server.",
    )
    return parser


def _config_from_cli_args(args: argparse.Namespace) -> AuditConfig:
    raw: Dict[str, Any] = {
        "doh_provider": args.doh_provider,
        "dkim_selectors": args.dkim_selectors,
        "check_tls": not args.no_tls,
        "check_dns": not args.no_dns,
        "check_http_headers": not args.no_http_headers,
        "expiry_warning_days": args.expiry_warning_days,
        "max_concurrency": args.max_concurrency,
        "timeout_seconds": args.timeout_seconds,
    }
    if args.domains is not None:
        raw["domains"] = args.domains
    if args.max_budget_usd is not None:
        raw["max_budget_usd"] = args.max_budget_usd

    return AuditConfig.from_input(
        raw,
        env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
    )


def run_cli(
    argv: Optional[Sequence[str]] = None,
    engine: Optional[DomainSecurityEngine] = None,
) -> int:
    """Execute the standalone CLI or MCP stdio server."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.mcp:
        return run_mcp_stdio(engine=engine)

    config = _config_from_cli_args(args)
    active_engine = engine or DomainSecurityEngine()
    result = active_engine.run(config)
    summary = result.to_summary_dict()

    if args.output_json:
        out_json = Path(args.output_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(
            json.dumps(summary, indent=2, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )

    if args.output_md:
        out_md = Path(args.output_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(result.markdown_brief, encoding="utf-8")

    if args.format == "markdown":
        sys.stdout.write(result.markdown_brief)
    else:
        sys.stdout.write(json.dumps(summary, indent=2, ensure_ascii=True) + "\n")
    sys.stdout.flush()
    return 0


async def run_apify_actor() -> None:
    """Run inside the Apify platform runtime with PPE charging and Dataset/KV outputs."""
    from apify import Actor  # type: ignore[import-not-found]

    async with Actor:
        raw_input = await Actor.get_input() or {}
        config = AuditConfig.from_input(
            raw_input,
            env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
        )
        engine = DomainSecurityEngine()
        result = await asyncio.to_thread(engine.run, config)

        charge_fn = getattr(Actor, "charge", None)
        if callable(charge_fn):
            for event_name, count in result.billing.get("events", {}).items():
                if count > 0:
                    try:
                        await charge_fn(event_name=event_name, count=int(count))
                    except Exception as exc:  # pragma: no cover
                        Actor.log.warning(
                            f"PPE charge warning for {event_name} x{count}: {exc}"
                        )

        if result.dataset_items:
            await Actor.push_data(result.dataset_items)

        await Actor.set_value("OUTPUT", result.to_summary_dict())
        await Actor.set_value(
            "SECURITY_POSTURE_BRIEF.md",
            result.markdown_brief,
            content_type="text/markdown",
        )
        Actor.log.info(
            f"Completed Domain Security Audit: audited={result.total_domains_audited}, "
            f"ssrf_blocked={result.total_ssrf_blocked}, avg_score={result.average_security_score}, "
            f"total_usd={result.billing.get('total_usd')}"
        )


def _should_use_apify_runtime(argv: Sequence[str]) -> bool:
    if argv:
        return False
    if os.environ.get("APIFY_IS_AT_HOME", "").strip().lower() in ("1", "true", "yes"):
        return True
    try:
        import apify  # noqa: F401  # type: ignore[import-not-found]
    except ImportError:
        return False
    return bool(os.environ.get("APIFY_DEFAULT_KEY_VALUE_STORE_ID"))


def main(argv: Optional[Sequence[str]] = None) -> int:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    if _should_use_apify_runtime(effective_argv):
        asyncio.run(run_apify_actor())
        return 0
    return run_cli(effective_argv)


if __name__ == "__main__":
    raise SystemExit(main())

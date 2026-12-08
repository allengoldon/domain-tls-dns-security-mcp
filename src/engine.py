"""Core orchestration engine for Domain TLS/SSL, DNS & Security Headers Radar."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from src.analyzer import score_domain_posture
from src.billing import (
    EVENT_ACTOR_START,
    EVENT_BRIEF_GENERATED,
    EVENT_DOMAIN_AUDITED,
    BillingLedger,
)
from src.doh_client import DoHClient
from src.http_headers import probe_http_security_headers
from src.models import (
    AuditConfig,
    AuditRunResult,
    DnsProbeResult,
    DomainAuditReport,
    HttpHeaderProbeResult,
    SecurityFinding,
    TlsProbeResult,
)
from src.ssrf import (
    SSRFBlockedError,
    default_dns_resolver,
    normalize_public_domain,
    resolve_and_validate_public_ips,
    validate_public_ips,
)
from src.tls_probe import probe_tls_socket


def _render_security_posture_brief(
    run_timestamp: str,
    doh_provider: str,
    reports: Sequence[DomainAuditReport],
    billing: Dict[str, Any],
    risk_breakdown: Dict[str, int],
    avg_score: float,
) -> str:
    lines: List[str] = [
        "# SECURITY_POSTURE_BRIEF",
        "",
        f"- **Generated (UTC):** `{run_timestamp}`",
        f"- **Primary DoH Resolver:** `{doh_provider}` (`cloudflare-dns.com` / `dns.google` failover)",
        f"- **Domains Audited:** `{len(reports)}` | **Average Security Score:** `{avg_score:.1f} / 100`",
        (
            f"- **Risk Distribution:** CRITICAL=`{risk_breakdown.get('CRITICAL', 0)}` | "
            f"HIGH=`{risk_breakdown.get('HIGH', 0)}` | "
            f"MEDIUM=`{risk_breakdown.get('MEDIUM', 0)}` | "
            f"LOW=`{risk_breakdown.get('LOW', 0)}`"
        ),
        f"- **PPE Billing Total:** `${billing.get('total_usd', 0.0):.6f} USD`",
        "",
        "## Domain Posture Summary Matrix",
        "",
        "| Domain | Score | Grade | Risk | TLS Trusted | Cert Days Left | TLS Proto | SPF | DMARC | DKIM | CAA | HSTS | CSP |",
        "| --- | ---: | :---: | :---: | :---: | ---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for rep in reports:
        if rep.ssrf_blocked:
            lines.append(
                f"| `{rep.domain}` | 0 | F | CRITICAL (SSRF BLOCKED) | - | - | - | - | - | - | - | - | - |"
            )
            continue
        spf_pol = rep.dns_analysis.get("spf", {}).get("all_qualifier") or (
            "present" if rep.dns_analysis.get("spf", {}).get("present") else "missing"
        )
        dmarc_pol = rep.dns_analysis.get("dmarc", {}).get("policy") or "missing"
        dkim_yes = "YES" if rep.dns_analysis.get("dkim", {}).get("found") else "NO"
        caa_yes = "YES" if rep.dns_analysis.get("caa", {}).get("present") else "NO"
        hsts_yes = "YES" if rep.http_analysis.get("hsts", {}).get("present") else "NO"
        csp_yes = "YES" if rep.http_analysis.get("csp", {}).get("present") else "NO"
        days_str = (
            str(rep.tls.days_remaining) if rep.tls.days_remaining is not None else "N/A"
        )
        tls_ok = "YES" if rep.tls.chain_verified else ("NO" if rep.tls.checked else "SKIP")
        tls_proto = rep.tls.tls_version or "N/A"
        lines.append(
            f"| `{rep.domain}` | {rep.security_score} | {rep.grade} | {rep.risk_tier} | "
            f"{tls_ok} | {days_str} | {tls_proto} | {spf_pol} | {dmarc_pol} | "
            f"{dkim_yes} | {caa_yes} | {hsts_yes} | {csp_yes} |"
        )

    lines.extend(["", "## Detailed Domain Evidence & Remediation", ""])
    for rep in reports:
        lines.append(
            f"### {rep.domain} — Score `{rep.security_score}/100` (Grade `{rep.grade}`, Risk `{rep.risk_tier}`)"
        )
        lines.append("")
        if rep.ssrf_blocked:
            lines.append(f"- **SSRF Policy Block:** `{rep.error}`")
            lines.append("")
            continue

        bd = rep.score_breakdown
        lines.append(
            f"- **Score Breakdown:** TLS `{bd.get('tls', 0)}/{bd.get('tls_max', 0)}` | "
            f"DNS & Email `{bd.get('dns_email', 0)}/{bd.get('dns_email_max', 0)}` | "
            f"HTTP Headers `{bd.get('http_headers', 0)}/{bd.get('http_headers_max', 0)}`"
        )
        if rep.tls.checked:
            lines.append(
                f"- **TLS Certificate:** Subject=`{rep.tls.subject or 'N/A'}` | "
                f"Issuer=`{rep.tls.issuer or 'N/A'}` | "
                f"Expires=`{rep.tls.not_after or 'N/A'}` (`{rep.tls.days_remaining}` days) | "
                f"Cipher=`{rep.tls.cipher_suite or 'N/A'}` ({rep.tls.cipher_bits or '?'} bits) | "
                f"SANs=`{len(rep.tls.san_dns_names)}`"
            )
        if rep.dns.checked:
            dkim_sels = ", ".join(rep.dns_analysis.get("dkim", {}).get("active_selectors", [])) or "none detected"
            caa_cas = ", ".join(rep.dns_analysis.get("caa", {}).get("issue_cas", [])) or "none"
            lines.append(
                f"- **DNS & Email Auth:** A=`{len(rep.dns.a_records)}` AAAA=`{len(rep.dns.aaaa_records)}` "
                f"MX=`{len(rep.dns.mx_records)}` | SPF=`{rep.dns_analysis.get('spf', {}).get('all_qualifier') or 'missing'}` | "
                f"DMARC=`{rep.dns_analysis.get('dmarc', {}).get('policy') or 'missing'}` | "
                f"DKIM=`{dkim_sels}` | BIMI=`{rep.dns_analysis.get('bimi', {}).get('present', False)}` | "
                f"CAA=`{caa_cas}` | DNSSEC_AD=`{rep.dns.dnssec_ad}`"
            )
        if rep.http_headers.checked:
            lines.append(
                f"- **HTTP Headers:** FinalURL=`{rep.http_headers.final_url or 'N/A'}` "
                f"Status=`{rep.http_headers.status_code or 'N/A'}` | "
                f"HSTS=`{rep.http_analysis.get('hsts', {}).get('present', False)}` | "
                f"CSP=`{rep.http_analysis.get('csp', {}).get('present', False)}` | "
                f"XCTO=`{rep.http_analysis.get('x_content_type_options', {}).get('nosniff', False)}` | "
                f"XFO/Frame=`{rep.http_analysis.get('x_frame_options', {}).get('valid', False)}`"
            )

        if rep.findings:
            lines.append("- **Prioritized Findings:**")
            for finding in rep.findings[:8]:
                lines.append(
                    f"  - `[{finding.severity}]` **{finding.title}** — {finding.detail} "
                    f"*Fix:* {finding.recommendation}"
                )
        else:
            lines.append("- **Findings:** No security posture gaps detected.")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


class DomainSecurityEngine:
    """Orchestrates SSRF-safe domain TLS, DoH DNS, HTTP Header checks, and PPE billing."""

    def __init__(
        self,
        doh_client_factory: Optional[Callable[[AuditConfig], DoHClient]] = None,
        tls_prober: Optional[Callable[[str, Sequence[str], float], TlsProbeResult]] = None,
        http_prober: Optional[Callable[[str, Sequence[str], float], HttpHeaderProbeResult]] = None,
        dns_resolver: Callable[[str, int], Iterable[str]] = default_dns_resolver,
    ) -> None:
        self._doh_client_factory = doh_client_factory
        self._tls_prober = tls_prober
        self._http_prober = http_prober
        self._dns_resolver = dns_resolver

    def _audit_single_domain(
        self,
        raw_input: str,
        clean_domain: str,
        config: AuditConfig,
        doh_client: DoHClient,
    ) -> DomainAuditReport:
        dns_result = DnsProbeResult(checked=False)
        if config.check_dns:
            dns_result = doh_client.probe_domain_dns(
                clean_domain, dkim_selectors=config.dkim_selectors
            )

        validated_ips: List[str] = []
        if config.check_tls or config.check_http_headers:
            candidate_ips = list(dns_result.a_records) + list(dns_result.aaaa_records)
            try:
                if candidate_ips:
                    validated_ips = validate_public_ips(clean_domain, candidate_ips)
                else:
                    validated_ips = resolve_and_validate_public_ips(
                        clean_domain, 443, dns_resolver=self._dns_resolver
                    )
            except SSRFBlockedError as exc:
                return DomainAuditReport(
                    raw_input=raw_input,
                    domain=clean_domain,
                    status="SSRF_BLOCKED",
                    ssrf_blocked=True,
                    security_score=0,
                    grade="F",
                    risk_tier="CRITICAL",
                    dns=dns_result,
                    findings=[
                        SecurityFinding(
                            severity="CRITICAL",
                            category="SSRF",
                            code="SSRF_IP_BLOCKED",
                            title="Domain resolved to blocked non-public IP",
                            detail=str(exc),
                            recommendation="Do not expose internal/loopback/metadata IPs in public DNS.",
                        )
                    ],
                    error=str(exc),
                )
            except Exception as exc:
                validated_ips = []
                dns_result.errors.append(f"IP resolution failed: {exc}")

        if config.check_tls:
            if self._tls_prober is not None:
                tls_result = self._tls_prober(
                    clean_domain, validated_ips, config.timeout_seconds
                )
            else:
                tls_result = probe_tls_socket(
                    clean_domain,
                    validated_ips,
                    port=443,
                    timeout_seconds=config.timeout_seconds,
                )
        else:
            tls_result = TlsProbeResult(checked=False)

        if config.check_http_headers:
            if self._http_prober is not None:
                http_result = self._http_prober(
                    clean_domain, validated_ips, config.timeout_seconds
                )
            else:
                http_result = probe_http_security_headers(
                    clean_domain,
                    validated_ips,
                    timeout_seconds=config.timeout_seconds,
                    dns_resolver=self._dns_resolver,
                )
        else:
            http_result = HttpHeaderProbeResult(checked=False)

        (
            score,
            grade,
            risk_tier,
            breakdown,
            dns_analysis,
            http_analysis,
            findings,
        ) = score_domain_posture(
            clean_domain,
            tls_result,
            dns_result,
            http_result,
            expiry_warning_days=config.expiry_warning_days,
        )

        return DomainAuditReport(
            raw_input=raw_input,
            domain=clean_domain,
            status="AUDITED",
            ssrf_blocked=False,
            security_score=score,
            grade=grade,
            risk_tier=risk_tier,
            score_breakdown=breakdown,
            tls=tls_result,
            dns=dns_result,
            dns_analysis=dns_analysis,
            http_headers=http_result,
            http_analysis=http_analysis,
            findings=findings,
        )

    def run(self, config: AuditConfig) -> AuditRunResult:
        run_timestamp = datetime.now(timezone.utc).isoformat()
        ledger = BillingLedger(max_budget_usd=config.max_budget_usd)
        ledger.charge(EVENT_ACTOR_START, 1)

        doh_client = (
            self._doh_client_factory(config)
            if self._doh_client_factory is not None
            else DoHClient(
                primary_provider=config.doh_provider,
                timeout_seconds=config.timeout_seconds,
                dns_resolver=self._dns_resolver,
            )
        )

        reports_by_idx: Dict[int, DomainAuditReport] = {}
        valid_targets: List[Tuple[int, str, str]] = []

        for idx, raw_item in enumerate(config.domains):
            try:
                clean_domain = normalize_public_domain(raw_item, allow_http_scheme=True)
                valid_targets.append((idx, raw_item, clean_domain))
            except SSRFBlockedError as exc:
                reports_by_idx[idx] = DomainAuditReport(
                    raw_input=raw_item,
                    domain=str(raw_item).strip(),
                    status="SSRF_BLOCKED",
                    ssrf_blocked=True,
                    security_score=0,
                    grade="F",
                    risk_tier="CRITICAL",
                    findings=[
                        SecurityFinding(
                            severity="CRITICAL",
                            category="SSRF",
                            code="SSRF_DOMAIN_BLOCKED",
                            title="Target blocked by SSRF input validation",
                            detail=str(exc),
                            recommendation="Provide a valid public internet domain name.",
                        )
                    ],
                    error=str(exc),
                )

        affordable_limit = ledger.max_affordable_units(EVENT_DOMAIN_AUDITED)
        if affordable_limit is not None and len(valid_targets) > affordable_limit:
            selected_targets = valid_targets[:affordable_limit]
            budget_exhausted_for_domains = True
        else:
            selected_targets = valid_targets
            budget_exhausted_for_domains = False

        if selected_targets:
            if config.max_concurrency > 1 and len(selected_targets) > 1:
                with ThreadPoolExecutor(max_workers=config.max_concurrency) as pool:
                    futures = [
                        (
                            idx,
                            pool.submit(
                                self._audit_single_domain,
                                raw_item,
                                clean_domain,
                                config,
                                doh_client,
                            ),
                        )
                        for idx, raw_item, clean_domain in selected_targets
                    ]
                    for idx, fut in futures:
                        report = fut.result()
                        reports_by_idx[idx] = report
                        if not report.ssrf_blocked:
                            ledger.charge(EVENT_DOMAIN_AUDITED, 1)
            else:
                for idx, raw_item, clean_domain in selected_targets:
                    report = self._audit_single_domain(
                        raw_item, clean_domain, config, doh_client
                    )
                    reports_by_idx[idx] = report
                    if not report.ssrf_blocked:
                        ledger.charge(EVENT_DOMAIN_AUDITED, 1)

        if budget_exhausted_for_domains:
            # Trigger soft budget stop flag cleanly when domains were truncated by budget
            ledger.charge(EVENT_DOMAIN_AUDITED, 1)

        ordered_reports = [
            reports_by_idx[i] for i in sorted(reports_by_idx.keys())
        ]

        if ledger.can_afford(EVENT_BRIEF_GENERATED, 1):
            ledger.charge(EVENT_BRIEF_GENERATED, 1)

        risk_breakdown: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        grade_breakdown: Dict[str, int] = {"A+": 0, "A": 0, "B": 0, "C": 0, "D": 0, "F": 0}
        audited_scores: List[int] = []
        total_ssrf_blocked = 0

        for rep in ordered_reports:
            risk_breakdown[rep.risk_tier] = risk_breakdown.get(rep.risk_tier, 0) + 1
            grade_breakdown[rep.grade] = grade_breakdown.get(rep.grade, 0) + 1
            if rep.ssrf_blocked:
                total_ssrf_blocked += 1
            else:
                audited_scores.append(rep.security_score)

        avg_score = (
            round(sum(audited_scores) / len(audited_scores), 2)
            if audited_scores
            else 0.0
        )
        billing_dict = ledger.to_dict()
        markdown_brief = _render_security_posture_brief(
            run_timestamp=run_timestamp,
            doh_provider=config.doh_provider,
            reports=ordered_reports,
            billing=billing_dict,
            risk_breakdown=risk_breakdown,
            avg_score=avg_score,
        )
        dataset_items = [rep.to_dataset_item() for rep in ordered_reports]

        return AuditRunResult(
            run_timestamp=run_timestamp,
            doh_provider=config.doh_provider,
            total_domains_requested=len(config.domains),
            total_domains_audited=len(audited_scores),
            total_ssrf_blocked=total_ssrf_blocked,
            average_security_score=avg_score,
            risk_breakdown=risk_breakdown,
            grade_breakdown=grade_breakdown,
            billing=billing_dict,
            domain_reports=ordered_reports,
            dataset_items=dataset_items,
            markdown_brief=markdown_brief,
        )

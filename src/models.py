"""Data models and configuration normalization for Domain TLS/SSL, DNS & Security Headers Radar."""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

SUPPORTED_DOH_PROVIDERS: Tuple[str, ...] = ("cloudflare", "google")

DEFAULT_DOMAINS: Tuple[str, ...] = (
    "cloudflare.com",
    "github.com",
    "example.com",
)

DEFAULT_DKIM_SELECTORS: Tuple[str, ...] = (
    "google",
    "selector1",
    "selector2",
    "default",
    "k1",
    "s1",
    "dkim",
)


def _clean_string_list(value: Any) -> Tuple[str, ...]:
    """Normalize a list or comma/newline-delimited string into unique stripped items."""
    if value is None:
        return ()
    items: Iterable[Any]
    if isinstance(value, str):
        items = value.replace("\n", ",").split(",")
    elif isinstance(value, (list, tuple, set)):
        items = value
    else:
        return ()
    seen = set()
    cleaned: List[str] = []
    for raw in items:
        text = str(raw).strip()
        if not text:
            continue
        key = text.lower()
        if key not in seen:
            seen.add(key)
            cleaned.append(text)
    return tuple(cleaned)


def _parse_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "y", "on"):
        return True
    if text in ("0", "false", "no", "n", "off"):
        return False
    return default


def _clamp_int(value: Any, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, parsed))


def parse_optional_budget_usd(value: Any) -> Optional[float]:
    """Parse an optional finite USD budget limit; returns None for unlimited/inf/NaN/<=0."""
    if value is None or value == "":
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(parsed) or parsed <= 0.0:
        return None
    return parsed


@dataclass(frozen=True)
class AuditConfig:
    """Normalized execution configuration for Domain TLS/DNS/Headers audit."""

    domains: Tuple[str, ...] = DEFAULT_DOMAINS
    doh_provider: str = "cloudflare"
    dkim_selectors: Tuple[str, ...] = DEFAULT_DKIM_SELECTORS
    check_tls: bool = True
    check_dns: bool = True
    check_http_headers: bool = True
    expiry_warning_days: int = 30
    max_concurrency: int = 4
    timeout_seconds: float = 10.0
    max_budget_usd: Optional[float] = None

    @classmethod
    def from_input(
        cls,
        raw: Optional[Mapping[str, Any]] = None,
        env_max_charge_usd: Optional[str] = None,
    ) -> "AuditConfig":
        """Build validated AuditConfig from Apify camelCase or CLI snake_case input."""
        data: Mapping[str, Any] = raw or {}

        has_domains = "domains" in data and data.get("domains") is not None
        raw_domains = _clean_string_list(data.get("domains")) if has_domains else ()
        if not has_domains and data.get("domain") is not None:
            raw_domains = _clean_string_list(data.get("domain"))
            has_domains = True

        if not has_domains:
            domains: Tuple[str, ...] = DEFAULT_DOMAINS
        else:
            domains = raw_domains[:100]

        raw_provider = str(
            data.get("dohProvider", data.get("doh_provider", "cloudflare"))
        ).strip().lower()
        doh_provider = (
            raw_provider if raw_provider in SUPPORTED_DOH_PROVIDERS else "cloudflare"
        )

        has_selectors = (
            "dkimSelectors" in data or "dkim_selectors" in data
        )
        raw_selectors = _clean_string_list(
            data.get("dkimSelectors", data.get("dkim_selectors"))
        )
        if has_selectors:
            dkim_selectors = tuple(
                s.lower() for s in raw_selectors if s
            )[:10]
        else:
            dkim_selectors = DEFAULT_DKIM_SELECTORS

        check_tls = _parse_bool(data.get("checkTls", data.get("check_tls")), True)
        check_dns = _parse_bool(data.get("checkDns", data.get("check_dns")), True)
        check_http_headers = _parse_bool(
            data.get("checkHttpHeaders", data.get("check_http_headers")), True
        )

        expiry_warning_days = _clamp_int(
            data.get("expiryWarningDays", data.get("expiry_warning_days", 30)),
            default=30,
            minimum=1,
            maximum=180,
        )
        max_concurrency = _clamp_int(
            data.get("maxConcurrency", data.get("max_concurrency", 4)),
            default=4,
            minimum=1,
            maximum=10,
        )

        raw_timeout = data.get("timeoutSeconds", data.get("timeout_seconds", 10.0))
        try:
            timeout_seconds = float(raw_timeout)
            if not math.isfinite(timeout_seconds):
                timeout_seconds = 10.0
        except (TypeError, ValueError):
            timeout_seconds = 10.0
        timeout_seconds = max(2.0, min(30.0, timeout_seconds))

        explicit_usd = parse_optional_budget_usd(
            data.get("maxBudgetUsd", data.get("max_budget_usd"))
        )
        if explicit_usd is None:
            raw_cents = data.get("maxBudgetCents", data.get("max_budget_cents"))
            try:
                cents_val = int(raw_cents) if raw_cents is not None else 0
            except (TypeError, ValueError):
                cents_val = 0
            if cents_val > 0:
                explicit_usd = cents_val / 100.0

        env_usd = parse_optional_budget_usd(env_max_charge_usd)
        if explicit_usd is not None and env_usd is not None:
            max_budget_usd: Optional[float] = min(explicit_usd, env_usd)
        elif explicit_usd is not None:
            max_budget_usd = explicit_usd
        else:
            max_budget_usd = env_usd

        return cls(
            domains=domains,
            doh_provider=doh_provider,
            dkim_selectors=dkim_selectors,
            check_tls=check_tls,
            check_dns=check_dns,
            check_http_headers=check_http_headers,
            expiry_warning_days=expiry_warning_days,
            max_concurrency=max_concurrency,
            timeout_seconds=timeout_seconds,
            max_budget_usd=max_budget_usd,
        )


@dataclass
class TlsProbeResult:
    checked: bool = False
    reachable: bool = False
    connected_ip: Optional[str] = None
    port: int = 443
    chain_verified: bool = False
    hostname_matched: bool = False
    verify_error: Optional[str] = None
    tls_version: Optional[str] = None
    cipher_suite: Optional[str] = None
    cipher_bits: Optional[int] = None
    alpn_protocol: Optional[str] = None
    subject: Optional[str] = None
    issuer: Optional[str] = None
    serial_number: Optional[str] = None
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    days_remaining: Optional[int] = None
    is_expired: bool = False
    is_self_signed: bool = False
    san_dns_names: List[str] = field(default_factory=list)
    signature_algorithm: Optional[str] = None
    weak_signature: bool = False
    public_key_algorithm: Optional[str] = None
    public_key_bits: Optional[int] = None
    sha256_fingerprint: Optional[str] = None
    ocsp_urls: List[str] = field(default_factory=list)
    ca_issuer_urls: List[str] = field(default_factory=list)
    chain_length: Optional[int] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DnsProbeResult:
    checked: bool = False
    doh_provider_used: Optional[str] = None
    dnssec_ad: bool = False
    a_records: List[str] = field(default_factory=list)
    aaaa_records: List[str] = field(default_factory=list)
    mx_records: List[Dict[str, Any]] = field(default_factory=list)
    txt_records: List[str] = field(default_factory=list)
    spf_records: List[str] = field(default_factory=list)
    dmarc_records: List[str] = field(default_factory=list)
    caa_records: List[Dict[str, Any]] = field(default_factory=list)
    dkim_records: List[Dict[str, Any]] = field(default_factory=list)
    bimi_records: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class HttpHeaderProbeResult:
    checked: bool = False
    reachable: bool = False
    final_url: Optional[str] = None
    status_code: Optional[int] = None
    redirect_chain: List[str] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SecurityFinding:
    severity: str
    category: str
    code: str
    title: str
    detail: str
    recommendation: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DomainAuditReport:
    raw_input: str
    domain: str
    status: str
    ssrf_blocked: bool = False
    security_score: int = 0
    grade: str = "F"
    risk_tier: str = "CRITICAL"
    score_breakdown: Dict[str, int] = field(default_factory=dict)
    tls: TlsProbeResult = field(default_factory=TlsProbeResult)
    dns: DnsProbeResult = field(default_factory=DnsProbeResult)
    dns_analysis: Dict[str, Any] = field(default_factory=dict)
    http_headers: HttpHeaderProbeResult = field(default_factory=HttpHeaderProbeResult)
    http_analysis: Dict[str, Any] = field(default_factory=dict)
    findings: List[SecurityFinding] = field(default_factory=list)
    error: Optional[str] = None

    def to_dataset_item(self) -> Dict[str, Any]:
        dmarc_info = self.dns_analysis.get("dmarc", {})
        spf_info = self.dns_analysis.get("spf", {})
        dkim_info = self.dns_analysis.get("dkim", {})
        bimi_info = self.dns_analysis.get("bimi", {})
        caa_info = self.dns_analysis.get("caa", {})
        hsts_info = self.http_analysis.get("hsts", {})
        csp_info = self.http_analysis.get("csp", {})

        top_issue = "No critical security gaps detected"
        if self.findings:
            top_issue = f"[{self.findings[0].severity}] {self.findings[0].title}"
        elif self.error:
            top_issue = self.error

        return {
            "domain": self.domain,
            "raw_input": self.raw_input,
            "status": self.status,
            "ssrf_blocked": self.ssrf_blocked,
            "security_score": self.security_score,
            "grade": self.grade,
            "risk_tier": self.risk_tier,
            "score_breakdown": dict(self.score_breakdown),
            "tls_chain_verified": self.tls.chain_verified,
            "tls_days_remaining": self.tls.days_remaining,
            "tls_not_after": self.tls.not_after,
            "tls_version": self.tls.tls_version,
            "tls_cipher_suite": self.tls.cipher_suite,
            "tls_cipher_bits": self.tls.cipher_bits,
            "tls_issuer": self.tls.issuer,
            "tls_san_count": len(self.tls.san_dns_names),
            "spf_policy": spf_info.get("all_qualifier") or ("present" if spf_info.get("present") else "missing"),
            "dmarc_policy": dmarc_info.get("policy") or "missing",
            "dkim_found": bool(dkim_info.get("active_selectors")),
            "dkim_selectors": list(dkim_info.get("active_selectors", [])),
            "bimi_present": bool(bimi_info.get("present", False)),
            "caa_present": bool(caa_info.get("present", False)),
            "dnssec_ad": self.dns.dnssec_ad,
            "hsts_present": bool(hsts_info.get("present", False)),
            "csp_present": bool(csp_info.get("present", False)),
            "findings_count": len(self.findings),
            "top_issue": top_issue,
            "error": self.error,
        }

    def to_detail_dict(self) -> Dict[str, Any]:
        return {
            "raw_input": self.raw_input,
            "domain": self.domain,
            "status": self.status,
            "ssrf_blocked": self.ssrf_blocked,
            "security_score": self.security_score,
            "grade": self.grade,
            "risk_tier": self.risk_tier,
            "score_breakdown": dict(self.score_breakdown),
            "tls": self.tls.to_dict(),
            "dns": self.dns.to_dict(),
            "dns_analysis": self.dns_analysis,
            "http_headers": self.http_headers.to_dict(),
            "http_analysis": self.http_analysis,
            "findings": [f.to_dict() for f in self.findings],
            "error": self.error,
        }


@dataclass
class AuditRunResult:
    run_timestamp: str
    doh_provider: str
    total_domains_requested: int
    total_domains_audited: int
    total_ssrf_blocked: int
    average_security_score: float
    risk_breakdown: Dict[str, int]
    grade_breakdown: Dict[str, int]
    billing: Dict[str, Any]
    domain_reports: List[DomainAuditReport]
    dataset_items: List[Dict[str, Any]]
    markdown_brief: str

    def to_summary_dict(self) -> Dict[str, Any]:
        return {
            "run_timestamp": self.run_timestamp,
            "doh_provider": self.doh_provider,
            "total_domains_requested": self.total_domains_requested,
            "total_domains_audited": self.total_domains_audited,
            "total_ssrf_blocked": self.total_ssrf_blocked,
            "average_security_score": self.average_security_score,
            "risk_breakdown": dict(self.risk_breakdown),
            "grade_breakdown": dict(self.grade_breakdown),
            "billing": dict(self.billing),
            "domain_reports": [r.to_detail_dict() for r in self.domain_reports],
        }

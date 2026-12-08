"""Deterministic DNS/Email auth, HTTP header, and 0-100 Domain Security Posture analyzer."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from src.models import (
    DnsProbeResult,
    HttpHeaderProbeResult,
    SecurityFinding,
    TlsProbeResult,
)

_MAILTO_DOMAIN_RE = re.compile(r"mailto:[^@\s,;]+@([A-Za-z0-9.-]+)", re.IGNORECASE)

_STRONG_CIPHER_TOKENS = ("GCM", "CHACHA20", "POLY1305", "AES_128_GCM", "AES_256_GCM")
_WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "NULL", "EXPORT", "MD5")

_SEVERITY_RANK: Dict[str, int] = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
}


def analyze_spf(spf_records: Sequence[str]) -> Dict[str, Any]:
    """Parse SPF TXT records per RFC 7208 without exposing personal email strings."""
    if not spf_records:
        return {
            "present": False,
            "record_count": 0,
            "multiple_records": False,
            "all_qualifier": None,
            "lookup_count": 0,
            "exceeds_lookup_limit": False,
            "uses_deprecated_ptr": False,
            "includes": [],
            "has_redirect": False,
        }

    primary = spf_records[0]
    tokens = primary.split()
    all_qualifier: Optional[str] = None
    includes: List[str] = []
    lookup_count = 0
    uses_ptr = False
    has_redirect = False

    for token in tokens[1:]:
        low = token.lower()
        stripped = low.lstrip("+-~?")
        if stripped == "all":
            prefix = low[0] if low[0] in "+-~?" else "+"
            all_qualifier = f"{prefix}all"
        elif stripped.startswith("include:"):
            lookup_count += 1
            includes.append(stripped.split(":", 1)[1])
        elif stripped == "a" or stripped.startswith(("a:", "a/")):
            lookup_count += 1
        elif stripped == "mx" or stripped.startswith(("mx:", "mx/")):
            lookup_count += 1
        elif stripped == "ptr" or stripped.startswith("ptr:"):
            lookup_count += 1
            uses_ptr = True
        elif stripped.startswith("exists:"):
            lookup_count += 1
        elif low.startswith("redirect="):
            lookup_count += 1
            has_redirect = True

    return {
        "present": True,
        "record_count": len(spf_records),
        "multiple_records": len(spf_records) > 1,
        "all_qualifier": all_qualifier,
        "lookup_count": lookup_count,
        "exceeds_lookup_limit": lookup_count > 10,
        "uses_deprecated_ptr": uses_ptr,
        "includes": includes,
        "has_redirect": has_redirect,
    }


def analyze_dmarc(dmarc_records: Sequence[str]) -> Dict[str, Any]:
    """Parse DMARC TXT records with Zero-PII domain-only URI summary."""
    if not dmarc_records:
        return {
            "present": False,
            "record_count": 0,
            "multiple_records": False,
            "policy": None,
            "subdomain_policy": None,
            "pct": None,
            "adkim": None,
            "aspf": None,
            "rua_configured": False,
            "ruf_configured": False,
            "rua_domains": [],
        }

    raw = dmarc_records[0]
    tags: Dict[str, str] = {}
    for part in raw.split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        tags[k.strip().lower()] = v.strip()

    policy = tags.get("p", "").lower() or None
    sp = tags.get("sp", "").lower() or None
    adkim = tags.get("adkim", "").lower() or None
    aspf = tags.get("aspf", "").lower() or None

    pct: Optional[int] = None
    if "pct" in tags:
        try:
            pct = max(0, min(100, int(tags["pct"])))
        except ValueError:
            pct = None

    rua_raw = tags.get("rua", "")
    ruf_raw = tags.get("ruf", "")
    rua_domains = sorted(
        {m.group(1).lower() for m in _MAILTO_DOMAIN_RE.finditer(rua_raw)}
    )

    return {
        "present": True,
        "record_count": len(dmarc_records),
        "multiple_records": len(dmarc_records) > 1,
        "policy": policy,
        "subdomain_policy": sp,
        "pct": pct,
        "adkim": adkim,
        "aspf": aspf,
        "rua_configured": bool(rua_raw),
        "ruf_configured": bool(ruf_raw),
        "rua_domains": rua_domains,
    }


def analyze_dns(dns: DnsProbeResult) -> Dict[str, Any]:
    """Build structured DNS & email authentication posture summary."""
    spf = analyze_spf(dns.spf_records)
    dmarc = analyze_dmarc(dns.dmarc_records)

    active_selectors = [
        rec["selector"] for rec in dns.dkim_records if rec.get("has_public_key")
    ]
    revoked_selectors = [
        rec["selector"] for rec in dns.dkim_records if rec.get("revoked")
    ]

    caa_issue_cas = [
        rec["value"] for rec in dns.caa_records if rec.get("tag") == "issue"
    ]
    caa_issuewild = [
        rec["value"] for rec in dns.caa_records if rec.get("tag") == "issuewild"
    ]
    caa_iodef = any(rec.get("tag") == "iodef" for rec in dns.caa_records)

    null_mx = any(rec.get("exchange") == "." for rec in dns.mx_records)

    return {
        "dnssec_ad": dns.dnssec_ad,
        "spf": spf,
        "dmarc": dmarc,
        "dkim": {
            "found": bool(active_selectors),
            "active_selectors": active_selectors,
            "revoked_selectors": revoked_selectors,
        },
        "bimi": {
            "present": bool(dns.bimi_records),
            "records": list(dns.bimi_records),
        },
        "caa": {
            "present": bool(dns.caa_records),
            "issue_cas": caa_issue_cas,
            "issuewild": caa_issuewild,
            "iodef_configured": caa_iodef,
        },
        "mx": {
            "present": bool(dns.mx_records),
            "count": len(dns.mx_records),
            "null_mx": null_mx,
            "primary_exchange": dns.mx_records[0]["exchange"] if dns.mx_records else None,
        },
    }


def analyze_http_headers(http: HttpHeaderProbeResult) -> Dict[str, Any]:
    """Inspect HTTP security response headers."""
    headers = {k.lower(): v for k, v in http.headers.items()}

    # HSTS
    hsts_raw = headers.get("strict-transport-security", "")
    hsts_present = bool(hsts_raw)
    hsts_max_age: Optional[int] = None
    hsts_include_subdomains = False
    hsts_preload = False
    if hsts_present:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts_raw, re.IGNORECASE)
        if m:
            hsts_max_age = int(m.group(1))
        low_hsts = hsts_raw.lower()
        hsts_include_subdomains = "includesubdomains" in low_hsts
        hsts_preload = "preload" in low_hsts

    # CSP
    csp_raw = headers.get("content-security-policy", "")
    csp_present = bool(csp_raw)
    csp_low = csp_raw.lower()
    csp_unsafe_inline = "'unsafe-inline'" in csp_low
    csp_unsafe_eval = "'unsafe-eval'" in csp_low
    csp_has_frame_ancestors = "frame-ancestors" in csp_low

    # X-Frame-Options
    xfo_raw = headers.get("x-frame-options", "")
    xfo_valid = xfo_raw.strip().upper() in ("DENY", "SAMEORIGIN")

    # X-Content-Type-Options
    xcto_raw = headers.get("x-content-type-options", "")
    xcto_nosniff = xcto_raw.strip().lower() == "nosniff"

    # Referrer-Policy
    rp_raw = headers.get("referrer-policy", "")
    rp_safe = bool(
        rp_raw
        and any(
            token in rp_raw.lower()
            for token in (
                "no-referrer",
                "same-origin",
                "strict-origin",
                "strict-origin-when-cross-origin",
            )
        )
    )

    # Permissions-Policy
    pp_raw = headers.get("permissions-policy", headers.get("feature-policy", ""))
    pp_present = bool(pp_raw)

    # Cross-origin isolation bonus
    coop_raw = headers.get("cross-origin-opener-policy", "")
    corp_raw = headers.get("cross-origin-resource-policy", "")

    disclosed_headers = [
        h for h in ("server", "x-powered-by", "x-aspnet-version") if h in headers
    ]

    return {
        "hsts": {
            "present": hsts_present,
            "max_age": hsts_max_age,
            "strong_max_age": bool(hsts_max_age is not None and hsts_max_age >= 31_536_000),
            "include_subdomains": hsts_include_subdomains,
            "preload": hsts_preload,
        },
        "csp": {
            "present": csp_present,
            "unsafe_inline": csp_unsafe_inline,
            "unsafe_eval": csp_unsafe_eval,
            "has_frame_ancestors": csp_has_frame_ancestors,
        },
        "x_frame_options": {
            "present": bool(xfo_raw),
            "value": xfo_raw or None,
            "valid": xfo_valid or csp_has_frame_ancestors,
        },
        "x_content_type_options": {
            "present": bool(xcto_raw),
            "value": xcto_raw or None,
            "nosniff": xcto_nosniff,
        },
        "referrer_policy": {
            "present": bool(rp_raw),
            "value": rp_raw or None,
            "safe": rp_safe,
        },
        "permissions_policy": {
            "present": pp_present,
        },
        "cross_origin": {
            "coop": coop_raw or None,
            "corp": corp_raw or None,
        },
        "info_disclosure_headers": disclosed_headers,
    }


def _grade_and_risk_from_score(
    score: int,
    tls_critical_fail: bool,
    spf_open_relay: bool,
) -> Tuple[str, str]:
    if tls_critical_fail:
        return ("F" if score < 55 else "D"), "CRITICAL"

    if score >= 90:
        grade, risk = "A+", "LOW"
    elif score >= 80:
        grade, risk = "A", "LOW"
    elif score >= 70:
        grade, risk = "B", "MEDIUM"
    elif score >= 55:
        grade, risk = "C", "MEDIUM"
    elif score >= 40:
        grade, risk = "D", "HIGH"
    else:
        grade, risk = "F", "CRITICAL"

    if spf_open_relay and risk in ("LOW", "MEDIUM"):
        risk = "HIGH"
    return grade, risk


def score_domain_posture(
    domain: str,
    tls: TlsProbeResult,
    dns: DnsProbeResult,
    http: HttpHeaderProbeResult,
    expiry_warning_days: int = 30,
) -> Tuple[int, str, str, Dict[str, int], Dict[str, Any], Dict[str, Any], List[SecurityFinding]]:
    """Compute 0-100 Domain Security Posture score, grade, risk tier, and findings."""
    findings: List[SecurityFinding] = []
    dns_analysis = analyze_dns(dns) if dns.checked else {}
    http_analysis = analyze_http_headers(http) if http.checked else {}

    raw_points = 0
    max_possible = 0
    tls_points = 0
    dns_points = 0
    http_points = 0
    tls_critical_fail = False
    spf_open_relay = False

    # 1. TLS/SSL (40 points)
    if tls.checked:
        max_possible += 40
        if not tls.reachable:
            tls_critical_fail = True
            findings.append(
                SecurityFinding(
                    severity="CRITICAL",
                    category="TLS",
                    code="TLS_UNREACHABLE",
                    title="HTTPS/TLS port 443 unreachable",
                    detail=tls.error or f"Could not establish TLS connection to {domain}:443.",
                    recommendation="Ensure port 443 serves valid TLS with a complete certificate chain.",
                )
            )
        else:
            if tls.chain_verified and tls.hostname_matched and not tls.is_expired:
                tls_points += 15
            else:
                tls_critical_fail = True
                findings.append(
                    SecurityFinding(
                        severity="CRITICAL",
                        category="TLS",
                        code="TLS_UNTRUSTED_OR_EXPIRED",
                        title="TLS certificate trust or expiry failure",
                        detail=tls.verify_error
                        or f"chain_verified={tls.chain_verified}, self_signed={tls.is_self_signed}, expired={tls.is_expired}",
                        recommendation="Install a valid publicly trusted certificate matching the domain SANs with full intermediate chain.",
                    )
                )

            days = tls.days_remaining
            if days is not None:
                if days >= expiry_warning_days:
                    tls_points += 10
                elif days >= 14:
                    tls_points += 5
                    findings.append(
                        SecurityFinding(
                            severity="MEDIUM",
                            category="TLS",
                            code="TLS_EXPIRING_SOON",
                            title=f"TLS certificate expires in {days} days",
                            detail=f"Certificate notAfter={tls.not_after} is within the {expiry_warning_days}-day warning window.",
                            recommendation="Enable ACME/automated certificate renewal before expiration.",
                        )
                    )
                elif days >= 1:
                    tls_points += 2
                    findings.append(
                        SecurityFinding(
                            severity="HIGH",
                            category="TLS",
                            code="TLS_EXPIRING_IMMINENT",
                            title=f"TLS certificate expires in {days} days",
                            detail=f"Immediate renewal needed (notAfter={tls.not_after}).",
                            recommendation="Renew and deploy the TLS certificate immediately.",
                        )
                    )
                else:
                    tls_critical_fail = True
                    findings.append(
                        SecurityFinding(
                            severity="CRITICAL",
                            category="TLS",
                            code="TLS_EXPIRED",
                            title="TLS certificate is expired",
                            detail=f"Certificate expired ({days} days remaining, notAfter={tls.not_after}).",
                            recommendation="Renew and redeploy the TLS certificate immediately.",
                        )
                    )

            proto = (tls.tls_version or "").upper()
            if "1.3" in proto:
                tls_points += 8
            elif "1.2" in proto:
                tls_points += 5
                findings.append(
                    SecurityFinding(
                        severity="LOW",
                        category="TLS",
                        code="TLS_NO_1_3",
                        title="TLS 1.3 not negotiated",
                        detail=f"Server negotiated {tls.tls_version}; TLS 1.3 offers stronger forward secrecy and latency.",
                        recommendation="Enable TLS 1.3 alongside TLS 1.2 on the edge/load balancer.",
                    )
                )
            else:
                findings.append(
                    SecurityFinding(
                        severity="HIGH",
                        category="TLS",
                        code="TLS_LEGACY_PROTOCOL",
                        title=f"Weak or unknown TLS protocol ({tls.tls_version})",
                        detail="Modern endpoints must negotiate TLS 1.2 or TLS 1.3.",
                        recommendation="Disable TLS 1.0/1.1 and enable TLS 1.2 + TLS 1.3.",
                    )
                )

            cipher_name = (tls.cipher_suite or "").upper()
            cipher_bits = tls.cipher_bits or 0
            is_weak_cipher = any(tok in cipher_name for tok in _WEAK_CIPHER_TOKENS)
            is_strong_aead = any(tok in cipher_name for tok in _STRONG_CIPHER_TOKENS)
            if not tls.weak_signature and not is_weak_cipher and cipher_bits >= 128 and is_strong_aead:
                tls_points += 7
            elif not tls.weak_signature and not is_weak_cipher and cipher_bits >= 128:
                tls_points += 4
            else:
                findings.append(
                    SecurityFinding(
                        severity="HIGH",
                        category="TLS",
                        code="TLS_WEAK_CRYPTO",
                        title="Weak cipher suite or signature algorithm",
                        detail=f"cipher={tls.cipher_suite} ({cipher_bits} bits), sig={tls.signature_algorithm}",
                        recommendation="Use AEAD ciphers (AES-GCM/ChaCha20-Poly1305) with SHA-256+ signatures.",
                    )
                )

        raw_points += tls_points

    # 2. DNS & Email Authentication (35 points)
    if dns.checked:
        max_possible += 35
        dmarc = dns_analysis["dmarc"]
        spf = dns_analysis["spf"]
        caa = dns_analysis["caa"]
        dkim = dns_analysis["dkim"]
        bimi = dns_analysis["bimi"]
        mx = dns_analysis["mx"]

        # DMARC (12 pts)
        dmarc_pol = dmarc.get("policy")
        if dmarc.get("present") and dmarc_pol == "reject":
            dns_points += 12
        elif dmarc.get("present") and dmarc_pol == "quarantine":
            dns_points += 9
            findings.append(
                SecurityFinding(
                    severity="LOW",
                    category="DNS",
                    code="DMARC_NOT_REJECT",
                    title="DMARC policy is quarantine (not reject)",
                    detail="Domain uses p=quarantine; upgrading to p=reject maximizes anti-spoofing protection.",
                    recommendation="Verify DMARC aggregate reports and graduate policy from p=quarantine to p=reject.",
                )
            )
        elif dmarc.get("present") and dmarc_pol == "none":
            dns_points += 4
            findings.append(
                SecurityFinding(
                    severity="MEDIUM",
                    category="DNS",
                    code="DMARC_MONITOR_ONLY",
                    title="DMARC policy is p=none (monitoring only)",
                    detail="Spoofed emails are not quarantined or rejected by receiving mail servers.",
                    recommendation="Transition _dmarc TXT record from p=none to p=quarantine and then p=reject.",
                )
            )
        else:
            findings.append(
                SecurityFinding(
                    severity="HIGH",
                    category="DNS",
                    code="DMARC_MISSING",
                    title="Missing DMARC TXT record",
                    detail=f"No valid v=DMARC1 record found at _dmarc.{domain}.",
                    recommendation=f"Publish a _dmarc.{domain} TXT record (e.g., v=DMARC1; p=quarantine; rua=...).",
                )
            )

        # SPF (10 pts)
        if not spf.get("present"):
            findings.append(
                SecurityFinding(
                    severity="HIGH",
                    category="DNS",
                    code="SPF_MISSING",
                    title="Missing SPF TXT record",
                    detail=f"No v=spf1 record found at {domain}.",
                    recommendation="Publish an SPF TXT record authorizing mail senders or 'v=spf1 -all' for non-sending domains.",
                )
            )
        elif spf.get("multiple_records"):
            findings.append(
                SecurityFinding(
                    severity="HIGH",
                    category="DNS",
                    code="SPF_MULTIPLE_RECORDS",
                    title="Multiple SPF records violate RFC 7208",
                    detail=f"Found {spf.get('record_count')} SPF records; receivers treat multiple SPF records as PermError.",
                    recommendation="Merge all authorized senders into a single v=spf1 TXT record.",
                )
            )
        elif spf.get("all_qualifier") == "+all":
            spf_open_relay = True
            findings.append(
                SecurityFinding(
                    severity="CRITICAL",
                    category="DNS",
                    code="SPF_PLUS_ALL",
                    title="Dangerous SPF '+all' permits any IP to spoof domain",
                    detail="SPF ends with +all, effectively disabling sender validation.",
                    recommendation="Replace +all with -all (hardfail) or ~all (softfail).",
                )
            )
        elif spf.get("all_qualifier") == "-all":
            dns_points += 10
        elif spf.get("all_qualifier") == "~all":
            dns_points += 8
            findings.append(
                SecurityFinding(
                    severity="LOW",
                    category="DNS",
                    code="SPF_SOFTFAIL",
                    title="SPF uses ~all (softfail) instead of -all",
                    detail="Softfail marks unauthorized senders suspicious rather than strict hardfail.",
                    recommendation="Consider tightening SPF from ~all to -all once all legitimate senders are confirmed.",
                )
            )
        else:
            dns_points += 4
            findings.append(
                SecurityFinding(
                    severity="MEDIUM",
                    category="DNS",
                    code="SPF_WEAK_QUALIFIER",
                    title="SPF lacks strict -all or ~all qualifier",
                    detail=f"Detected qualifier: {spf.get('all_qualifier')}.",
                    recommendation="End the SPF record with -all or ~all.",
                )
            )

        if spf.get("exceeds_lookup_limit"):
            findings.append(
                SecurityFinding(
                    severity="MEDIUM",
                    category="DNS",
                    code="SPF_LOOKUP_LIMIT",
                    title=f"SPF DNS lookup count ({spf.get('lookup_count')}) exceeds RFC 7208 limit of 10",
                    detail="Exceeding 10 DNS-querying mechanisms causes SPF PermError at receivers.",
                    recommendation="Flatten redundant SPF includes or remove unused third-party senders.",
                )
            )

        # CAA (6 pts)
        if caa.get("present"):
            dns_points += 6
        else:
            findings.append(
                SecurityFinding(
                    severity="MEDIUM",
                    category="DNS",
                    code="CAA_MISSING",
                    title="Missing DNS CAA record",
                    detail="Without CAA records, any public CA can issue certificates for this domain.",
                    recommendation="Publish DNS CAA records restricting issuance to authorized Certificate Authorities.",
                )
            )

        # DKIM (4 pts)
        if dkim.get("found"):
            dns_points += 4
        else:
            findings.append(
                SecurityFinding(
                    severity="LOW",
                    category="DNS",
                    code="DKIM_SELECTOR_NOT_DETECTED",
                    title="No active DKIM key detected across probed common selectors",
                    detail="Custom DKIM selectors may be in use, or DKIM may not be configured.",
                    recommendation="Ensure outbound mail streams sign messages with 2048-bit DKIM keys.",
                )
            )

        # BIMI / DNSSEC / MX (3 pts)
        if bimi.get("present"):
            dns_points += 1
        if dns_analysis.get("dnssec_ad"):
            dns_points += 1
        if mx.get("present"):
            dns_points += 1

        raw_points += dns_points

    # 3. HTTP Security Headers (25 points)
    if http.checked:
        max_possible += 25
        if not http.reachable:
            findings.append(
                SecurityFinding(
                    severity="MEDIUM",
                    category="HTTP",
                    code="HTTP_UNREACHABLE",
                    title="HTTPS endpoint unreachable for security header audit",
                    detail=http.error or f"Could not fetch HTTPS headers from {domain}.",
                    recommendation="Verify HTTPS service availability on port 443.",
                )
            )
        else:
            hsts = http_analysis["hsts"]
            csp = http_analysis["csp"]
            xfo = http_analysis["x_frame_options"]
            xcto = http_analysis["x_content_type_options"]
            rp = http_analysis["referrer_policy"]
            pp = http_analysis["permissions_policy"]

            # HSTS (7 pts)
            if hsts["present"] and hsts["strong_max_age"]:
                http_points += 7
            elif hsts["present"]:
                http_points += 4
                findings.append(
                    SecurityFinding(
                        severity="LOW",
                        category="HTTP",
                        code="HSTS_SHORT_MAX_AGE",
                        title="HSTS max-age is under 1 year (31536000s)",
                        detail=f"Observed max-age={hsts.get('max_age')}.",
                        recommendation="Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                    )
                )
            else:
                findings.append(
                    SecurityFinding(
                        severity="MEDIUM",
                        category="HTTP",
                        code="HSTS_MISSING",
                        title="Missing Strict-Transport-Security (HSTS) header",
                        detail="Browsers are not instructed to enforce HTTPS-only connections.",
                        recommendation="Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                    )
                )

            # CSP (6 pts)
            if csp["present"] and not csp["unsafe_inline"] and not csp["unsafe_eval"]:
                http_points += 6
            elif csp["present"]:
                http_points += 3
                findings.append(
                    SecurityFinding(
                        severity="LOW",
                        category="HTTP",
                        code="CSP_UNSAFE_DIRECTIVES",
                        title="Content-Security-Policy allows unsafe-inline or unsafe-eval",
                        detail="Weak CSP directives reduce XSS mitigation efficacy.",
                        recommendation="Migrate inline scripts to nonces/hashes and drop unsafe-inline/unsafe-eval.",
                    )
                )
            else:
                findings.append(
                    SecurityFinding(
                        severity="MEDIUM",
                        category="HTTP",
                        code="CSP_MISSING",
                        title="Missing Content-Security-Policy (CSP) header",
                        detail="No Content-Security-Policy header returned on root HTTPS response.",
                        recommendation="Deploy a restrictive Content-Security-Policy header.",
                    )
                )

            # X-Content-Type-Options (4 pts)
            if xcto["nosniff"]:
                http_points += 4
            else:
                findings.append(
                    SecurityFinding(
                        severity="LOW",
                        category="HTTP",
                        code="XCTO_MISSING",
                        title="Missing X-Content-Type-Options: nosniff",
                        detail="MIME-sniffing protection header not present.",
                        recommendation="Add X-Content-Type-Options: nosniff.",
                    )
                )

            # X-Frame-Options or CSP frame-ancestors (4 pts)
            if xfo["valid"]:
                http_points += 4
            else:
                findings.append(
                    SecurityFinding(
                        severity="LOW",
                        category="HTTP",
                        code="CLICKJACKING_PROTECTION_MISSING",
                        title="Missing X-Frame-Options or CSP frame-ancestors",
                        detail="No clickjacking framing defense detected.",
                        recommendation="Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors.",
                    )
                )

            # Referrer-Policy (2 pts)
            if rp["safe"]:
                http_points += 2
            else:
                findings.append(
                    SecurityFinding(
                        severity="INFO",
                        category="HTTP",
                        code="REFERRER_POLICY_WEAK_OR_MISSING",
                        title="Missing or permissive Referrer-Policy header",
                        detail=f"Observed Referrer-Policy={rp.get('value')}.",
                        recommendation="Set Referrer-Policy: strict-origin-when-cross-origin.",
                    )
                )

            # Permissions-Policy (2 pts)
            if pp["present"]:
                http_points += 2
            else:
                findings.append(
                    SecurityFinding(
                        severity="INFO",
                        category="HTTP",
                        code="PERMISSIONS_POLICY_MISSING",
                        title="Missing Permissions-Policy header",
                        detail="Browser feature restrictions (camera/mic/geolocation) are not explicitly declared.",
                        recommendation="Add a minimal Permissions-Policy header disabling unused browser APIs.",
                    )
                )

        raw_points += http_points

    normalized_score = (
        int(round((raw_points * 100.0) / max_possible))
        if max_possible > 0
        else 0
    )
    normalized_score = max(0, min(100, normalized_score))

    grade, risk_tier = _grade_and_risk_from_score(
        normalized_score, tls_critical_fail, spf_open_relay
    )
    findings.sort(key=lambda item: (-_SEVERITY_RANK.get(item.severity, 0), item.code))

    breakdown = {
        "tls": tls_points,
        "tls_max": 40 if tls.checked else 0,
        "dns_email": dns_points,
        "dns_email_max": 35 if dns.checked else 0,
        "http_headers": http_points,
        "http_headers_max": 25 if http.checked else 0,
        "total": normalized_score,
    }
    return (
        normalized_score,
        grade,
        risk_tier,
        breakdown,
        dns_analysis,
        http_analysis,
        findings,
    )

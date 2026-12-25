# Domain TLS/SSL, DNS (SPF/DMARC/CAA) & Security Headers Radar MCP

Pure protocol-level Apify Actor, standalone Python CLI, and **Model Context Protocol (MCP)** stdio server for auditing public domain security posture across **TLS/SSL certificates**, **DNS-over-HTTPS (DoH) email & CA records**, and **HTTP security response headers**.

> **Run 24×7 Hosted or Upgrade Your DevSecOps & Vendor KYB Workflow:**
> - **Run Hosted on Apify Store / Cloud MCP:** [Apify Store (`devpulse_labs/domain-tls-dns-security-mcp`)](https://apify.com/devpulse_labs/domain-tls-dns-security-mcp) · [One-Click Hosted MCP (`mcp.apify.com`)](https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp) · [GitHub Source](https://github.com/allengoldon/domain-tls-dns-security-mcp)
> - **Need Audit-Ready White-Label HTML/PDF Reports + 40-Question SOC 2 / KYB Pack?** → [**DevSecOps & Vendor KYB Evidence Pack ($29 Solo / $59 Team)**](https://havsoul.gumroad.com/l/devsecops-evidence-pack) · [**Live Interactive White-Label Report Preview**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) *(press `Cmd/Ctrl+P` in browser to test white-label PDF export)*
> - **Get All 10+ Engineering, GEO, DevSecOps & MCP Kits (Save 60%+):** → [**DevPulse All-Access Bundle ($99 Solo / $149 Team)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle)
> - **Enforce Automated GitHub CI/CD PR Blocking Gates:** → [**DevPulse AI-Ready PR Gate (GitHub Marketplace)**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) · [Action Repo](https://github.com/allengoldon/devpulse-ai-ready-pr-gate)

Zero web scraping, zero third-party runtime dependencies (Python 3.9+ stdlib only for CLI/MCP), SSRF-hardened DNS-pinned sockets, and deterministic `0–100` security posture scoring with `SECURITY_POSTURE_BRIEF.md`.

---

## Live Sample Output (Real Engine JSON + `SECURITY_POSTURE_BRIEF.md`)

Auditing a domain returns a deterministic `0–100` grade across TLS certificates (`40` pts), DoH email & DNS authentication (`35` pts), and HTTP security headers (`25` pts):

```json
{
  "domain": "cloudflare.com",
  "status": "AUDITED",
  "security_score": 100,
  "grade": "A+",
  "risk_tier": "LOW",
  "score_breakdown": {"tls": 40, "dns_email": 35, "http_headers": 25, "total": 100},
  "tls_chain_verified": true,
  "tls_days_remaining": 84,
  "tls_version": "TLSv1.3",
  "tls_cipher_suite": "TLS_AES_256_GCM_SHA384",
  "spf_policy": "-all",
  "dmarc_policy": "reject",
  "dkim_found": true,
  "caa_present": true,
  "dnssec_ad": true,
  "hsts_present": true,
  "csp_present": true,
  "top_issue": "No critical security gaps detected"
}
```

Sample `SECURITY_POSTURE_BRIEF.md` Summary Matrix:

| Domain | Score | Grade | Risk | TLS Trusted | Cert Days Left | TLS Proto | SPF | DMARC | DKIM | CAA | HSTS | CSP |
| --- | ---: | :---: | :---: | :---: | ---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `cloudflare.com` | 100 | A+ | LOW | YES | 84 | TLSv1.3 | -all | reject | YES | YES | YES | YES |

---

## Key Capabilities

- **TLS/SSL Socket & X.509 Certificate Inspection (40 pts):**
  - Connects over an SSRF-pinned TLS socket with SNI to inspect certificate chain verification, hostname matching, negotiated TLS protocol (`TLSv1.3` / `TLSv1.2`), cipher suite & key bits, ALPN, Subject/Issuer, SAN DNS names, SHA-256 fingerprint, OCSP/AIA URLs, and days remaining until expiration (including expired/self-signed certificate fallback inspection).
- **Official DoH DNS Security & Email Authentication Audit (35 pts):**
  - Queries **`cloudflare-dns.com`** and **`dns.google`** over HTTPS JSON APIs (`A`, `AAAA`, `MX`, `TXT`, `CAA`) with automatic failover:
    - **DMARC (`_dmarc.<domain>`):** Policy (`reject` / `quarantine` / `none`), subdomain policy, `pct`, alignment, and Zero-PII domain-only `rua`/`ruf` summary.
    - **SPF (`TXT`):** `v=spf1` qualifier (`-all`, `~all`, `?all`, `+all`), RFC 7208 10-lookup limit check, and duplicate-SPF detection.
    - **DKIM (`<selector>._domainkey.<domain>`):** Probes configurable common selectors and detects revoked (`p=`) vs active keys.
    - **BIMI (`default._bimi.<domain>`):** Checks `v=BIMI1` brand indicator deployment.
    - **CAA & DNSSEC:** Parses `issue` / `issuewild` / `iodef` records (including RFC 3597 wire hex) and DoH `AD` (DNSSEC Authentic Data) bit.
- **HTTP Security Response Header Audit (25 pts):**
  - Inspects `Strict-Transport-Security` (HSTS `max-age`, `includeSubDomains`, `preload`), `Content-Security-Policy` (unsafe directive checks + `frame-ancestors`), `X-Content-Type-Options: nosniff`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`, validating every redirect hop against SSRF rules.
- **Strict SSRF Defense & Anti-DNS-Rebinding:**
  - Rejects IP literals, `.local`/`.internal`/`.localhost` suffixes, embedded credentials, non-standard ports, and any DNS resolution returning loopback (`127.0.0.0/8`, `::1`), RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), link-local/cloud IMDS (`169.254.169.254`), or reserved ranges. Sockets connect directly to validated public IPs.
- **Exact Micro-USD PPE Ledger:**
  - Apify Pay-Per-Event (PPE) billing with `math.isfinite()` protection for Unlimited platform budgets and clean soft-stopping under finite budget caps.

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Description | Unit Price (USD) |
| --- | --- | ---: |
| `apify-actor-start` | Charged once per Actor run initialization | `$0.005` |
| `domain-tls-dns-audited` | Charged per public domain audited (TLS + DoH DNS + HTTP headers + score) | `$0.006` |
| `security-brief-generated` | Charged once when `SECURITY_POSTURE_BRIEF.md` is compiled | `$0.005` |

Example batch run auditing 10 public domains: `$0.005 + 10 × $0.006 + $0.005 = $0.070`.

---

## Input Configuration

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `domains` | stringList | `["cloudflare.com", "github.com", "example.com"]` | Public domains or HTTPS URLs to audit (max 100). |
| `dohProvider` | string | `"cloudflare"` | Primary DoH provider (`cloudflare` or `google`). |
| `dkimSelectors` | stringList | `["google", "selector1", "selector2", "default", "k1", "s1", "dkim"]` | DKIM selector prefixes to probe via DoH TXT. |
| `checkTls` | boolean | `true` | Enable TLS/SSL socket and certificate inspection. |
| `checkDns` | boolean | `true` | Enable DoH DNS (SPF/DMARC/DKIM/BIMI/CAA/MX) inspection. |
| `checkHttpHeaders` | boolean | `true` | Enable HTTPS security response header audit. |
| `expiryWarningDays` | integer | `30` | Certificate expiry warning threshold in days (`1`–`180`). |
| `maxConcurrency` | integer | `4` | Concurrent worker threads (`1`–`10`). |
| `timeoutSeconds` | number | `10` | Per-probe socket/DoH timeout in seconds (`2`–`30`). |
| `maxBudgetCents` | integer | `0` | Optional soft budget cap in USD cents (`0` = inherit platform limit). |

---

## Output Artifacts

1. **Dataset (`items`):** Per-domain posture rows containing `domain`, `security_score`, `grade`, `risk_tier`, `tls_chain_verified`, `tls_days_remaining`, `tls_version`, `tls_cipher_suite`, `spf_policy`, `dmarc_policy`, `dkim_found`, `bimi_present`, `caa_present`, `hsts_present`, `csp_present`, and `top_issue`.
2. **Key-Value Store `OUTPUT`:** Full JSON report including `score_breakdown`, detailed TLS/DNS/HTTP telemetry, prioritized `findings`, and exact micro-USD `billing`.
3. **Key-Value Store `SECURITY_POSTURE_BRIEF.md`:** Executive Markdown security posture matrix and domain-by-domain remediation brief.

---

## Local CLI Usage

```bash
# Audit public domains and output JSON report
python3 -B -m src.main \
  --domains "cloudflare.com,github.com,example.com" \
  --doh-provider cloudflare

# Generate SECURITY_POSTURE_BRIEF.md and JSON summary files
python3 -B -m src.main \
  --domains "cloudflare.com,github.com" \
  --format markdown \
  --output-json ./out/domain_security.json \
  --output-md ./out/SECURITY_POSTURE_BRIEF.md
```

---

## MCP Server Integration (JSON-RPC 2.0 over stdio)

Start the MCP stdio server:

```bash
python3 -B -m src.main --mcp
```

Example MCP client configuration:

```json
{
  "mcpServers": {
    "domain-tls-dns-security": {
      "command": "python3",
      "args": ["-B", "-m", "src.main", "--mcp"],
      "cwd": "/path/to/domain-tls-dns-security-mcp"
    }
  }
}
```

### Exposed MCP Tools

- `audit_domains`: Batch audit public domains across TLS/SSL, DoH DNS, and HTTP headers with 0–100 scoring.
- `generate_security_posture_brief`: Audit domains and compile `SECURITY_POSTURE_BRIEF.md`.
- `list_security_checks`: Return supported protocol checks, scoring rubric, and SSRF policy.

### Exposed MCP Resources

- `domain-security://checks`: JSON catalog of DoH endpoints, 0–100 rubric, and SSRF rules.
- `domain-security://pricing`: JSON Pay-Per-Event pricing schedule.

---

## Integrated DevSecOps & Vendor KYB Security Radar Matrix

Combine `domain-tls-dns-security-mcp` with the rest of the DevPulse DevSecOps & KYB cluster for full-stack perimeter, container, dependency, and sanctions coverage:

| Tool / Pack | Focus Area | Links |
| --- | --- | --- |
| **`container-image-osv-dockerhub-radar-mcp`** | Docker Hub multi-arch tags, `:latest` digest drift, Dockerfile & SBOM OSV/KEV | [GitHub](https://github.com/allengoldon/container-image-osv-dockerhub-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/container-image-osv-dockerhub-radar-mcp) |
| **`cisa-kev-nvd-radar-mcp`** | CISA KEV active exploits, ransomware linkage, CVSS/SSVC & BOD SLAs | [GitHub](https://github.com/allengoldon/cisa-kev-nvd-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/cisa-kev-nvd-radar-mcp) |
| **`package-supply-chain-intel-mcp`** | npm & PyPI dependency OSV CVEs, bus factor, licenses & download velocity | [GitHub](https://github.com/allengoldon/package-supply-chain-intel-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/package-supply-chain-intel-mcp) |
| **`ofac-sanctions-kyb-radar-mcp`** | US Treasury OFAC SDN, Non-SDN & Trade.gov BIS vendor KYB screening | [GitHub](https://github.com/allengoldon/ofac-sanctions-kyb-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/ofac-sanctions-kyb-radar-mcp) |
| **`devpulse-ai-ready-pr-gate`** | Free GitHub Action enforcing Dockerfile, OpenAPI, CSP/HSTS & SARIF gates | [GitHub Marketplace](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) · [Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate) |
| **`DevSecOps & Vendor KYB Evidence Pack`** | Printable white-label HTML/PDF dossiers + 40-question SOC 2 / KYB pack ($29/$59) | [Live Preview](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) · [Buy on Gumroad](https://havsoul.gumroad.com/l/devsecops-evidence-pack) |

---

## Upgrade to Audit-Ready Compliance Reports, CI/CD PR Gates & 24×7 Hosted MCP

Ready to turn domain TLS, SPF/DMARC, and HTTP security-header findings into customer-ready vendor KYB dossiers, SOC 2 evidence, and automated CI/CD gates?

- **One-Click Audit-Grade White-Label HTML/PDF Reports + 40-Question SOC 2 / KYB Pack:** Preview the [**Interactive White-Label Compliance Dossier**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) (press `Cmd/Ctrl+P` in your browser to test print-ready white-label PDF output) and grab the [**DevSecOps & Vendor KYB Evidence Pack ($29 Solo / $59 Team)**](https://havsoul.gumroad.com/l/devsecops-evidence-pack) — bundles offline TLS/SPF/DMARC/header & dependency scanners, printable dossiers, a 40-question SOC 2 / KYB answer bank, and Apify MCP bridge scripts.
- **Full 10-in-1 Engineering & Security Toolkit (Save 60%+):** Unlock [**DevPulse All-Access Bundle ($99 Solo / $149 Team)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle) for complete source code across DevSecOps, AI GEO/SEO, OpsGuard n8n/Make automation packs, and MCP server templates.
- **Automated GitHub CI/CD PR Blocking Gate:** Install [**DevPulse AI-Ready PR Gate on GitHub Marketplace**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) (`uses: allengoldon/devpulse-ai-ready-pr-gate@v1` · [Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate)) to enforce CSP/HSTS security headers, OpenAPI diffs, and `llms.txt` checks on every PR.
- **24×7 Hosted Cloud MCP Monitoring (Pay-Per-Event):** Schedule zero-maintenance domain posture checks on [Apify Store (`devpulse_labs/domain-tls-dns-security-mcp`)](https://apify.com/devpulse_labs/domain-tls-dns-security-mcp) or connect Claude Desktop, Cursor, and Windsurf to [`https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp`](https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp).
- **Build Your Own Hardened MCP Servers:** [**MCP Production Starter Kit ($29/$49)**](https://havsoul.gumroad.com/l/mcp-production-starter-kit) — 5 Python stdlib & TypeScript MCP server templates with DNS-pinned SSRF defense and PPE budget circuit breakers.

# Domain TLS/SSL, DNS (SPF/DMARC/CAA) & Security Headers Radar MCP

**Batch-audit public domains across TLS/SSL certificate expiry & chain trust, DNS-over-HTTPS email security (`SPF`/`DMARC`/`DKIM`/`BIMI`/`CAA`/`DNSSEC`), and HTTP security headers (`HSTS`/`CSP`) with deterministic `0–100` posture scoring — zero scraping, zero API keys.**

| ☁️ Try Hosted Cloud MCP (24×7) | ⚡ Run Zero-Install via `uvx` | 📄 White-Label PDF & Commercial Kit |
| --- | --- | --- |
| [**Launch on Apify Cloud MCP →**](https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp)<br>[Apify Store (`devpulse_labs`)](https://apify.com/devpulse_labs/domain-tls-dns-security-mcp) | [**Copy `.vscode/mcp.json` & `uvx` →**](#quick-start-zero-install-uvx--ide-mcp-setup)<br>[GitHub Source](https://github.com/allengoldon/domain-tls-dns-security-mcp) | [**Preview White-Label PDF Dossier (`Cmd/Ctrl+P`) →**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html)<br>[**Buy DevSecOps Kit ($29/$59)**](https://havsoul.gumroad.com/l/devsecops-evidence-pack) · [**All-Access ($99/$149)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle) |

> **Free Browser Sandboxes, Playbook & CI Gate:** [**Free CSP & Security Headers Studio**](https://allengoldon.github.io/csp-security-headers-studio/) · [**DevSecOps Dockerfile & KEV Sandbox**](https://allengoldon.github.io/demos/devsecops-dockerfile-kev-sandbox.html) · [**CISA KEV, SBOM & SOC 2 Compliance Playbook**](https://allengoldon.github.io/guides/cisa-kev-sbom-soc2-compliance-playbook.html) · [**DevPulse AI-Ready PR Gate (GitHub Marketplace)**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) ([Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate))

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

## Quick Start: Zero-Install `uvx` & IDE MCP Setup

Zero third-party dependencies required for CLI or MCP server mode (Python 3.9+ standard library only).

### 1. Run Immediately via `uvx` (Zero Clone)

```bash
# Audit public domains and render SECURITY_POSTURE_BRIEF.md
uvx --from git+https://github.com/allengoldon/domain-tls-dns-security-mcp \
  domain-tls-dns-security-mcp \
  --domains "cloudflare.com,github.com" \
  --format markdown

# Local CLI run saving JSON + SECURITY_POSTURE_BRIEF.md
python3 -B -m src.main \
  --domains "cloudflare.com,github.com" \
  --doh-provider cloudflare \
  --format markdown \
  --output-json ./out/domain_security.json \
  --output-md ./out/SECURITY_POSTURE_BRIEF.md
```

### 2. VS Code (`.vscode/mcp.json`)

```json
{
  "servers": {
    "domain-tls-dns-security": {
      "type": "stdio",
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/allengoldon/domain-tls-dns-security-mcp",
        "domain-tls-dns-security-mcp",
        "--mcp"
      ]
    }
  }
}
```

### 3. Claude Desktop / Cursor / Windsurf (`mcp.json`)

```json
{
  "mcpServers": {
    "domain-tls-dns-security": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/allengoldon/domain-tls-dns-security-mcp",
        "domain-tls-dns-security-mcp",
        "--mcp"
      ]
    }
  }
}
```

### 4. Hosted Cloud MCP (24×7 Zero-Maintenance)

- **One-Click Cloud MCP:** [`https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp`](https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp)
- **Apify Store Actor:** [`https://apify.com/devpulse_labs/domain-tls-dns-security-mcp`](https://apify.com/devpulse_labs/domain-tls-dns-security-mcp)

---

## Free CLI/MCP vs. Commercial White-Label Kit ($29–$59 / $99–$149 Bundle)

| Capability | Free Open-Source CLI & MCP (MIT) | [DevSecOps & Vendor KYB Pack ($29 Solo / $59 Team)](https://havsoul.gumroad.com/l/devsecops-evidence-pack) | [DevPulse All-Access Bundle ($99 Solo / $149 Team)](https://havsoul.gumroad.com/l/devpulse-all-access-bundle) |
| --- | :---: | :---: | :---: |
| Live TLS/X.509, DoH SPF/DMARC/DKIM/CAA & HSTS/CSP JSON + MD | ✅ | ✅ | ✅ |
| `uvx` Stdio MCP Server + Apify Cloud MCP integration | ✅ | ✅ | ✅ |
| **White-label print/PDF Security Evidence Dossier** ([Live Preview](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html)) | — | ✅ | ✅ |
| **4-Tier CISA KEV SLA Policy + 40-Question SOC 2 / KYB Answer Bank** | — | ✅ | ✅ |
| **Offline TLS/Header/Container/SBOM Scanners + Apify MCP Bridge Scripts** | — | ✅ | ✅ |
| **All 10+ DevSecOps, AI FinOps, GEO/SEO, OpsGuard & MCP Starter Kits (Save 60%+)** | — | — | ✅ |
| **Pricing Model** | Free (MIT) / Pay-Per-Event on Apify | **One-time purchase (Zero SaaS lock-in)** | **One-time purchase (All future v1.x updates)** |

---

## Key Capabilities

- **TLS/SSL Socket & X.509 Certificate Inspection (40 pts):** Connects over an SSRF-pinned TLS socket with SNI to inspect certificate chain verification, hostname matching, negotiated TLS protocol (`TLSv1.3` / `TLSv1.2`), cipher suite & key bits, ALPN, Subject/Issuer, SAN DNS names, SHA-256 fingerprint, OCSP/AIA URLs, and days remaining until expiration (including expired/self-signed certificate fallback inspection).
- **Official DoH DNS Security & Email Authentication Audit (35 pts):** Queries **`cloudflare-dns.com`** and **`dns.google`** over HTTPS JSON APIs (`A`, `AAAA`, `MX`, `TXT`, `CAA`) with automatic failover:
  - **DMARC (`_dmarc.<domain>`):** Policy (`reject` / `quarantine` / `none`), subdomain policy, `pct`, alignment, and Zero-PII domain-only `rua`/`ruf` summary.
  - **SPF (`TXT`):** `v=spf1` qualifier (`-all`, `~all`, `?all`, `+all`), RFC 7208 10-lookup limit check, and duplicate-SPF detection.
  - **DKIM (`<selector>._domainkey.<domain>`):** Probes configurable common selectors and detects revoked (`p=`) vs active keys.
  - **BIMI (`default._bimi.<domain>`):** Checks `v=BIMI1` brand indicator deployment.
  - **CAA & DNSSEC:** Parses `issue` / `issuewild` / `iodef` records (including RFC 3597 wire hex) and DoH `AD` (DNSSEC Authentic Data) bit.
- **HTTP Security Response Header Audit (25 pts):** Inspects `Strict-Transport-Security`, `Content-Security-Policy` (`unsafe-*` + `frame-ancestors`), `X-Content-Type-Options: nosniff`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`, validating every redirect hop against SSRF rules.
- **Strict SSRF Defense & Anti-DNS-Rebinding:** Rejects IP literals, `.local`/`.internal`/`.localhost` suffixes, embedded credentials, non-standard ports, and any DNS resolution returning loopback (`127.0.0.0/8`, `::1`), RFC 1918, CGNAT (`100.64.0.0/10`), link-local/cloud IMDS (`169.254.169.254`), or reserved ranges. Sockets connect directly to validated public IPs.
- **Exact Micro-USD PPE Ledger:** Apify Pay-Per-Event (PPE) billing with `math.isfinite()` protection for Unlimited platform budgets and clean soft-stopping under finite budget caps.

---

## Pay-Per-Event (PPE) Pricing & Input Configuration

| Event Name | Description | Unit Price (USD) |
| --- | --- | ---: |
| `apify-actor-start` | Charged once per Actor run initialization | `$0.005` |
| `domain-tls-dns-audited` | Charged per public domain audited (TLS + DoH DNS + HTTP headers + score) | `$0.006` |
| `security-brief-generated` | Charged once when `SECURITY_POSTURE_BRIEF.md` is compiled | `$0.005` |

Example batch run auditing 10 public domains: `$0.005 + 10 × $0.006 + $0.005 = $0.070`.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `domains` | stringList | `["cloudflare.com", "github.com", "example.com"]` | Public domains or HTTPS URLs to audit (max 100). |
| `dohProvider` | string | `"cloudflare"` | Primary DoH provider (`cloudflare` or `google`). |
| `dkimSelectors` | stringList | `["google", "selector1", "selector2", "default", "k1", "s1", "dkim"]` | DKIM selector prefixes to probe via DoH TXT. |
| `checkTls` / `checkDns` / `checkHttpHeaders` | boolean | `true` | Toggle TLS socket, DoH DNS, or HTTP header probes. |
| `expiryWarningDays` / `maxConcurrency` | integer | `30` / `4` | Cert expiry threshold (`1`–`180`d) and worker threads (`1`–`10`). |
| `timeoutSeconds` / `maxBudgetCents` | number / integer | `10` / `0` | Per-probe timeout (`2`–`30`s) and optional soft budget cap in USD cents. |

### Exposed MCP Tools & Resources

- **Tools:** `audit_domains`, `generate_security_posture_brief`, `list_security_checks`
- **Resources:** `domain-security://checks`, `domain-security://pricing`
- **Output Artifacts:** Apify Dataset (`items`), Key-Value Store `OUTPUT`, Key-Value Store `SECURITY_POSTURE_BRIEF.md`.

---

## Integrated DevSecOps & Vendor KYB Security Radar Matrix

Combine `domain-tls-dns-security-mcp` with the rest of the DevPulse DevSecOps & KYB cluster for full-stack perimeter, container, dependency, and sanctions coverage:

| Tool / Pack | Focus Area | Links |
| --- | --- | --- |
| **`container-image-osv-dockerhub-radar-mcp`** | Docker Hub multi-arch tags, `:latest` digest drift, Dockerfile & SBOM OSV/KEV | [GitHub](https://github.com/allengoldon/container-image-osv-dockerhub-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/container-image-osv-dockerhub-radar-mcp) |
| **`cisa-kev-nvd-radar-mcp`** | CISA KEV active exploits, ransomware linkage, CVSS/SSVC & BOD SLAs | [GitHub](https://github.com/allengoldon/cisa-kev-nvd-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/cisa-kev-nvd-radar-mcp) |
| **`package-supply-chain-intel-mcp`** | npm & PyPI dependency OSV CVEs, bus factor, licenses & download velocity | [GitHub](https://github.com/allengoldon/package-supply-chain-intel-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/package-supply-chain-intel-mcp) |
| **`ofac-sanctions-kyb-radar-mcp`** | US Treasury OFAC SDN, Non-SDN & Trade.gov BIS vendor KYB screening | [GitHub](https://github.com/allengoldon/ofac-sanctions-kyb-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/ofac-sanctions-kyb-radar-mcp) |
| **`rdap-asn-bgp-whois-radar-mcp`** | IANA/RIR RDAP WHOIS age, RIPEstat BGP/RPKI & domain KYB trust | [GitHub](https://github.com/allengoldon/rdap-asn-bgp-whois-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/rdap-asn-bgp-whois-radar-mcp) |
| **`devpulse-ai-ready-pr-gate`** | Free GitHub Action enforcing Dockerfile, OpenAPI, CSP/HSTS & SARIF gates | [GitHub Marketplace](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) · [Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate) |
| **`DevSecOps & Vendor KYB Evidence Pack`** | Printable white-label HTML/PDF dossiers + 40-question SOC 2 / KYB pack ($29/$59) | [Live Preview](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) · [Buy on Gumroad](https://havsoul.gumroad.com/l/devsecops-evidence-pack) |

---

## Testing

```bash
python3 -B -m unittest discover -s tests -p "test_*.py" -v
```

---

## Upgrade to Audit-Ready Compliance Reports, CI/CD PR Gates & 24×7 Hosted MCP

- **One-Click White-Label HTML/PDF Reports + 40-Question SOC 2 / KYB Pack:** Preview the [**Interactive White-Label Compliance Dossier**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) *(press `Cmd/Ctrl+P` in browser to test print-ready PDF export)* and grab the [**DevSecOps & Vendor KYB Evidence Pack ($29 Solo / $59 Team)**](https://havsoul.gumroad.com/l/devsecops-evidence-pack).
- **Full 10-in-1 Engineering & Security Toolkit (Save 60%+):** Unlock [**DevPulse All-Access Bundle ($99 Solo / $149 Team)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle).
- **Free Interactive Browser Sandboxes:** Test security headers in [**CSP & Security Headers Studio**](https://allengoldon.github.io/csp-security-headers-studio/) or run zero-upload KEV/Dockerfile audits in [**DevSecOps Sandbox**](https://allengoldon.github.io/demos/devsecops-dockerfile-kev-sandbox.html).
- **Automated GitHub CI/CD PR Blocking Gate:** Install [**DevPulse AI-Ready PR Gate on GitHub Marketplace**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) (`uses: allengoldon/devpulse-ai-ready-pr-gate@v1` · [Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate)).
- **24×7 Hosted Cloud MCP Monitoring (Pay-Per-Event):** Schedule zero-maintenance domain posture checks on [Apify Store (`devpulse_labs/domain-tls-dns-security-mcp`)](https://apify.com/devpulse_labs/domain-tls-dns-security-mcp) or wire Claude Desktop, Cursor, and Windsurf to [`https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp`](https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp) · [GitHub Source](https://github.com/allengoldon/domain-tls-dns-security-mcp).

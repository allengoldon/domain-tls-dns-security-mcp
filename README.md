# Domain TLS/SSL, DNS (SPF/DMARC/CAA) & Security Headers Radar MCP

**Quick Try (Zero-Clone):** `uvx --from git+https://github.com/allengoldon/domain-tls-dns-security-mcp domain-tls-dns-security-mcp --mcp` *(run `--help` for CLI flags, or `pip install git+https://github.com/allengoldon/domain-tls-dns-security-mcp`)*

Pure protocol-level Apify Actor, standalone Python CLI, and **Model Context Protocol (MCP)** stdio server for auditing public domain security posture across **TLS/SSL certificates**, **DNS-over-HTTPS (DoH) email & CA records**, and **HTTP security response headers**.

Zero web scraping, zero third-party runtime dependencies (Python 3.9+ stdlib only for CLI/MCP), SSRF-hardened DNS-pinned sockets, and deterministic `0–100` security posture scoring with `SECURITY_POSTURE_BRIEF.md`.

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

## Hosted Cloud MCP & Companion DevPulse Labs Tools

- **Run Hosted on Apify Store:** [Apify Actor (`devpulse_labs/domain-tls-dns-security-mcp`)](https://apify.com/devpulse_labs/domain-tls-dns-security-mcp) — Pay-Per-Event pricing with a free tier.
- **One-Click Hosted MCP Endpoint:** [`https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp`](https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp) *(connect Claude Desktop, Cursor, or Windsurf using your Apify API token via `@apify/actors-mcp-server`).*
- **Build Your Own Hardened MCP Servers:** [**MCP Server & AI Agent Guardrail Production Starter Kit (`$29` Starter / `$49` Pro)**](https://havsoul.gumroad.com/l/mcp-production-starter-kit) — 5 Python stdlib & TypeScript ESM `stdio` + Streamable HTTP templates with SSRF DNS-pinning, token-bucket rate limiting, prompt-injection quarantine, and micro-USD budget circuit breakers.
- **Clip Web Tables & Technical Docs Offline:** [**Web Table & Docs Clipper Pro (`$19` Personal / `$49` Team)**](https://havsoul.gumroad.com/l/web-table-docs-clipper-pro) — 100% client-side Chrome extension (`connect-src 'none'`) exporting HTML tables (`colspan`/`rowspan`) & docs to GFM Markdown, deduplicated JSON, and Excel-safe UTF-8 CSV.
- **Audit Websites for AI Search (GEO/SEO):** [**AI Search GEO/SEO Agency Delivery Kit (`$29` Solo / `$59` Agency)**](https://havsoul.gumroad.com/l/ai-geo-audit-agency-kit) + free browser [**DevPulse GEO Tools (`llms.txt`, 14 AI Bots `robots.txt` & JSON-LD)**](https://allengoldon.github.io/llms-txt-geo-tools/).
- **Save 60%+ With the Flagship Bundle:** [**DevPulse All-Access Bundle (`$99` Solo / `$149` Agency Unlimited)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle) **(`LIVE!`)** — flagship B2B engineering kits + Unified Audit Runner + All-18 Live Apify MCP Enterprise Bridge.
- **Full Ecosystem Hub:** Explore all 24 MCP servers (18 live on Apify), 13 live Gumroad packs, 16 zero-upload browser suites, 2 live Chrome Web Store extensions, and 1 GitHub Action at [github.com/allengoldon](https://github.com/allengoldon).

"""DNS-over-HTTPS (DoH) client for cloudflare-dns.com and dns.google with SSRF protection."""

from __future__ import annotations

import concurrent.futures
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from src.models import DEFAULT_DKIM_SELECTORS, DnsProbeResult
from src.ssrf import (
    ALLOWED_DOH_HOSTS,
    SSRFBlockedError,
    default_dns_resolver,
    normalize_public_domain,
    validate_doh_url,
)

DOH_ENDPOINTS: Dict[str, str] = {
    "cloudflare": "https://cloudflare-dns.com/dns-json",
    "google": "https://dns.google/resolve",
}

DNS_TYPE_CODES: Dict[str, int] = {
    "A": 1,
    "TXT": 16,
    "MX": 15,
    "AAAA": 28,
    "CAA": 257,
}

DEFAULT_DOH_USER_AGENT: str = (
    "DomainTlsDnsSecurityMCP/0.1 (+https://github.com/allengoldon/domain-tls-dns-security-mcp)"
)


class _DoHRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Ensure DoH HTTP redirects never escape the official DoH allowlist."""

    def __init__(self, dns_resolver: Callable[[str, int], Iterable[str]]) -> None:
        super().__init__()
        self._dns_resolver = dns_resolver

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        target = urllib.parse.urljoin(req.full_url, newurl)
        validate_doh_url(
            target,
            allowed_hosts=ALLOWED_DOH_HOSTS,
            dns_resolver=self._dns_resolver,
        )
        return super().redirect_request(req, fp, code, msg, headers, target)


def parse_txt_rdata(raw_data: str) -> str:
    """Unquote and concatenate RFC 1035 multi-segment TXT character strings."""
    text = str(raw_data or "").strip()
    if not text:
        return ""
    if '"' not in text:
        return text
    # Match quoted segments like `"v=DKIM1; " "p=MIG..."`
    segments = re.findall(r'"((?:\\.|[^"\\])*)"', text)
    if segments:
        joined = "".join(segments)
        return joined.replace('\\"', '"').replace("\\\\", "\\")
    return text.strip('"')


def parse_mx_rdata(raw_data: str) -> Optional[Dict[str, Any]]:
    text = str(raw_data or "").strip()
    parts = text.split(None, 1)
    if len(parts) != 2:
        return None
    try:
        priority = int(parts[0])
    except ValueError:
        return None
    exchange = parts[1].strip().rstrip(".").lower()
    if not exchange and parts[1].strip() == ".":
        exchange = "."
    return {"priority": priority, "exchange": exchange}


def parse_caa_rdata(raw_data: str) -> Optional[Dict[str, Any]]:
    """Parse CAA record from standard presentation text or RFC 3597 wire hex."""
    text = str(raw_data or "").strip()
    if not text:
        return None

    # RFC 3597 unknown RR format: `\# <len> <hex bytes>`
    if text.startswith("\\#"):
        tokens = text.split()
        if len(tokens) >= 3:
            hex_payload = "".join(tokens[2:])
            try:
                wire = bytes.fromhex(hex_payload)
                if len(wire) >= 2:
                    flags = wire[0]
                    tag_len = wire[1]
                    if 2 + tag_len <= len(wire):
                        tag = wire[2 : 2 + tag_len].decode("ascii", errors="replace").lower()
                        val = wire[2 + tag_len :].decode("utf-8", errors="replace")
                        return {"flags": flags, "tag": tag, "value": val}
            except ValueError:
                return None

    match = re.match(r'^(\d+)\s+([A-Za-z0-9-]+)\s+"?([^"]*)"?$', text)
    if not match:
        return None
    return {
        "flags": int(match.group(1)),
        "tag": match.group(2).lower(),
        "value": match.group(3).strip(),
    }


class DoHClient:
    """SSRF-hardened DNS-over-HTTPS JSON client with Cloudflare/Google failover."""

    def __init__(
        self,
        primary_provider: str = "cloudflare",
        timeout_seconds: float = 10.0,
        max_retries: int = 1,
        dns_resolver: Callable[[str, int], Iterable[str]] = default_dns_resolver,
        sleep_fn: Callable[[float], None] = time.sleep,
        http_get_json: Optional[Callable[[str], Dict[str, Any]]] = None,
    ) -> None:
        self.primary_provider = (
            primary_provider if primary_provider in DOH_ENDPOINTS else "cloudflare"
        )
        self.timeout_seconds = max(2.0, float(timeout_seconds))
        self.max_retries = max(0, int(max_retries))
        self._dns_resolver = dns_resolver
        self._sleep = sleep_fn
        self._http_get_json = http_get_json
        self._provider_lock = threading.Lock()
        self._preferred_provider: str = self.primary_provider

    def _provider_order(self) -> Tuple[str, ...]:
        with self._provider_lock:
            first = self._preferred_provider
        if first == "google":
            return ("google", "cloudflare")
        return ("cloudflare", "google")

    def _promote_provider(self, provider: str) -> None:
        if provider in DOH_ENDPOINTS:
            with self._provider_lock:
                self._preferred_provider = provider

    def _fetch_json(self, url: str) -> Dict[str, Any]:
        safe_url = validate_doh_url(
            url,
            allowed_hosts=ALLOWED_DOH_HOSTS,
            dns_resolver=self._dns_resolver,
        )
        if self._http_get_json is not None:
            return self._http_get_json(safe_url)

        opener = urllib.request.build_opener(
            _DoHRedirectHandler(dns_resolver=self._dns_resolver)
        )
        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(
                safe_url,
                headers={
                    "Accept": "application/dns-json",
                    "User-Agent": DEFAULT_DOH_USER_AGENT,
                },
                method="GET",
            )
            try:
                with opener.open(req, timeout=self.timeout_seconds) as resp:
                    raw = resp.read(2 * 1024 * 1024)
                    return json.loads(raw.decode("utf-8", errors="replace"))
            except SSRFBlockedError:
                raise
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
                last_err = exc
                if attempt < self.max_retries:
                    self._sleep(0.25 * (2**attempt))
                    continue
                raise RuntimeError(f"DoH query failed for {safe_url}: {exc}") from exc
        raise RuntimeError(f"DoH query failed for {safe_url}: {last_err}")

    def query_record(
        self, qname: str, qtype: str
    ) -> Tuple[Dict[str, Any], str]:
        """Query a DNS record via primary DoH provider with automatic failover."""
        qtype_upper = qtype.upper()
        last_error: Optional[Exception] = None
        for provider in self._provider_order():
            base = DOH_ENDPOINTS[provider]
            query = urllib.parse.urlencode({"name": qname, "type": qtype_upper})
            url = f"{base}?{query}"
            try:
                payload = self._fetch_json(url)
                self._promote_provider(provider)
                return payload, provider
            except SSRFBlockedError:
                raise
            except Exception as exc:
                last_error = exc
                continue
        raise RuntimeError(
            f"All DoH providers failed for {qname} ({qtype_upper}): {last_error}"
        )

    def probe_domain_dns(
        self,
        domain: str,
        dkim_selectors: Sequence[str] = DEFAULT_DKIM_SELECTORS,
    ) -> DnsProbeResult:
        """Query A, AAAA, MX, TXT (SPF/DMARC/DKIM/BIMI), CAA, and DNSSEC AD for a domain."""
        clean_domain = normalize_public_domain(domain, allow_http_scheme=False)
        result = DnsProbeResult(checked=True)
        providers_used: List[str] = []
        ad_flags: List[bool] = []

        def _extract_answers(payload: Dict[str, Any], expected_type: int) -> List[str]:
            if "AD" in payload:
                ad_flags.append(bool(payload.get("AD")))
            answers = payload.get("Answer") or []
            out: List[str] = []
            for ans in answers:
                if not isinstance(ans, dict):
                    continue
                if ans.get("type") == expected_type and ans.get("data") is not None:
                    out.append(str(ans["data"]))
            return out

        # Warm-up primary A lookup first so sticky provider failover settles before fan-out
        try:
            a_payload, a_provider = self.query_record(clean_domain, "A")
            if a_provider not in providers_used:
                providers_used.append(a_provider)
            result.a_records = _extract_answers(a_payload, DNS_TYPE_CODES["A"])
        except Exception as exc:
            result.errors.append(f"A lookup failed: {exc}")

        # Execute remaining independent DNS/email/DKIM queries concurrently (bounded pool)
        tasks: List[Tuple[str, str, str]] = [
            ("AAAA", clean_domain, "AAAA"),
            ("MX", clean_domain, "MX"),
            ("TXT", clean_domain, "TXT"),
            ("CAA", clean_domain, "CAA"),
            ("DMARC", f"_dmarc.{clean_domain}", "TXT"),
            ("BIMI", f"default._bimi.{clean_domain}", "TXT"),
        ]
        for selector in list(dkim_selectors)[:10]:
            sel = str(selector).strip().lower()
            if sel:
                tasks.append((f"DKIM:{sel}", f"{sel}._domainkey.{clean_domain}", "TXT"))

        def _run_task(task: Tuple[str, str, str]) -> Tuple[str, Optional[Dict[str, Any]], Optional[str], Optional[Exception]]:
            tag, qname, qtype = task
            try:
                payload, prov = self.query_record(qname, qtype)
                return tag, payload, prov, None
            except Exception as exc:
                return tag, None, None, exc

        task_results: Dict[str, Tuple[Optional[Dict[str, Any]], Optional[str], Optional[Exception]]] = {}
        if self._http_get_json is not None:
            # Keep deterministic sequential order when unit tests inject an in-memory stub
            for task in tasks:
                tag, payload, prov, err = _run_task(task)
                task_results[tag] = (payload, prov, err)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                for tag, payload, prov, err in pool.map(_run_task, tasks):
                    task_results[tag] = (payload, prov, err)

        for tag, qname, qtype in tasks:
            payload, provider, err = task_results[tag]
            if err is not None or payload is None:
                if not tag.startswith("DKIM:"):
                    result.errors.append(f"{tag} lookup failed: {err}")
                continue
            if provider and provider not in providers_used:
                providers_used.append(provider)
            values = _extract_answers(payload, DNS_TYPE_CODES[qtype])
            if tag == "AAAA":
                result.aaaa_records = values
            elif tag == "MX":
                parsed_mx = [m for m in (parse_mx_rdata(v) for v in values) if m is not None]
                parsed_mx.sort(key=lambda item: (item["priority"], item["exchange"]))
                result.mx_records = parsed_mx
            elif tag == "TXT":
                parsed_txt = [parse_txt_rdata(v) for v in values if parse_txt_rdata(v)]
                result.txt_records = parsed_txt
                result.spf_records = [
                    t for t in parsed_txt if t.lower().startswith("v=spf1")
                ]
            elif tag == "CAA":
                parsed_caa = [c for c in (parse_caa_rdata(v) for v in values) if c is not None]
                result.caa_records = parsed_caa
            elif tag == "DMARC":
                parsed_dmarc = [parse_txt_rdata(v) for v in values]
                result.dmarc_records = [
                    t for t in parsed_dmarc if t.lower().startswith("v=dmarc1")
                ]
            elif tag == "BIMI":
                parsed_bimi = [parse_txt_rdata(v) for v in values]
                result.bimi_records = [
                    t for t in parsed_bimi if t.lower().startswith("v=bimi1")
                ]
            elif tag.startswith("DKIM:"):
                sel = tag.split(":", 1)[1]
                for item in values:
                    txt = parse_txt_rdata(item)
                    low = txt.lower()
                    if "v=dkim1" in low or "p=" in low:
                        revoked = bool(re.search(r"(?:^|;\s*)p=\s*(?:;|$)", low))
                        result.dkim_records.append(
                            {
                                "selector": sel,
                                "qname": qname,
                                "revoked": revoked,
                                "has_public_key": not revoked,
                            }
                        )
                        break

        result.doh_provider_used = providers_used[0] if providers_used else self.primary_provider
        result.dnssec_ad = bool(ad_flags and all(ad_flags))
        return result

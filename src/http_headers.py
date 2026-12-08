"""SSRF-pinned HTTPS security response header inspector using Python stdlib."""

from __future__ import annotations

import http.client
import socket
import ssl
import urllib.parse
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from src.models import HttpHeaderProbeResult
from src.ssrf import (
    SSRFBlockedError,
    default_dns_resolver,
    normalize_public_domain,
    resolve_and_validate_public_ips,
)

DEFAULT_HTTP_USER_AGENT: str = (
    "DomainTlsDnsSecurityMCP/0.1 (+https://github.com/allengoldon/domain-tls-dns-security-mcp)"
)

MAX_REDIRECTS: int = 5


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects directly to a pre-validated public IP with SNI."""

    def __init__(
        self,
        host: str,
        pinned_ip: str,
        port: int = 443,
        timeout: float = 10.0,
        context: Optional[ssl.SSLContext] = None,
        socket_connector: Callable[..., socket.socket] = socket.create_connection,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._socket_connector = socket_connector

    def connect(self) -> None:
        raw_sock = self._socket_connector((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)


def probe_http_security_headers(
    domain: str,
    validated_ips: Sequence[str],
    timeout_seconds: float = 10.0,
    dns_resolver: Callable[[str, int], Iterable[str]] = default_dns_resolver,
    connection_factory: Optional[
        Callable[[str, str, int, float, ssl.SSLContext], http.client.HTTPSConnection]
    ] = None,
) -> HttpHeaderProbeResult:
    """Fetch HTTPS response headers over an SSRF-pinned socket, validating any redirects."""
    result = HttpHeaderProbeResult(checked=True)
    current_host = normalize_public_domain(domain, allow_http_scheme=False)
    current_path = "/"
    current_ips = list(validated_ips)
    visited_urls: List[str] = []

    if not current_ips:
        result.error = "No validated public IP addresses available for HTTPS header probe."
        return result

    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    for hop in range(MAX_REDIRECTS + 1):
        current_url = f"https://{current_host}{current_path}"
        visited_urls.append(current_url)

        response_status: Optional[int] = None
        response_headers: Dict[str, str] = {}
        location_header: Optional[str] = None
        last_exc: Optional[Exception] = None

        for target_ip in current_ips[:3]:
            conn: Optional[http.client.HTTPSConnection] = None
            try:
                if connection_factory is not None:
                    conn = connection_factory(
                        current_host, target_ip, 443, timeout_seconds, ctx
                    )
                else:
                    conn = _PinnedHTTPSConnection(
                        host=current_host,
                        pinned_ip=target_ip,
                        port=443,
                        timeout=timeout_seconds,
                        context=ctx,
                    )
                conn.request(
                    "GET",
                    current_path,
                    headers={
                        "Host": current_host,
                        "User-Agent": DEFAULT_HTTP_USER_AGENT,
                        "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
                        "Connection": "close",
                    },
                )
                resp = conn.getresponse()
                response_status = resp.status
                for k, v in resp.getheaders():
                    key = k.strip().lower()
                    if key in response_headers:
                        response_headers[key] = f"{response_headers[key]}, {v.strip()}"
                    else:
                        response_headers[key] = v.strip()
                location_header = response_headers.get("location")
                # Read a tiny slice and close cleanly without downloading full pages
                resp.read(1024)
                break
            except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError) as exc:
                last_exc = exc
                continue
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

        if response_status is None:
            result.redirect_chain = visited_urls
            result.error = f"HTTPS header request failed for {current_url}: {last_exc}"
            return result

        if response_status in (301, 302, 303, 307, 308) and location_header and hop < MAX_REDIRECTS:
            next_url = urllib.parse.urljoin(current_url, location_header)
            parsed_next = urllib.parse.urlparse(next_url)
            if parsed_next.scheme.lower() != "https":
                result.redirect_chain = visited_urls
                result.status_code = response_status
                result.headers = response_headers
                result.error = f"Blocked non-HTTPS redirect target: {parsed_next.scheme}"
                return result
            try:
                next_host = normalize_public_domain(next_url, allow_http_scheme=False)
                next_ips = resolve_and_validate_public_ips(
                    next_host, 443, dns_resolver=dns_resolver
                )
            except (SSRFBlockedError, ValueError) as exc:
                result.redirect_chain = visited_urls
                result.status_code = response_status
                result.headers = response_headers
                result.error = f"SSRF blocked redirect target '{location_header}': {exc}"
                return result

            current_host = next_host
            path_part = parsed_next.path or "/"
            if parsed_next.query:
                path_part = f"{path_part}?{parsed_next.query}"
            current_path = path_part
            current_ips = next_ips
            continue

        result.reachable = True
        result.final_url = current_url
        result.status_code = response_status
        result.redirect_chain = visited_urls
        result.headers = response_headers
        return result

    result.redirect_chain = visited_urls
    result.error = f"Exceeded maximum redirect hops ({MAX_REDIRECTS})."
    return result

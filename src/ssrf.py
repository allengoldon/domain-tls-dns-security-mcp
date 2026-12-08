"""SSRF protection, public domain normalization, and DNS-pinned IP validation."""

from __future__ import annotations

import ipaddress
import re
import socket
import urllib.parse
from typing import Callable, FrozenSet, Iterable, List, Sequence

ALLOWED_DOH_HOSTS: FrozenSet[str] = frozenset(
    {
        "cloudflare-dns.com",
        "one.one.one.one",
        "dns.google",
    }
)

_BLOCKED_HOSTNAMES: FrozenSet[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata.azure.internal",
        "instance-data",
        "broadcasthost",
    }
)

_BLOCKED_SUFFIXES: Sequence[str] = (
    ".local",
    ".internal",
    ".localhost",
    ".localdomain",
    ".arpa",
    ".home.arpa",
    ".lan",
    ".corp",
    ".intranet",
    ".invalid",
    ".test",
    ".onion",
)

_BLOCKED_V4_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),       # Unspecified / current network
    ipaddress.ip_network("10.0.0.0/8"),      # RFC 1918 private LAN
    ipaddress.ip_network("100.64.0.0/10"),   # CGNAT shared address space
    ipaddress.ip_network("127.0.0.0/8"),     # Loopback
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / Cloud IMDS metadata
    ipaddress.ip_network("172.16.0.0/12"),   # RFC 1918 private LAN
    ipaddress.ip_network("192.0.0.0/24"),    # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),    # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),  # RFC 1918 private LAN
    ipaddress.ip_network("198.51.100.0/24"), # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),     # Multicast
    ipaddress.ip_network("240.0.0.0/4"),     # Reserved / broadcast
)

_BLOCKED_V6_NETWORKS = (
    ipaddress.ip_network("::/128"),          # Unspecified
    ipaddress.ip_network("::1/128"),         # Loopback
    ipaddress.ip_network("64:ff9b::/96"),    # NAT64 well-known prefix
    ipaddress.ip_network("100::/64"),        # Discard-only
    ipaddress.ip_network("fc00::/7"),        # Unique local address (ULA)
    ipaddress.ip_network("fe80::/10"),       # Link-local
    ipaddress.ip_network("ff00::/8"),        # Multicast
)

_METADATA_IPS: FrozenSet[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class SSRFBlockedError(ValueError):
    """Raised when a domain, URL, or resolved IP violates SSRF security policy."""


def is_non_public_ip(ip_text: str) -> bool:
    """Return True if the IP belongs to loopback, private LAN, CGNAT, link-local, or metadata ranges."""
    cleaned = ip_text.split("%", 1)[0].strip()
    if not cleaned or cleaned in _METADATA_IPS:
        return True
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return True

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if isinstance(addr, ipaddress.IPv4Address):
        return any(addr in net for net in _BLOCKED_V4_NETWORKS)
    return any(addr in net for net in _BLOCKED_V6_NETWORKS)


def _is_ip_literal(host: str) -> bool:
    stripped = host.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        pass
    # Block decimal/octal/hex single-token integer IPv4 obfuscation (e.g., 2130706433 or 0x7f000001)
    if re.fullmatch(r"(?:0x[0-9a-f]+|0[0-7]+|\d+)", stripped, re.IGNORECASE):
        return True
    return False


def normalize_public_domain(raw: str, allow_http_scheme: bool = True) -> str:
    """Validate and normalize a public domain name or URL, rejecting SSRF targets."""
    if not isinstance(raw, str) or not raw.strip():
        raise SSRFBlockedError("Empty domain input is not allowed.")

    candidate = raw.strip()
    if any(ch.isspace() for ch in candidate):
        raise SSRFBlockedError(f"Domain contains whitespace: {candidate!r}")

    if "://" in candidate:
        parsed = urllib.parse.urlparse(candidate)
        scheme = parsed.scheme.lower()
        allowed_schemes = ("https", "http") if allow_http_scheme else ("https",)
        if scheme not in allowed_schemes:
            raise SSRFBlockedError(f"Unsupported URL scheme '{scheme}'.")
        if parsed.username is not None or parsed.password is not None:
            raise SSRFBlockedError("Embedded URL credentials are not permitted.")
        if parsed.port is not None:
            if scheme == "https" and parsed.port != 443:
                raise SSRFBlockedError(f"Non-443 HTTPS port is blocked: {parsed.port}")
            if scheme == "http" and parsed.port not in (80, 443):
                raise SSRFBlockedError(f"Non-standard port is blocked: {parsed.port}")
        host = (parsed.hostname or "").strip()
    else:
        if "/" in candidate or "?" in candidate or "#" in candidate or "@" in candidate:
            parsed = urllib.parse.urlparse(f"https://{candidate}")
            if parsed.username is not None or parsed.password is not None:
                raise SSRFBlockedError("Embedded credentials are not permitted.")
            if parsed.port is not None and parsed.port != 443:
                raise SSRFBlockedError(f"Non-443 port is blocked: {parsed.port}")
            host = (parsed.hostname or "").strip()
        else:
            if ":" in candidate:
                # Could be host:port or IPv6 literal
                if candidate.startswith("[") or candidate.count(":") > 1:
                    raise SSRFBlockedError(f"Direct IPv6 literal is blocked: {candidate}")
                host_part, port_part = candidate.rsplit(":", 1)
                if not port_part.isdigit() or int(port_part) != 443:
                    raise SSRFBlockedError(f"Non-443 port is blocked: {candidate}")
                host = host_part.strip()
            else:
                host = candidate

    host = host.rstrip(".").lower()
    if not host:
        raise SSRFBlockedError("Missing domain hostname.")

    if _is_ip_literal(host):
        raise SSRFBlockedError(f"Direct IP literal access is blocked: {host}")

    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise SSRFBlockedError(f"Invalid IDN hostname '{host}': {exc}") from exc

    if len(ascii_host) > 253:
        raise SSRFBlockedError(f"Hostname exceeds 253 characters: {ascii_host}")

    if ascii_host in _BLOCKED_HOSTNAMES or any(
        ascii_host.endswith(suffix) for suffix in _BLOCKED_SUFFIXES
    ):
        raise SSRFBlockedError(f"Internal or reserved domain blocked: {ascii_host}")

    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise SSRFBlockedError(
            f"Single-label internal hostname blocked: {ascii_host}"
        )

    for label in labels:
        if not _LABEL_RE.match(label):
            raise SSRFBlockedError(f"Invalid DNS label '{label}' in {ascii_host}")

    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit():
        raise SSRFBlockedError(f"Invalid public TLD '{tld}' in {ascii_host}")

    return ascii_host


def default_dns_resolver(hostname: str, port: int = 443) -> List[str]:
    """Resolve hostname via system getaddrinfo, returning unique IPs (IPv4 prioritized)."""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    v4: List[str] = []
    v6: List[str] = []
    seen = set()
    for info in infos:
        if not info or not info[4]:
            continue
        ip_str = str(info[4][0]).split("%", 1)[0].strip()
        if not ip_str or ip_str in seen:
            continue
        seen.add(ip_str)
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv4Address):
            v4.append(ip_str)
        else:
            v6.append(ip_str)
    return v4 + v6


def validate_public_ips(hostname: str, ips: Iterable[str]) -> List[str]:
    """Validate that resolved IPs are non-empty and every single IP is globally routable."""
    v4: List[str] = []
    v6: List[str] = []
    seen = set()
    for raw_ip in ips:
        cleaned = str(raw_ip).split("%", 1)[0].strip()
        if not cleaned or cleaned in seen:
            continue
        if is_non_public_ip(cleaned):
            raise SSRFBlockedError(
                f"Resolved non-public/SSRF IP address '{cleaned}' for '{hostname}'."
            )
        seen.add(cleaned)
        addr = ipaddress.ip_address(cleaned)
        if isinstance(addr, ipaddress.IPv4Address):
            v4.append(cleaned)
        else:
            v6.append(cleaned)
    ordered = v4 + v6
    if not ordered:
        raise SSRFBlockedError(f"No public IP addresses resolved for '{hostname}'.")
    return ordered


def resolve_and_validate_public_ips(
    hostname: str,
    port: int = 443,
    dns_resolver: Callable[[str, int], Iterable[str]] = default_dns_resolver,
) -> List[str]:
    """Resolve hostname and enforce that all returned IPs are public (anti-DNS-rebinding)."""
    domain = normalize_public_domain(hostname, allow_http_scheme=False)
    try:
        resolved = list(dns_resolver(domain, port))
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for {domain}: {exc}") from exc
    return validate_public_ips(domain, resolved)


def validate_doh_url(
    url: str,
    allowed_hosts: FrozenSet[str] = ALLOWED_DOH_HOSTS,
    dns_resolver: Callable[[str, int], Iterable[str]] = default_dns_resolver,
) -> str:
    """Strictly validate an HTTPS DoH endpoint URL against allowlist and public IPs."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError("Empty DoH URL is not allowed.")
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        raise SSRFBlockedError(f"DoH requires HTTPS; got '{parsed.scheme}'.")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("Embedded URL credentials are not permitted.")
    if parsed.port is not None and parsed.port != 443:
        raise SSRFBlockedError(f"Non-443 DoH port blocked: {parsed.port}")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if host not in allowed_hosts:
        raise SSRFBlockedError(f"DoH host '{host}' is not in the official allowlist.")

    resolve_and_validate_public_ips(host, 443, dns_resolver=dns_resolver)
    return url.strip()

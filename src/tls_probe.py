"""SSRF-pinned TLS/SSL socket inspector using Python stdlib ssl + X.509 DER parser."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Callable, Optional, Sequence

from src.models import TlsProbeResult
from src.x509 import parse_x509_der


def _build_verified_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except (NotImplementedError, ssl.SSLError):
        pass
    return ctx


def _build_unverified_ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except (NotImplementedError, ssl.SSLError):
        pass
    return ctx


def _extract_chain_length(ssock: ssl.SSLSocket) -> Optional[int]:
    for attr in ("get_verified_chain", "get_unverified_chain"):
        getter = getattr(ssock, attr, None)
        if callable(getter):
            try:
                chain = getter()
                if chain:
                    return len(chain)
            except Exception:
                pass
    return None


def _hostname_matches_san(domain: str, san_dns_names: Sequence[str]) -> bool:
    target = domain.lower().rstrip(".")
    for pattern in san_dns_names:
        pat = pattern.lower().rstrip(".")
        if pat == target:
            return True
        if pat.startswith("*.") and "." in target:
            suffix = pat[1:]  # ".example.com"
            if target.endswith(suffix) and target.count(".") == pat.count("."):
                return True
    return False


def probe_tls_socket(
    domain: str,
    validated_ips: Sequence[str],
    port: int = 443,
    timeout_seconds: float = 10.0,
    now: Optional[datetime] = None,
    socket_connector: Callable[..., socket.socket] = socket.create_connection,
) -> TlsProbeResult:
    """Connect to pre-validated public IPs over TLS with SNI and inspect cert/cipher/chain."""
    result = TlsProbeResult(checked=True, port=port)
    if not validated_ips:
        result.error = "No validated public IP addresses available for TLS socket probe."
        return result

    ref_now = now or datetime.now(timezone.utc)
    last_error: Optional[str] = None

    for target_ip in validated_ips[:3]:
        verified_ctx = _build_verified_ssl_context()
        der_bytes: Optional[bytes] = None
        chain_verified = False
        verify_error: Optional[str] = None
        tls_version: Optional[str] = None
        cipher_suite: Optional[str] = None
        cipher_bits: Optional[int] = None
        alpn_protocol: Optional[str] = None
        chain_length: Optional[int] = None

        try:
            with socket_connector((target_ip, port), timeout=timeout_seconds) as raw_sock:
                raw_sock.settimeout(timeout_seconds)
                with verified_ctx.wrap_socket(raw_sock, server_hostname=domain) as ssock:
                    chain_verified = True
                    tls_version = ssock.version()
                    cipher = ssock.cipher()
                    if cipher:
                        cipher_suite = cipher[0]
                        cipher_bits = cipher[2]
                    alpn_protocol = ssock.selected_alpn_protocol()
                    der_bytes = ssock.getpeercert(binary_form=True)
                    chain_length = _extract_chain_length(ssock)
        except ssl.SSLCertVerificationError as exc:
            chain_verified = False
            verify_error = str(exc)
            # Fall back to CERT_NONE strictly to capture peer DER certificate details
            unverified_ctx = _build_unverified_ssl_context()
            try:
                with socket_connector((target_ip, port), timeout=timeout_seconds) as raw_sock2:
                    raw_sock2.settimeout(timeout_seconds)
                    with unverified_ctx.wrap_socket(raw_sock2, server_hostname=domain) as ssock2:
                        tls_version = ssock2.version()
                        cipher = ssock2.cipher()
                        if cipher:
                            cipher_suite = cipher[0]
                            cipher_bits = cipher[2]
                        alpn_protocol = ssock2.selected_alpn_protocol()
                        der_bytes = ssock2.getpeercert(binary_form=True)
                        chain_length = _extract_chain_length(ssock2)
            except (OSError, ssl.SSLError) as fallback_exc:
                last_error = f"{verify_error}; fallback inspection error: {fallback_exc}"
                continue
        except (OSError, ssl.SSLError, TimeoutError) as exc:
            last_error = f"TLS connection failed to {target_ip}:{port}: {exc}"
            continue

        result.reachable = True
        result.connected_ip = target_ip
        result.chain_verified = chain_verified
        result.verify_error = verify_error
        result.tls_version = tls_version
        result.cipher_suite = cipher_suite
        result.cipher_bits = cipher_bits
        result.alpn_protocol = alpn_protocol
        result.chain_length = chain_length

        if der_bytes:
            try:
                cert = parse_x509_der(der_bytes, now=ref_now)
                result.subject = cert.subject
                result.issuer = cert.issuer
                result.serial_number = cert.serial_number
                result.not_before = cert.not_before
                result.not_after = cert.not_after
                result.days_remaining = cert.days_remaining
                result.is_expired = cert.is_expired
                result.is_self_signed = cert.is_self_signed
                result.san_dns_names = cert.san_dns_names
                result.signature_algorithm = cert.signature_algorithm
                result.weak_signature = cert.weak_signature
                result.public_key_algorithm = cert.public_key_algorithm
                result.public_key_bits = cert.public_key_bits
                result.sha256_fingerprint = cert.sha256_fingerprint
                result.ocsp_urls = cert.ocsp_urls
                result.ca_issuer_urls = cert.ca_issuer_urls
                result.hostname_matched = chain_verified or _hostname_matches_san(
                    domain, cert.san_dns_names
                )
            except Exception as parse_exc:
                result.error = f"Certificate DER parse warning: {parse_exc}"
                result.hostname_matched = chain_verified
        else:
            result.hostname_matched = chain_verified

        return result

    result.error = last_error or f"Unable to connect TLS socket for {domain}"
    return result

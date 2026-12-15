"""DNS resolution and timing analyzer using dnspython."""

import ipaddress
import time
from typing import Optional

import dns.exception
import dns.rdatatype
import dns.resolver

from core.models import DNSResult


def _is_ip_literal(hostname: str) -> bool:
    """Return True if hostname is already an IPv4 or IPv6 literal."""
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _extract_cname_chain(answer: dns.resolver.Answer, hostname: str) -> list[str]:
    """Extract CNAME targets from a dnspython Answer object."""
    cnames: list[str] = []
    if answer.response is not None:
        for rrset in answer.response.answer:
            if rrset.rdtype == dns.rdatatype.CNAME:
                for item in rrset:
                    target = str(item.target).rstrip(".")
                    if target and target not in cnames:
                        cnames.append(target)

    if not cnames and answer.canonical_name is not None:
        canonical = str(answer.canonical_name).rstrip(".")
        if canonical and canonical.lower() != hostname.rstrip(".").lower():
            cnames.append(canonical)
    return cnames


def analyze_dns(hostname: str, timeout: float = 5.0) -> DNSResult:
    """Resolve hostname A/AAAA records and measure DNS resolution latency."""
    if not hostname:
        return DNSResult(hostname=hostname, error="Empty hostname")

    if _is_ip_literal(hostname):
        cleaned = hostname.strip("[]")
        return DNSResult(
            hostname=hostname,
            resolved_ips=[cleaned],
            cname_chain=[],
            primary_ip=cleaned,
            dns_time_ms=0.0,
            ttl=None,
            error=None,
        )

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout

    start = time.perf_counter()
    answer: Optional[dns.resolver.Answer] = None
    try:
        try:
            answer = resolver.resolve(hostname, "A", lifetime=timeout)
        except dns.resolver.NoAnswer:
            answer = resolver.resolve(hostname, "AAAA", lifetime=timeout)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
    except dns.exception.DNSException as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return DNSResult(
            hostname=hostname,
            dns_time_ms=round(elapsed_ms, 3),
            error=f"{type(exc).__name__}: {exc}",
        )

    ips = [rdata.address for rdata in answer] if answer else []
    ttl = int(answer.rrset.ttl) if answer and answer.rrset is not None else None
    cnames = _extract_cname_chain(answer, hostname) if answer else []

    return DNSResult(
        hostname=hostname,
        resolved_ips=ips,
        cname_chain=cnames,
        primary_ip=ips[0] if ips else None,
        dns_time_ms=round(elapsed_ms, 3),
        ttl=ttl,
        error=None,
    )

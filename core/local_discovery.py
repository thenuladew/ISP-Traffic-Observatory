"""Sri Lanka local destination infrastructure inspector and resource discovery."""

from datetime import datetime, timezone
from html.parser import HTMLParser
import ipaddress
import json
import re
import socket
import ssl
from typing import Optional
from urllib.parse import urldefrag, urljoin, urlparse
from urllib.robotparser import RobotFileParser

import dns.exception
import dns.rdatatype
import dns.resolver
import dns.reversename
import httpx

from core.models import (
    DiscoveredResource,
    DomainInfrastructureRecord,
    SeedDomainConfig,
    TargetConfig,
)
from core.psl_utils import parse_psl_domain
from core.target_manager import SRI_LANKA_GROUP_NAME

DISCOVERY_USER_AGENT = (
    "SLT-Traffic-Observatory/0.3 (Academic/Network Measurement Discovery; Polite)"
)

STATIC_EXTENSIONS = (
    ".pdf",
    ".zip",
    ".tar.gz",
    ".tgz",
    ".gz",
    ".7z",
    ".rar",
    ".msi",
    ".exe",
    ".apk",
    ".iso",
    ".docx",
    ".xlsx",
    ".pptx",
    ".csv",
    ".xml",
    ".mp4",
    ".mp3",
)

NAV_INDEX_KEYWORDS = (
    "download",
    "publication",
    "report",
    "annual",
    "resource",
    "document",
    "gazette",
    "circular",
    "journal",
    "proceeding",
    "archive",
    "media",
    "statistic",
)

FORBIDDEN_PATH_TOKENS = (
    "/admin",
    "/wp-admin",
    "/wp-login",
    "/login",
    "/signin",
    "/signup",
    "/logout",
    "/account",
    "/user/login",
    "/administrator",
    "/cpanel",
    "/phpmyadmin",
)

CDN_CNAME_PATTERNS: dict[str, str] = {
    "cloudflare": "Cloudflare",
    "cloudfront.net": "Amazon CloudFront",
    "akamai": "Akamai",
    "edgekey.net": "Akamai",
    "edgesuite.net": "Akamai",
    "akamaiedge.net": "Akamai",
    "fastly.net": "Fastly",
    "fastlylb.net": "Fastly",
    "b-cdn.net": "Bunny CDN",
    "bunnycdn": "Bunny CDN",
    "azureedge.net": "Azure CDN",
    "azurefd.net": "Azure Front Door",
    "googleusercontent.com": "Google Cloud",
    "ghs.googlehosted.com": "Google Hosted",
    "incapdns.net": "Imperva Incapsula",
    "sucuri.net": "Sucuri",
}

KNOWN_CDN_ASNS: dict[str, str] = {
    "AS13335": "Cloudflare",
    "AS20940": "Akamai",
    "AS16625": "Akamai",
    "AS54113": "Fastly",
    "AS19551": "Imperva",
    "AS30148": "Sucuri",
    "AS20473": "Bunny CDN / Vultr",
}

KNOWN_CLOUD_ASNS: dict[str, str] = {
    "AS16509": "AWS",
    "AS14618": "AWS",
    "AS15169": "Google Cloud",
    "AS396982": "Google Cloud",
    "AS8075": "Microsoft Azure",
    "AS14061": "DigitalOcean",
    "AS63949": "Akamai/Linode",
    "AS24940": "Hetzner",
    "AS16276": "OVH",
    "AS45102": "Alibaba Cloud",
}

KNOWN_LK_ASNS: dict[str, str] = {
    "AS9329": "SLT-Mobitel (Sri Lanka Telecom)",
    "AS45489": "SLT-Mobitel",
    "AS38229": "LEARN (Lanka Education and Research Network)",
    "AS24514": "ICTA Lanka Government Network (LGN)",
    "AS18001": "Dialog Axiata",
    "AS17536": "LankaCom",
    "AS45245": "Hutch Sri Lanka",
    "AS132784": "LankaHost / Local LK Hosting",
}


class _AnchorParser(HTMLParser):
    """Lightweight stdlib HTML anchor extractor."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._current_href: Optional[str] = None
        self._text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        if tag.lower() == "a":
            for k, v in attrs:
                if k.lower() == "href" and v:
                    self._current_href = v.strip()
                    self._text_parts = []
                    break

    def handle_data(self, data: str) -> None:
        if self._current_href is not None:
            self._text_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current_href is not None:
            label = " ".join("".join(self._text_parts).split())
            self.links.append((self._current_href, label))
            self._current_href = None
            self._text_parts = []


def _parse_int(val: Optional[str]) -> Optional[int]:
    if not val:
        return None
    try:
        n = int(val.strip())
        return n if n >= 0 else None
    except ValueError:
        return None


def _parse_content_range_total(val: Optional[str]) -> Optional[int]:
    if not val or "/" not in val:
        return None
    tail = val.rsplit("/", 1)[-1].strip()
    return None if tail == "*" else _parse_int(tail)


def _same_domain_or_subdomain(host: str, seed_domain: str) -> bool:
    host_l = host.lower().strip(".")
    seed_l = seed_domain.lower().strip(".")
    if seed_l.startswith("www."):
        seed_l = seed_l[4:]
    return host_l == seed_l or host_l.endswith(f".{seed_l}")


def _is_forbidden_url(url: str) -> bool:
    lowered = url.lower()
    if lowered.startswith(("mailto:", "javascript:", "tel:", "data:")):
        return True
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return True
    path_l = parsed.path.lower()
    return any(tok in path_l for tok in FORBIDDEN_PATH_TOKENS)


def _resolve_all_dns(
    hostname: str, timeout_s: float = 5.0
) -> tuple[list[str], list[str], list[str], Optional[str]]:
    """Query A, AAAA, and CNAME records without modifying core/dns_analyzer.py."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout_s
    resolver.timeout = timeout_s

    a_records: list[str] = []
    aaaa_records: list[str] = []
    cnames: list[str] = []
    errors: list[str] = []

    for rtype, bucket in (("A", a_records), ("AAAA", aaaa_records)):
        try:
            ans = resolver.resolve(hostname, rtype, lifetime=timeout_s)
            for rdata in ans:
                if rdata.address not in bucket:
                    bucket.append(rdata.address)
            if ans.response is not None:
                for rrset in ans.response.answer:
                    if rrset.rdtype == dns.rdatatype.CNAME:
                        for item in rrset:
                            target = str(item.target).rstrip(".")
                            if target and target not in cnames:
                                cnames.append(target)
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            pass
        except dns.exception.DNSException as exc:
            errors.append(f"{rtype}:{type(exc).__name__}")

    err = "; ".join(errors) if (not a_records and not aaaa_records and errors) else None
    return a_records, aaaa_records, cnames, err


def _lookup_ptr(ip_addr: str, timeout_s: float = 3.0) -> Optional[str]:
    try:
        rev = dns.reversename.from_address(ip_addr)
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout_s
        resolver.timeout = timeout_s
        ans = resolver.resolve(rev, "PTR", lifetime=timeout_s)
        for item in ans:
            return str(item.target).rstrip(".")
    except Exception:
        return None
    return None


def _lookup_cymru_asn(
    ip_addr: str, timeout_s: float = 3.0
) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """Passive DNS Team Cymru IP-to-ASN lookup (returns asn, asn_org, country)."""
    try:
        ip_obj = ipaddress.ip_address(ip_addr)
        if ip_obj.is_private or ip_obj.is_loopback:
            return None, "Local/Private Network", None

        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout_s
        resolver.timeout = timeout_s

        if isinstance(ip_obj, ipaddress.IPv4Address):
            rev_octets = ".".join(reversed(ip_addr.split(".")))
            origin_q = f"{rev_octets}.origin.asn.cymru.com"
        else:
            nibbles = ".".join(reversed(ip_obj.exploded.replace(":", "")))
            origin_q = f"{nibbles}.origin6.asn.cymru.com"

        ans = resolver.resolve(origin_q, "TXT", lifetime=timeout_s)
        txt = "".join(
            s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s)
            for s in ans[0].strings
        )
        parts = [p.strip() for p in txt.split("|")]
        if not parts or not parts[0]:
            return None, None, None
        first_asn = parts[0].split()[0]
        asn = f"AS{first_asn}"
        cc = parts[2] if len(parts) > 2 and parts[2] else None

        org: Optional[str] = None
        try:
            org_ans = resolver.resolve(f"{asn}.asn.cymru.com", "TXT", lifetime=timeout_s)
            org_txt = "".join(
                s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s)
                for s in org_ans[0].strings
            )
            org_parts = [p.strip() for p in org_txt.split("|")]
            if len(org_parts) >= 5:
                org = org_parts[4]
        except Exception:
            org = None

        return asn, org, cc
    except Exception:
        return None, None, None


def _inspect_tls_certificate(hostname: str, timeout_s: float = 5.0) -> dict[str, object]:
    """Inspect peer TLS certificate and connected socket IP on port 443."""
    info: dict[str, object] = {
        "peer_ip": None,
        "subject_cn": None,
        "issuer": None,
        "san": [],
        "not_after": None,
        "protocol": None,
        "verified": None,
        "error": None,
    }
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=timeout_s) as raw_sock:
            info["peer_ip"] = raw_sock.getpeername()[0]
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as ssock:
                info["verified"] = True
                info["protocol"] = ssock.version()
                cert = ssock.getpeercert() or {}
                for rdn in cert.get("subject", ()):
                    for key, val in rdn:
                        if key == "commonName":
                            info["subject_cn"] = val
                issuer_parts: list[str] = []
                for rdn in cert.get("issuer", ()):
                    for key, val in rdn:
                        if key in ("organizationName", "commonName") and val not in issuer_parts:
                            issuer_parts.append(val)
                if issuer_parts:
                    info["issuer"] = " / ".join(issuer_parts)
                sans = [
                    val
                    for kind, val in cert.get("subjectAltName", ())
                    if kind == "DNS"
                ]
                info["san"] = sans[:10]
                info["not_after"] = cert.get("notAfter")
    except ssl.SSLCertVerificationError as exc:
        info["verified"] = False
        info["error"] = f"SSLCertVerificationError: {exc.verify_message or exc}"
    except (ssl.SSLError, OSError) as exc:
        info["verified"] = False
        info["error"] = f"{type(exc).__name__}: {exc}"
    return info


def _extract_edge_pop_from_headers(headers: Optional[httpx.Headers]) -> tuple[str, list[str], Optional[str]]:
    """Detect CDN provider, 3-letter edge PoP code, and header indicators."""
    indicators: list[str] = []
    detected_cdn: Optional[str] = None
    edge_pop = ""
    if headers is None:
        return edge_pop, indicators, detected_cdn

    server_hdr = headers.get("server", "")
    server_l = server_hdr.lower()
    if "cloudflare" in server_l:
        detected_cdn = detected_cdn or "Cloudflare"
        indicators.append(f"server:{server_hdr}")
    elif "bunnycdn" in server_l:
        detected_cdn = detected_cdn or "Bunny CDN"
        indicators.append(f"server:{server_hdr}")
    elif "akamai" in server_l:
        detected_cdn = detected_cdn or "Akamai"
        indicators.append(f"server:{server_hdr}")

    cf_ray = headers.get("cf-ray")
    if cf_ray:
        detected_cdn = detected_cdn or "Cloudflare"
        pop = cf_ray.rsplit("-", 1)[-1].strip().upper() if "-" in cf_ray else ""
        if len(pop) == 3 and pop.isalpha():
            edge_pop = edge_pop or pop
        pop_note = " [Colombo LK PoP]" if pop == "CMB" else (f" [PoP:{pop}]" if pop else "")
        indicators.append(f"cf-ray:{cf_ray}{pop_note}")

    amz_pop = headers.get("x-amz-cf-pop")
    if amz_pop:
        detected_cdn = detected_cdn or "Amazon CloudFront"
        pop_code = amz_pop[:3].upper()
        if len(pop_code) == 3 and pop_code.isalpha():
            edge_pop = edge_pop or pop_code
        indicators.append(f"x-amz-cf-pop:{amz_pop}")

    x_served = headers.get("x-served-by")
    if x_served:
        if "cache-" in x_served.lower():
            detected_cdn = detected_cdn or "Fastly"
            m = re.search(r"cache-([a-z]{3})\d*", x_served.lower())
            if m:
                edge_pop = edge_pop or m.group(1).upper()
        indicators.append(f"x-served-by:{x_served}")

    if headers.get("cdn-pullzone") or headers.get("cdn-cachedat"):
        detected_cdn = detected_cdn or "Bunny CDN"
        indicators.append("bunny-cdn-headers")

    if any(k.lower().startswith("x-akamai") for k in headers.keys()):
        detected_cdn = detected_cdn or "Akamai"
        indicators.append("x-akamai-headers")

    via_hdr = headers.get("via")
    if via_hdr:
        if "cloudfront" in via_hdr.lower():
            detected_cdn = detected_cdn or "Amazon CloudFront"
        indicators.append(f"via:{via_hdr}")

    x_cache = headers.get("x-cache")
    if x_cache:
        if "cloudfront" in x_cache.lower():
            detected_cdn = detected_cdn or "Amazon CloudFront"
        indicators.append(f"x-cache:{x_cache}")

    return edge_pop, indicators, detected_cdn


def _detect_cdn_indicators(
    cnames: list[str], headers: Optional[httpx.Headers]
) -> tuple[list[str], Optional[str], str]:
    """Identify CDN headers, PoP hints (e.g. cf-ray -CMB), and CNAME patterns."""
    edge_pop, indicators, detected_cdn = _extract_edge_pop_from_headers(headers)

    for cname in cnames:
        cl = cname.lower()
        for pat, label in CDN_CNAME_PATTERNS.items():
            if pat in cl:
                indicators.insert(0, f"cname:{cname} ({label})")
                detected_cdn = detected_cdn or label
                break

    return indicators, detected_cdn, edge_pop


def classify_hosting(
    asn: Optional[str],
    asn_org: Optional[str],
    asn_country: Optional[str],
    ptr_record: Optional[str],
    cdn_indicators: list[str],
    detected_cdn: Optional[str],
) -> tuple[str, str, str]:
    """Return (hosting_provider, hosting_classification, hosting_evidence).

    Explicitly separates .lk domain registration from CDN fronting, foreign cloud
    hosting, and LK ASN routing without claiming physical server location from GeoIP.
    """
    evidence_parts: list[str] = []
    if asn:
        org_note = f" ({asn_org})" if asn_org else ""
        cc_note = f", RIR-CC={asn_country}" if asn_country else ""
        evidence_parts.append(f"{asn}{org_note}{cc_note}")
    if ptr_record:
        evidence_parts.append(f"PTR={ptr_record}")
    if cdn_indicators:
        evidence_parts.append("CDN=" + "; ".join(cdn_indicators))

    if detected_cdn or (asn and asn in KNOWN_CDN_ASNS):
        provider = detected_cdn or KNOWN_CDN_ASNS.get(asn or "", "CDN Provider")
        classification = "CDN_FRONTED"
        evidence_parts.append(
            "CDN/proxy edge observed (origin server location masked; check PoP code for local cache)"
        )
        return provider, classification, " | ".join(evidence_parts)

    if asn and asn in KNOWN_LK_ASNS:
        provider = KNOWN_LK_ASNS[asn]
        classification = "LK_ASN_DIRECT"
        evidence_parts.append(
            "Routed via Sri Lankan ASN (RIR allocation is strong local-network evidence, not physical rack proof)"
        )
        return provider, classification, " | ".join(evidence_parts)

    if asn and asn in KNOWN_CLOUD_ASNS:
        provider = KNOWN_CLOUD_ASNS[asn]
        classification = "FOREIGN_CLOUD_ASN"
        evidence_parts.append(".lk domain hosted on international cloud ASN")
        return provider, classification, " | ".join(evidence_parts)

    if asn_country == "LK" and asn_org:
        evidence_parts.append("RIR country=LK (administrative registration estimate)")
        return asn_org, "LK_ASN_DIRECT", " | ".join(evidence_parts)

    if asn_org:
        classification = (
            "FOREIGN_CLOUD_ASN" if (asn_country and asn_country != "LK") else "UNKNOWN_HOSTING"
        )
        evidence_parts.append("RIR country metadata is an administrative estimate only")
        return asn_org, classification, " | ".join(evidence_parts)

    return "Unknown", "UNKNOWN_HOSTING", " | ".join(evidence_parts) or "No ASN/CDN evidence available"


def inspect_domain_infrastructure(
    domain: str,
    category: str,
    timeout_s: float = 6.0,
) -> DomainInfrastructureRecord:
    """Inspect DNS (A/AAAA/CNAME), ASN, PTR, TLS cert, redirects, and CDN indicators."""
    now_utc = datetime.now(timezone.utc).isoformat()
    clean_domain = domain.strip().lower()

    a_recs, aaaa_recs, cnames, dns_err = _resolve_all_dns(clean_domain, timeout_s=min(timeout_s, 5.0))
    if not a_recs and not aaaa_recs and not clean_domain.startswith("www."):
        w_a, w_aaaa, w_cnames, _ = _resolve_all_dns(f"www.{clean_domain}", timeout_s=min(timeout_s, 5.0))
        if w_a or w_aaaa:
            clean_domain = f"www.{clean_domain}"
            a_recs, aaaa_recs, cnames, dns_err = w_a, w_aaaa, w_cnames, None

    if not a_recs and not aaaa_recs:
        return DomainInfrastructureRecord(
            domain=domain,
            inspected_at_utc=now_utc,
            category=category,
            reachable=False,
            error=f"DNS failed: {dns_err or 'No A/AAAA records'}",
            hosting_evidence="DNS resolution failed",
        )

    primary_ip = a_recs[0] if a_recs else aaaa_recs[0]
    tls_info = _inspect_tls_certificate(clean_domain, timeout_s=min(timeout_s, 5.0))
    peer_ip = str(tls_info["peer_ip"]) if tls_info.get("peer_ip") else primary_ip

    ptr = _lookup_ptr(peer_ip) if peer_ip else None
    asn, asn_org, asn_cc = _lookup_cymru_asn(peer_ip) if peer_ip else (None, None, None)

    resp_headers: Optional[httpx.Headers] = None
    final_landing_url = ""
    reachable = False
    http_err: Optional[str] = None

    client_timeout = httpx.Timeout(connect=timeout_s, read=timeout_s, write=timeout_s, pool=timeout_s)
    req_headers = {"User-Agent": DISCOVERY_USER_AGENT, "Connection": "close"}

    with httpx.Client(follow_redirects=True, http2=False, timeout=client_timeout) as client:
        for scheme in ("https", "http"):
            probe_url = f"{scheme}://{clean_domain}/"
            try:
                with client.stream("GET", probe_url, headers=req_headers) as resp:
                    resp_headers = resp.headers
                    final_landing_url = str(resp.url)
                    reachable = 200 <= resp.status_code < 400
                    if not reachable:
                        http_err = f"HTTP {resp.status_code}"
                    break
            except (httpx.HTTPError, OSError) as exc:
                http_err = f"{type(exc).__name__}: {exc}"
                continue

    final_host = urlparse(final_landing_url).hostname or clean_domain
    if final_host.lower() != clean_domain.lower():
        _, _, redir_cnames, _ = _resolve_all_dns(final_host, timeout_s=3.0)
        for c in redir_cnames:
            if c not in cnames:
                cnames.append(c)

    cdn_indicators, detected_cdn, cdn_edge_pop = _detect_cdn_indicators(cnames, resp_headers)
    hosting_provider, hosting_cls, hosting_ev = classify_hosting(
        asn=asn,
        asn_org=asn_org,
        asn_country=asn_cc,
        ptr_record=ptr,
        cdn_indicators=cdn_indicators,
        detected_cdn=detected_cdn,
    )

    registered_domain, public_suffix, domain_reg_country = parse_psl_domain(domain)
    cdn_provider_str = detected_cdn or (KNOWN_CDN_ASNS.get(asn or "", "") if asn else "")
    asn_reg_country = asn_cc or ""
    if cdn_provider_str:
        est_hosting_country = "UNKNOWN_BEHIND_CDN"
        pop_desc = f" (PoP={cdn_edge_pop})" if cdn_edge_pop else ""
        origin_ev = (
            f"CDN edge delivery via {cdn_provider_str}{pop_desc}; "
            "edge PoP does not establish origin server physical location."
        )
    elif asn_reg_country:
        est_hosting_country = f"{asn_reg_country} (RIR_ESTIMATE)"
        origin_ev = f"Direct ASN {asn or '-'} ({asn_org or '-'}), RIR country={asn_reg_country}"
    else:
        est_hosting_country = ""
        origin_ev = "Insufficient ASN/header evidence for origin hosting"

    if asn and reachable:
        infra_conf = "HIGH"
    elif asn or cdn_provider_str:
        infra_conf = "MEDIUM"
    else:
        infra_conf = "LOW"

    sources = ["dnspython:A/AAAA/CNAME"]
    if tls_info.get("peer_ip"):
        sources.append("ssl:443")
    if asn:
        sources.append("team_cymru_asn_dns")
    if resp_headers is not None:
        sources.append("httpx:GET_headers")

    raw_ev = json.dumps(
        {
            "a_records": a_recs,
            "aaaa_records": aaaa_recs,
            "cnames": cnames,
            "ptr": ptr,
            "asn": asn,
            "asn_org": asn_org,
            "asn_cc": asn_cc,
            "cdn_indicators": cdn_indicators,
            "cdn_edge_pop": cdn_edge_pop,
            "tls_issuer": tls_info.get("issuer"),
        }
    )

    return DomainInfrastructureRecord(
        domain=domain,
        inspected_at_utc=now_utc,
        category=category,
        reachable=reachable,
        a_records=a_recs,
        aaaa_records=aaaa_recs,
        cname_chain=cnames,
        primary_ip=primary_ip,
        connected_peer_ip=peer_ip,
        ptr_record=ptr,
        asn=asn,
        asn_org=asn_org,
        asn_country=asn_cc,
        hosting_provider=hosting_provider,
        hosting_classification=hosting_cls,
        hosting_evidence=hosting_ev,
        cdn_indicators=cdn_indicators,
        final_landing_url=final_landing_url,
        tls_subject_cn=tls_info.get("subject_cn"),  # type: ignore[arg-type]
        tls_issuer=tls_info.get("issuer"),  # type: ignore[arg-type]
        tls_san=list(tls_info.get("san") or []),  # type: ignore[arg-type]
        tls_not_after=tls_info.get("not_after"),  # type: ignore[arg-type]
        tls_protocol=tls_info.get("protocol"),  # type: ignore[arg-type]
        tls_verified=tls_info.get("verified"),  # type: ignore[arg-type]
        tls_error=tls_info.get("error"),  # type: ignore[arg-type]
        error=None if reachable else http_err,
        catalog_group=SRI_LANKA_GROUP_NAME,
        registered_domain=registered_domain,
        public_suffix=public_suffix,
        domain_registration_country=domain_reg_country,
        asn_registration_country=asn_reg_country,
        estimated_hosting_country=est_hosting_country,
        cdn_provider=cdn_provider_str,
        cdn_edge_pop=cdn_edge_pop,
        origin_hosting_evidence=origin_ev,
        evidence_source="+".join(sources),
        raw_evidence_json=raw_ev,
        infrastructure_confidence=infra_conf,
    )


def score_resource_suitability(
    http_status: Optional[int],
    mime_type: Optional[str],
    size_bytes: Optional[int],
) -> tuple[bool, str, int, str]:
    """Evaluate a discovered resource for bounded 1-3 MB throughput testing."""
    if http_status is None or not (200 <= http_status < 300):
        return False, "UNSUITABLE", 0, f"HTTP {http_status or 'error'}"

    mime_l = (mime_type or "").lower()
    if "text/html" in mime_l:
        return False, "UNSUITABLE", 0, "HTML document rather than static download asset"

    if size_bytes is None:
        return False, "UNSUITABLE", 0, "Unknown Content-Length; skipped for controlled sizing"

    if size_bytes < 350_000:
        return (
            False,
            "UNSUITABLE",
            0,
            f"Too small ({size_bytes} B < 350,000 B) for steady-state measurement",
        )

    if 1_000_000 <= size_bytes <= 3_145_728:
        closeness_bonus = int(min(10, max(0, (size_bytes - 1_000_000) // 200_000)))
        return (
            True,
            "TIER_1_PREFERRED_1_3MB",
            90 + closeness_bonus,
            f"Preferred 1-3 MB static resource ({size_bytes} B)",
        )

    if 3_145_728 < size_bytes <= 100_000_000:
        return (
            True,
            "TIER_2_BOUNDED_GT_3MB",
            75,
            f"Large static resource ({size_bytes} B; bounded to max_bytes=3,000,000)",
        )

    if 350_000 <= size_bytes < 1_000_000:
        return (
            True,
            "TIER_3_MEDIUM_350K_1MB",
            60,
            f"Medium static resource ({size_bytes} B; ~3-8s at 1 Mbps)",
        )

    return False, "UNSUITABLE", 0, f"Resource too large ({size_bytes} B > 100 MB policy limit)"


def _looks_like_static_asset_url(url: str) -> bool:
    path_l = urlparse(url).path.lower()
    return any(path_l.endswith(ext) for ext in STATIC_EXTENSIONS)


def _looks_like_public_download_index(url: str, label: str, seed_domain: str) -> bool:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if not _same_domain_or_subdomain(host, seed_domain):
        return False
    if _looks_like_static_asset_url(url):
        return False
    combined = f"{parsed.path.lower()} {label.lower()}"
    return any(kw in combined for kw in NAV_INDEX_KEYWORDS)


def _fetch_robots_parser(client: httpx.Client, base_url: str) -> Optional[RobotFileParser]:
    parsed = urlparse(base_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    rp = RobotFileParser()
    try:
        resp = client.get(robots_url, headers={"User-Agent": DISCOVERY_USER_AGENT})
        if resp.status_code == 200 and "text" in resp.headers.get("content-type", "").lower():
            rp.parse(resp.text.splitlines())
            return rp
    except Exception:
        return None
    return None


def _extract_links_from_html(base_url: str, html_text: str) -> list[tuple[str, str]]:
    parser = _AnchorParser()
    try:
        parser.feed(html_text)
    except Exception:
        return []

    seen: set[str] = set()
    resolved: list[tuple[str, str]] = []
    for raw_href, label in parser.links:
        abs_url, _ = urldefrag(urljoin(base_url, raw_href))
        if _is_forbidden_url(abs_url):
            continue
        if abs_url not in seen:
            seen.add(abs_url)
            resolved.append((abs_url, label))
    return resolved


def _probe_candidate_resource(
    client: httpx.Client,
    domain: str,
    url: str,
) -> DiscoveredResource:
    """Validate a publicly linked file URL via HEAD / 1-byte Range without full download."""
    now_utc = datetime.now(timezone.utc).isoformat()
    headers = {"User-Agent": DISCOVERY_USER_AGENT, "Connection": "close"}
    try:
        resp = client.head(url, headers=headers)
        status = resp.status_code
        final_url = str(resp.url)
        mime_type = resp.headers.get("content-type")
        size_bytes = _parse_int(resp.headers.get("content-length"))
        accept_ranges = resp.headers.get("accept-ranges")

        if status in (405, 501) or (200 <= status < 300 and size_bytes is None):
            range_headers = {**headers, "Range": "bytes=0-0"}
            with client.stream("GET", url, headers=range_headers) as r_resp:
                status = r_resp.status_code
                final_url = str(r_resp.url)
                mime_type = r_resp.headers.get("content-type") or mime_type
                accept_ranges = r_resp.headers.get("accept-ranges") or accept_ranges
                size_bytes = (
                    _parse_content_range_total(r_resp.headers.get("content-range"))
                    or _parse_int(r_resp.headers.get("content-length"))
                    or size_bytes
                )

        suitable, tier, score, reason = score_resource_suitability(
            http_status=status,
            mime_type=mime_type,
            size_bytes=size_bytes,
        )
        return DiscoveredResource(
            domain=domain,
            discovered_at_utc=now_utc,
            resource_url=url,
            final_url=final_url,
            final_host=urlparse(final_url).hostname or "",
            http_status=status,
            mime_type=mime_type.split(";")[0].strip() if mime_type else None,
            size_bytes=size_bytes,
            accept_ranges=accept_ranges,
            suitable=suitable,
            suitability_tier=tier,
            suitability_score=score,
            suitability_reason=reason,
            lifecycle_state="VALIDATED" if suitable else "DISCOVERED",
        )
    except (httpx.HTTPError, OSError) as exc:
        return DiscoveredResource(
            domain=domain,
            discovered_at_utc=now_utc,
            resource_url=url,
            final_url=url,
            final_host=urlparse(url).hostname or "",
            http_status=None,
            mime_type=None,
            size_bytes=None,
            accept_ranges=None,
            suitable=False,
            suitability_tier="UNSUITABLE",
            suitability_score=0,
            suitability_reason=f"{type(exc).__name__}: {exc}",
        )


def discover_domain_resources(
    domain: str,
    landing_url: Optional[str] = None,
    timeout_s: float = 8.0,
    max_candidates: int = 10,
    max_index_pages: int = 2,
) -> list[DiscoveredResource]:
    """Inspect public links on a domain to locate static 1-3 MB downloadable files."""
    start_url = landing_url or f"https://{domain.strip().lower()}/"
    client_timeout = httpx.Timeout(connect=timeout_s, read=timeout_s, write=timeout_s, pool=timeout_s)
    headers = {"User-Agent": DISCOVERY_USER_AGENT, "Connection": "close"}

    candidate_urls: list[str] = []
    index_pages: list[str] = []

    with httpx.Client(follow_redirects=True, http2=False, timeout=client_timeout) as client:
        rp = _fetch_robots_parser(client, start_url)

        def _allowed(u: str) -> bool:
            if rp is None:
                return True
            try:
                return rp.can_fetch(DISCOVERY_USER_AGENT, u)
            except Exception:
                return True

        if not _allowed(start_url):
            return []

        try:
            home_resp = client.get(start_url, headers=headers)
            if home_resp.status_code >= 400:
                return []
            home_links = _extract_links_from_html(str(home_resp.url), home_resp.text[:500_000])
        except (httpx.HTTPError, OSError):
            return []

        for link_url, label in home_links:
            host = urlparse(link_url).hostname or ""
            if not _same_domain_or_subdomain(host, domain):
                continue
            if not _allowed(link_url):
                continue
            if _looks_like_static_asset_url(link_url):
                if link_url not in candidate_urls:
                    candidate_urls.append(link_url)
            elif len(index_pages) < max_index_pages and _looks_like_public_download_index(
                link_url, label, domain
            ):
                if link_url not in index_pages:
                    index_pages.append(link_url)

        if len(candidate_urls) < max_candidates and index_pages:
            for idx_url in index_pages:
                if len(candidate_urls) >= max_candidates:
                    break
                try:
                    idx_resp = client.get(idx_url, headers=headers)
                    if idx_resp.status_code >= 400:
                        continue
                    sub_links = _extract_links_from_html(
                        str(idx_resp.url), idx_resp.text[:500_000]
                    )
                    for sub_url, _ in sub_links:
                        sub_host = urlparse(sub_url).hostname or ""
                        if (
                            _same_domain_or_subdomain(sub_host, domain)
                            and _looks_like_static_asset_url(sub_url)
                            and _allowed(sub_url)
                            and sub_url not in candidate_urls
                        ):
                            candidate_urls.append(sub_url)
                            if len(candidate_urls) >= max_candidates:
                                break
                except (httpx.HTTPError, OSError):
                    continue

        discovered: list[DiscoveredResource] = []
        for cand_url in candidate_urls[:max_candidates]:
            discovered.append(_probe_candidate_resource(client, domain, cand_url))

    discovered.sort(
        key=lambda r: (1 if r.suitable else 0, r.suitability_score, r.size_bytes or 0),
        reverse=True,
    )
    return discovered


def build_promoted_target(
    seed: SeedDomainConfig,
    infra: DomainInfrastructureRecord,
    resources: list[DiscoveredResource],
    max_bytes: int = 3_000_000,
) -> Optional[TargetConfig]:
    """Create a validated TargetConfig from the highest-scoring suitable resource."""
    if not infra.reachable:
        return None
    suitable = [r for r in resources if r.suitable]
    if not suitable:
        return None

    best = suitable[0]
    slug = re.sub(r"[^a-z0-9]+", "_", seed.domain.lower()).strip("_")
    mime_note = best.mime_type or "application/octet-stream"
    size_note = f"{best.size_bytes} B" if best.size_bytes else "bounded"
    return TargetConfig(
        name=f"lk_{slug}",
        url=best.final_url,
        category=seed.category,
        provider=infra.hosting_provider,
        endpoint_type="sri_lanka_local_resource",
        expected_size_bytes=best.size_bytes,
        max_bytes=max_bytes,
        notes=(
            f"Validated {mime_note} ({size_note}); "
            f"hosting={infra.hosting_classification}"
        ),
        enabled=True,
        catalog_group=SRI_LANKA_GROUP_NAME,
        domain=seed.domain,
    )

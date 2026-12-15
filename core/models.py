"""Shared data structures for SLT Traffic Observatory."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Classification(str, Enum):
    """Classification categories for measured download behavior."""

    ABOVE_LIMIT = "ABOVE_LIMIT"
    AT_OR_BELOW_LIMIT = "AT_OR_BELOW_LIMIT"
    INCONCLUSIVE = "INCONCLUSIVE"
    INCOMPLETE_TRANSFER = "INCOMPLETE_TRANSFER"
    SERVER_LIMITED = "SERVER_LIMITED"
    NETWORK_ERROR = "NETWORK_ERROR"


class ResourceLifecycleState(str, Enum):
    """Lifecycle progression for candidate resources."""

    DISCOVERED = "DISCOVERED"
    VALIDATED = "VALIDATED"
    PROMOTED = "PROMOTED"
    MEASURED = "MEASURED"
    VERIFIED = "VERIFIED"


@dataclass
class TargetConfig:
    """Configuration for a single measurement target."""

    name: str
    url: str
    category: str
    provider: str = "Unknown"
    endpoint_type: str = "general"
    expected_size_bytes: Optional[int] = None
    max_bytes: Optional[int] = None
    max_duration_s: Optional[float] = None
    notes: str = ""
    enabled: bool = True
    catalog_group: str = "Global"
    domain: str = ""
    resource_kind: str = "discovered_static_resource"
    lifecycle_state: str = "PROMOTED"


@dataclass
class InternationalCandidateConfig:
    """International destination candidate entry prior to validation/promotion."""

    name: str
    domain: str
    catalog_group: str
    category: str
    expected_provider: str = "Unknown"
    candidate_url: Optional[str] = None
    resource_kind: str = "discovered_static_resource"
    notes: str = ""


@dataclass
class TargetValidationResult:
    """Pre-flight URL reachability check (separate from GET download capability)."""

    target_name: str
    url: str
    preflight_accessible: bool
    preflight_method: str
    http_status: Optional[int]
    final_url: str
    final_host: str
    resolved_ip: Optional[str]
    content_length: Optional[int]
    accept_ranges: Optional[str]
    note: str = (
        "Pre-flight reachability check only; does not guarantee full GET download capability"
    )
    error: Optional[str] = None


@dataclass
class DNSResult:
    """DNS resolution output and timing for a hostname."""

    hostname: str
    resolved_ips: list[str] = field(default_factory=list)
    cname_chain: list[str] = field(default_factory=list)
    primary_ip: Optional[str] = None
    dns_time_ms: Optional[float] = None
    ttl: Optional[int] = None
    error: Optional[str] = None


@dataclass
class RedirectHop:
    """Single HTTP redirect hop observed during target probing."""

    url: str
    status_code: int
    host: str


@dataclass
class MeasurementResult:
    """Complete record of a single HTTP/HTTPS target measurement."""

    session_id: str
    timestamp_utc: str
    target_name: str
    category: str
    initial_url: str
    final_url: str
    initial_host: str
    final_host: str
    resolved_ip: Optional[str]
    dns_ips: list[str]
    cname_chain: list[str]
    dns_time_ms: Optional[float]
    tcp_connect_ms: Optional[float]
    tls_handshake_ms: Optional[float]
    ttfb_ms: Optional[float]
    download_time_s: float
    total_time_s: float
    bytes_downloaded: int
    overall_mbps: float
    steady_state_mbps: Optional[float]
    warmup_mbps: Optional[float]
    http_status: Optional[int]
    redirect_count: int
    redirect_chain: list[RedirectHop]
    content_type: Optional[str]
    content_length_header: Optional[int]
    classification: Classification
    classification_reason: str
    error: Optional[str]
    threshold_mbps: float = 1.0
    content_encoding: Optional[str] = None
    accept_ranges: Optional[str] = None
    transfer_encoding: Optional[str] = None
    transfer_complete: bool = True
    stop_reason: str = ""
    provider: str = "Unknown"
    endpoint_type: str = "general"
    catalog_group: str = "Global"
    domain: str = ""
    resource_kind: str = "discovered_static_resource"
    lifecycle_state: str = "PROMOTED"


@dataclass
class InternationalCandidateConfig:
    """International destination candidate entry prior to validation/promotion."""

    name: str
    domain: str
    catalog_group: str
    category: str
    expected_provider: str = "Unknown"
    candidate_url: Optional[str] = None
    resource_kind: str = "discovered_static_resource"
    notes: str = ""


@dataclass
class SeedDomainConfig:
    """Seed domain entry for local destination discovery prior to promotion."""

    domain: str
    category: str
    notes: str = ""


@dataclass
class DomainInfrastructureRecord:
    """DNS, TLS, CDN, and ASN/hosting observations for a candidate domain."""

    domain: str
    inspected_at_utc: str
    category: str
    reachable: bool
    a_records: list[str] = field(default_factory=list)
    aaaa_records: list[str] = field(default_factory=list)
    cname_chain: list[str] = field(default_factory=list)
    primary_ip: Optional[str] = None
    connected_peer_ip: Optional[str] = None
    ptr_record: Optional[str] = None
    asn: Optional[str] = None
    asn_org: Optional[str] = None
    asn_country: Optional[str] = None
    hosting_provider: str = "Unknown"
    hosting_classification: str = "UNKNOWN_HOSTING"
    hosting_evidence: str = ""
    cdn_indicators: list[str] = field(default_factory=list)
    final_landing_url: str = ""
    tls_subject_cn: Optional[str] = None
    tls_issuer: Optional[str] = None
    tls_san: list[str] = field(default_factory=list)
    tls_not_after: Optional[str] = None
    tls_protocol: Optional[str] = None
    tls_verified: Optional[bool] = None
    tls_error: Optional[str] = None
    error: Optional[str] = None
    catalog_group: str = "Sri Lanka Local Destinations"
    registered_domain: str = ""
    public_suffix: str = ""
    domain_registration_country: str = ""
    asn_registration_country: str = ""
    estimated_hosting_country: str = ""
    cdn_provider: str = ""
    cdn_edge_pop: str = ""
    origin_hosting_evidence: str = ""
    evidence_source: str = ""
    raw_evidence_json: str = "{}"
    infrastructure_confidence: str = "LOW"


@dataclass
class DiscoveredResource:
    """A publicly linked downloadable resource evaluated for bounded testing."""

    domain: str
    discovered_at_utc: str
    resource_url: str
    final_url: str
    final_host: str
    http_status: Optional[int]
    mime_type: Optional[str]
    size_bytes: Optional[int]
    accept_ranges: Optional[str]
    suitable: bool
    suitability_tier: str
    suitability_score: int
    suitability_reason: str
    lifecycle_state: str = "DISCOVERED"
    resource_kind: str = "discovered_static_resource"

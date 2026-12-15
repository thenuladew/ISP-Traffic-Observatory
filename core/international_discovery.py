"""International destination discovery, validation, and promotion module."""

from datetime import datetime, timezone
import re
from typing import Optional
from urllib.parse import parse_qs, urlparse

import httpx

from core.local_discovery import (
    DISCOVERY_USER_AGENT,
    _probe_candidate_resource,
    discover_domain_resources,
    inspect_domain_infrastructure,
)
from core.models import (
    DiscoveredResource,
    DomainInfrastructureRecord,
    InternationalCandidateConfig,
    TargetConfig,
)


def _validate_benchmark_endpoint(
    client: httpx.Client,
    candidate: InternationalCandidateConfig,
) -> DiscoveredResource:
    """Validate a direct benchmark URL (e.g. Cloudflare __down?bytes=3000000)."""
    assert candidate.candidate_url is not None
    res = _probe_candidate_resource(client, candidate.domain, candidate.candidate_url)
    res.resource_kind = candidate.resource_kind

    if not res.suitable and res.http_status in (200, 206):
        mime_l = (res.mime_type or "").lower()
        if "text/html" not in mime_l:
            parsed_qs = parse_qs(urlparse(candidate.candidate_url).query)
            qs_bytes = None
            if "bytes" in parsed_qs and parsed_qs["bytes"]:
                try:
                    qs_bytes = int(parsed_qs["bytes"][0])
                except ValueError:
                    qs_bytes = None
            effective_size = res.size_bytes or qs_bytes or 3_000_000
            res.size_bytes = effective_size
            res.suitable = True
            res.suitability_tier = "TIER_1_PREFERRED_1_3MB"
            res.suitability_score = 95
            res.suitability_reason = (
                f"Curated benchmark endpoint ({effective_size} B bounded)"
            )
            res.lifecycle_state = "VALIDATED"
    return res


def validate_or_discover_international_candidate(
    candidate: InternationalCandidateConfig,
    timeout_s: float = 6.0,
    max_links: int = 5,
) -> tuple[DomainInfrastructureRecord, list[DiscoveredResource]]:
    """Inspect domain infrastructure and validate or discover downloadable resources."""
    infra = inspect_domain_infrastructure(
        domain=candidate.domain,
        category=candidate.category,
        timeout_s=timeout_s,
    )
    infra.catalog_group = candidate.catalog_group

    if (
        infra.hosting_provider == "Unknown"
        and candidate.expected_provider
        and candidate.expected_provider != "Unknown"
    ):
        infra.hosting_provider = candidate.expected_provider

    if not infra.reachable and candidate.candidate_url is None:
        return infra, []

    resources: list[DiscoveredResource] = []
    if candidate.candidate_url:
        timeout = httpx.Timeout(connect=timeout_s, read=timeout_s, write=timeout_s, pool=timeout_s)
        with httpx.Client(follow_redirects=True, http2=False, timeout=timeout) as client:
            if candidate.resource_kind == "curated_benchmark_endpoint":
                direct_res = _validate_benchmark_endpoint(client, candidate)
            else:
                direct_res = _probe_candidate_resource(
                    client, candidate.domain, candidate.candidate_url
                )
                direct_res.resource_kind = candidate.resource_kind
            resources.append(direct_res)
            if direct_res.http_status in (200, 206):
                infra.reachable = True
                infra.error = None

    if not any(r.suitable for r in resources) and infra.reachable:
        discovered = discover_domain_resources(
            domain=candidate.domain,
            landing_url=infra.final_landing_url or None,
            timeout_s=timeout_s,
            max_candidates=max_links,
        )
        for item in discovered:
            item.resource_kind = "discovered_static_resource"
            if item.resource_url not in {r.resource_url for r in resources}:
                resources.append(item)

    resources.sort(
        key=lambda r: (1 if r.suitable else 0, r.suitability_score, r.size_bytes or 0),
        reverse=True,
    )
    return infra, resources


def promote_international_candidate(
    candidate: InternationalCandidateConfig,
    infra: DomainInfrastructureRecord,
    resources: list[DiscoveredResource],
    max_bytes: int = 3_000_000,
) -> Optional[TargetConfig]:
    """Promote the highest-scoring VALIDATED resource to a bounded PROMOTED TargetConfig."""
    suitable = [r for r in resources if r.suitable]
    if not suitable:
        return None

    best = suitable[0]
    best.lifecycle_state = "PROMOTED"
    slug = re.sub(r"[^a-z0-9]+", "_", candidate.name.lower()).strip("_")
    provider = (
        infra.cdn_provider
        or (infra.hosting_provider if infra.hosting_provider != "Unknown" else candidate.expected_provider)
    )
    mime_note = best.mime_type or "application/octet-stream"
    size_note = f"{best.size_bytes} B" if best.size_bytes else "bounded"
    endpoint_type = (
        "independent_speedtest"
        if best.resource_kind == "curated_benchmark_endpoint"
        else "international_static_resource"
    )
    return TargetConfig(
        name=f"intl_{slug}",
        url=best.final_url,
        category=candidate.category,
        provider=provider,
        endpoint_type=endpoint_type,
        expected_size_bytes=best.size_bytes,
        max_bytes=max_bytes,
        notes=(
            f"Validated {mime_note} ({size_note}); "
            f"kind={best.resource_kind}; reg_cc={infra.domain_registration_country}"
        ),
        enabled=True,
        catalog_group=candidate.catalog_group,
        domain=candidate.domain,
        resource_kind=best.resource_kind,
        lifecycle_state="PROMOTED",
    )

"""Candidate destination management and pre-flight URL validation."""

from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import httpx
import yaml

from core.dns_analyzer import analyze_dns
from core.models import (
    InternationalCandidateConfig,
    SeedDomainConfig,
    TargetConfig,
    TargetValidationResult,
)

SRI_LANKA_GROUP_NAME = "Sri Lanka Local Destinations"

PREFLIGHT_USER_AGENT = "SLT-Traffic-Observatory/0.2 (Pre-flight Reachability Check)"


def _parse_int_header(value: Optional[str]) -> Optional[int]:
    if not value:
        return None
    try:
        parsed = int(value.strip())
        return parsed if parsed >= 0 else None
    except ValueError:
        return None


def _parse_content_range_total(value: Optional[str]) -> Optional[int]:
    """Extract total entity length from Content-Range like 'bytes 0-0/3000000'."""
    if not value or "/" not in value:
        return None
    total_part = value.rsplit("/", 1)[-1].strip()
    if total_part == "*":
        return None
    return _parse_int_header(total_part)


class TargetManager:
    """Loads, filters, and pre-flight validates candidate measurement targets."""

    def __init__(self, config_path: Path) -> None:
        self.config_path = Path(config_path)

    def load_targets(self, include_disabled: bool = False) -> list[TargetConfig]:
        """Load candidate destinations from YAML configuration."""
        with self.config_path.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}

        entries = list(raw.get("targets", []))
        sl_group = raw.get("sri_lanka_local_destinations") or {}
        group_name = str(sl_group.get("group_name", SRI_LANKA_GROUP_NAME))
        for sl_item in sl_group.get("targets", []) or []:
            merged = dict(sl_item)
            merged.setdefault("catalog_group", group_name)
            entries.append(merged)

        intl_group = raw.get("international_destinations") or {}
        for intl_item in intl_group.get("targets", []) or []:
            merged = dict(intl_item)
            merged.setdefault("catalog_group", "International Destinations")
            entries.append(merged)

        targets: list[TargetConfig] = []
        for item in entries:
            enabled = bool(item.get("enabled", True))
            if not include_disabled and not enabled:
                continue
            url_str = str(item["url"])
            targets.append(
                TargetConfig(
                    name=str(item["name"]),
                    url=url_str,
                    category=str(item.get("category", "General websites")),
                    provider=str(item.get("provider", "Unknown")),
                    endpoint_type=str(item.get("endpoint_type", "general")),
                    expected_size_bytes=item.get("expected_size_bytes"),
                    max_bytes=item.get("max_bytes"),
                    max_duration_s=item.get("max_duration_s"),
                    notes=str(item.get("notes", "")),
                    enabled=enabled,
                    catalog_group=str(item.get("catalog_group", "Global")),
                    domain=str(item.get("domain") or (urlparse(url_str).hostname or "")),
                    resource_kind=str(item.get("resource_kind", "discovered_static_resource")),
                    lifecycle_state=str(item.get("lifecycle_state", "PROMOTED")),
                )
            )
        return targets

    def load_international_candidates(
        self,
        group: Optional[str] = None,
        provider: Optional[str] = None,
        domain: Optional[str] = None,
    ) -> list[InternationalCandidateConfig]:
        """Load international candidates across all 5 international catalog groups."""
        with self.config_path.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
        intl_sec = raw.get("international_destinations") or {}
        candidates_raw = intl_sec.get("candidates", []) or []

        results: list[InternationalCandidateConfig] = []
        for item in candidates_raw:
            cand = InternationalCandidateConfig(
                name=str(item["name"]),
                domain=str(item["domain"]).strip().lower(),
                catalog_group=str(item.get("catalog_group", "International General Platforms")),
                category=str(item.get("category", item.get("catalog_group", "General websites"))),
                expected_provider=str(item.get("expected_provider", "Unknown")),
                candidate_url=item.get("candidate_url"),
                resource_kind=str(item.get("resource_kind", "discovered_static_resource")),
                notes=str(item.get("notes", "")),
            )
            if group and group.strip().lower() not in cand.catalog_group.lower():
                continue
            if provider and provider.strip().lower() not in cand.expected_provider.lower():
                continue
            if domain and domain.strip().lower() not in cand.domain.lower():
                continue
            results.append(cand)
        return results

    def upsert_international_targets(self, new_targets: list[TargetConfig]) -> int:
        """Insert or update validated targets in international_destinations.targets."""
        if not new_targets:
            return 0
        with self.config_path.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}

        intl_sec = raw.setdefault("international_destinations", {})
        existing_list: list[dict[str, object]] = list(intl_sec.get("targets") or [])
        by_name = {str(item.get("name")): idx for idx, item in enumerate(existing_list)}

        upserted = 0
        for t in new_targets:
            entry: dict[str, object] = {
                "name": t.name,
                "domain": t.domain or (urlparse(t.url).hostname or ""),
                "url": t.url,
                "category": t.category,
                "provider": t.provider,
                "endpoint_type": t.endpoint_type,
                "catalog_group": t.catalog_group,
                "resource_kind": t.resource_kind,
                "lifecycle_state": t.lifecycle_state,
                "enabled": bool(t.enabled),
            }
            if t.expected_size_bytes is not None:
                entry["expected_size_bytes"] = int(t.expected_size_bytes)
            if t.max_bytes is not None:
                entry["max_bytes"] = int(t.max_bytes)
            if t.max_duration_s is not None:
                entry["max_duration_s"] = float(t.max_duration_s)
            if t.notes:
                entry["notes"] = t.notes

            if t.name in by_name:
                existing_list[by_name[t.name]] = entry
            else:
                by_name[t.name] = len(existing_list)
                existing_list.append(entry)
            upserted += 1

        intl_sec["targets"] = existing_list
        with self.config_path.open("w", encoding="utf-8") as fh:
            yaml.safe_dump(raw, fh, sort_keys=False, allow_unicode=True)
        return upserted

    def load_sri_lanka_seeds(self) -> list[SeedDomainConfig]:
        """Load seed domains under sri_lanka_local_destinations.seeds."""
        with self.config_path.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
        sl_group = raw.get("sri_lanka_local_destinations") or {}
        seeds_raw = sl_group.get("seeds", []) or []
        seeds: list[SeedDomainConfig] = []
        for entry in seeds_raw:
            seeds.append(
                SeedDomainConfig(
                    domain=str(entry["domain"]).strip().lower(),
                    category=str(entry.get("category", "General websites")),
                    notes=str(entry.get("notes", "")),
                )
            )
        return seeds

    def upsert_sri_lanka_targets(self, new_targets: list[TargetConfig]) -> int:
        """Insert or update validated targets in sri_lanka_local_destinations.targets."""
        if not new_targets:
            return 0
        with self.config_path.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}

        sl_group = raw.setdefault("sri_lanka_local_destinations", {})
        sl_group.setdefault("group_name", SRI_LANKA_GROUP_NAME)
        existing_list: list[dict[str, object]] = list(sl_group.get("targets") or [])
        by_name = {str(item.get("name")): idx for idx, item in enumerate(existing_list)}

        upserted = 0
        for t in new_targets:
            entry: dict[str, object] = {
                "name": t.name,
                "domain": t.domain or (urlparse(t.url).hostname or ""),
                "url": t.url,
                "category": t.category,
                "provider": t.provider,
                "endpoint_type": t.endpoint_type,
                "catalog_group": t.catalog_group or SRI_LANKA_GROUP_NAME,
                "enabled": bool(t.enabled),
            }
            if t.expected_size_bytes is not None:
                entry["expected_size_bytes"] = int(t.expected_size_bytes)
            if t.max_bytes is not None:
                entry["max_bytes"] = int(t.max_bytes)
            if t.max_duration_s is not None:
                entry["max_duration_s"] = float(t.max_duration_s)
            if t.notes:
                entry["notes"] = t.notes

            if t.name in by_name:
                existing_list[by_name[t.name]] = entry
            else:
                by_name[t.name] = len(existing_list)
                existing_list.append(entry)
            upserted += 1

        sl_group["targets"] = existing_list
        with self.config_path.open("w", encoding="utf-8") as fh:
            yaml.safe_dump(raw, fh, sort_keys=False, allow_unicode=True)
        return upserted

    @staticmethod
    def filter_targets(
        targets: list[TargetConfig],
        category: Optional[str] = None,
        provider: Optional[str] = None,
        endpoint_type: Optional[str] = None,
        catalog_group: Optional[str] = None,
        domain: Optional[str] = None,
    ) -> list[TargetConfig]:
        """Filter targets by category, provider, endpoint_type, group, or domain."""
        filtered = targets
        if catalog_group:
            wanted_grp = catalog_group.strip().lower()
            filtered = [t for t in filtered if wanted_grp in t.catalog_group.lower()]
        if domain:
            wanted_dom = domain.strip().lower()
            filtered = [
                t
                for t in filtered
                if wanted_dom in t.domain.lower() or wanted_dom in t.url.lower()
            ]
        if category:
            wanted_cat = category.strip().lower()
            filtered = [t for t in filtered if wanted_cat in t.category.lower()]
        if provider:
            wanted_prov = provider.strip().lower()
            filtered = [t for t in filtered if wanted_prov in t.provider.lower()]
        if endpoint_type:
            wanted_ep = endpoint_type.strip().lower()
            filtered = [t for t in filtered if t.endpoint_type.lower() == wanted_ep]
        return filtered


def validate_target_preflight(
    target: TargetConfig,
    timeout_s: float = 8.0,
) -> TargetValidationResult:
    """Perform pre-flight DNS and HEAD/Range reachability check.

    This intentionally checks only endpoint reachability and metadata; it does
    NOT treat a successful HEAD or 1-byte Range response as proof that a full
    GET download will succeed without stalling or throttling.
    """
    parsed = urlparse(target.url)
    initial_host = parsed.hostname or ""

    dns_result = analyze_dns(initial_host, timeout=min(timeout_s, 5.0))
    if dns_result.error:
        return TargetValidationResult(
            target_name=target.name,
            url=target.url,
            preflight_accessible=False,
            preflight_method="NONE",
            http_status=None,
            final_url=target.url,
            final_host=initial_host,
            resolved_ip=None,
            content_length=None,
            accept_ranges=None,
            error=f"DNS resolution failed: {dns_result.error}",
        )

    headers = {
        "Connection": "close",
        "User-Agent": PREFLIGHT_USER_AGENT,
    }
    timeout = httpx.Timeout(connect=timeout_s, read=timeout_s, write=timeout_s, pool=timeout_s)

    try:
        with httpx.Client(follow_redirects=True, http2=False, timeout=timeout) as client:
            resp = client.head(target.url, headers=headers)
            method_used = "HEAD"
            content_length = _parse_int_header(resp.headers.get("content-length"))
            accept_ranges = resp.headers.get("accept-ranges")
            final_url = str(resp.url)
            status = resp.status_code

            if status in (405, 501) or (200 <= status < 300 and content_length is None):
                range_headers = {**headers, "Range": "bytes=0-0"}
                with client.stream("GET", target.url, headers=range_headers) as range_resp:
                    method_used = "GET_RANGE"
                    status = range_resp.status_code
                    final_url = str(range_resp.url)
                    accept_ranges = range_resp.headers.get("accept-ranges") or accept_ranges
                    content_length = (
                        _parse_content_range_total(range_resp.headers.get("content-range"))
                        or _parse_int_header(range_resp.headers.get("content-length"))
                        or content_length
                    )

            accessible = 200 <= status < 300
            return TargetValidationResult(
                target_name=target.name,
                url=target.url,
                preflight_accessible=accessible,
                preflight_method=method_used,
                http_status=status,
                final_url=final_url,
                final_host=urlparse(final_url).hostname or "",
                resolved_ip=dns_result.primary_ip,
                content_length=content_length,
                accept_ranges=accept_ranges,
                error=None if accessible else f"Pre-flight HTTP {status}",
            )
    except (httpx.HTTPError, OSError) as exc:
        return TargetValidationResult(
            target_name=target.name,
            url=target.url,
            preflight_accessible=False,
            preflight_method="HEAD",
            http_status=None,
            final_url=target.url,
            final_host=initial_host,
            resolved_ip=dns_result.primary_ip,
            content_length=None,
            accept_ranges=None,
            error=f"{type(exc).__name__}: {exc}",
        )

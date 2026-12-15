"""Target configuration loader and single-target measurement orchestrator."""

from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import yaml

from core.classifier import classify_measurement
from core.dns_analyzer import analyze_dns
from core.models import Classification, MeasurementResult, TargetConfig
from core.throughput import measure_http_download


def load_targets(config_path: Path, include_disabled: bool = False) -> list[TargetConfig]:
    """Load measurement targets from a YAML configuration file."""
    with config_path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}

    entries = list(raw.get("targets", []))
    sl_group = raw.get("sri_lanka_local_destinations") or {}
    for sl_item in sl_group.get("targets", []) or []:
        merged = dict(sl_item)
        merged.setdefault("catalog_group", "Sri Lanka Local Destinations")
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
            )
        )
    return targets


def measure_target(
    target: TargetConfig,
    session_id: str,
    max_bytes: int = 3_000_000,
    max_duration_s: float = 15.0,
    threshold_mbps: float = 1.0,
) -> MeasurementResult:
    """Run DNS analysis, controlled HTTP download, and classification for a target."""
    timestamp_utc = datetime.now(timezone.utc).isoformat()
    parsed = urlparse(target.url)
    initial_host = parsed.hostname or ""

    dns_result = analyze_dns(initial_host)
    if dns_result.error:
        return MeasurementResult(
            session_id=session_id,
            timestamp_utc=timestamp_utc,
            target_name=target.name,
            category=target.category,
            initial_url=target.url,
            final_url=target.url,
            initial_host=initial_host,
            final_host=initial_host,
            resolved_ip=None,
            dns_ips=[],
            cname_chain=[],
            dns_time_ms=dns_result.dns_time_ms,
            tcp_connect_ms=None,
            tls_handshake_ms=None,
            ttfb_ms=None,
            download_time_s=0.0,
            total_time_s=(dns_result.dns_time_ms or 0.0) / 1000.0,
            bytes_downloaded=0,
            overall_mbps=0.0,
            steady_state_mbps=None,
            warmup_mbps=None,
            http_status=None,
            redirect_count=0,
            redirect_chain=[],
            content_type=None,
            content_length_header=None,
            classification=Classification.NETWORK_ERROR,
            classification_reason=f"DNS resolution failed: {dns_result.error}",
            error=dns_result.error,
            threshold_mbps=threshold_mbps,
            transfer_complete=False,
            stop_reason="dns_error",
            provider=target.provider,
            endpoint_type=target.endpoint_type,
            catalog_group=target.catalog_group,
            domain=target.domain or initial_host,
        )

    http_data = measure_http_download(
        url=target.url,
        max_bytes=max_bytes,
        max_duration_s=max_duration_s,
    )

    resolved_ip = http_data["peer_ip"] or dns_result.primary_ip
    total_time_s = round(
        http_data["total_time_s"] + ((dns_result.dns_time_ms or 0.0) / 1000.0),
        4,
    )

    result = MeasurementResult(
        session_id=session_id,
        timestamp_utc=timestamp_utc,
        target_name=target.name,
        category=target.category,
        initial_url=target.url,
        final_url=http_data["final_url"],
        initial_host=initial_host,
        final_host=http_data["final_host"],
        resolved_ip=resolved_ip,
        dns_ips=dns_result.resolved_ips,
        cname_chain=dns_result.cname_chain,
        dns_time_ms=dns_result.dns_time_ms,
        tcp_connect_ms=http_data["tcp_connect_ms"],
        tls_handshake_ms=http_data["tls_handshake_ms"],
        ttfb_ms=http_data["ttfb_ms"],
        download_time_s=http_data["download_time_s"],
        total_time_s=total_time_s,
        bytes_downloaded=http_data["bytes_downloaded"],
        overall_mbps=http_data["overall_mbps"],
        steady_state_mbps=http_data["steady_state_mbps"],
        warmup_mbps=http_data["warmup_mbps"],
        http_status=http_data["http_status"],
        redirect_count=http_data["redirect_count"],
        redirect_chain=http_data["redirect_chain"],
        content_type=http_data["content_type"],
        content_length_header=http_data["content_length_header"],
        classification=Classification.INCONCLUSIVE,
        classification_reason="",
        error=http_data["error"],
        threshold_mbps=threshold_mbps,
        content_encoding=http_data["content_encoding"],
        accept_ranges=http_data["accept_ranges"],
        transfer_encoding=http_data["transfer_encoding"],
        transfer_complete=http_data["transfer_complete"],
        stop_reason=http_data["stop_reason"],
        provider=target.provider,
        endpoint_type=target.endpoint_type,
        catalog_group=target.catalog_group,
        domain=target.domain or initial_host,
    )

    classification, reason = classify_measurement(result, threshold_mbps=threshold_mbps)
    result.classification = classification
    result.classification_reason = reason
    return result

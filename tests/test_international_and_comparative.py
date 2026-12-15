"""Unit tests for PSL parsing, international discovery, lifecycle, and comparative analysis."""

from pathlib import Path
import sqlite3

import httpx
import pandas as pd

from analysis.comparative import (
    build_matched_cohort_comparisons,
    classify_comparative_cohort,
    compute_lifecycle_state,
)
from core.local_discovery import _extract_edge_pop_from_headers
from core.models import (
    Classification,
    DiscoveredResource,
    DomainInfrastructureRecord,
    MeasurementResult,
)
from core.psl_utils import parse_psl_domain
from core.target_manager import TargetManager
from database.storage import MeasurementStorage
from reports.exporter import (
    ReportFilter,
    export_combined_report_csv,
    export_international_candidates_csv,
    export_sri_lanka_candidates_csv,
)


def test_psl_domain_parsing_country_vs_generic() -> None:
    assert parse_psl_domain("e-thaksalawa.moe.gov.lk") == ("moe.gov.lk", "gov.lk", "LK")
    assert parse_psl_domain("nbg1-speed.hetzner.com") == ("hetzner.com", "com", "GENERIC_TLD")
    assert parse_psl_domain("https://ocw.mit.edu/courses/") == ("mit.edu", "edu", "GENERIC_TLD")
    assert parse_psl_domain("example.io") == ("example.io", "io", "GENERIC_REPURPOSED_CCTLD")
    assert parse_psl_domain("speed.tele2.net") == ("tele2.net", "net", "GENERIC_TLD")
    assert parse_psl_domain("mirror.hetzner.de") == ("hetzner.de", "de", "DE")


def test_cdn_edge_pop_extraction_multiple_providers() -> None:
    cf_headers = httpx.Headers({"server": "cloudflare", "cf-ray": "912345abc-CMB"})
    pop, _, cdn = _extract_edge_pop_from_headers(cf_headers)
    assert cdn == "Cloudflare"
    assert pop == "CMB"

    cf_front = httpx.Headers({"x-amz-cf-pop": "SIN52-P1", "via": "1.1 abc.cloudfront.net (CloudFront)"})
    pop2, _, cdn2 = _extract_edge_pop_from_headers(cf_front)
    assert cdn2 == "Amazon CloudFront"
    assert pop2 == "SIN"

    bunny = httpx.Headers({"server": "BunnyCDN-DE1-104", "cdn-pullzone": "12345"})
    _, _, cdn3 = _extract_edge_pop_from_headers(bunny)
    assert cdn3 == "Bunny CDN"


def test_four_cohort_classification_and_lifecycle_states() -> None:
    assert classify_comparative_cohort("LK", "LK_ASN_DIRECT", "LK", "", "") == "LK_DOMAIN_LOCAL_HOSTING"
    assert classify_comparative_cohort("LK", "FOREIGN_CLOUD_ASN", "DE", "", "") == "LK_DOMAIN_INTL_HOSTING"
    assert classify_comparative_cohort("GENERIC_TLD", "CDN_FRONTED", "US", "Cloudflare", "CMB") == "INTL_OR_CDN_LOCAL_CMB_POP"
    assert classify_comparative_cohort("LK", "CDN_FRONTED", "US", "Cloudflare", "CMB") == "INTL_OR_CDN_LOCAL_CMB_POP"
    assert classify_comparative_cohort("GENERIC_TLD", "FOREIGN_CLOUD_ASN", "DE", "", "") == "INTL_DOMAIN_OVERSEAS"
    assert classify_comparative_cohort("GENERIC_TLD", "UNKNOWN_HOSTING", "", "", "") == "UNCLASSIFIED_COHORT"

    assert compute_lifecycle_state(False, False, 0, 0) == "DISCOVERED"
    assert compute_lifecycle_state(True, False, 0, 0) == "VALIDATED"
    assert compute_lifecycle_state(True, True, 0, 0) == "PROMOTED"
    assert compute_lifecycle_state(True, True, 2, 1) == "MEASURED"
    assert compute_lifecycle_state(True, True, 3, 3) == "VERIFIED"


def test_international_catalog_groups_loaded() -> None:
    cfg_path = Path(__file__).resolve().parent.parent / "config" / "targets.yaml"
    mgr = TargetManager(cfg_path)
    cands = mgr.load_international_candidates()
    groups = {c.catalog_group for c in cands}
    assert groups == {
        "International Cloud Infrastructure",
        "International CDN Infrastructure",
        "Software Repositories",
        "International Educational Platforms",
        "International General Platforms",
    }
    assert len(cands) >= 24


def test_combined_reports_filtering_and_matched_comparisons(tmp_path: Path) -> None:
    db_path = tmp_path / "intl_test.db"
    storage = MeasurementStorage(db_path)

    storage.save_domain_infrastructure(
        DomainInfrastructureRecord(
            domain="ncas.ac.lk",
            inspected_at_utc="2026-12-15T05:00:00+00:00",
            category="Universities (.ac.lk)",
            reachable=True,
            asn="AS9329",
            asn_org="SLT-Mobitel",
            asn_country="LK",
            hosting_provider="SLT-Mobitel",
            hosting_classification="LK_ASN_DIRECT",
            catalog_group="Sri Lanka Local Destinations",
            registered_domain="ncas.ac.lk",
            public_suffix="ac.lk",
            domain_registration_country="LK",
            asn_registration_country="LK",
            estimated_hosting_country="LK (RIR_ESTIMATE)",
            origin_hosting_evidence="Direct ASN AS9329",
            evidence_source="dnspython+ssl+team_cymru_asn_dns",
            infrastructure_confidence="HIGH",
        )
    )
    storage.save_domain_infrastructure(
        DomainInfrastructureRecord(
            domain="speed.cloudflare.com",
            inspected_at_utc="2026-12-15T05:00:00+00:00",
            category="CDN providers",
            reachable=True,
            asn="AS13335",
            asn_org="CLOUDFLARENET",
            asn_country="US",
            hosting_provider="Cloudflare",
            hosting_classification="CDN_FRONTED",
            catalog_group="International CDN Infrastructure",
            registered_domain="cloudflare.com",
            public_suffix="com",
            domain_registration_country="GENERIC_TLD",
            asn_registration_country="US",
            estimated_hosting_country="UNKNOWN_BEHIND_CDN",
            cdn_provider="Cloudflare",
            cdn_edge_pop="CMB",
            origin_hosting_evidence="CDN edge delivery via Cloudflare (PoP=CMB); edge PoP does not establish origin server physical location.",
            evidence_source="dnspython+ssl+team_cymru_asn_dns+httpx",
            infrastructure_confidence="HIGH",
        )
    )

    storage.save_discovered_resources(
        [
            DiscoveredResource(
                domain="speed.cloudflare.com",
                discovered_at_utc="2026-12-15T05:00:00+00:00",
                resource_url="https://speed.cloudflare.com/__down?bytes=3000000",
                final_url="https://speed.cloudflare.com/__down?bytes=3000000",
                final_host="speed.cloudflare.com",
                http_status=200,
                mime_type="application/octet-stream",
                size_bytes=3_000_000,
                accept_ranges=None,
                suitable=True,
                suitability_tier="TIER_1_PREFERRED_1_3MB",
                suitability_score=95,
                suitability_reason="Curated benchmark endpoint",
                lifecycle_state="PROMOTED",
                resource_kind="curated_benchmark_endpoint",
            )
        ]
    )

    storage.create_session("exp-match-1", threshold_mbps=1.0)
    for dom, grp, prov, cls, mbps in [
        ("ncas.ac.lk", "Sri Lanka Local Destinations", "SLT-Mobitel", Classification.ABOVE_LIMIT, 4.5),
        ("ncas.ac.lk", "Sri Lanka Local Destinations", "SLT-Mobitel", Classification.ABOVE_LIMIT, 4.2),
        ("ncas.ac.lk", "Sri Lanka Local Destinations", "SLT-Mobitel", Classification.ABOVE_LIMIT, 4.4),
        ("speed.cloudflare.com", "International CDN Infrastructure", "Cloudflare", Classification.AT_OR_BELOW_LIMIT, 0.98),
        ("speed.cloudflare.com", "International CDN Infrastructure", "Cloudflare", Classification.AT_OR_BELOW_LIMIT, 0.95),
        ("speed.cloudflare.com", "International CDN Infrastructure", "Cloudflare", Classification.AT_OR_BELOW_LIMIT, 0.97),
    ]:
        storage.save_measurement(
            MeasurementResult(
                session_id="exp-match-1",
                timestamp_utc="2026-12-15T05:10:00+00:00",
                target_name=dom,
                category="Test",
                provider=prov,
                endpoint_type="test",
                catalog_group=grp,
                domain=dom,
                initial_url=f"https://{dom}/file",
                final_url=f"https://{dom}/file",
                initial_host=dom,
                final_host=dom,
                resolved_ip="1.1.1.1",
                dns_ips=["1.1.1.1"],
                cname_chain=[],
                dns_time_ms=10.0,
                tcp_connect_ms=12.0,
                tls_handshake_ms=25.0,
                ttfb_ms=35.0,
                download_time_s=6.0,
                total_time_s=6.1,
                bytes_downloaded=2_000_000,
                overall_mbps=mbps,
                steady_state_mbps=mbps,
                warmup_mbps=mbps,
                http_status=200,
                redirect_count=0,
                redirect_chain=[],
                content_type="application/octet-stream",
                content_length_header=2_000_000,
                classification=cls,
                classification_reason="test",
                error=None,
                transfer_complete=True,
                stop_reason="eof_complete",
            )
        )

    intl_csv = tmp_path / "international_candidates.csv"
    sl_csv = tmp_path / "sri_lanka_candidates.csv"
    comb_csv = tmp_path / "combined_report.csv"

    intl_df = export_international_candidates_csv(db_path, intl_csv)
    sl_df = export_sri_lanka_candidates_csv(db_path, sl_csv)
    comb_df = export_combined_report_csv(db_path, comb_csv)

    assert len(intl_df) == 1
    assert intl_df.iloc[0]["domain"] == "speed.cloudflare.com"
    assert intl_df.iloc[0]["lifecycle_state"] == "VERIFIED"
    assert intl_df.iloc[0]["comparative_cohort"] == "INTL_OR_CDN_LOCAL_CMB_POP"
    assert intl_df.iloc[0]["estimated_hosting_country"] == "UNKNOWN_BEHIND_CDN"

    assert len(sl_df) == 1
    assert sl_df.iloc[0]["domain"] == "ncas.ac.lk"
    assert len(comb_df) == 2

    # Filter by CDN
    cdn_filtered = export_combined_report_csv(
        db_path, tmp_path / "filtered.csv", filters=ReportFilter(cdn="Cloudflare")
    )
    assert list(cdn_filtered["domain"]) == ["speed.cloudflare.com"]

    # Matched stratum comparison (same HTTPS, 1MB_TO_3MB, 4S_TO_10S, same UTC 4h window)
    matched = build_matched_cohort_comparisons(
        storage.get_all_measurements_df(), storage.get_domain_infrastructure_df()
    )
    assert len(matched) == 2
    assert set(matched["stratum_status"]) == {"MATCHED_STRATUM"}
    assert set(matched["comparative_cohort"]) == {
        "LK_DOMAIN_LOCAL_HOSTING",
        "INTL_OR_CDN_LOCAL_CMB_POP",
    }

    # Check schema migration added provenance columns
    with sqlite3.connect(db_path) as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(domain_infrastructure)").fetchall()}
    assert {"registered_domain", "asn_registration_country", "cdn_edge_pop", "origin_hosting_evidence", "raw_evidence_json"}.issubset(cols)

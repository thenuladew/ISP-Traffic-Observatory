"""Unit tests for Sri Lanka local destination discovery and reporting."""

from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import threading

import pandas as pd

from core.local_discovery import (
    build_promoted_target,
    classify_hosting,
    discover_domain_resources,
    score_resource_suitability,
)
from core.models import (
    Classification,
    DomainInfrastructureRecord,
    MeasurementResult,
    SeedDomainConfig,
)
from core.target_manager import TargetManager
from database.storage import MeasurementStorage
from reports.exporter import export_sri_lanka_candidates_csv


def test_score_resource_suitability_tiers() -> None:
    ok_pref, tier_pref, score_pref, _ = score_resource_suitability(200, "application/pdf", 1_800_000)
    assert ok_pref is True
    assert tier_pref == "TIER_1_PREFERRED_1_3MB"
    assert score_pref >= 90

    ok_large, tier_large, score_large, _ = score_resource_suitability(200, "application/zip", 12_000_000)
    assert ok_large is True
    assert tier_large == "TIER_2_BOUNDED_GT_3MB"
    assert score_large < score_pref

    ok_html, _, _, _ = score_resource_suitability(200, "text/html; charset=utf-8", 2_000_000)
    assert ok_html is False

    ok_small, _, _, _ = score_resource_suitability(200, "application/pdf", 80_000)
    assert ok_small is False

    ok_none, _, _, _ = score_resource_suitability(200, "application/pdf", None)
    assert ok_none is False


def test_classify_hosting_distinguishes_lk_asn_cdn_and_foreign_cloud() -> None:
    prov_lk, cls_lk, ev_lk = classify_hosting(
        asn="AS38229",
        asn_org="LEARN-LK",
        asn_country="LK",
        ptr_record="web.pdn.ac.lk",
        cdn_indicators=[],
        detected_cdn=None,
    )
    assert cls_lk == "LK_ASN_DIRECT"
    assert "LEARN" in prov_lk
    assert "not physical rack proof" in ev_lk

    prov_cdn, cls_cdn, ev_cdn = classify_hosting(
        asn="AS13335",
        asn_org="CLOUDFLARENET",
        asn_country="US",
        ptr_record=None,
        cdn_indicators=["cf-ray:8f1234-CMB [Colombo LK PoP]"],
        detected_cdn="Cloudflare",
    )
    assert cls_cdn == "CDN_FRONTED"
    assert prov_cdn == "Cloudflare"
    assert "CMB" in ev_cdn

    prov_aws, cls_aws, _ = classify_hosting(
        asn="AS16509",
        asn_org="AMAZON-02",
        asn_country="US",
        ptr_record=None,
        cdn_indicators=[],
        detected_cdn=None,
    )
    assert cls_aws == "FOREIGN_CLOUD_ASN"
    assert prov_aws == "AWS"


def test_discover_domain_resources_local_server_and_promotion(tmp_path: Path) -> None:
    class MockLKHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/":
                body = (
                    b"<html><body>"
                    b"<a href='/publications'>Annual Publications</a>"
                    b"<a href='/admin/secret.pdf'>Admin PDF</a>"
                    b"<a href='/tiny.pdf'>Tiny Notice</a>"
                    b"</body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/publications":
                body = (
                    b"<html><body>"
                    b"<a href='/files/annual_report_2025.pdf'>Annual Report 2025</a>"
                    b"</body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/robots.txt":
                self.send_response(404)
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def do_HEAD(self) -> None:
            if self.path == "/files/annual_report_2025.pdf":
                self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Length", "1800000")
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()
            elif self.path == "/tiny.pdf":
                self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Length", "50000")
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), MockLKHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        resources = discover_domain_resources(
            domain="127.0.0.1",
            landing_url=f"http://127.0.0.1:{port}/",
            timeout_s=5.0,
            max_candidates=5,
        )
    finally:
        server.shutdown()
        server.server_close()

    urls = [r.resource_url for r in resources]
    assert not any("/admin/" in u for u in urls)
    suitable = [r for r in resources if r.suitable]
    assert len(suitable) == 1
    assert suitable[0].resource_url.endswith("/files/annual_report_2025.pdf")
    assert suitable[0].size_bytes == 1_800_000

    seed = SeedDomainConfig(domain="example.ac.lk", category="Universities (.ac.lk)")
    infra = DomainInfrastructureRecord(
        domain="example.ac.lk",
        inspected_at_utc="2026-12-15T05:00:00+00:00",
        category="Universities (.ac.lk)",
        reachable=True,
        hosting_provider="LEARN (Lanka Education and Research Network)",
        hosting_classification="LK_ASN_DIRECT",
    )
    target = build_promoted_target(seed, infra, resources)
    assert target is not None
    assert target.catalog_group == "Sri Lanka Local Destinations"
    assert target.domain == "example.ac.lk"

    cfg_file = tmp_path / "targets.yaml"
    cfg_file.write_text("targets: []\nsri_lanka_local_destinations:\n  group_name: Sri Lanka Local Destinations\n  targets: []\n", encoding="utf-8")
    mgr = TargetManager(cfg_file)
    assert mgr.upsert_sri_lanka_targets([target]) == 1
    loaded = mgr.load_targets()
    assert len(loaded) == 1
    assert loaded[0].domain == "example.ac.lk"


def test_export_sri_lanka_candidates_csv_and_seeds_loaded(tmp_path: Path) -> None:
    cfg_path = Path(__file__).resolve().parent.parent / "config" / "targets.yaml"
    seeds = TargetManager(cfg_path).load_sri_lanka_seeds()
    assert len(seeds) == 18
    assert {"archives.gov.lk", "pdn.ac.lk", "cse.lk", "e-thaksalawa.moe.gov.lk"}.issubset(
        {s.domain for s in seeds}
    )

    db_path = tmp_path / "lk.db"
    csv_path = tmp_path / "sri_lanka_candidates.csv"
    storage = MeasurementStorage(db_path)
    storage.save_domain_infrastructure(
        DomainInfrastructureRecord(
            domain="pdn.ac.lk",
            inspected_at_utc="2026-12-15T05:00:00+00:00",
            category="Universities (.ac.lk)",
            reachable=True,
            asn="AS38229",
            asn_org="LEARN",
            asn_country="LK",
            hosting_provider="LEARN (Lanka Education and Research Network)",
            hosting_classification="LK_ASN_DIRECT",
            hosting_evidence="AS38229 (LEARN)",
        )
    )
    storage.create_session("exp-lk-1", threshold_mbps=1.0)
    for _ in range(3):
        storage.save_measurement(
            MeasurementResult(
                session_id="exp-lk-1",
                timestamp_utc="2026-12-15T05:01:00+00:00",
                target_name="lk_pdn_ac_lk",
                category="Universities (.ac.lk)",
                provider="LEARN (Lanka Education and Research Network)",
                endpoint_type="sri_lanka_local_resource",
                catalog_group="Sri Lanka Local Destinations",
                domain="pdn.ac.lk",
                initial_url="https://pdn.ac.lk/report.pdf",
                final_url="https://pdn.ac.lk/report.pdf",
                initial_host="pdn.ac.lk",
                final_host="pdn.ac.lk",
                resolved_ip="192.248.41.10",
                dns_ips=["192.248.41.10"],
                cname_chain=[],
                dns_time_ms=10.0,
                tcp_connect_ms=15.0,
                tls_handshake_ms=30.0,
                ttfb_ms=40.0,
                download_time_s=6.0,
                total_time_s=6.1,
                bytes_downloaded=1_800_000,
                overall_mbps=2.4,
                steady_state_mbps=2.35,
                warmup_mbps=2.5,
                http_status=200,
                redirect_count=0,
                redirect_chain=[],
                content_type="application/pdf",
                content_length_header=1_800_000,
                classification=Classification.ABOVE_LIMIT,
                classification_reason="steady >= 1.25",
                error=None,
                transfer_complete=True,
                stop_reason="eof_complete",
            )
        )

    df = export_sri_lanka_candidates_csv(db_path, csv_path, min_repeats=3, threshold_mbps=1.0)
    assert csv_path.exists()
    read_back = pd.read_csv(csv_path)
    assert len(read_back) == 1
    row = read_back.iloc[0]
    assert row["domain"] == "pdn.ac.lk"
    assert row["classification"] == "POTENTIAL_EXCEPTION"
    assert int(row["completed_runs"]) == 3
    assert "HIGH_LOCAL_ASN_CANDIDATE" in str(row["evidence_confidence"])
    assert len(df) == 1

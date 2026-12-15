"""Unit tests for SQLite persistence and CSV export."""

from pathlib import Path

import pandas as pd

from core.models import Classification, MeasurementResult, RedirectHop
from database.storage import MeasurementStorage
from reports.exporter import export_measurements_csv


def _sample_result(
    target_name: str = "cloudflare_speed_3mb",
    classification: Classification = Classification.AT_OR_BELOW_LIMIT,
    error: str | None = None,
) -> MeasurementResult:
    return MeasurementResult(
        session_id="sess-001",
        timestamp_utc="2026-12-15T03:00:00+00:00",
        target_name=target_name,
        category="Cloud infrastructure",
        initial_url="https://speed.cloudflare.com/__down?bytes=3000000",
        final_url="https://speed.cloudflare.com/__down?bytes=3000000",
        initial_host="speed.cloudflare.com",
        final_host="speed.cloudflare.com",
        resolved_ip="104.16.132.229",
        dns_ips=["104.16.132.229"],
        cname_chain=[],
        dns_time_ms=10.2,
        tcp_connect_ms=14.5,
        tls_handshake_ms=28.1,
        ttfb_ms=42.0,
        download_time_s=10.0,
        total_time_s=10.1,
        bytes_downloaded=1_250_000,
        overall_mbps=1.0,
        steady_state_mbps=0.99,
        warmup_mbps=1.05,
        http_status=200 if error is None else None,
        redirect_count=1,
        redirect_chain=[RedirectHop(url="https://example.com", status_code=302, host="example.com")],
        content_type="application/octet-stream",
        content_length_header=3_000_000,
        classification=classification,
        classification_reason="test reason",
        error=error,
        threshold_mbps=1.0,
    )


def test_storage_verification_count_and_export(tmp_path: Path) -> None:
    db_path = tmp_path / "test_obs.db"
    csv_path = tmp_path / "out.csv"

    storage = MeasurementStorage(db_path)
    storage.create_session("sess-001", threshold_mbps=1.0, notes="unit test")

    storage.save_measurement(_sample_result())
    storage.save_measurement(
        _sample_result(classification=Classification.NETWORK_ERROR, error="Timeout")
    )
    storage.save_measurement(_sample_result())

    recent = storage.get_recent_measurements(limit=10)
    assert len(recent) == 3
    # Newest first: verification_count should be 2, 1 (error did not increment), 1
    assert [row["verification_count"] for row in recent] == [2, 1, 1]

    exported_count = export_measurements_csv(db_path, csv_path)
    assert exported_count == 3
    assert csv_path.exists()

    df = pd.read_csv(csv_path)
    assert len(df) == 3
    assert set(df["target_name"]) == {"cloudflare_speed_3mb"}

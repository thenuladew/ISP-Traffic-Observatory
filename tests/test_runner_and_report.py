"""Unit tests for AutomatedTestRunner, schema migration, and ranked CSV report."""

from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sqlite3
import threading

import pandas as pd

from core.models import Classification, MeasurementResult, RedirectHop, TargetConfig
from core.runner import AutomatedTestRunner
from database.storage import MeasurementStorage
from reports.exporter import export_ranked_candidates_csv


def _make_meas(
    target_name: str,
    provider: str,
    classification: Classification,
    steady_mbps: float | None,
    bytes_downloaded: int = 1_500_000,
    transfer_complete: bool = True,
    final_host: str = "cdn.example.net",
    resolved_ip: str = "203.0.113.10",
    redirect_count: int = 0,
) -> MeasurementResult:
    return MeasurementResult(
        session_id="exp-test-001",
        timestamp_utc="2026-12-15T04:00:00+00:00",
        target_name=target_name,
        category="Cloud infrastructure",
        provider=provider,
        endpoint_type="independent_speedtest",
        initial_url=f"https://{target_name}.example.com/file.bin",
        final_url=f"https://{final_host}/file.bin",
        initial_host=f"{target_name}.example.com",
        final_host=final_host,
        resolved_ip=resolved_ip,
        dns_ips=[resolved_ip],
        cname_chain=[],
        dns_time_ms=10.0,
        tcp_connect_ms=12.0,
        tls_handshake_ms=25.0,
        ttfb_ms=35.0,
        download_time_s=6.0,
        total_time_s=6.1,
        bytes_downloaded=bytes_downloaded,
        overall_mbps=steady_mbps or 0.05,
        steady_state_mbps=steady_mbps,
        warmup_mbps=steady_mbps,
        http_status=200 if classification != Classification.NETWORK_ERROR else None,
        redirect_count=redirect_count,
        redirect_chain=(
            [RedirectHop(url=f"https://{target_name}.example.com/file.bin", status_code=302, host=f"{target_name}.example.com")]
            if redirect_count
            else []
        ),
        content_type="application/octet-stream",
        content_length_header=3_000_000,
        classification=classification,
        classification_reason="test",
        error=None if transfer_complete else "ReadTimeout: stalled",
        threshold_mbps=1.0,
        transfer_complete=transfer_complete,
        stop_reason="max_duration_reached" if transfer_complete else "deadline_exceeded",
    )


def test_sqlite_migration_from_phase1_schema(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE measurements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                timestamp_utc TEXT NOT NULL,
                target_name TEXT NOT NULL,
                category TEXT NOT NULL,
                initial_url TEXT NOT NULL,
                final_url TEXT NOT NULL,
                initial_host TEXT NOT NULL,
                final_host TEXT NOT NULL,
                resolved_ip TEXT,
                dns_ips_json TEXT NOT NULL,
                cname_chain_json TEXT NOT NULL,
                dns_time_ms REAL,
                tcp_connect_ms REAL,
                tls_handshake_ms REAL,
                ttfb_ms REAL,
                download_time_s REAL NOT NULL,
                total_time_s REAL NOT NULL,
                bytes_downloaded INTEGER NOT NULL,
                overall_mbps REAL NOT NULL,
                steady_state_mbps REAL,
                warmup_mbps REAL,
                http_status INTEGER,
                redirect_count INTEGER NOT NULL,
                redirect_chain_json TEXT NOT NULL,
                content_type TEXT,
                content_length_header INTEGER,
                classification TEXT NOT NULL,
                classification_reason TEXT NOT NULL,
                error TEXT,
                threshold_mbps REAL NOT NULL,
                verification_count INTEGER NOT NULL DEFAULT 1
            )
            """
        )

    storage = MeasurementStorage(db_path)
    with sqlite3.connect(db_path) as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(measurements)").fetchall()}
    assert {"content_encoding", "accept_ranges", "transfer_encoding", "transfer_complete", "stop_reason", "provider", "endpoint_type"}.issubset(cols)
    assert storage.get_recent_measurements() == []


def test_automated_runner_shared_session_and_incomplete_preservation(tmp_path: Path) -> None:
    payload = b"Z" * 65_536

    class MixedHandler(BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", "3000000")
            self.end_headers()

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", "3000000")
            self.end_headers()
            self.wfile.write(payload)
            self.wfile.flush()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), MixedHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    db_path = tmp_path / "runner.db"
    storage = MeasurementStorage(db_path)
    runner = AutomatedTestRunner(
        storage=storage,
        delay_s=0.0,
        round_delay_s=0.0,
        concurrency=1,
    )
    target = TargetConfig(
        name="trunc_local",
        url=f"http://127.0.0.1:{port}/file.bin",
        category="Cloud infrastructure",
        provider="LocalTest",
        endpoint_type="independent_speedtest",
        max_bytes=3_000_000,
    )
    try:
        session_id, validations, results = runner.run(targets=[target], repeats=2)
    finally:
        server.shutdown()
        server.server_close()

    assert session_id.startswith("exp-")
    assert len(validations) == 1
    assert validations[0].preflight_accessible is True
    assert len(results) == 2
    assert all(r.session_id == session_id for r in results)
    assert all(r.classification == Classification.INCOMPLETE_TRANSFER for r in results)

    df = storage.get_all_measurements_df()
    assert len(df) == 2
    assert set(df["session_id"]) == {session_id}
    assert set(df["verification_count"]) == {0}


def test_ranked_report_excludes_incomplete_and_requires_repeats(tmp_path: Path) -> None:
    db_path = tmp_path / "rank.db"
    csv_path = tmp_path / "ranked.csv"
    storage = MeasurementStorage(db_path)
    storage.create_session("exp-test-001", threshold_mbps=1.0)

    # 1) Candidate with 3 qualified ABOVE_LIMIT runs -> POTENTIAL_EXCEPTION
    for ip in ("198.51.100.1", "198.51.100.2", "198.51.100.1"):
        storage.save_measurement(
            _make_meas(
                "fast_cdn",
                "FastCDN",
                Classification.ABOVE_LIMIT,
                steady_mbps=5.4,
                resolved_ip=ip,
                redirect_count=1,
            )
        )

    # 2) Candidate with only 1 ABOVE_LIMIT run + 2 INCOMPLETE_TRANSFER runs -> NEEDS_MORE_DATA
    storage.save_measurement(
        _make_meas("one_hit", "ProviderX", Classification.ABOVE_LIMIT, steady_mbps=8.0)
    )
    storage.save_measurement(
        _make_meas(
            "one_hit",
            "ProviderX",
            Classification.INCOMPLETE_TRANSFER,
            steady_mbps=None,
            bytes_downloaded=65_536,
            transfer_complete=False,
        )
    )
    storage.save_measurement(
        _make_meas(
            "one_hit",
            "ProviderX",
            Classification.INCOMPLETE_TRANSFER,
            steady_mbps=None,
            bytes_downloaded=81_920,
            transfer_complete=False,
        )
    )

    # 3) Candidate with only incomplete runs -> UNSTABLE_OR_INCOMPLETE
    for _ in range(3):
        storage.save_measurement(
            _make_meas(
                "stalled_host",
                "Cloudflare",
                Classification.INCOMPLETE_TRANSFER,
                steady_mbps=None,
                bytes_downloaded=65_536,
                transfer_complete=False,
            )
        )

    # 4) Candidate consistently <= 1 Mbps -> AT_OR_BELOW_LIMIT
    for _ in range(3):
        storage.save_measurement(
            _make_meas(
                "capped_host",
                "Hetzner",
                Classification.AT_OR_BELOW_LIMIT,
                steady_mbps=0.96,
            )
        )

    ranked_df = export_ranked_candidates_csv(db_path, csv_path, min_repeats=3, threshold_mbps=1.0)
    assert csv_path.exists()

    read_back = pd.read_csv(csv_path)
    assert list(read_back["target_name"]) == [
        "fast_cdn",
        "one_hit",
        "capped_host",
        "stalled_host",
    ]
    assert list(read_back["candidate_status"]) == [
        "POTENTIAL_EXCEPTION",
        "NEEDS_MORE_DATA",
        "AT_OR_BELOW_LIMIT",
        "UNSTABLE_OR_INCOMPLETE",
    ]
    fast_row = ranked_df.iloc[0]
    assert int(fast_row["qualified_runs"]) == 3
    assert int(fast_row["redirects_observed"]) == 1
    assert fast_row["resolved_ips"] == "198.51.100.1 | 198.51.100.2"

    one_hit_row = ranked_df.iloc[1]
    assert int(one_hit_row["qualified_runs"]) == 1
    assert int(one_hit_row["incomplete_runs"]) == 2

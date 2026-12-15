"""Unit tests for single-run measurement classification."""

from core.classifier import classify_measurement
from core.models import Classification, MeasurementResult


def _make_result(**overrides: object) -> MeasurementResult:
    base = dict(
        session_id="test-session",
        timestamp_utc="2026-12-15T03:00:00+00:00",
        target_name="sample_target",
        category="CDN providers",
        initial_url="https://example.com/file.bin",
        final_url="https://example.com/file.bin",
        initial_host="example.com",
        final_host="example.com",
        resolved_ip="93.184.216.34",
        dns_ips=["93.184.216.34"],
        cname_chain=[],
        dns_time_ms=12.5,
        tcp_connect_ms=15.0,
        tls_handshake_ms=30.0,
        ttfb_ms=45.0,
        download_time_s=10.0,
        total_time_s=10.1,
        bytes_downloaded=1_250_000,
        overall_mbps=1.0,
        steady_state_mbps=1.0,
        warmup_mbps=1.0,
        http_status=200,
        redirect_count=0,
        redirect_chain=[],
        content_type="application/octet-stream",
        content_length_header=1_250_000,
        classification=Classification.INCONCLUSIVE,
        classification_reason="",
        error=None,
        threshold_mbps=1.0,
    )
    base.update(overrides)
    return MeasurementResult(**base)  # type: ignore[arg-type]


def test_classify_network_error() -> None:
    res = _make_result(error="ConnectTimeout: timed out", http_status=None)
    cls, _ = classify_measurement(res)
    assert cls == Classification.NETWORK_ERROR


def test_classify_server_limited() -> None:
    res = _make_result(http_status=429, bytes_downloaded=0, download_time_s=0.1)
    cls, _ = classify_measurement(res)
    assert cls == Classification.SERVER_LIMITED


def test_classify_too_small_inconclusive() -> None:
    res = _make_result(
        bytes_downloaded=50_000,
        download_time_s=0.5,
        overall_mbps=0.8,
        steady_state_mbps=None,
    )
    cls, _ = classify_measurement(res)
    assert cls == Classification.INCONCLUSIVE


def test_classify_short_burst_inconclusive() -> None:
    res = _make_result(
        bytes_downloaded=1_000_000,
        download_time_s=2.5,
        overall_mbps=3.2,
        steady_state_mbps=None,
    )
    cls, _ = classify_measurement(res)
    assert cls == Classification.INCONCLUSIVE


def test_classify_margin_band_inconclusive() -> None:
    res = _make_result(overall_mbps=1.20, steady_state_mbps=1.20)
    cls, _ = classify_measurement(res)
    assert cls == Classification.INCONCLUSIVE


def test_classify_above_limit() -> None:
    res = _make_result(
        bytes_downloaded=3_000_000,
        download_time_s=6.0,
        overall_mbps=4.0,
        steady_state_mbps=3.8,
    )
    cls, _ = classify_measurement(res)
    assert cls == Classification.ABOVE_LIMIT


def test_classify_at_or_below_limit() -> None:
    res = _make_result(
        bytes_downloaded=1_250_000,
        download_time_s=10.0,
        overall_mbps=1.02,
        steady_state_mbps=0.98,
    )
    cls, _ = classify_measurement(res)
    assert cls == Classification.AT_OR_BELOW_LIMIT


def test_classify_incomplete_transfer_stalled_64kb() -> None:
    res = _make_result(
        http_status=200,
        bytes_downloaded=65_536,
        download_time_s=15.0,
        overall_mbps=0.035,
        steady_state_mbps=None,
        content_length_header=3_000_000,
        transfer_complete=False,
        stop_reason="deadline_exceeded",
        error="ReadTimeout: timed out",
    )
    cls, reason = classify_measurement(res)
    assert cls == Classification.INCOMPLETE_TRANSFER
    assert "65536 B" in reason


def test_classify_small_complete_transfer_long_duration_inconclusive() -> None:
    res = _make_result(
        bytes_downloaded=65_536,
        download_time_s=15.0,
        overall_mbps=0.035,
        steady_state_mbps=None,
        transfer_complete=True,
    )
    cls, _ = classify_measurement(res)
    assert cls == Classification.INCONCLUSIVE

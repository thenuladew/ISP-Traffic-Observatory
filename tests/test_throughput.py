"""Unit tests for throughput calculation and local HTTP measurement."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import threading

import pytest

from core.throughput import compute_throughput_metrics, measure_http_download


def test_compute_throughput_empty_and_zero() -> None:
    assert compute_throughput_metrics([]) == (0.0, None, None)
    assert compute_throughput_metrics([(0.0, 1000)]) == (0.0, None, None)


def test_compute_throughput_short_window_has_no_steady_state() -> None:
    samples = [(1.0, 250_000), (2.5, 500_000)]
    overall, warmup, steady = compute_throughput_metrics(samples, warmup_s=2.0)
    assert overall == pytest.approx(1.6, rel=1e-3)
    assert warmup is None
    assert steady is None


def test_compute_throughput_filters_initial_burst() -> None:
    # 2.0s warmup transfers 1,000,000 bytes (4.0 Mbps burst),
    # then 4.0s steady state transfers 500,000 bytes (1.0 Mbps).
    samples = [
        (1.0, 700_000),
        (2.0, 1_000_000),
        (4.0, 1_250_000),
        (6.0, 1_500_000),
    ]
    overall, warmup, steady = compute_throughput_metrics(samples, warmup_s=2.0)
    assert overall == pytest.approx(2.0, rel=1e-3)
    assert warmup == pytest.approx(4.0, rel=1e-3)
    assert steady == pytest.approx(1.0, rel=1e-3)


def test_measure_http_download_local_server_with_redirect() -> None:
    payload = b"A" * 64_000

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "/payload")
                self.end_headers()
            elif self.path == "/payload":
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        data = measure_http_download(
            url=f"http://127.0.0.1:{port}/start",
            max_bytes=1_000_000,
            max_duration_s=5.0,
        )
    finally:
        server.shutdown()
        server.server_close()

    assert data["error"] is None
    assert data["http_status"] == 200
    assert data["bytes_downloaded"] == len(payload)
    assert data["redirect_count"] == 1
    assert data["final_url"].endswith("/payload")
    assert data["peer_ip"] == "127.0.0.1"
    assert data["tcp_connect_ms"] is not None
    assert data["ttfb_ms"] is not None
    assert data["tls_handshake_ms"] is None
    assert data["transfer_complete"] is True
    assert data["stop_reason"] == "eof_complete"


def test_measure_http_download_stalled_after_64kb() -> None:
    chunk_64k = b"X" * 65_536
    release_stall = threading.Event()

    class StallingHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", "3000000")
            self.send_header("Accept-Ranges", "bytes")
            self.end_headers()
            try:
                self.wfile.write(chunk_64k)
                self.wfile.flush()
                release_stall.wait(timeout=10.0)
            except OSError:
                pass

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), StallingHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        data = measure_http_download(
            url=f"http://127.0.0.1:{port}/stalled",
            max_bytes=3_000_000,
            max_duration_s=1.5,
            read_timeout_s=5.0,
        )
    finally:
        release_stall.set()
        server.shutdown()
        server.server_close()

    assert data["http_status"] == 200
    assert data["bytes_downloaded"] == 65_536
    assert data["content_length_header"] == 3_000_000
    assert data["accept_ranges"] == "bytes"
    assert data["transfer_complete"] is False
    assert data["stop_reason"] in ("deadline_exceeded", "read_timeout")
    assert data["download_time_s"] < 2.5
    assert data["overall_mbps"] > 0.0
    assert data["error"] is not None


def test_measure_http_download_truncated_eof() -> None:
    chunk_64k = b"Y" * 65_536

    class TruncatedHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", "3000000")
            self.end_headers()
            self.wfile.write(chunk_64k)
            self.wfile.flush()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), TruncatedHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        data = measure_http_download(
            url=f"http://127.0.0.1:{port}/truncated",
            max_bytes=3_000_000,
            max_duration_s=5.0,
        )
    finally:
        server.shutdown()
        server.server_close()

    assert data["http_status"] == 200
    assert data["bytes_downloaded"] == 65_536
    assert data["content_length_header"] == 3_000_000
    assert data["transfer_complete"] is False
    assert data["stop_reason"] == "eof_truncated"

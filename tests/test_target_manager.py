"""Unit tests for TargetManager and pre-flight URL validation."""

from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import threading

from core.models import TargetConfig
from core.target_manager import TargetManager, validate_target_preflight


def test_load_and_filter_targets_yaml() -> None:
    cfg_path = Path(__file__).resolve().parent.parent / "config" / "targets.yaml"
    mgr = TargetManager(cfg_path)
    targets = mgr.load_targets()

    assert len(targets) >= 16
    providers = {t.provider for t in targets}
    assert {"Cloudflare", "Tele2", "OVH", "Hetzner"}.issubset(providers)

    speedtests = mgr.filter_targets(targets, endpoint_type="independent_speedtest")
    assert {t.provider for t in speedtests} == {"Cloudflare", "Tele2", "OVH", "Hetzner"}
    assert all(t.max_bytes == 3_000_000 for t in speedtests)

    hetzner_only = mgr.filter_targets(targets, provider="hetzner")
    assert len(hetzner_only) == 1
    assert hetzner_only[0].name == "hetzner_nbg1_100mb"


def test_preflight_validation_head_range_fallback_and_404() -> None:
    class ValidationHandler(BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:
            if self.path == "/ok":
                self.send_response(200)
                self.send_header("Content-Length", "3000000")
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()
            elif self.path == "/no-head":
                self.send_response(405)
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def do_GET(self) -> None:
            if self.path == "/no-head":
                self.send_response(206)
                self.send_header("Content-Range", "bytes 0-0/1250000")
                self.send_header("Content-Length", "1")
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()
                self.wfile.write(b"x")
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), ValidationHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res_ok = validate_target_preflight(
            TargetConfig(name="ok_ep", url=f"http://127.0.0.1:{port}/ok", category="Test")
        )
        res_range = validate_target_preflight(
            TargetConfig(name="range_ep", url=f"http://127.0.0.1:{port}/no-head", category="Test")
        )
        res_404 = validate_target_preflight(
            TargetConfig(name="bad_ep", url=f"http://127.0.0.1:{port}/missing", category="Test")
        )
    finally:
        server.shutdown()
        server.server_close()

    assert res_ok.preflight_accessible is True
    assert res_ok.preflight_method == "HEAD"
    assert res_ok.content_length == 3_000_000
    assert "does not guarantee" in res_ok.note

    assert res_range.preflight_accessible is True
    assert res_range.preflight_method == "GET_RANGE"
    assert res_range.http_status == 206
    assert res_range.content_length == 1_250_000

    assert res_404.preflight_accessible is False
    assert res_404.http_status == 404

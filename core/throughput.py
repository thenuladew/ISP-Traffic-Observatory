"""HTTP/HTTPS download throughput and layer-by-layer timing engine."""

import time
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

import httpx

from core.models import RedirectHop

REDIRECT_STATUSES = {301, 302, 303, 307, 308}
USER_AGENT = "SLT-Traffic-Observatory/0.1 (Network Measurement Research)"


def compute_throughput_metrics(
    samples: list[tuple[float, int]],
    warmup_s: float = 2.0,
) -> tuple[float, Optional[float], Optional[float]]:
    """Compute (overall_mbps, warmup_mbps, steady_state_mbps) from (elapsed_s, bytes) samples."""
    if not samples:
        return 0.0, None, None

    last_t, last_bytes = samples[-1]
    if last_t <= 0.0:
        return 0.0, None, None

    overall_mbps = (last_bytes * 8.0) / (last_t * 1_000_000.0)
    if last_t < warmup_s + 2.0:
        return round(overall_mbps, 4), None, None

    warmup_sample: Optional[tuple[float, int]] = None
    for t_s, cum_bytes in samples:
        if t_s >= warmup_s:
            warmup_sample = (t_s, cum_bytes)
            break

    if warmup_sample is None:
        return round(overall_mbps, 4), None, None

    t_w, b_w = warmup_sample
    warmup_mbps = (b_w * 8.0) / (t_w * 1_000_000.0) if t_w > 0.0 else 0.0
    steady_dt = last_t - t_w
    if steady_dt < 2.0:
        return round(overall_mbps, 4), round(warmup_mbps, 4), None

    steady_bytes = max(0, last_bytes - b_w)
    steady_state_mbps = (steady_bytes * 8.0) / (steady_dt * 1_000_000.0)
    return round(overall_mbps, 4), round(warmup_mbps, 4), round(steady_state_mbps, 4)


def _extract_socket(info: dict[str, Any]) -> Any:
    """Safely extract underlying socket from an httpcore stream object."""
    try:
        stream = info.get("return_value")
        if stream is None:
            return None
        return stream.get_extra_info("socket")
    except Exception:
        return None


def _extract_peer_ip(sock: Any) -> Optional[str]:
    """Safely extract remote peer IP from a socket."""
    try:
        if sock is None:
            return None
        peer = sock.getpeername()
        if peer and len(peer) >= 1:
            return str(peer[0])
    except Exception:
        return None
    return None


def _parse_content_length(value: Optional[str]) -> Optional[int]:
    """Parse Content-Length header safely."""
    if not value:
        return None
    try:
        parsed = int(value.strip())
        return parsed if parsed >= 0 else None
    except ValueError:
        return None


def measure_http_download(
    url: str,
    max_bytes: int = 3_000_000,
    max_duration_s: float = 15.0,
    connect_timeout_s: float = 10.0,
    read_timeout_s: float = 10.0,
    warmup_s: float = 2.0,
    max_redirects: int = 5,
) -> dict[str, Any]:
    """Execute a controlled HTTP/HTTPS GET download and capture layer timings."""
    overall_start = time.perf_counter()
    current_url = url
    redirect_chain: list[RedirectHop] = []

    timings: dict[str, Optional[float]] = {
        "tcp_connect_ms": None,
        "tls_handshake_ms": None,
        "ttfb_ms": None,
    }
    marks: dict[str, float] = {}
    peer_ip: Optional[str] = None
    active_socket: Any = None

    def reset_hop_trace() -> None:
        nonlocal peer_ip, active_socket
        timings["tcp_connect_ms"] = None
        timings["tls_handshake_ms"] = None
        timings["ttfb_ms"] = None
        marks.clear()
        peer_ip = None
        active_socket = None

    def trace_cb(event_name: str, info: dict[str, Any]) -> None:
        nonlocal peer_ip, active_socket
        now = time.perf_counter()
        if event_name == "connection.connect_tcp.started":
            marks["tcp_start"] = now
        elif event_name == "connection.connect_tcp.complete":
            if "tcp_start" in marks:
                timings["tcp_connect_ms"] = round((now - marks["tcp_start"]) * 1000.0, 3)
            sock = _extract_socket(info)
            if sock is not None:
                active_socket = sock
                extracted = _extract_peer_ip(sock)
                if extracted:
                    peer_ip = extracted
        elif event_name == "connection.start_tls.started":
            marks["tls_start"] = now
        elif event_name == "connection.start_tls.complete":
            if "tls_start" in marks:
                timings["tls_handshake_ms"] = round((now - marks["tls_start"]) * 1000.0, 3)
            sock = _extract_socket(info)
            if sock is not None:
                active_socket = sock
        elif event_name == "http11.send_request_headers.started":
            marks["req_start"] = now
        elif event_name == "http11.receive_response_headers.complete":
            if "req_start" in marks:
                timings["ttfb_ms"] = round((now - marks["req_start"]) * 1000.0, 3)

    def _update_socket_deadline(dl_start: float) -> None:
        if active_socket is None:
            return
        remaining = max_duration_s - (time.perf_counter() - dl_start)
        try:
            active_socket.settimeout(max(0.05, remaining))
        except Exception:
            pass

    headers = {
        "Accept-Encoding": "identity",
        "Connection": "close",
        "User-Agent": USER_AGENT,
    }
    effective_read_timeout = min(read_timeout_s, max_duration_s)
    timeout = httpx.Timeout(
        connect=connect_timeout_s,
        read=effective_read_timeout,
        write=10.0,
        pool=10.0,
    )

    http_status: Optional[int] = None
    content_type: Optional[str] = None
    content_length_header: Optional[int] = None
    content_encoding: Optional[str] = None
    accept_ranges: Optional[str] = None
    transfer_encoding: Optional[str] = None
    bytes_downloaded = 0
    download_time_s = 0.0
    overall_mbps = 0.0
    warmup_mbps: Optional[float] = None
    steady_state_mbps: Optional[float] = None
    transfer_complete = False
    stop_reason = ""
    error: Optional[str] = None

    try:
        with httpx.Client(follow_redirects=False, http2=False, timeout=timeout) as client:
            for hop_idx in range(max_redirects + 1):
                reset_hop_trace()
                with client.stream(
                    "GET",
                    current_url,
                    headers=headers,
                    extensions={"trace": trace_cb},
                ) as response:
                    http_status = response.status_code
                    content_type = response.headers.get("content-type")
                    content_length_header = _parse_content_length(
                        response.headers.get("content-length")
                    )
                    content_encoding = response.headers.get("content-encoding")
                    accept_ranges = response.headers.get("accept-ranges")
                    transfer_encoding = response.headers.get("transfer-encoding")

                    if http_status in REDIRECT_STATUSES:
                        location = response.headers.get("location")
                        if not location:
                            error = f"Redirect {http_status} without Location header"
                            stop_reason = "redirect_error"
                            break
                        if hop_idx >= max_redirects:
                            error = f"Exceeded maximum redirects ({max_redirects})"
                            stop_reason = "redirect_error"
                            break
                        next_url = urljoin(current_url, location)
                        redirect_chain.append(
                            RedirectHop(
                                url=current_url,
                                status_code=http_status,
                                host=urlparse(current_url).hostname or "",
                            )
                        )
                        current_url = next_url
                        continue

                    if http_status >= 400:
                        stop_reason = f"http_{http_status}"
                        break

                    samples: list[tuple[float, int]] = []
                    dl_start = time.perf_counter()
                    last_sample_t = 0.0
                    _update_socket_deadline(dl_start)

                    try:
                        for chunk in response.iter_raw(chunk_size=16384):
                            if not chunk:
                                continue
                            bytes_downloaded += len(chunk)
                            dl_elapsed = time.perf_counter() - dl_start
                            if dl_elapsed - last_sample_t >= 0.25:
                                samples.append((dl_elapsed, bytes_downloaded))
                                last_sample_t = dl_elapsed
                            if bytes_downloaded >= max_bytes:
                                stop_reason = "max_bytes_reached"
                                transfer_complete = True
                                break
                            if dl_elapsed >= max_duration_s:
                                stop_reason = "max_duration_reached"
                                transfer_complete = True
                                break
                            _update_socket_deadline(dl_start)
                        else:
                            if (
                                content_length_header is not None
                                and bytes_downloaded < content_length_header
                            ):
                                stop_reason = "eof_truncated"
                                transfer_complete = False
                            else:
                                stop_reason = "eof_complete"
                                transfer_complete = True
                    except (httpx.ReadTimeout, TimeoutError) as exc:
                        dl_elapsed = time.perf_counter() - dl_start
                        stop_reason = (
                            "deadline_exceeded"
                            if dl_elapsed >= max_duration_s - 0.1
                            else "read_timeout"
                        )
                        transfer_complete = False
                        error = f"{type(exc).__name__}: {exc}"
                    except (httpx.HTTPError, OSError) as exc:
                        if (
                            isinstance(exc, httpx.RemoteProtocolError)
                            and content_length_header is not None
                            and bytes_downloaded < content_length_header
                        ):
                            stop_reason = "eof_truncated"
                        else:
                            stop_reason = "stream_error"
                        transfer_complete = False
                        error = f"{type(exc).__name__}: {exc}"

                    download_time_s = round(time.perf_counter() - dl_start, 4)
                    if download_time_s > 0.0 and (
                        not samples or samples[-1][0] < download_time_s
                    ):
                        samples.append((download_time_s, bytes_downloaded))

                    overall_mbps, warmup_mbps, steady_state_mbps = compute_throughput_metrics(
                        samples,
                        warmup_s=warmup_s,
                    )
                    break

    except (httpx.HTTPError, OSError) as exc:
        stop_reason = stop_reason or "request_error"
        transfer_complete = False
        error = f"{type(exc).__name__}: {exc}"

    total_time_s = round(time.perf_counter() - overall_start, 4)

    return {
        "final_url": current_url,
        "final_host": urlparse(current_url).hostname or "",
        "peer_ip": peer_ip,
        "tcp_connect_ms": timings["tcp_connect_ms"],
        "tls_handshake_ms": timings["tls_handshake_ms"],
        "ttfb_ms": timings["ttfb_ms"],
        "download_time_s": download_time_s,
        "total_time_s": total_time_s,
        "bytes_downloaded": bytes_downloaded,
        "overall_mbps": overall_mbps,
        "warmup_mbps": warmup_mbps,
        "steady_state_mbps": steady_state_mbps,
        "http_status": http_status,
        "redirect_count": len(redirect_chain),
        "redirect_chain": redirect_chain,
        "content_type": content_type,
        "content_length_header": content_length_header,
        "content_encoding": content_encoding,
        "accept_ranges": accept_ranges,
        "transfer_encoding": transfer_encoding,
        "transfer_complete": transfer_complete,
        "stop_reason": stop_reason,
        "error": error,
    }

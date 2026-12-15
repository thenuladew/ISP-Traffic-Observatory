"""Single-run measurement classification logic."""

from core.models import Classification, MeasurementResult


def classify_measurement(
    result: MeasurementResult,
    threshold_mbps: float = 1.0,
    above_margin: float = 1.25,
    below_margin: float = 1.15,
    min_bytes: int = 256_000,
    min_duration_s: float = 2.0,
) -> tuple[Classification, str]:
    """Classify a measurement relative to the reference threshold with burst guards."""
    if result.http_status is None:
        reason = result.error or "No HTTP status received"
        return Classification.NETWORK_ERROR, reason

    if result.http_status >= 400:
        return (
            Classification.SERVER_LIMITED,
            f"HTTP {result.http_status} returned by server",
        )

    if not result.transfer_complete:
        expected_note = (
            f" (expected {result.content_length_header} B)"
            if result.content_length_header is not None
            else ""
        )
        return (
            Classification.INCOMPLETE_TRANSFER,
            (
                f"Incomplete transfer ({result.stop_reason or 'interrupted'}): "
                f"{result.bytes_downloaded} B in {result.download_time_s:.2f}s"
                f"{expected_note}"
            ),
        )

    if result.error:
        return Classification.NETWORK_ERROR, result.error

    if result.bytes_downloaded < min_bytes:
        return (
            Classification.INCONCLUSIVE,
            (
                f"Downloaded only {result.bytes_downloaded} B "
                f"(< {min_bytes} B minimum) in {result.download_time_s:.2f}s"
            ),
        )

    metric = (
        result.steady_state_mbps
        if result.steady_state_mbps is not None
        else result.overall_mbps
    )
    metric_label = "steady-state" if result.steady_state_mbps is not None else "overall"

    above_cutoff = threshold_mbps * above_margin
    below_cutoff = threshold_mbps * below_margin

    if metric >= above_cutoff:
        if result.steady_state_mbps is None and result.download_time_s < 4.0:
            return (
                Classification.INCONCLUSIVE,
                (
                    f"High {metric_label} throughput ({metric:.2f} Mbps) observed only "
                    f"over {result.download_time_s:.2f}s burst window"
                ),
            )
        return (
            Classification.ABOVE_LIMIT,
            (
                f"{metric_label.capitalize()} throughput {metric:.2f} Mbps >= "
                f"{above_cutoff:.2f} Mbps cutoff (ref {threshold_mbps:.2f} Mbps)"
            ),
        )

    if metric <= below_cutoff:
        return (
            Classification.AT_OR_BELOW_LIMIT,
            (
                f"{metric_label.capitalize()} throughput {metric:.2f} Mbps <= "
                f"{below_cutoff:.2f} Mbps cutoff (ref {threshold_mbps:.2f} Mbps)"
            ),
        )

    return (
        Classification.INCONCLUSIVE,
        (
            f"{metric_label.capitalize()} throughput {metric:.2f} Mbps lies in "
            f"margin band ({below_cutoff:.2f}-{above_cutoff:.2f} Mbps)"
        ),
    )

"""Automated multi-round measurement runner with pre-flight validation."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import time
from typing import Callable, Optional
import uuid

from core.collector import measure_target
from core.models import MeasurementResult, TargetConfig, TargetValidationResult
from core.target_manager import validate_target_preflight
from database.storage import MeasurementStorage


def _new_experiment_session_id() -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"exp-{ts}-{uuid.uuid4().hex[:6]}"


class AutomatedTestRunner:
    """Runs bounded, repeatable measurement rounds and persists all outcomes."""

    def __init__(
        self,
        storage: MeasurementStorage,
        threshold_mbps: float = 1.0,
        default_max_bytes: int = 3_000_000,
        default_max_duration_s: float = 15.0,
        delay_s: float = 2.0,
        round_delay_s: float = 10.0,
        concurrency: int = 1,
    ) -> None:
        self.storage = storage
        self.threshold_mbps = threshold_mbps
        self.default_max_bytes = default_max_bytes
        self.default_max_duration_s = default_max_duration_s
        self.delay_s = max(0.0, delay_s)
        self.round_delay_s = max(0.0, round_delay_s)
        self.concurrency = max(1, min(int(concurrency), 3))

    def _effective_bounds(self, target: TargetConfig) -> tuple[int, float]:
        max_bytes = (
            min(target.max_bytes, self.default_max_bytes)
            if target.max_bytes is not None
            else self.default_max_bytes
        )
        max_duration_s = (
            min(target.max_duration_s, self.default_max_duration_s)
            if target.max_duration_s is not None
            else self.default_max_duration_s
        )
        return max_bytes, max_duration_s

    def run(
        self,
        targets: list[TargetConfig],
        repeats: int = 1,
        skip_validation: bool = False,
        notes: str = "",
        on_validation: Optional[Callable[[TargetValidationResult], None]] = None,
        on_measurement: Optional[Callable[[int, int, int, MeasurementResult], None]] = None,
    ) -> tuple[str, list[TargetValidationResult], list[MeasurementResult]]:
        """Execute pre-flight validation and N interleaved measurement rounds."""
        session_id = _new_experiment_session_id()
        self.storage.create_session(
            session_id=session_id,
            threshold_mbps=self.threshold_mbps,
            notes=notes,
        )

        validation_results: list[TargetValidationResult] = []
        active_targets: list[TargetConfig] = []

        if skip_validation:
            active_targets = list(targets)
        else:
            for target in targets:
                vres = validate_target_preflight(target)
                validation_results.append(vres)
                if on_validation is not None:
                    on_validation(vres)
                if vres.preflight_accessible:
                    active_targets.append(target)

        all_results: list[MeasurementResult] = []
        total_rounds = max(1, int(repeats))

        if not active_targets:
            return session_id, validation_results, all_results

        for round_idx in range(1, total_rounds + 1):
            if self.concurrency == 1:
                for idx, target in enumerate(active_targets, start=1):
                    max_bytes, max_duration_s = self._effective_bounds(target)
                    res = measure_target(
                        target=target,
                        session_id=session_id,
                        max_bytes=max_bytes,
                        max_duration_s=max_duration_s,
                        threshold_mbps=self.threshold_mbps,
                    )
                    self.storage.save_measurement(res)
                    all_results.append(res)
                    if on_measurement is not None:
                        on_measurement(round_idx, idx, len(active_targets), res)
                    if idx < len(active_targets) and self.delay_s > 0:
                        time.sleep(self.delay_s)
            else:
                with ThreadPoolExecutor(max_workers=self.concurrency) as pool:
                    future_map = {}
                    for idx, target in enumerate(active_targets, start=1):
                        max_bytes, max_duration_s = self._effective_bounds(target)
                        fut = pool.submit(
                            measure_target,
                            target=target,
                            session_id=session_id,
                            max_bytes=max_bytes,
                            max_duration_s=max_duration_s,
                            threshold_mbps=self.threshold_mbps,
                        )
                        future_map[fut] = idx

                    for fut in as_completed(future_map):
                        idx = future_map[fut]
                        res = fut.result()
                        self.storage.save_measurement(res)
                        all_results.append(res)
                        if on_measurement is not None:
                            on_measurement(round_idx, idx, len(active_targets), res)

            if round_idx < total_rounds and self.round_delay_s > 0:
                time.sleep(self.round_delay_s)

        return session_id, validation_results, all_results

"""Command-line entry point for SLT Traffic Observatory (Phase 1)."""

import argparse
from datetime import datetime, timezone
import math
from pathlib import Path
import sys
from typing import Optional
from urllib.parse import urlparse
import uuid

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.comparative import build_matched_cohort_comparisons, summarize_cohorts
from core.collector import measure_target
from core.international_discovery import (
    promote_international_candidate,
    validate_or_discover_international_candidate,
)
from core.local_discovery import (
    build_promoted_target,
    discover_domain_resources,
    inspect_domain_infrastructure,
)
from core.models import MeasurementResult, TargetConfig, TargetValidationResult
from core.runner import AutomatedTestRunner
from core.target_manager import TargetManager, validate_target_preflight
from database.storage import MeasurementStorage
from reports.exporter import (
    ReportFilter,
    export_combined_report_csv,
    export_international_candidates_csv,
    export_measurements_csv,
    export_ranked_candidates_csv,
    export_sri_lanka_candidates_csv,
)


def _new_session_id() -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    short_uid = uuid.uuid4().hex[:6]
    return f"{ts}-{short_uid}"


def _fmt_num(value: Optional[float], decimals: int = 2, suffix: str = "") -> str:
    if value is None:
        return "-"
    return f"{value:.{decimals}f}{suffix}"


def _print_single_result(result: MeasurementResult) -> None:
    print("-" * 72)
    print(f"Target        : {result.target_name} ({result.category})")
    print(f"Initial URL   : {result.initial_url}")
    if result.final_url != result.initial_url:
        print(f"Final URL     : {result.final_url} (redirects: {result.redirect_count})")
    print(f"Resolved IP   : {result.resolved_ip or '-'} (DNS IPs: {', '.join(result.dns_ips) or '-'})")
    if result.cname_chain:
        print(f"CNAME Chain   : {' -> '.join(result.cname_chain)}")
    print(
        f"Timings (ms)  : DNS={_fmt_num(result.dns_time_ms, 1)} | "
        f"TCP={_fmt_num(result.tcp_connect_ms, 1)} | "
        f"TLS={_fmt_num(result.tls_handshake_ms, 1)} | "
        f"TTFB={_fmt_num(result.ttfb_ms, 1)}"
    )
    print(
        f"Transfer      : {result.bytes_downloaded} B in {result.download_time_s:.2f}s "
        f"(total {result.total_time_s:.2f}s) | HTTP {result.http_status or '-'} | "
        f"complete={result.transfer_complete} ({result.stop_reason or '-'})"
    )
    print(
        f"Headers       : Content-Length={result.content_length_header or '-'} | "
        f"Type={result.content_type or '-'} | "
        f"Encoding={result.content_encoding or '-'} | "
        f"Ranges={result.accept_ranges or '-'} | "
        f"TE={result.transfer_encoding or '-'}"
    )
    print(
        f"Throughput    : overall={result.overall_mbps:.3f} Mbps | "
        f"steady={_fmt_num(result.steady_state_mbps, 3, ' Mbps')} | "
        f"warmup={_fmt_num(result.warmup_mbps, 3, ' Mbps')}"
    )
    print(f"Classification: {result.classification.value} -- {result.classification_reason}")
    if result.error:
        print(f"Error         : {result.error}")


def _print_summary_table(results: list[MeasurementResult]) -> None:
    print("")
    header = (
        f"{'Target':<22} {'Category':<21} {'Status':<6} "
        f"{'Bytes':>9} {'Overall':>8} {'Steady':>8} {'Class':<18}"
    )
    print(header)
    print("=" * len(header))
    for r in results:
        status_str = str(r.http_status) if r.http_status is not None else "-"
        steady_str = f"{r.steady_state_mbps:.2f}" if r.steady_state_mbps is not None else "-"
        print(
            f"{r.target_name[:22]:<22} {r.category[:21]:<21} {status_str:<6} "
            f"{r.bytes_downloaded:>9} {r.overall_mbps:>8.2f} {steady_str:>8} "
            f"{r.classification.value:<18}"
        )


def cmd_measure(args: argparse.Namespace) -> int:
    parsed = urlparse(args.url)
    target_name = args.name or (parsed.hostname or "custom_target")
    target = TargetConfig(
        name=target_name,
        url=args.url,
        category=args.category,
    )
    session_id = _new_session_id()
    result = measure_target(
        target=target,
        session_id=session_id,
        max_bytes=args.max_bytes,
        max_duration_s=args.max_duration,
        threshold_mbps=args.threshold,
    )
    _print_single_result(result)

    if not args.no_save:
        storage = MeasurementStorage(Path(args.db))
        storage.create_session(session_id, threshold_mbps=args.threshold, notes="single measure")
        row_id = storage.save_measurement(result)
        print(f"Saved measurement id={row_id} to {args.db}")
    return 0


def _load_filtered_targets(args: argparse.Namespace) -> Optional[list[TargetConfig]]:
    config_path = Path(args.config)
    if not config_path.exists():
        print(f"Error: config file not found: {config_path}", file=sys.stderr)
        return None
    mgr = TargetManager(config_path)
    targets = mgr.load_targets()
    return mgr.filter_targets(
        targets,
        category=getattr(args, "category", None),
        provider=getattr(args, "provider", None),
        endpoint_type=getattr(args, "endpoint_type", None),
        catalog_group=getattr(args, "group", None),
        domain=getattr(args, "domain", None),
    )


def cmd_targets_list(args: argparse.Namespace) -> int:
    targets = _load_filtered_targets(args)
    if targets is None:
        return 1
    if not targets:
        print("No enabled targets matched the selection.")
        return 0

    header = (
        f"{'Name':<22} {'Provider':<16} {'Type':<21} {'Category':<21} {'MaxB':>8} {'URL'}"
    )
    print(header)
    print("=" * 108)
    for t in targets:
        max_b = str(t.max_bytes) if t.max_bytes is not None else "-"
        print(
            f"{t.name[:22]:<22} {t.provider[:16]:<16} {t.endpoint_type[:21]:<21} "
            f"{t.category[:21]:<21} {max_b:>8} {t.url}"
        )
    return 0


def cmd_targets_validate(args: argparse.Namespace) -> int:
    targets = _load_filtered_targets(args)
    if targets is None:
        return 1
    if not targets:
        print("No enabled targets matched the selection.")
        return 0

    print("Pre-flight reachability check (HEAD/Range only; does not prove GET download):")
    header = (
        f"{'Name':<22} {'Method':<9} {'Status':<6} {'Access':<6} "
        f"{'ContentLen':>10} {'FinalHost':<24} {'IP'}"
    )
    print(header)
    print("=" * 100)
    for t in targets:
        v = validate_target_preflight(t, timeout_s=args.timeout)
        status_s = str(v.http_status) if v.http_status is not None else "-"
        acc_s = "OK" if v.preflight_accessible else "FAIL"
        cl_s = str(v.content_length) if v.content_length is not None else "-"
        print(
            f"{v.target_name[:22]:<22} {v.preflight_method:<9} {status_s:<6} "
            f"{acc_s:<6} {cl_s:>10} {v.final_host[:24]:<24} {v.resolved_ip or '-'}"
        )
        if v.error:
            print(f"  -> {v.error}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    targets = _load_filtered_targets(args)
    if targets is None:
        return 1
    if not targets:
        print("No enabled targets matched the selection.")
        return 1

    if args.concurrency > 1:
        print(
            f"Warning: concurrency={args.concurrency} splits bandwidth on a 1 Mbps link "
            "and may distort throughput readings.",
            file=sys.stderr,
        )

    storage = MeasurementStorage(Path(args.db))
    runner = AutomatedTestRunner(
        storage=storage,
        threshold_mbps=args.threshold,
        default_max_bytes=args.max_bytes,
        default_max_duration_s=args.max_duration,
        delay_s=args.delay,
        round_delay_s=args.round_delay,
        concurrency=args.concurrency,
    )

    def _on_val(v: TargetValidationResult) -> None:
        flag = "OK" if v.preflight_accessible else f"SKIP ({v.error or v.http_status})"
        print(f"  [preflight] {v.target_name} ({v.preflight_method}) -> {flag}")

    def _on_meas(rnd: int, idx: int, total: int, res: MeasurementResult) -> None:
        print(f"[round {rnd}/{args.repeats} | {idx}/{total}] {res.target_name}")
        _print_single_result(res)

    print(
        f"Starting automated run ({len(targets)} target(s), repeats={args.repeats}, "
        f"concurrency={runner.concurrency}, ref={args.threshold:.2f} Mbps)"
    )
    session_id, _, results = runner.run(
        targets=targets,
        repeats=args.repeats,
        skip_validation=args.skip_validation,
        notes=args.notes or "",
        on_validation=_on_val,
        on_measurement=_on_meas,
    )

    if results:
        _print_summary_table(results)
    print(f"\nExperiment session {session_id} saved ({len(results)} measurement(s)) to {args.db}")
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    storage = MeasurementStorage(Path(args.db))
    rows = storage.get_recent_measurements(limit=args.limit)
    if not rows:
        print("No measurements recorded yet.")
        return 0

    header = (
        f"{'ID':>4} {'Timestamp (UTC)':<20} {'Target':<20} "
        f"{'Overall':>8} {'Steady':>8} {'VCnt':>4} {'Class':<18}"
    )
    print(header)
    print("=" * len(header))
    for row in rows:
        ts = str(row["timestamp_utc"])[:19]
        steady = f"{row['steady_state_mbps']:.2f}" if row["steady_state_mbps"] is not None else "-"
        print(
            f"{row['id']:>4} {ts:<20} {str(row['target_name'])[:20]:<20} "
            f"{row['overall_mbps']:>8.2f} {steady:>8} {row['verification_count']:>4} "
            f"{str(row['classification']):<18}"
        )
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    count = export_measurements_csv(Path(args.db), Path(args.out))
    print(f"Exported {count} measurement row(s) to {args.out}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    df = export_ranked_candidates_csv(
        db_path=Path(args.db),
        output_path=Path(args.out),
        min_repeats=args.min_repeats,
        threshold_mbps=args.threshold,
        min_bytes=args.min_bytes,
    )
    if df.empty:
        print("No measurements in database yet; wrote empty ranked CSV.")
        return 0

    header = (
        f"{'Target':<22} {'Provider':<14} {'Status':<22} "
        f"{'Qual/Tot':>8} {'Incomp':>6} {'Above':>5} {'MedSteady':>10}"
    )
    print(header)
    print("=" * len(header))
    for _, row in df.iterrows():
        val = row["median_steady_mbps"]
        med = f"{float(val):.3f}" if val is not None and not (isinstance(val, float) and math.isnan(val)) else "-"
        qt = f"{int(row['qualified_runs'])}/{int(row['total_runs'])}"
        print(
            f"{str(row['target_name'])[:22]:<22} {str(row['provider'])[:14]:<14} "
            f"{str(row['candidate_status'])[:22]:<22} {qt:>8} "
            f"{int(row['incomplete_runs']):>6} {int(row['above_limit_runs']):>5} {med:>10}"
        )
    print(f"\nRanked candidate report saved to {args.out}")
    return 0


def cmd_srilanka_discover(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    if not config_path.exists():
        print(f"Error: config file not found: {config_path}", file=sys.stderr)
        return 1

    mgr = TargetManager(config_path)
    seeds = mgr.load_sri_lanka_seeds()
    if args.domain:
        wanted = args.domain.strip().lower()
        seeds = [s for s in seeds if wanted in s.domain.lower()]

    if not seeds:
        print("No Sri Lanka seed domains matched selection.")
        return 0

    storage = MeasurementStorage(Path(args.db))
    promoted_targets: list[TargetConfig] = []

    print(f"Inspecting {len(seeds)} Sri Lanka seed domain(s)...")
    for idx, seed in enumerate(seeds, start=1):
        print(f"[{idx}/{len(seeds)}] {seed.domain} ({seed.category})")
        infra = inspect_domain_infrastructure(
            domain=seed.domain,
            category=seed.category,
            timeout_s=args.timeout,
        )
        storage.save_domain_infrastructure(infra)

        print(
            f"  Reachable={infra.reachable} | IP={infra.connected_peer_ip or '-'} | "
            f"ASN={infra.asn or '-'} | Class={infra.hosting_classification} | "
            f"Provider={infra.hosting_provider}"
        )
        if infra.cname_chain:
            print(f"  CNAMEs   : {', '.join(infra.cname_chain)}")
        if infra.cdn_indicators:
            print(f"  CDN      : {'; '.join(infra.cdn_indicators)}")
        if infra.tls_issuer:
            print(f"  TLS      : {infra.tls_protocol or '-'} | issuer={infra.tls_issuer}")
        if not infra.reachable:
            print(f"  Error    : {infra.error or 'unreachable'}")
            continue

        resources = discover_domain_resources(
            domain=seed.domain,
            landing_url=infra.final_landing_url or None,
            timeout_s=args.timeout,
            max_candidates=args.max_links,
        )
        storage.save_discovered_resources(resources)
        suitable = [r for r in resources if r.suitable]
        print(f"  Resources: {len(resources)} probed, {len(suitable)} suitable for bounded testing")
        for r in suitable[:2]:
            print(
                f"    -> [{r.suitability_tier}] {r.size_bytes} B ({r.mime_type or '-'}) {r.final_url}"
            )

        if args.promote:
            promoted = build_promoted_target(seed, infra, resources)
            if promoted is not None:
                promoted_targets.append(promoted)

    if args.promote:
        count = mgr.upsert_sri_lanka_targets(promoted_targets)
        print(
            f"\nPromoted {count} validated Sri Lanka target(s) into {config_path} "
            "(under sri_lanka_local_destinations.targets)."
        )
    return 0


def _report_filter_from_args(args: argparse.Namespace) -> ReportFilter:
    return ReportFilter(
        country=getattr(args, "country", None),
        asn=getattr(args, "asn", None),
        provider=getattr(args, "provider", None),
        cdn=getattr(args, "cdn", None),
        category=getattr(args, "category", None),
        catalog_group=getattr(args, "group", None),
        status=getattr(args, "status", None),
    )


def cmd_srilanka_report(args: argparse.Namespace) -> int:
    df = export_sri_lanka_candidates_csv(
        db_path=Path(args.db),
        output_path=Path(args.out),
        min_repeats=args.min_repeats,
        threshold_mbps=args.threshold,
        min_bytes=args.min_bytes,
        filters=_report_filter_from_args(args),
    )
    if df.empty:
        print("No Sri Lanka domain discovery or measurement data matched.")
        return 0

    header = (
        f"{'Domain':<26} {'HostingClass':<18} {'Provider':<18} "
        f"{'Comp/Inc':>8} {'MedMbps':>8} {'Class':<22}"
    )
    print(header)
    print("=" * len(header))
    for _, row in df.iterrows():
        val = row["median_throughput_mbps"]
        med = f"{float(val):.3f}" if val is not None and not (isinstance(val, float) and math.isnan(val)) else "-"
        ci = f"{int(row['completed_runs'])}/{int(row['incomplete_runs'])}"
        print(
            f"{str(row['domain'])[:26]:<26} {str(row['hosting_classification'])[:18]:<18} "
            f"{str(row['hosting_provider'])[:18]:<18} {ci:>8} {med:>8} "
            f"{str(row['classification'])[:22]:<22}"
        )
    print(f"\nSri Lanka report saved to {args.out}")
    return 0


def cmd_international_discover(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    if not config_path.exists():
        print(f"Error: config file not found: {config_path}", file=sys.stderr)
        return 1

    mgr = TargetManager(config_path)
    candidates = mgr.load_international_candidates(
        group=args.group,
        provider=args.provider,
        domain=args.domain,
    )
    if not candidates:
        print("No international candidates matched selection.")
        return 0

    storage = MeasurementStorage(Path(args.db))
    promoted_targets: list[TargetConfig] = []

    print(f"Inspecting {len(candidates)} international candidate(s)...")
    for idx, cand in enumerate(candidates, start=1):
        print(f"[{idx}/{len(candidates)}] {cand.domain} [{cand.catalog_group}]")
        infra, resources = validate_or_discover_international_candidate(
            cand,
            timeout_s=args.timeout,
            max_links=args.max_links,
        )
        storage.save_domain_infrastructure(infra)
        storage.save_discovered_resources(resources)

        print(
            f"  Reachable={infra.reachable} | RegCC={infra.domain_registration_country} | "
            f"ASN={infra.asn or '-'} ({infra.asn_registration_country or '-'}) | "
            f"EstHost={infra.estimated_hosting_country or '-'} | "
            f"CDN={infra.cdn_provider or '-'} (PoP={infra.cdn_edge_pop or '-'})"
        )
        suitable = [r for r in resources if r.suitable]
        print(f"  Resources: {len(resources)} probed, {len(suitable)} suitable")
        for r in suitable[:1]:
            print(
                f"    -> [{r.lifecycle_state}] {r.size_bytes} B ({r.mime_type or '-'}) {r.final_url}"
            )

        if args.promote:
            promoted = promote_international_candidate(cand, infra, resources)
            if promoted is not None:
                storage.update_resource_lifecycle(cand.domain, promoted.url, "PROMOTED")
                promoted_targets.append(promoted)

    if args.promote:
        count = mgr.upsert_international_targets(promoted_targets)
        print(
            f"\nPromoted {count} validated international target(s) into {config_path} "
            "(under international_destinations.targets)."
        )
    return 0


def _print_combined_summary(df: object) -> None:
    import pandas as pd

    if not isinstance(df, pd.DataFrame) or df.empty:
        print("No matching destinations found.")
        return
    header = (
        f"{'Group':<22} {'Domain':<24} {'RegCC':<10} {'Cohort':<26} "
        f"{'Life':<9} {'MedMbps':>8} {'Class':<20}"
    )
    print(header)
    print("=" * len(header))
    for _, row in df.iterrows():
        val = row["median_throughput_mbps"]
        med = f"{float(val):.3f}" if val is not None and not (isinstance(val, float) and math.isnan(val)) else "-"
        print(
            f"{str(row['catalog_group'])[:22]:<22} {str(row['domain'])[:24]:<24} "
            f"{str(row['domain_registration_country'])[:10]:<10} "
            f"{str(row['comparative_cohort'])[:26]:<26} "
            f"{str(row['lifecycle_state'])[:9]:<9} {med:>8} "
            f"{str(row['classification'])[:20]:<20}"
        )


def cmd_international_report(args: argparse.Namespace) -> int:
    df = export_international_candidates_csv(
        db_path=Path(args.db),
        output_path=Path(args.out),
        min_repeats=args.min_repeats,
        threshold_mbps=args.threshold,
        min_bytes=args.min_bytes,
        filters=_report_filter_from_args(args),
    )
    _print_combined_summary(df)
    print(f"\nInternational report saved to {args.out}")
    return 0


def cmd_combined_report(args: argparse.Namespace) -> int:
    df = export_combined_report_csv(
        db_path=Path(args.db),
        output_path=Path(args.out),
        min_repeats=args.min_repeats,
        threshold_mbps=args.threshold,
        min_bytes=args.min_bytes,
        filters=_report_filter_from_args(args),
    )
    _print_combined_summary(df)
    print(f"\nCombined report saved to {args.out}")
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    storage = MeasurementStorage(Path(args.db))
    meas_df = storage.get_all_measurements_df()
    infra_df = storage.get_domain_infrastructure_df()
    combined_df = export_combined_report_csv(
        db_path=Path(args.db),
        output_path=Path(args.combined_out),
        min_repeats=args.min_repeats,
        threshold_mbps=args.threshold,
    )
    cohort_df = summarize_cohorts(combined_df)
    matched_df = build_matched_cohort_comparisons(meas_df, infra_df)
    if args.matched_out:
        out_p = Path(args.matched_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        matched_df.to_csv(out_p, index=False, encoding="utf-8")

    print("=== 4-Cohort Comparative Summary ===")
    if cohort_df.empty:
        print("No cohort records yet.")
    else:
        print(cohort_df.to_string(index=False))

    print("\n=== Matched Strata (Protocol / Size / Duration / 4h-UTC Window) ===")
    if matched_df.empty:
        print("No completed qualified steady-state measurements available for matched strata yet.")
    else:
        print(matched_df.to_string(index=False))
    return 0


def _add_report_filter_args(p: argparse.ArgumentParser, include_group: bool = True) -> None:
    p.add_argument("--country", default=None, help="Filter by domain/ASN/estimated country")
    p.add_argument("--asn", default=None, help="Filter by ASN (e.g. AS38229)")
    p.add_argument("--provider", default=None, help="Filter by hosting provider")
    p.add_argument("--cdn", default=None, help="Filter by CDN provider")
    p.add_argument("--category", default=None, help="Filter by category")
    if include_group:
        p.add_argument("--group", default=None, help="Filter by catalog_group")
    p.add_argument("--status", default=None, help="Filter by measurement classification")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="slt-observatory",
        description="SLT Traffic Observatory - Controlled HTTP/HTTPS throughput & timing measurement CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_measure = subparsers.add_parser("measure", help="Measure a single URL")
    p_measure.add_argument("--url", required=True, help="Target HTTP/HTTPS URL")
    p_measure.add_argument("--name", default=None, help="Target label (defaults to hostname)")
    p_measure.add_argument("--category", default="General websites", help="Target category")
    p_measure.add_argument("--max-bytes", type=int, default=3_000_000, help="Max bytes to download per probe")
    p_measure.add_argument("--max-duration", type=float, default=15.0, help="Max download seconds per probe")
    p_measure.add_argument("--threshold", type=float, default=1.0, help="Reference throughput limit in Mbps")
    p_measure.add_argument("--db", default="results/observatory.db", help="SQLite database path")
    p_measure.add_argument("--no-save", action="store_true", help="Do not persist result to SQLite")
    p_measure.set_defaults(func=cmd_measure)

    p_targets = subparsers.add_parser("targets", help="Manage and pre-flight validate targets")
    targets_sub = p_targets.add_subparsers(dest="targets_action", required=True)

    p_tlist = targets_sub.add_parser("list", help="List configured targets")
    p_tlist.add_argument("--config", default="config/targets.yaml", help="Path to targets YAML file")
    p_tlist.add_argument("--category", default=None, help="Filter by category substring")
    p_tlist.add_argument("--provider", default=None, help="Filter by provider substring")
    p_tlist.add_argument("--endpoint-type", default=None, help="Filter by endpoint_type")
    p_tlist.add_argument("--group", default=None, help="Filter by catalog_group (e.g. 'Sri Lanka')")
    p_tlist.add_argument("--domain", default=None, help="Filter by domain substring")
    p_tlist.set_defaults(func=cmd_targets_list)

    p_tval = targets_sub.add_parser("validate", help="Run pre-flight URL accessibility checks")
    p_tval.add_argument("--config", default="config/targets.yaml", help="Path to targets YAML file")
    p_tval.add_argument("--category", default=None, help="Filter by category substring")
    p_tval.add_argument("--provider", default=None, help="Filter by provider substring")
    p_tval.add_argument("--endpoint-type", default=None, help="Filter by endpoint_type")
    p_tval.add_argument("--group", default=None, help="Filter by catalog_group")
    p_tval.add_argument("--domain", default=None, help="Filter by domain substring")
    p_tval.add_argument("--timeout", type=float, default=8.0, help="Pre-flight request timeout in seconds")
    p_tval.set_defaults(func=cmd_targets_validate)

    p_run = subparsers.add_parser("run", help="Run automated measurements for targets in config YAML")
    p_run.add_argument("--config", default="config/targets.yaml", help="Path to targets YAML file")
    p_run.add_argument("--category", default=None, help="Filter by category substring")
    p_run.add_argument("--provider", default=None, help="Filter by provider substring")
    p_run.add_argument("--endpoint-type", default=None, help="Filter by endpoint_type")
    p_run.add_argument("--group", default=None, help="Filter by catalog_group")
    p_run.add_argument("--domain", default=None, help="Filter by domain substring")
    p_run.add_argument("--repeats", type=int, default=1, help="Number of interleaved rounds per target")
    p_run.add_argument("--max-bytes", type=int, default=3_000_000, help="Max bytes per target")
    p_run.add_argument("--max-duration", type=float, default=15.0, help="Max download seconds per target")
    p_run.add_argument("--delay", type=float, default=2.0, help="Polite delay in seconds between targets")
    p_run.add_argument("--round-delay", type=float, default=10.0, help="Delay in seconds between repeat rounds")
    p_run.add_argument("--concurrency", type=int, default=1, help="Worker count (default 1; >1 distorts 1 Mbps link)")
    p_run.add_argument("--skip-validation", action="store_true", help="Skip pre-flight HEAD/Range checks")
    p_run.add_argument("--threshold", type=float, default=1.0, help="Reference throughput limit in Mbps")
    p_run.add_argument("--notes", default="", help="Optional session notes")
    p_run.add_argument("--db", default="results/observatory.db", help="SQLite database path")
    p_run.set_defaults(func=cmd_run)

    p_history = subparsers.add_parser("history", help="Show recent stored measurements")
    p_history.add_argument("--limit", type=int, default=20, help="Maximum rows to display")
    p_history.add_argument("--db", default="results/observatory.db", help="SQLite database path")
    p_history.set_defaults(func=cmd_history)

    p_export = subparsers.add_parser("export", help="Export measurement history to CSV")
    p_export.add_argument("--out", default="results/measurements.csv", help="Output CSV path")
    p_export.add_argument("--db", default="results/observatory.db", help="SQLite database path")
    p_export.set_defaults(func=cmd_export)

    p_report = subparsers.add_parser("report", help="Generate ranked candidate CSV report")
    p_report.add_argument("--out", default="results/ranked_candidates.csv", help="Output ranked CSV path")
    p_report.add_argument("--db", default="results/observatory.db", help="SQLite database path")
    p_report.add_argument("--min-repeats", type=int, default=3, help="Minimum qualified repeats before flagging")
    p_report.add_argument("--threshold", type=float, default=1.0, help="Reference throughput limit in Mbps")
    p_report.add_argument("--min-bytes", type=int, default=256_000, help="Minimum bytes for qualified sample")
    p_report.set_defaults(func=cmd_report)

    p_lk = subparsers.add_parser("srilanka", help="Sri Lanka local destination discovery and reporting")
    lk_sub = p_lk.add_subparsers(dest="srilanka_action", required=True)

    p_lk_disc = lk_sub.add_parser("discover", help="Inspect seed domains and discover static resources")
    p_lk_disc.add_argument("--config", default="config/targets.yaml", help="Path to targets YAML file")
    p_lk_disc.add_argument("--domain", default=None, help="Filter seed domains by substring")
    p_lk_disc.add_argument("--max-links", type=int, default=6, help="Max candidate links to probe per domain")
    p_lk_disc.add_argument("--timeout", type=float, default=6.0, help="Network timeout in seconds")
    p_lk_disc.add_argument("--promote", action="store_true", help="Promote validated 1-3 MB targets into targets.yaml")
    p_lk_disc.add_argument("--db", default="results/observatory.db", help="SQLite database path")
    p_lk_disc.set_defaults(func=cmd_srilanka_discover)

    p_lk_rep = lk_sub.add_parser("report", help="Generate results/sri_lanka_candidates.csv")
    p_lk_rep.add_argument("--out", default="results/sri_lanka_candidates.csv", help="Output CSV path")
    p_lk_rep.add_argument("--db", default="results/observatory.db", help="SQLite database path")
    p_lk_rep.add_argument("--min-repeats", type=int, default=3, help="Minimum qualified repeats before flagging")
    p_lk_rep.add_argument("--threshold", type=float, default=1.0, help="Reference throughput limit in Mbps")
    p_lk_rep.add_argument("--min-bytes", type=int, default=256_000, help="Minimum bytes for qualified sample")
    _add_report_filter_args(p_lk_rep, include_group=False)
    p_lk_rep.set_defaults(func=cmd_srilanka_report)

    p_intl = subparsers.add_parser("international", help="International destination discovery and reporting")
    intl_sub = p_intl.add_subparsers(dest="international_action", required=True)

    p_intl_disc = intl_sub.add_parser("discover", help="Inspect international candidates and validate resources")
    p_intl_disc.add_argument("--config", default="config/targets.yaml", help="Path to targets YAML file")
    p_intl_disc.add_argument("--group", default=None, help="Filter by international catalog group")
    p_intl_disc.add_argument("--provider", default=None, help="Filter by expected provider")
    p_intl_disc.add_argument("--domain", default=None, help="Filter by domain substring")
    p_intl_disc.add_argument("--max-links", type=int, default=5, help="Max fallback links to probe per domain")
    p_intl_disc.add_argument("--timeout", type=float, default=6.0, help="Network timeout in seconds")
    p_intl_disc.add_argument("--promote", action="store_true", help="Promote validated resources into targets.yaml")
    p_intl_disc.add_argument("--db", default="results/observatory.db", help="SQLite database path")
    p_intl_disc.set_defaults(func=cmd_international_discover)

    p_intl_rep = intl_sub.add_parser("report", help="Generate results/international_candidates.csv")
    p_intl_rep.add_argument("--out", default="results/international_candidates.csv", help="Output CSV path")
    p_intl_rep.add_argument("--db", default="results/observatory.db", help="SQLite database path")
    p_intl_rep.add_argument("--min-repeats", type=int, default=3, help="Minimum qualified repeats before flagging")
    p_intl_rep.add_argument("--threshold", type=float, default=1.0, help="Reference throughput limit in Mbps")
    p_intl_rep.add_argument("--min-bytes", type=int, default=256_000, help="Minimum bytes for qualified sample")
    _add_report_filter_args(p_intl_rep, include_group=True)
    p_intl_rep.set_defaults(func=cmd_international_report)

    p_comb = subparsers.add_parser("combined-report", help="Generate combined Sri Lanka + International CSV")
    p_comb.add_argument("--out", default="results/combined_report.csv", help="Output CSV path")
    p_comb.add_argument("--db", default="results/observatory.db", help="SQLite database path")
    p_comb.add_argument("--min-repeats", type=int, default=3, help="Minimum qualified repeats before flagging")
    p_comb.add_argument("--threshold", type=float, default=1.0, help="Reference throughput limit in Mbps")
    p_comb.add_argument("--min-bytes", type=int, default=256_000, help="Minimum bytes for qualified sample")
    _add_report_filter_args(p_comb, include_group=True)
    p_comb.set_defaults(func=cmd_combined_report)

    p_cmp = subparsers.add_parser("compare", help="Compare 4 infrastructure cohorts and matched strata")
    p_cmp.add_argument("--db", default="results/observatory.db", help="SQLite database path")
    p_cmp.add_argument("--combined-out", default="results/combined_report.csv", help="Combined CSV output")
    p_cmp.add_argument("--matched-out", default="results/matched_comparisons.csv", help="Matched strata CSV output")
    p_cmp.add_argument("--min-repeats", type=int, default=3, help="Minimum qualified repeats")
    p_cmp.add_argument("--threshold", type=float, default=1.0, help="Reference throughput limit in Mbps")
    p_cmp.set_defaults(func=cmd_compare)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

"""Comparative cohort analysis and matched-stratum comparisons."""

from typing import Optional

import pandas as pd

from core.models import Classification, ResourceLifecycleState


def classify_comparative_cohort(
    domain_reg_country: str,
    hosting_classification: str,
    asn_country: str,
    cdn_provider: str,
    cdn_edge_pop: str,
) -> str:
    """Assign destination to one of the four research cohorts without guessing."""
    reg_cc = (domain_reg_country or "").strip().upper()
    h_cls = (hosting_classification or "").strip().upper()
    asn_cc = (asn_country or "").strip().upper()
    cdn = (cdn_provider or "").strip()
    pop = (cdn_edge_pop or "").strip().upper()

    if reg_cc == "LK":
        if h_cls == "LK_ASN_DIRECT" and not cdn:
            return "LK_DOMAIN_LOCAL_HOSTING"
        if cdn and pop == "CMB":
            return "INTL_OR_CDN_LOCAL_CMB_POP"
        if h_cls == "FOREIGN_CLOUD_ASN" or (asn_cc and asn_cc != "LK") or cdn:
            return "LK_DOMAIN_INTL_HOSTING"
        return "UNCLASSIFIED_COHORT"

    if h_cls == "LK_ASN_DIRECT" or pop == "CMB":
        return "INTL_OR_CDN_LOCAL_CMB_POP"
    if h_cls == "FOREIGN_CLOUD_ASN" or (asn_cc and asn_cc != "LK") or cdn:
        return "INTL_DOMAIN_OVERSEAS"
    return "UNCLASSIFIED_COHORT"


def compute_lifecycle_state(
    has_suitable_resource: bool,
    is_promoted: bool,
    total_measurements: int,
    qualified_runs: int,
    min_repeats: int = 3,
) -> str:
    """Determine resource lifecycle state: DISCOVERED->VALIDATED->PROMOTED->MEASURED->VERIFIED."""
    if qualified_runs >= min_repeats:
        return ResourceLifecycleState.VERIFIED.value
    if total_measurements >= 1:
        return ResourceLifecycleState.MEASURED.value
    if is_promoted:
        return ResourceLifecycleState.PROMOTED.value
    if has_suitable_resource:
        return ResourceLifecycleState.VALIDATED.value
    return ResourceLifecycleState.DISCOVERED.value


def _size_bucket(size_bytes: int) -> str:
    if size_bytes < 1_000_000:
        return "350KB_TO_1MB"
    if size_bytes <= 3_145_728:
        return "1MB_TO_3MB"
    return "GT_3MB"


def _duration_bucket(duration_s: float) -> str:
    if duration_s < 4.0:
        return "LT_4S"
    if duration_s <= 10.0:
        return "4S_TO_10S"
    return "GT_10S"


def _time_window_utc(ts: str) -> str:
    # Bucket into 4-hour UTC windows (YYYY-MM-DD_H00, H04, H08, ...)
    s = str(ts or "")
    if len(s) < 13:
        return "UNKNOWN"
    day = s[:10]
    try:
        hour = int(s[11:13])
        block = (hour // 4) * 4
        return f"{day}_H{block:02d}"
    except ValueError:
        return day


def build_matched_cohort_comparisons(
    measurements_df: pd.DataFrame,
    infra_df: pd.DataFrame,
    min_bytes: int = 256_000,
) -> pd.DataFrame:
    """Compare cohorts within matched (protocol, size_bucket, duration_bucket, time_window_utc) strata."""
    cols = [
        "protocol",
        "size_bucket",
        "duration_bucket",
        "time_window_utc",
        "stratum_status",
        "comparative_cohort",
        "destinations_count",
        "runs_count",
        "median_steady_mbps",
        "min_steady_mbps",
        "max_steady_mbps",
    ]
    if measurements_df.empty:
        return pd.DataFrame(columns=cols)

    valid = measurements_df[
        (measurements_df["transfer_complete"] == 1)
        & (~measurements_df["classification"].isin([
            Classification.NETWORK_ERROR.value,
            Classification.INCOMPLETE_TRANSFER.value,
            Classification.SERVER_LIMITED.value,
        ]))
        & (measurements_df["bytes_downloaded"] >= min_bytes)
        & (measurements_df["steady_state_mbps"].notna())
    ].copy()

    if valid.empty:
        return pd.DataFrame(columns=cols)

    cohort_by_domain: dict[str, str] = {}
    if not infra_df.empty:
        for _, row in infra_df.iterrows():
            dom = str(row.get("domain", "")).strip().lower()
            if not dom:
                continue
            cohort_by_domain[dom] = classify_comparative_cohort(
                domain_reg_country=str(row.get("domain_registration_country", "")),
                hosting_classification=str(row.get("hosting_classification", "")),
                asn_country=str(row.get("asn_registration_country", "") or row.get("asn_country", "")),
                cdn_provider=str(row.get("cdn_provider", "")),
                cdn_edge_pop=str(row.get("cdn_edge_pop", "")),
            )

    def _lookup_cohort(row: pd.Series) -> str:
        d = str(row.get("domain") or row.get("initial_host") or "").strip().lower()
        return cohort_by_domain.get(d, "UNCLASSIFIED_COHORT")

    valid["comparative_cohort"] = valid.apply(_lookup_cohort, axis=1)
    valid["protocol"] = valid["initial_url"].astype(str).str.split("://").str[0].str.upper()
    valid["size_bucket"] = valid["bytes_downloaded"].astype(int).map(_size_bucket)
    valid["duration_bucket"] = valid["download_time_s"].astype(float).map(_duration_bucket)
    valid["time_window_utc"] = valid["timestamp_utc"].astype(str).map(_time_window_utc)

    stratum_keys = ["protocol", "size_bucket", "duration_bucket", "time_window_utc"]
    cohorts_per_stratum = (
        valid.groupby(stratum_keys)["comparative_cohort"].nunique().to_dict()
    )

    out_rows: list[dict[str, object]] = []
    for key, grp in valid.groupby(stratum_keys + ["comparative_cohort"], dropna=False):
        proto, s_bkt, d_bkt, t_win, cohort = key
        n_cohorts = int(cohorts_per_stratum.get((proto, s_bkt, d_bkt, t_win), 1))
        vals = grp["steady_state_mbps"].astype(float)
        out_rows.append(
            {
                "protocol": proto,
                "size_bucket": s_bkt,
                "duration_bucket": d_bkt,
                "time_window_utc": t_win,
                "stratum_status": "MATCHED_STRATUM" if n_cohorts >= 2 else "UNMATCHED_STRATUM",
                "comparative_cohort": cohort,
                "destinations_count": int(grp["target_name"].nunique()),
                "runs_count": int(len(grp)),
                "median_steady_mbps": round(float(vals.median()), 4),
                "min_steady_mbps": round(float(vals.min()), 4),
                "max_steady_mbps": round(float(vals.max()), 4),
            }
        )

    return (
        pd.DataFrame(out_rows, columns=cols)
        .sort_values(by=["stratum_status", "time_window_utc", "comparative_cohort"])
        .reset_index(drop=True)
    )


def summarize_cohorts(combined_df: pd.DataFrame) -> pd.DataFrame:
    """Summarize performance across the 4 comparative cohorts from a combined report."""
    cols = [
        "comparative_cohort",
        "destinations",
        "verified_or_measured",
        "potential_exceptions",
        "total_completed_runs",
        "total_incomplete_runs",
        "cohort_median_mbps",
    ]
    if combined_df.empty:
        return pd.DataFrame(columns=cols)

    rows: list[dict[str, object]] = []
    for cohort, grp in combined_df.groupby("comparative_cohort", dropna=False):
        measured = grp[grp["median_throughput_mbps"].notna()]
        med = (
            round(float(measured["median_throughput_mbps"].astype(float).median()), 4)
            if not measured.empty
            else None
        )
        rows.append(
            {
                "comparative_cohort": cohort,
                "destinations": int(len(grp)),
                "verified_or_measured": int(len(measured)),
                "potential_exceptions": int((grp["classification"] == "POTENTIAL_EXCEPTION").sum()),
                "total_completed_runs": int(grp["completed_runs"].fillna(0).sum()),
                "total_incomplete_runs": int(grp["incomplete_runs"].fillna(0).sum()),
                "cohort_median_mbps": med,
            }
        )
    return pd.DataFrame(rows, columns=cols).sort_values("comparative_cohort").reset_index(drop=True)

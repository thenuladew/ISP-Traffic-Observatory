"""CSV export and candidate ranking reports for stored measurement history."""

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import pandas as pd

from analysis.comparative import classify_comparative_cohort, compute_lifecycle_state
from core.models import Classification
from core.psl_utils import parse_psl_domain
from core.target_manager import SRI_LANKA_GROUP_NAME
from database.storage import MeasurementStorage


@dataclass
class ReportFilter:
    """Optional multi-criteria filters for candidate CSV reports."""

    country: Optional[str] = None
    asn: Optional[str] = None
    provider: Optional[str] = None
    cdn: Optional[str] = None
    category: Optional[str] = None
    catalog_group: Optional[str] = None
    status: Optional[str] = None

RANK_COLUMNS = [
    "target_name",
    "category",
    "provider",
    "candidate_status",
    "total_runs",
    "qualified_runs",
    "incomplete_runs",
    "error_runs",
    "above_limit_runs",
    "median_steady_mbps",
    "mean_steady_mbps",
    "min_steady_mbps",
    "max_steady_mbps",
    "initial_host",
    "final_hosts",
    "resolved_ips",
    "redirects_observed",
]

_STATUS_PRIORITY = {
    "POTENTIAL_EXCEPTION": 0,
    "NEEDS_MORE_DATA": 1,
    "AT_OR_BELOW_LIMIT": 2,
    "UNSTABLE_OR_INCOMPLETE": 3,
}

_EXCLUDED_CLASSIFICATIONS = {
    Classification.NETWORK_ERROR.value,
    Classification.INCOMPLETE_TRANSFER.value,
    Classification.SERVER_LIMITED.value,
}


def export_measurements_csv(db_path: Path, output_path: Path) -> int:
    """Export all measurements from SQLite to a CSV file and return row count."""
    storage = MeasurementStorage(db_path)
    df = storage.get_all_measurements_df()
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False, encoding="utf-8")
    return len(df)


def _unique_pipe_joined(series: pd.Series) -> str:
    values = [str(v).strip() for v in series.dropna().tolist() if str(v).strip()]
    seen: list[str] = []
    for v in values:
        if v not in seen:
            seen.append(v)
    return " | ".join(seen)


def export_ranked_candidates_csv(
    db_path: Path,
    output_path: Path,
    min_repeats: int = 3,
    threshold_mbps: float = 1.0,
    min_bytes: int = 256_000,
) -> pd.DataFrame:
    """Aggregate completed valid measurements and rank potential >threshold candidates."""
    storage = MeasurementStorage(db_path)
    df = storage.get_all_measurements_df()
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    if df.empty:
        empty_df = pd.DataFrame(columns=RANK_COLUMNS)
        empty_df.to_csv(output_path, index=False, encoding="utf-8")
        return empty_df

    above_cutoff = threshold_mbps * 1.25
    rows_out: list[dict[str, object]] = []

    for (target_name, category, provider), grp in df.groupby(
        ["target_name", "category", "provider"], dropna=False
    ):
        total_runs = int(len(grp))
        incomplete_mask = (grp["transfer_complete"] == 0) | (
            grp["classification"] == Classification.INCOMPLETE_TRANSFER.value
        )
        incomplete_runs = int(incomplete_mask.sum())
        error_runs = int((grp["classification"] == Classification.NETWORK_ERROR.value).sum())

        qualified_mask = (
            (grp["transfer_complete"] == 1)
            & (~grp["classification"].isin(_EXCLUDED_CLASSIFICATIONS))
            & (grp["bytes_downloaded"] >= min_bytes)
            & (grp["steady_state_mbps"].notna())
        )
        qualified = grp[qualified_mask]
        qualified_runs = int(len(qualified))

        if qualified_runs > 0:
            steady_vals = qualified["steady_state_mbps"].astype(float)
            median_steady = round(float(steady_vals.median()), 4)
            mean_steady = round(float(steady_vals.mean()), 4)
            min_steady = round(float(steady_vals.min()), 4)
            max_steady = round(float(steady_vals.max()), 4)
            above_limit_runs = int(
                (qualified["classification"] == Classification.ABOVE_LIMIT.value).sum()
            )
        else:
            median_steady = None
            mean_steady = None
            min_steady = None
            max_steady = None
            above_limit_runs = 0

        if (
            qualified_runs >= min_repeats
            and above_limit_runs >= min_repeats
            and (above_limit_runs / qualified_runs) >= 0.75
            and median_steady is not None
            and median_steady >= above_cutoff
        ):
            status = "POTENTIAL_EXCEPTION"
        elif qualified_runs == 0 and (incomplete_runs + error_runs) > 0:
            status = "UNSTABLE_OR_INCOMPLETE"
        elif qualified_runs < min_repeats:
            status = "NEEDS_MORE_DATA"
        else:
            status = "AT_OR_BELOW_LIMIT"

        initial_host = _unique_pipe_joined(grp["initial_host"])
        final_hosts = _unique_pipe_joined(grp["final_host"])
        resolved_ips = _unique_pipe_joined(grp["resolved_ip"])
        redirects_observed = int(grp["redirect_count"].fillna(0).max())

        rows_out.append(
            {
                "target_name": target_name,
                "category": category,
                "provider": provider,
                "candidate_status": status,
                "total_runs": total_runs,
                "qualified_runs": qualified_runs,
                "incomplete_runs": incomplete_runs,
                "error_runs": error_runs,
                "above_limit_runs": above_limit_runs,
                "median_steady_mbps": median_steady,
                "mean_steady_mbps": mean_steady,
                "min_steady_mbps": min_steady,
                "max_steady_mbps": max_steady,
                "initial_host": initial_host,
                "final_hosts": final_hosts,
                "resolved_ips": resolved_ips,
                "redirects_observed": redirects_observed,
            }
        )

    ranked_df = pd.DataFrame(rows_out, columns=RANK_COLUMNS)
    ranked_df["_priority"] = ranked_df["candidate_status"].map(_STATUS_PRIORITY).fillna(9)
    ranked_df["_sort_mbps"] = ranked_df["median_steady_mbps"].fillna(-1.0)
    ranked_df = (
        ranked_df.sort_values(
            by=["_priority", "_sort_mbps", "above_limit_runs"],
            ascending=[True, False, False],
        )
        .drop(columns=["_priority", "_sort_mbps"])
        .reset_index(drop=True)
    )
    ranked_df.to_csv(output_path, index=False, encoding="utf-8")
    return ranked_df


SRI_LANKA_COLUMNS = [
    "domain",
    "category",
    "hosting_provider",
    "hosting_classification",
    "hosting_asn_evidence",
    "asn",
    "asn_registration_country",
    "estimated_hosting_country",
    "cdn_provider",
    "cdn_edge_pop",
    "origin_hosting_evidence",
    "infrastructure_confidence",
    "lifecycle_state",
    "download_resource",
    "resource_mime_type",
    "resource_size_bytes",
    "median_throughput_mbps",
    "min_throughput_mbps",
    "max_throughput_mbps",
    "completed_runs",
    "incomplete_runs",
    "classification",
    "evidence_confidence",
]

COMBINED_COLUMNS = [
    "catalog_group",
    "domain",
    "registered_domain",
    "domain_registration_country",
    "category",
    "hosting_provider",
    "hosting_classification",
    "asn",
    "asn_registration_country",
    "estimated_hosting_country",
    "cdn_provider",
    "cdn_edge_pop",
    "origin_hosting_evidence",
    "hosting_asn_evidence",
    "infrastructure_confidence",
    "comparative_cohort",
    "resource_kind",
    "lifecycle_state",
    "download_resource",
    "resource_mime_type",
    "resource_size_bytes",
    "resolved_ips",
    "redirect_chain_summary",
    "median_throughput_mbps",
    "min_throughput_mbps",
    "max_throughput_mbps",
    "completed_runs",
    "incomplete_runs",
    "classification",
    "evidence_confidence",
]


def _apply_report_filters(df: pd.DataFrame, filters: Optional[ReportFilter]) -> pd.DataFrame:
    if df.empty or filters is None:
        return df
    out = df.copy()
    if filters.country:
        c = filters.country.strip().lower()
        mask = pd.Series(False, index=out.index)
        for col in (
            "domain_registration_country",
            "asn_registration_country",
            "estimated_hosting_country",
        ):
            if col in out.columns:
                mask = mask | out[col].fillna("").astype(str).str.lower().str.contains(c, regex=False)
        out = out[mask]
    if filters.asn and "asn" in out.columns:
        a = filters.asn.strip().lower()
        out = out[out["asn"].fillna("").astype(str).str.lower().str.contains(a, regex=False)]
    if filters.provider and "hosting_provider" in out.columns:
        p = filters.provider.strip().lower()
        out = out[out["hosting_provider"].fillna("").astype(str).str.lower().str.contains(p, regex=False)]
    if filters.cdn and "cdn_provider" in out.columns:
        cdn_q = filters.cdn.strip().lower()
        out = out[out["cdn_provider"].fillna("").astype(str).str.lower().str.contains(cdn_q, regex=False)]
    if filters.category and "category" in out.columns:
        cat = filters.category.strip().lower()
        out = out[out["category"].fillna("").astype(str).str.lower().str.contains(cat, regex=False)]
    if filters.catalog_group and "catalog_group" in out.columns:
        grp_q = filters.catalog_group.strip().lower()
        out = out[out["catalog_group"].fillna("").astype(str).str.lower().str.contains(grp_q, regex=False)]
    if filters.status and "classification" in out.columns:
        st = filters.status.strip().lower()
        out = out[out["classification"].fillna("").astype(str).str.lower().str.contains(st, regex=False)]
    return out.reset_index(drop=True)


def _build_lk_confidence(
    qualified_runs: int,
    incomplete_runs: int,
    min_repeats: int,
    status: str,
    hosting_classification: str,
) -> str:
    if qualified_runs == 0:
        if incomplete_runs > 0:
            return f"LOW (0 qualified, {incomplete_runs} incomplete)"
        return "NO_MEASUREMENT_DATA"
    if qualified_runs < min_repeats:
        return f"INSUFFICIENT_REPEATS ({qualified_runs}/{min_repeats} completed)"
    if status == "POTENTIAL_EXCEPTION":
        if hosting_classification == "CDN_FRONTED":
            return f"MEDIUM_CDN_CONFOUNDED (n={qualified_runs}; check PoP/cache vs origin)"
        if hosting_classification == "LK_ASN_DIRECT":
            return f"HIGH_LOCAL_ASN_CANDIDATE (n={qualified_runs}; distinguish local peering from ISP exemption)"
        return f"MEDIUM_REPEAT_ABOVE (n={qualified_runs}; verify server/routing effects)"
    return f"CONFIRMED_BASELINE (n={qualified_runs}; {hosting_classification})"


def _build_candidate_rows(
    db_path: Path,
    scope: str,
    min_repeats: int = 3,
    threshold_mbps: float = 1.0,
    min_bytes: int = 256_000,
) -> pd.DataFrame:
    """Build unified candidate rows across Sri Lanka, International, or Both."""
    storage = MeasurementStorage(db_path)
    infra_df = storage.get_domain_infrastructure_df()
    res_df = storage.get_discovered_resources_df()
    meas_df = storage.get_all_measurements_df()

    domains_seen: list[tuple[str, str]] = []
    if not infra_df.empty:
        for _, r in infra_df.iterrows():
            d = str(r.get("domain", "")).strip()
            grp = str(r.get("catalog_group") or SRI_LANKA_GROUP_NAME)
            if d:
                domains_seen.append((d, grp))
    if not meas_df.empty:
        for _, r in meas_df.iterrows():
            d = str(r.get("domain") or r.get("initial_host") or "").strip()
            grp = str(r.get("catalog_group") or "Global")
            if d and d not in {x[0] for x in domains_seen}:
                domains_seen.append((d, grp))

    if scope == "srilanka":
        domains_seen = [(d, g) for d, g in domains_seen if g == SRI_LANKA_GROUP_NAME]
    elif scope == "international":
        domains_seen = [(d, g) for d, g in domains_seen if g != SRI_LANKA_GROUP_NAME]

    if not domains_seen:
        return pd.DataFrame(columns=COMBINED_COLUMNS)

    above_cutoff = threshold_mbps * 1.25
    rows_out: list[dict[str, object]] = []

    for domain, default_group in sorted(set(domains_seen), key=lambda x: x[0]):
        infra_row = (
            infra_df[infra_df["domain"] == domain].iloc[0]
            if (not infra_df.empty and not infra_df[infra_df["domain"] == domain].empty)
            else None
        )
        dom_res_all = (
            res_df[res_df["domain"] == domain]
            if (not res_df.empty and not res_df[res_df["domain"] == domain].empty)
            else pd.DataFrame()
        )
        dom_res_suit = (
            dom_res_all[dom_res_all["suitable"] == 1]
            if not dom_res_all.empty
            else pd.DataFrame()
        )
        best_res = dom_res_suit.iloc[0] if not dom_res_suit.empty else None

        dom_meas = (
            meas_df[
                (meas_df["domain"].fillna("") == domain)
                | (meas_df["initial_host"].fillna("") == domain)
            ]
            if not meas_df.empty
            else pd.DataFrame()
        )

        catalog_group = (
            str(infra_row["catalog_group"])
            if (infra_row is not None and str(infra_row.get("catalog_group", "")).strip())
            else default_group
        )
        reg_dom, _, psl_cc = parse_psl_domain(domain)
        registered_domain = (
            str(infra_row.get("registered_domain") or reg_dom)
            if infra_row is not None
            else reg_dom
        )
        domain_reg_cc = (
            str(infra_row.get("domain_registration_country") or psl_cc)
            if infra_row is not None
            else psl_cc
        )
        category = (
            str(infra_row["category"])
            if infra_row is not None
            else (str(dom_meas["category"].iloc[0]) if not dom_meas.empty else "General websites")
        )
        hosting_provider = (
            str(infra_row["hosting_provider"])
            if infra_row is not None
            else (str(dom_meas["provider"].iloc[0]) if not dom_meas.empty else "Unknown")
        )
        hosting_cls = (
            str(infra_row["hosting_classification"])
            if infra_row is not None
            else "UNKNOWN_HOSTING"
        )
        hosting_ev = str(infra_row["hosting_evidence"]) if infra_row is not None else ""
        asn = str(infra_row.get("asn") or "") if infra_row is not None else ""
        asn_reg_cc = (
            str(infra_row.get("asn_registration_country") or infra_row.get("asn_country") or "")
            if infra_row is not None
            else ""
        )
        est_host_cc = (
            str(infra_row.get("estimated_hosting_country") or "")
            if infra_row is not None
            else ""
        )
        cdn_provider = (
            str(infra_row.get("cdn_provider") or "") if infra_row is not None else ""
        )
        cdn_edge_pop = (
            str(infra_row.get("cdn_edge_pop") or "") if infra_row is not None else ""
        )
        origin_ev = (
            str(infra_row.get("origin_hosting_evidence") or "")
            if infra_row is not None
            else ""
        )
        infra_conf = (
            str(infra_row.get("infrastructure_confidence") or "LOW")
            if infra_row is not None
            else "LOW"
        )

        download_resource = (
            str(best_res["final_url"])
            if best_res is not None
            else (str(dom_meas["initial_url"].iloc[0]) if not dom_meas.empty else "")
        )
        res_mime = (
            str(best_res["mime_type"])
            if (best_res is not None and pd.notna(best_res["mime_type"]))
            else ""
        )
        res_size = (
            int(best_res["size_bytes"])
            if (best_res is not None and pd.notna(best_res["size_bytes"]))
            else None
        )
        resource_kind = (
            str(best_res.get("resource_kind") or "discovered_static_resource")
            if best_res is not None
            else "discovered_static_resource"
        )
        is_promoted = bool(
            best_res is not None
            and str(best_res.get("lifecycle_state", "")) == "PROMOTED"
        )

        if dom_meas.empty:
            completed_runs = 0
            incomplete_runs = 0
            total_runs = 0
            above_limit_runs = 0
            med_tp = min_tp = max_tp = None
            resolved_ips = (
                str(infra_row.get("connected_peer_ip") or infra_row.get("primary_ip") or "")
                if infra_row is not None
                else ""
            )
            redir_summary = "0 redirects"
            if infra_row is not None and int(infra_row["reachable"]) == 0:
                status = "UNREACHABLE"
            elif best_res is None:
                status = "NO_SUITABLE_RESOURCE"
            else:
                status = "NOT_MEASURED"
        else:
            total_runs = int(len(dom_meas))
            inc_mask = (dom_meas["transfer_complete"] == 0) | (
                dom_meas["classification"] == Classification.INCOMPLETE_TRANSFER.value
            )
            incomplete_runs = int(inc_mask.sum())

            qual_mask = (
                (dom_meas["transfer_complete"] == 1)
                & (~dom_meas["classification"].isin(_EXCLUDED_CLASSIFICATIONS))
                & (dom_meas["bytes_downloaded"] >= min_bytes)
                & (dom_meas["steady_state_mbps"].notna())
            )
            qual = dom_meas[qual_mask]
            completed_runs = int(len(qual))

            if completed_runs > 0:
                vals = qual["steady_state_mbps"].astype(float)
                med_tp = round(float(vals.median()), 4)
                min_tp = round(float(vals.min()), 4)
                max_tp = round(float(vals.max()), 4)
                above_limit_runs = int(
                    (qual["classification"] == Classification.ABOVE_LIMIT.value).sum()
                )
            else:
                med_tp = min_tp = max_tp = None
                above_limit_runs = 0

            resolved_ips = _unique_pipe_joined(dom_meas["resolved_ip"])
            max_redir = int(dom_meas["redirect_count"].fillna(0).max())
            final_hosts = _unique_pipe_joined(dom_meas["final_host"])
            redir_summary = (
                f"{max_redir} redirect(s) -> {final_hosts}"
                if max_redir > 0
                else f"0 redirects ({final_hosts})"
            )

            if (
                completed_runs >= min_repeats
                and above_limit_runs >= min_repeats
                and (above_limit_runs / completed_runs) >= 0.75
                and med_tp is not None
                and med_tp >= above_cutoff
            ):
                status = "POTENTIAL_EXCEPTION"
            elif completed_runs == 0 and incomplete_runs > 0:
                status = "UNSTABLE_OR_INCOMPLETE"
            elif completed_runs < min_repeats:
                status = "NEEDS_MORE_DATA"
            else:
                status = "AT_OR_BELOW_LIMIT"

        lifecycle_state = compute_lifecycle_state(
            has_suitable_resource=best_res is not None,
            is_promoted=is_promoted,
            total_measurements=total_runs,
            qualified_runs=completed_runs,
            min_repeats=min_repeats,
        )
        cohort = classify_comparative_cohort(
            domain_reg_country=domain_reg_cc,
            hosting_classification=hosting_cls,
            asn_country=asn_reg_cc,
            cdn_provider=cdn_provider,
            cdn_edge_pop=cdn_edge_pop,
        )
        confidence = _build_lk_confidence(
            qualified_runs=completed_runs,
            incomplete_runs=incomplete_runs,
            min_repeats=min_repeats,
            status=status,
            hosting_classification=hosting_cls,
        )

        rows_out.append(
            {
                "catalog_group": catalog_group,
                "domain": domain,
                "registered_domain": registered_domain,
                "domain_registration_country": domain_reg_cc,
                "category": category,
                "hosting_provider": hosting_provider,
                "hosting_classification": hosting_cls,
                "asn": asn,
                "asn_registration_country": asn_reg_cc,
                "estimated_hosting_country": est_host_cc,
                "cdn_provider": cdn_provider,
                "cdn_edge_pop": cdn_edge_pop,
                "origin_hosting_evidence": origin_ev,
                "hosting_asn_evidence": hosting_ev,
                "infrastructure_confidence": infra_conf,
                "comparative_cohort": cohort,
                "resource_kind": resource_kind,
                "lifecycle_state": lifecycle_state,
                "download_resource": download_resource,
                "resource_mime_type": res_mime,
                "resource_size_bytes": res_size,
                "resolved_ips": resolved_ips,
                "redirect_chain_summary": redir_summary,
                "median_throughput_mbps": med_tp,
                "min_throughput_mbps": min_tp,
                "max_throughput_mbps": max_tp,
                "completed_runs": completed_runs,
                "incomplete_runs": incomplete_runs,
                "classification": status,
                "evidence_confidence": confidence,
            }
        )

    df_out = pd.DataFrame(rows_out, columns=COMBINED_COLUMNS)
    df_out["_prio"] = df_out["classification"].map(_STATUS_PRIORITY).fillna(8)
    df_out["_tp"] = df_out["median_throughput_mbps"].fillna(-1.0)
    return (
        df_out.sort_values(by=["_prio", "_tp", "domain"], ascending=[True, False, True])
        .drop(columns=["_prio", "_tp"])
        .reset_index(drop=True)
    )


def export_sri_lanka_candidates_csv(
    db_path: Path,
    output_path: Path,
    min_repeats: int = 3,
    threshold_mbps: float = 1.0,
    min_bytes: int = 256_000,
    filters: Optional[ReportFilter] = None,
) -> pd.DataFrame:
    """Export Sri Lanka local destination infrastructure, resource, and throughput report."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df = _build_candidate_rows(
        db_path=db_path,
        scope="srilanka",
        min_repeats=min_repeats,
        threshold_mbps=threshold_mbps,
        min_bytes=min_bytes,
    )
    df = _apply_report_filters(df, filters)
    lk_df = df[SRI_LANKA_COLUMNS] if not df.empty else pd.DataFrame(columns=SRI_LANKA_COLUMNS)
    lk_df.to_csv(output_path, index=False, encoding="utf-8")
    return lk_df


def export_international_candidates_csv(
    db_path: Path,
    output_path: Path,
    min_repeats: int = 3,
    threshold_mbps: float = 1.0,
    min_bytes: int = 256_000,
    filters: Optional[ReportFilter] = None,
) -> pd.DataFrame:
    """Export International destination infrastructure, resource, and throughput report."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df = _build_candidate_rows(
        db_path=db_path,
        scope="international",
        min_repeats=min_repeats,
        threshold_mbps=threshold_mbps,
        min_bytes=min_bytes,
    )
    df = _apply_report_filters(df, filters)
    df.to_csv(output_path, index=False, encoding="utf-8")
    return df


def export_combined_report_csv(
    db_path: Path,
    output_path: Path,
    min_repeats: int = 3,
    threshold_mbps: float = 1.0,
    min_bytes: int = 256_000,
    filters: Optional[ReportFilter] = None,
) -> pd.DataFrame:
    """Export combined Sri Lanka + International report with comparative cohorts."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df = _build_candidate_rows(
        db_path=db_path,
        scope="combined",
        min_repeats=min_repeats,
        threshold_mbps=threshold_mbps,
        min_bytes=min_bytes,
    )
    df = _apply_report_filters(df, filters)
    df.to_csv(output_path, index=False, encoding="utf-8")
    return df

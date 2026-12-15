"""SQLite persistence layer for measurement sessions and probe results."""

from dataclasses import asdict
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any

import pandas as pd

from core.models import (
    Classification,
    DiscoveredResource,
    DomainInfrastructureRecord,
    MeasurementResult,
)


class MeasurementStorage:
    """Manages SQLite storage for sessions and individual measurements."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    started_at_utc TEXT NOT NULL,
                    threshold_mbps REAL NOT NULL,
                    notes TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS measurements (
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
                    content_encoding TEXT,
                    accept_ranges TEXT,
                    transfer_encoding TEXT,
                    transfer_complete INTEGER NOT NULL DEFAULT 1,
                    stop_reason TEXT NOT NULL DEFAULT '',
                    provider TEXT NOT NULL DEFAULT 'Unknown',
                    endpoint_type TEXT NOT NULL DEFAULT 'general',
                    catalog_group TEXT NOT NULL DEFAULT 'Global',
                    domain TEXT NOT NULL DEFAULT '',
                    classification TEXT NOT NULL,
                    classification_reason TEXT NOT NULL,
                    error TEXT,
                    threshold_mbps REAL NOT NULL,
                    verification_count INTEGER NOT NULL DEFAULT 1
                );

                CREATE INDEX IF NOT EXISTS idx_measurements_target
                    ON measurements (target_name, timestamp_utc);
                CREATE INDEX IF NOT EXISTS idx_measurements_session
                    ON measurements (session_id);

                CREATE TABLE IF NOT EXISTS domain_infrastructure (
                    domain TEXT PRIMARY KEY,
                    inspected_at_utc TEXT NOT NULL,
                    category TEXT NOT NULL,
                    reachable INTEGER NOT NULL,
                    a_records_json TEXT NOT NULL,
                    aaaa_records_json TEXT NOT NULL,
                    cname_chain_json TEXT NOT NULL,
                    primary_ip TEXT,
                    connected_peer_ip TEXT,
                    ptr_record TEXT,
                    asn TEXT,
                    asn_org TEXT,
                    asn_country TEXT,
                    hosting_provider TEXT NOT NULL,
                    hosting_classification TEXT NOT NULL,
                    hosting_evidence TEXT NOT NULL,
                    cdn_indicators_json TEXT NOT NULL,
                    final_landing_url TEXT NOT NULL,
                    tls_subject_cn TEXT,
                    tls_issuer TEXT,
                    tls_san_json TEXT NOT NULL,
                    tls_not_after TEXT,
                    tls_protocol TEXT,
                    tls_verified INTEGER,
                    tls_error TEXT,
                    error TEXT,
                    catalog_group TEXT NOT NULL DEFAULT 'Sri Lanka Local Destinations',
                    registered_domain TEXT NOT NULL DEFAULT '',
                    public_suffix TEXT NOT NULL DEFAULT '',
                    domain_registration_country TEXT NOT NULL DEFAULT '',
                    asn_registration_country TEXT NOT NULL DEFAULT '',
                    estimated_hosting_country TEXT NOT NULL DEFAULT '',
                    cdn_provider TEXT NOT NULL DEFAULT '',
                    cdn_edge_pop TEXT NOT NULL DEFAULT '',
                    origin_hosting_evidence TEXT NOT NULL DEFAULT '',
                    evidence_source TEXT NOT NULL DEFAULT '',
                    raw_evidence_json TEXT NOT NULL DEFAULT '{}',
                    infrastructure_confidence TEXT NOT NULL DEFAULT 'LOW'
                );

                CREATE TABLE IF NOT EXISTS discovered_resources (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL,
                    discovered_at_utc TEXT NOT NULL,
                    resource_url TEXT NOT NULL,
                    final_url TEXT NOT NULL,
                    final_host TEXT NOT NULL,
                    http_status INTEGER,
                    mime_type TEXT,
                    size_bytes INTEGER,
                    accept_ranges TEXT,
                    suitable INTEGER NOT NULL,
                    suitability_tier TEXT NOT NULL,
                    suitability_score INTEGER NOT NULL,
                    suitability_reason TEXT NOT NULL,
                    lifecycle_state TEXT NOT NULL DEFAULT 'DISCOVERED',
                    resource_kind TEXT NOT NULL DEFAULT 'discovered_static_resource',
                    UNIQUE(domain, resource_url)
                );
                """
            )
            self._migrate_schema(conn)

    def _migrate_schema(self, conn: sqlite3.Connection) -> None:
        """Add new diagnostic/provenance columns to existing tables non-destructively."""
        table_migrations = {
            "measurements": [
                ("content_encoding", "TEXT"),
                ("accept_ranges", "TEXT"),
                ("transfer_encoding", "TEXT"),
                ("transfer_complete", "INTEGER NOT NULL DEFAULT 1"),
                ("stop_reason", "TEXT NOT NULL DEFAULT ''"),
                ("provider", "TEXT NOT NULL DEFAULT 'Unknown'"),
                ("endpoint_type", "TEXT NOT NULL DEFAULT 'general'"),
                ("catalog_group", "TEXT NOT NULL DEFAULT 'Global'"),
                ("domain", "TEXT NOT NULL DEFAULT ''"),
            ],
            "domain_infrastructure": [
                ("catalog_group", "TEXT NOT NULL DEFAULT 'Sri Lanka Local Destinations'"),
                ("registered_domain", "TEXT NOT NULL DEFAULT ''"),
                ("public_suffix", "TEXT NOT NULL DEFAULT ''"),
                ("domain_registration_country", "TEXT NOT NULL DEFAULT ''"),
                ("asn_registration_country", "TEXT NOT NULL DEFAULT ''"),
                ("estimated_hosting_country", "TEXT NOT NULL DEFAULT ''"),
                ("cdn_provider", "TEXT NOT NULL DEFAULT ''"),
                ("cdn_edge_pop", "TEXT NOT NULL DEFAULT ''"),
                ("origin_hosting_evidence", "TEXT NOT NULL DEFAULT ''"),
                ("evidence_source", "TEXT NOT NULL DEFAULT ''"),
                ("raw_evidence_json", "TEXT NOT NULL DEFAULT '{}'"),
                ("infrastructure_confidence", "TEXT NOT NULL DEFAULT 'LOW'"),
            ],
            "discovered_resources": [
                ("lifecycle_state", "TEXT NOT NULL DEFAULT 'DISCOVERED'"),
                ("resource_kind", "TEXT NOT NULL DEFAULT 'discovered_static_resource'"),
            ],
        }
        for table_name, cols in table_migrations.items():
            existing = {
                row["name"]
                for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()
            }
            for col_name, col_def in cols:
                if col_name not in existing:
                    conn.execute(
                        f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def}"
                    )

    def create_session(
        self,
        session_id: str,
        threshold_mbps: float = 1.0,
        notes: str = "",
    ) -> None:
        """Insert a measurement session record if it does not already exist."""
        started_at = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO sessions (session_id, started_at_utc, threshold_mbps, notes)
                VALUES (?, ?, ?, ?)
                """,
                (session_id, started_at, threshold_mbps, notes),
            )

    def save_measurement(self, result: MeasurementResult) -> int:
        """Persist a MeasurementResult and compute its cumulative verification_count."""
        redirect_json = json.dumps([asdict(hop) for hop in result.redirect_chain])
        dns_ips_json = json.dumps(result.dns_ips)
        cname_json = json.dumps(result.cname_chain)

        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM measurements
                WHERE target_name = ? AND classification NOT IN (?, ?)
                """,
                (
                    result.target_name,
                    Classification.NETWORK_ERROR.value,
                    Classification.INCOMPLETE_TRANSFER.value,
                ),
            ).fetchone()
            prior_valid = int(row["cnt"]) if row is not None else 0
            is_valid = result.classification not in (
                Classification.NETWORK_ERROR,
                Classification.INCOMPLETE_TRANSFER,
            )
            verification_count = prior_valid + 1 if is_valid else prior_valid

            cursor = conn.execute(
                """
                INSERT INTO measurements (
                    session_id, timestamp_utc, target_name, category,
                    initial_url, final_url, initial_host, final_host,
                    resolved_ip, dns_ips_json, cname_chain_json,
                    dns_time_ms, tcp_connect_ms, tls_handshake_ms, ttfb_ms,
                    download_time_s, total_time_s, bytes_downloaded,
                    overall_mbps, steady_state_mbps, warmup_mbps,
                    http_status, redirect_count, redirect_chain_json,
                    content_type, content_length_header,
                    content_encoding, accept_ranges, transfer_encoding,
                    transfer_complete, stop_reason,
                    provider, endpoint_type,
                    catalog_group, domain,
                    classification, classification_reason, error,
                    threshold_mbps, verification_count
                ) VALUES (
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?,
                    ?, ?, ?,
                    ?, ?,
                    ?, ?,
                    ?, ?,
                    ?, ?, ?,
                    ?, ?
                )
                """,
                (
                    result.session_id,
                    result.timestamp_utc,
                    result.target_name,
                    result.category,
                    result.initial_url,
                    result.final_url,
                    result.initial_host,
                    result.final_host,
                    result.resolved_ip,
                    dns_ips_json,
                    cname_json,
                    result.dns_time_ms,
                    result.tcp_connect_ms,
                    result.tls_handshake_ms,
                    result.ttfb_ms,
                    result.download_time_s,
                    result.total_time_s,
                    result.bytes_downloaded,
                    result.overall_mbps,
                    result.steady_state_mbps,
                    result.warmup_mbps,
                    result.http_status,
                    result.redirect_count,
                    redirect_json,
                    result.content_type,
                    result.content_length_header,
                    result.content_encoding,
                    result.accept_ranges,
                    result.transfer_encoding,
                    1 if result.transfer_complete else 0,
                    result.stop_reason,
                    result.provider,
                    result.endpoint_type,
                    result.catalog_group,
                    result.domain,
                    result.classification.value,
                    result.classification_reason,
                    result.error,
                    result.threshold_mbps,
                    verification_count,
                ),
            )
            return int(cursor.lastrowid)

    def get_recent_measurements(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return the most recent measurement rows ordered newest-first."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM measurements
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_all_measurements_df(self) -> pd.DataFrame:
        """Load all recorded measurements into a pandas DataFrame."""
        with self._connect() as conn:
            return pd.read_sql_query(
                "SELECT * FROM measurements ORDER BY id ASC",
                conn,
            )

    def save_domain_infrastructure(self, record: DomainInfrastructureRecord) -> None:
        """Upsert infrastructure, DNS, ASN, CDN, and TLS observations for a domain."""
        tls_verified_int = (
            None if record.tls_verified is None else (1 if record.tls_verified else 0)
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO domain_infrastructure (
                    domain, inspected_at_utc, category, reachable,
                    a_records_json, aaaa_records_json, cname_chain_json,
                    primary_ip, connected_peer_ip, ptr_record,
                    asn, asn_org, asn_country,
                    hosting_provider, hosting_classification, hosting_evidence,
                    cdn_indicators_json, final_landing_url,
                    tls_subject_cn, tls_issuer, tls_san_json,
                    tls_not_after, tls_protocol, tls_verified, tls_error, error,
                    catalog_group, registered_domain, public_suffix,
                    domain_registration_country, asn_registration_country,
                    estimated_hosting_country, cdn_provider, cdn_edge_pop,
                    origin_hosting_evidence, evidence_source,
                    raw_evidence_json, infrastructure_confidence
                ) VALUES (
                    ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?,
                    ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?,
                    ?, ?, ?,
                    ?, ?,
                    ?, ?
                )
                """,
                (
                    record.domain,
                    record.inspected_at_utc,
                    record.category,
                    1 if record.reachable else 0,
                    json.dumps(record.a_records),
                    json.dumps(record.aaaa_records),
                    json.dumps(record.cname_chain),
                    record.primary_ip,
                    record.connected_peer_ip,
                    record.ptr_record,
                    record.asn,
                    record.asn_org,
                    record.asn_country,
                    record.hosting_provider,
                    record.hosting_classification,
                    record.hosting_evidence,
                    json.dumps(record.cdn_indicators),
                    record.final_landing_url,
                    record.tls_subject_cn,
                    record.tls_issuer,
                    json.dumps(record.tls_san),
                    record.tls_not_after,
                    record.tls_protocol,
                    tls_verified_int,
                    record.tls_error,
                    record.error,
                    record.catalog_group,
                    record.registered_domain,
                    record.public_suffix,
                    record.domain_registration_country,
                    record.asn_registration_country,
                    record.estimated_hosting_country,
                    record.cdn_provider,
                    record.cdn_edge_pop,
                    record.origin_hosting_evidence,
                    record.evidence_source,
                    record.raw_evidence_json,
                    record.infrastructure_confidence,
                ),
            )

    def save_discovered_resources(self, resources: list[DiscoveredResource]) -> None:
        """Upsert candidate downloadable resources discovered on a domain."""
        if not resources:
            return
        with self._connect() as conn:
            for res in resources:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO discovered_resources (
                        domain, discovered_at_utc, resource_url, final_url, final_host,
                        http_status, mime_type, size_bytes, accept_ranges,
                        suitable, suitability_tier, suitability_score, suitability_reason,
                        lifecycle_state, resource_kind
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        res.domain,
                        res.discovered_at_utc,
                        res.resource_url,
                        res.final_url,
                        res.final_host,
                        res.http_status,
                        res.mime_type,
                        res.size_bytes,
                        res.accept_ranges,
                        1 if res.suitable else 0,
                        res.suitability_tier,
                        res.suitability_score,
                        res.suitability_reason,
                        res.lifecycle_state,
                        res.resource_kind,
                    ),
                )

    def update_resource_lifecycle(
        self, domain: str, final_url: str, new_state: str
    ) -> None:
        """Advance lifecycle_state for a matching discovered resource."""
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE discovered_resources
                SET lifecycle_state = ?
                WHERE domain = ? AND (final_url = ? OR resource_url = ?)
                """,
                (new_state, domain, final_url, final_url),
            )

    def get_domain_infrastructure_df(self) -> pd.DataFrame:
        """Load all recorded domain infrastructure inspections into a DataFrame."""
        with self._connect() as conn:
            return pd.read_sql_query(
                "SELECT * FROM domain_infrastructure ORDER BY domain ASC",
                conn,
            )

    def get_discovered_resources_df(self) -> pd.DataFrame:
        """Load all discovered downloadable resources into a DataFrame."""
        with self._connect() as conn:
            return pd.read_sql_query(
                "SELECT * FROM discovered_resources ORDER BY domain ASC, suitability_score DESC",
                conn,
            )

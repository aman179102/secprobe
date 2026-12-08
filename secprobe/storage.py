"""Thread-safe SQLite persistence for secprobe scan history."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import threading

from secprobe.models import Finding, ScanReport, ScanSummary, SeverityCounts

DEFAULT_DB_PATH = os.environ.get("SECPROBE_DB_PATH", "secprobe_history.db")


class ScanStorage:
    """Thread-safe SQLite store for scan summaries and findings."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    target_url TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    counts_json TEXT NOT NULL,
                    scanners_json TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    owasp_category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    evidence TEXT NOT NULL,
                    remediation TEXT NOT NULL,
                    url TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
                )
                """
            )
            self._conn.commit()

    def save_report(self, report: ScanReport) -> None:
        """Persist a full ScanReport and its findings atomically."""
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO scans (
                    scan_id, target_url, started_at, completed_at,
                    duration_ms, status, score, counts_json, scanners_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.scan_id,
                    report.target_url,
                    report.started_at,
                    report.completed_at,
                    report.duration_ms,
                    report.status,
                    report.score,
                    report.counts.model_dump_json(),
                    json.dumps(report.scanners_run),
                ),
            )
            self._conn.execute("DELETE FROM findings WHERE scan_id = ?", (report.scan_id,))
            self._conn.executemany(
                """
                INSERT INTO findings (
                    scan_id, rule_id, owasp_category, severity,
                    title, description, evidence, remediation, url
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        report.scan_id,
                        f.rule_id,
                        f.owasp_category,
                        f.severity.value,
                        f.title,
                        f.description,
                        f.evidence,
                        f.remediation,
                        f.url,
                    )
                    for f in report.findings
                ],
            )
            self._conn.commit()

    def list_scans(self, limit: int = 50) -> list[ScanSummary]:
        """Return recent scan summaries ordered newest first."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT s.scan_id, s.target_url, s.started_at, s.completed_at,
                       s.duration_ms, s.status, s.score, s.counts_json,
                       (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.scan_id) AS total_findings
                FROM scans s
                ORDER BY s.started_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return [
            ScanSummary(
                scan_id=row["scan_id"],
                target_url=row["target_url"],
                started_at=row["started_at"],
                completed_at=row["completed_at"],
                duration_ms=row["duration_ms"],
                status=row["status"],
                score=row["score"],
                counts=SeverityCounts.model_validate_json(row["counts_json"]),
                total_findings=row["total_findings"],
            )
            for row in rows
        ]

    def get_scan(self, scan_id: str) -> ScanReport | None:
        """Retrieve a full ScanReport by scan_id, or None if not found."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM scans WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()
            if row is None:
                return None

            finding_rows = self._conn.execute(
                "SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC",
                (scan_id,),
            ).fetchall()

        findings = [
            Finding(
                rule_id=fr["rule_id"],
                owasp_category=fr["owasp_category"],
                severity=fr["severity"],
                title=fr["title"],
                description=fr["description"],
                evidence=fr["evidence"],
                remediation=fr["remediation"],
                url=fr["url"],
            )
            for fr in finding_rows
        ]

        return ScanReport(
            scan_id=row["scan_id"],
            target_url=row["target_url"],
            started_at=row["started_at"],
            completed_at=row["completed_at"],
            duration_ms=row["duration_ms"],
            status=row["status"],
            score=row["score"],
            counts=SeverityCounts.model_validate_json(row["counts_json"]),
            findings=findings,
            scanners_run=json.loads(row["scanners_json"]),
        )

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

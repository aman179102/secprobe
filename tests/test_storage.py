"""Tests for SQLite ScanStorage persistence and thread safety."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from secprobe.models import Finding, ScanReport, Severity, compute_counts_and_score
from secprobe.storage import ScanStorage


def _make_report(scan_id: str, started_at: str, with_finding: bool = True) -> ScanReport:
    findings = (
        [
            Finding(
                rule_id="SEC-HDR-001",
                owasp_category="A05:2021 - Security Misconfiguration",
                severity=Severity.MEDIUM,
                title="Missing HSTS",
                description="Missing HSTS header.",
                evidence="Absent",
                remediation="Add HSTS.",
                url="http://example.local/",
            )
        ]
        if with_finding
        else []
    )
    counts, score = compute_counts_and_score(findings)
    return ScanReport(
        scan_id=scan_id,
        target_url="http://example.local/",
        started_at=started_at,
        completed_at=started_at,
        duration_ms=25,
        status="completed",
        score=score,
        counts=counts,
        findings=findings,
        scanners_run=["headers"],
    )


def test_storage_save_get_list_and_replace(tmp_path: Path) -> None:
    db_file = tmp_path / "secprobe_test.db"
    store = ScanStorage(db_file)
    try:
        assert store.get_scan("nonexistent") is None
        assert store.list_scans() == []

        r1 = _make_report("scan_old", "2026-12-08T09:00:00+00:00", with_finding=True)
        r2 = _make_report("scan_new", "2026-12-08T10:00:00+00:00", with_finding=False)
        store.save_report(r1)
        store.save_report(r2)

        summaries = store.list_scans(limit=10)
        assert [s.scan_id for s in summaries] == ["scan_new", "scan_old"]
        assert summaries[0].total_findings == 0
        assert summaries[1].total_findings == 1

        loaded = store.get_scan("scan_old")
        assert loaded is not None
        assert loaded.scan_id == "scan_old"
        assert len(loaded.findings) == 1
        assert loaded.findings[0].rule_id == "SEC-HDR-001"

        # Re-saving the same scan_id should replace findings cleanly
        r1_updated = _make_report("scan_old", "2026-12-08T09:00:00+00:00", with_finding=False)
        store.save_report(r1_updated)
        reloaded = store.get_scan("scan_old")
        assert reloaded is not None
        assert reloaded.findings == []
        assert reloaded.score == 100
    finally:
        store.close()


def test_storage_concurrent_writes(tmp_path: Path) -> None:
    store = ScanStorage(tmp_path / "concurrent.db")
    try:
        reports = [
            _make_report(f"scan_{i:02d}", f"2026-12-08T10:00:{i:02d}+00:00")
            for i in range(16)
        ]
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(store.save_report, reports))

        summaries = store.list_scans(limit=50)
        assert len(summaries) == 16
    finally:
        store.close()

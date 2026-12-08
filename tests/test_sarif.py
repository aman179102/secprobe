"""Tests for SARIF 2.1.0 JSON and standalone HTML report exporters."""

from __future__ import annotations

import json

from secprobe.models import Finding, ScanReport, Severity, compute_counts_and_score
from secprobe.sarif import SARIF_SCHEMA, export_html, export_sarif, export_sarif_json


def _sample_report() -> ScanReport:
    findings = [
        Finding(
            rule_id="SEC-AC-001",
            owasp_category="A05:2021 - Security Misconfiguration",
            severity=Severity.CRITICAL,
            title="Exposed Environment Configuration File (.env)",
            description="An environment file is publicly accessible.",
            evidence="GET http://example.local/.env -> HTTP 200",
            remediation="Block access to dotfiles.",
            url="http://example.local/.env",
        ),
        Finding(
            rule_id="SEC-HDR-001",
            owasp_category="A05:2021 - Security Misconfiguration",
            severity=Severity.MEDIUM,
            title="Missing Strict-Transport-Security (HSTS) Header",
            description="HSTS header is missing.",
            evidence="Header absent",
            remediation="Add HSTS header.",
            url="http://example.local/",
        ),
        Finding(
            rule_id="SEC-HDR-006",
            owasp_category="A05:2021 - Security Misconfiguration",
            severity=Severity.INFO,
            title="Missing Permissions-Policy Header",
            description="Permissions-Policy header is missing.",
            evidence="Header absent",
            remediation="Add Permissions-Policy header.",
            url="http://example.local/",
        ),
    ]
    counts, score = compute_counts_and_score(findings)
    return ScanReport(
        scan_id="abc123def456",
        target_url="http://example.local/",
        started_at="2026-12-08T10:00:00+00:00",
        completed_at="2026-12-08T10:00:01+00:00",
        duration_ms=42,
        status="completed",
        score=score,
        counts=counts,
        findings=findings,
        scanners_run=["headers", "access_control"],
    )


def test_export_sarif_schema_and_mappings() -> None:
    report = _sample_report()
    sarif = export_sarif(report)

    assert sarif["$schema"] == SARIF_SCHEMA
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "secprobe"
    assert len(driver["rules"]) == 3

    rules_by_id = {r["id"]: r for r in driver["rules"]}
    assert rules_by_id["SEC-AC-001"]["properties"]["security-severity"] == "9.5"
    assert rules_by_id["SEC-HDR-001"]["properties"]["security-severity"] == "5.0"

    results = run["results"]
    assert len(results) == 3
    levels = {r["ruleId"]: r["level"] for r in results}
    assert levels["SEC-AC-001"] == "error"
    assert levels["SEC-HDR-001"] == "warning"
    assert levels["SEC-HDR-006"] == "note"
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "http://example.local/.env"

    inv = run["invocations"][0]
    assert inv["executionSuccessful"] is True
    assert inv["properties"]["scan_id"] == "abc123def456"

    # Ensure JSON serialization round-trips cleanly
    parsed = json.loads(export_sarif_json(report))
    assert parsed["version"] == "2.1.0"


def test_export_html_contains_report_data_and_escapes_html() -> None:
    report = _sample_report()
    report.findings[0].evidence = "<script>alert(1)</script>"
    html_out = export_html(report)

    assert "<!DOCTYPE html>" in html_out
    assert "abc123def456" in html_out
    assert "SEC-AC-001" in html_out
    assert f"{report.score}/100" in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "<script>alert(1)</script>" not in html_out


def test_export_html_empty_findings() -> None:
    counts, score = compute_counts_and_score([])
    report = ScanReport(
        scan_id="clean000001",
        target_url="https://secure.example.com",
        started_at="2026-12-08T10:00:00+00:00",
        completed_at="2026-12-08T10:00:01+00:00",
        duration_ms=15,
        status="completed",
        score=score,
        counts=counts,
        findings=[],
        scanners_run=["headers"],
    )
    html_out = export_html(report)
    assert "100/100" in html_out
    assert "No vulnerabilities detected." in html_out

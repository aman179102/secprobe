"""Pydantic models for secprobe scan reports, findings, and API payloads."""

from __future__ import annotations

from enum import Enum
from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Normalized vulnerability severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 7,
    Severity.LOW: 3,
    Severity.INFO: 0,
}


class Finding(BaseModel):
    """A single security finding produced by a scanner module."""

    rule_id: str
    owasp_category: str
    severity: Severity
    title: str
    description: str
    evidence: str
    remediation: str
    url: str


class SeverityCounts(BaseModel):
    """Aggregated count of findings by severity."""

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class ScanReport(BaseModel):
    """Full scan result including score, counts, and all findings."""

    scan_id: str
    target_url: str
    started_at: str
    completed_at: str
    duration_ms: int
    status: str = "completed"
    score: int = Field(ge=0, le=100)
    counts: SeverityCounts
    findings: list[Finding] = Field(default_factory=list)
    scanners_run: list[str] = Field(default_factory=list)


class ScanSummary(BaseModel):
    """Lightweight scan metadata returned by history listing endpoints."""

    scan_id: str
    target_url: str
    started_at: str
    completed_at: str
    duration_ms: int
    status: str
    score: int
    counts: SeverityCounts
    total_findings: int


class ScanRequest(BaseModel):
    """Request payload for POST /api/scan."""

    url: str


def compute_counts_and_score(findings: list[Finding]) -> tuple[SeverityCounts, int]:
    """Compute severity counts and a 0-100 security posture score."""
    counts = SeverityCounts()
    penalty = 0
    for f in findings:
        if f.severity == Severity.CRITICAL:
            counts.critical += 1
        elif f.severity == Severity.HIGH:
            counts.high += 1
        elif f.severity == Severity.MEDIUM:
            counts.medium += 1
        elif f.severity == Severity.LOW:
            counts.low += 1
        else:
            counts.info += 1
        penalty += SEVERITY_WEIGHTS[f.severity]

    score = max(0, min(100, 100 - penalty))
    return counts, score

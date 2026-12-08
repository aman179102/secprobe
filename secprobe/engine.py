"""Scan orchestrator that executes all async scanner modules and builds ScanReport."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import time
from urllib.parse import urlparse
import uuid

import httpx

from secprobe.models import Finding, ScanReport, Severity, compute_counts_and_score
from secprobe.scanners import (
    scan_access_control,
    scan_cookies_csrf,
    scan_cors,
    scan_headers,
    scan_injection,
)

SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def validate_target_url(url: str) -> str:
    """Validate and normalize the target HTTP(S) URL."""
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("Target URL must not be empty.")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid target URL '{url}'. Must start with http:// or https://.")
    return cleaned


async def run_scan(
    target_url: str,
    *,
    timeout: float = 10.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ScanReport:
    """Execute all 5 OWASP scanners concurrently against target_url."""
    normalized_url = validate_target_url(target_url)
    scan_id = uuid.uuid4().hex[:12]
    started_at = datetime.now(timezone.utc).isoformat()
    t0 = time.perf_counter()

    scanner_registry = [
        ("headers", scan_headers),
        ("cors", scan_cors),
        ("cookies_csrf", scan_cookies_csrf),
        ("injection", scan_injection),
        ("access_control", scan_access_control),
    ]

    client_kwargs: dict = {
        "timeout": timeout,
        "headers": {"User-Agent": "secprobe/0.1.0 (OWASP AppSec Scanner)"},
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    all_findings: list[Finding] = []
    scanners_run: list[str] = []
    errors: list[Exception] = []

    async with httpx.AsyncClient(**client_kwargs) as client:
        tasks = [fn(client, normalized_url) for _, fn in scanner_registry]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        for (name, _), res in zip(scanner_registry, results):
            if isinstance(res, Exception):
                errors.append(res)
            else:
                scanners_run.append(name)
                all_findings.extend(res)

    if not scanners_run and errors:
        raise ConnectionError(f"Failed to scan {normalized_url}: {errors[0]}")

    # Deduplicate by (rule_id, url) and sort by severity
    deduped: dict[tuple[str, str], Finding] = {}
    for finding in all_findings:
        key = (finding.rule_id, finding.url)
        if key not in deduped:
            deduped[key] = finding

    sorted_findings = sorted(
        deduped.values(),
        key=lambda f: (SEVERITY_ORDER[f.severity], f.rule_id, f.url),
    )

    counts, score = compute_counts_and_score(sorted_findings)
    duration_ms = int((time.perf_counter() - t0) * 1000)
    completed_at = datetime.now(timezone.utc).isoformat()

    return ScanReport(
        scan_id=scan_id,
        target_url=normalized_url,
        started_at=started_at,
        completed_at=completed_at,
        duration_ms=duration_ms,
        status="completed",
        score=score,
        counts=counts,
        findings=sorted_findings,
        scanners_run=scanners_run,
    )

"""SARIF 2.1.0 JSON and standalone HTML executive report exporters."""

from __future__ import annotations

import html
import json

from secprobe.models import ScanReport, Severity

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

SEVERITY_TO_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

SEVERITY_TO_SECURITY_SCORE: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def export_sarif(report: ScanReport) -> dict:
    """Convert a ScanReport into a SARIF 2.1.0 compliant dictionary."""
    rules_by_id: dict[str, dict] = {}
    results: list[dict] = []

    for finding in report.findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "help": {
                    "text": finding.remediation,
                    "markdown": f"**Remediation:** {finding.remediation}",
                },
                "properties": {
                    "tags": ["security", finding.owasp_category],
                    "security-severity": SEVERITY_TO_SECURITY_SCORE[finding.severity],
                },
            }

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": SEVERITY_TO_SARIF_LEVEL[finding.severity],
                "message": {
                    "text": f"{finding.title} — Evidence: {finding.evidence}",
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.url},
                        }
                    }
                ],
                "properties": {
                    "severity": finding.severity.value,
                    "owasp_category": finding.owasp_category,
                    "remediation": finding.remediation,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secprobe",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/aman179102/secprobe",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "scan_id": report.scan_id,
                            "target_url": report.target_url,
                            "score": report.score,
                            "duration_ms": report.duration_ms,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def export_sarif_json(report: ScanReport, indent: int = 2) -> str:
    """Serialize a ScanReport to a SARIF 2.1.0 JSON string."""
    return json.dumps(export_sarif(report), indent=indent)


def export_html(report: ScanReport) -> str:
    """Render a standalone, self-contained HTML executive security report."""
    esc_target = html.escape(report.target_url)
    esc_id = html.escape(report.scan_id)
    esc_completed = html.escape(report.completed_at)

    score_color = "#10b981" if report.score >= 80 else "#f59e0b" if report.score >= 50 else "#ef4444"

    rows_html = []
    for f in report.findings:
        sev = f.severity.value
        rows_html.append(
            f"""
            <tr>
              <td><span class="badge badge-{html.escape(sev)}">{html.escape(sev.upper())}</span></td>
              <td><code>{html.escape(f.rule_id)}</code></td>
              <td>{html.escape(f.owasp_category)}</td>
              <td>
                <strong>{html.escape(f.title)}</strong>
                <p class="desc">{html.escape(f.description)}</p>
                <div class="meta"><strong>URL:</strong> <code>{html.escape(f.url)}</code></div>
                <div class="meta"><strong>Evidence:</strong> <code>{html.escape(f.evidence)}</code></div>
                <div class="meta rem"><strong>Remediation:</strong> {html.escape(f.remediation)}</div>
              </td>
            </tr>
            """
        )

    findings_block = (
        "\n".join(rows_html)
        if rows_html
        else '<tr><td colspan="4" style="text-align:center;color:#94a3b8;padding:24px;">No vulnerabilities detected.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>secprobe Executive Report — {esc_target}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:32px; line-height:1.5; }}
    .container {{ max-width:1100px; margin:0 auto; }}
    .header {{ display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #334155; padding-bottom:20px; margin-bottom:24px; }}
    .title {{ font-size:24px; font-weight:700; margin:0; color:#f8fafc; }}
    .subtitle {{ color:#94a3b8; font-size:14px; margin-top:4px; }}
    .score-box {{ text-align:right; }}
    .score {{ font-size:36px; font-weight:800; color:{score_color}; }}
    .kpis {{ display:grid; grid-template-columns:repeat(5, 1fr); gap:12px; margin-bottom:28px; }}
    .kpi {{ background:#1e293b; border:1px solid #334155; border-radius:8px; padding:14px; text-align:center; }}
    .kpi .num {{ font-size:24px; font-weight:700; }}
    .kpi .lbl {{ font-size:12px; color:#94a3b8; text-transform:uppercase; letter-spacing:.05em; }}
    table {{ width:100%; border-collapse:collapse; background:#1e293b; border:1px solid #334155; border-radius:8px; overflow:hidden; }}
    th, td {{ padding:14px; text-align:left; border-bottom:1px solid #334155; vertical-align:top; font-size:14px; }}
    th {{ background:#0f172a; color:#cbd5e1; font-size:12px; text-transform:uppercase; letter-spacing:.05em; }}
    code {{ background:#0f172a; padding:2px 6px; border-radius:4px; font-size:12px; color:#38bdf8; word-break:break-all; }}
    .desc {{ color:#cbd5e1; margin:6px 0; font-size:13px; }}
    .meta {{ font-size:12px; color:#94a3b8; margin-top:4px; }}
    .rem {{ color:#a7f3d0; }}
    .badge {{ display:inline-block; padding:3px 8px; border-radius:4px; font-size:11px; font-weight:700; }}
    .badge-critical {{ background:#7f1d1d; color:#fecaca; }}
    .badge-high {{ background:#7c2d12; color:#fed7aa; }}
    .badge-medium {{ background:#78350f; color:#fde68a; }}
    .badge-low {{ background:#1e3a8a; color:#bfdbfe; }}
    .badge-info {{ background:#334155; color:#e2e8f0; }}
    footer {{ margin-top:28px; font-size:12px; color:#64748b; text-align:center; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1 class="title">secprobe Executive Security Report</h1>
        <div class="subtitle">Target: <code>{esc_target}</code> &bull; Scan ID: <code>{esc_id}</code> &bull; Completed: {esc_completed} &bull; {report.duration_ms} ms</div>
      </div>
      <div class="score-box">
        <div class="score">{report.score}/100</div>
        <div class="subtitle">Security Score</div>
      </div>
    </div>

    <div class="kpis">
      <div class="kpi"><div class="num" style="color:#ef4444">{report.counts.critical}</div><div class="lbl">Critical</div></div>
      <div class="kpi"><div class="num" style="color:#f97316">{report.counts.high}</div><div class="lbl">High</div></div>
      <div class="kpi"><div class="num" style="color:#eab308">{report.counts.medium}</div><div class="lbl">Medium</div></div>
      <div class="kpi"><div class="num" style="color:#3b82f6">{report.counts.low}</div><div class="lbl">Low</div></div>
      <div class="kpi"><div class="num" style="color:#94a3b8">{report.counts.info}</div><div class="lbl">Info</div></div>
    </div>

    <table>
      <thead>
        <tr>
          <th style="width:90px">Severity</th>
          <th style="width:120px">Rule ID</th>
          <th style="width:210px">OWASP Category</th>
          <th>Finding, Evidence &amp; Remediation</th>
        </tr>
      </thead>
      <tbody>
        {findings_block}
      </tbody>
    </table>

    <footer>Generated by secprobe v0.1.0 &bull; OWASP Web AppSec &amp; API Scanner</footer>
  </div>
</body>
</html>
"""

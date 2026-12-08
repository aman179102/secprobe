"""CLI entrypoint for secprobe (`secprobe scan` and `secprobe serve`)."""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path
import sys

import uvicorn

from secprobe.engine import run_scan
from secprobe.sarif import export_html, export_sarif_json
from secprobe.storage import ScanStorage


def _cmd_scan(args: argparse.Namespace) -> int:
    try:
        report = asyncio.run(run_scan(args.url, timeout=args.timeout))
    except Exception as exc:
        print(f"[secprobe] Error: {exc}", file=sys.stderr)
        return 1

    if not args.no_save:
        storage = ScanStorage()
        storage.save_report(report)
        storage.close()

    print(f"secprobe scan complete — {report.target_url}")
    print(f"Scan ID   : {report.scan_id}")
    print(f"Score     : {report.score}/100")
    print(f"Duration  : {report.duration_ms} ms")
    print(
        f"Findings  : {len(report.findings)} "
        f"(critical={report.counts.critical}, high={report.counts.high}, "
        f"medium={report.counts.medium}, low={report.counts.low}, info={report.counts.info})"
    )
    print("-" * 72)
    for f in report.findings:
        print(f"[{f.severity.value.upper():8s}] {f.rule_id:14s} | {f.title}")
        print(f"           OWASP: {f.owasp_category}")
        print(f"           URL  : {f.url}")

    if args.sarif:
        sarif_path = Path(args.sarif)
        sarif_path.write_text(export_sarif_json(report), encoding="utf-8")
        print(f"SARIF 2.1.0 written to {sarif_path}")

    if args.html:
        html_path = Path(args.html)
        html_path.write_text(export_html(report), encoding="utf-8")
        print(f"HTML report written to {html_path}")

    if args.json:
        json_path = Path(args.json)
        json_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        print(f"JSON report written to {json_path}")

    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    uvicorn.run(
        "secprobe.app:app",
        host=args.host,
        port=args.port,
        reload=False,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="secprobe",
        description="OWASP Web AppSec & API Vulnerability Scanner",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a target URL for OWASP vulnerabilities")
    scan_p.add_argument("url", help="Target HTTP(S) URL to scan")
    scan_p.add_argument("--sarif", help="Write SARIF 2.1.0 output to file")
    scan_p.add_argument("--html", help="Write standalone HTML report to file")
    scan_p.add_argument("--json", help="Write raw JSON ScanReport to file")
    scan_p.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout in seconds")
    scan_p.add_argument("--no-save", action="store_true", help="Do not persist scan to SQLite history")
    scan_p.set_defaults(func=_cmd_scan)

    serve_p = sub.add_parser("serve", help="Start the secprobe Web GUI and REST API server")
    serve_p.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    serve_p.add_argument("--port", type=int, default=8770, help="Bind port (default: 8770)")
    serve_p.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

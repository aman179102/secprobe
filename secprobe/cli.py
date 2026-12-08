"""CLI entrypoint for secprobe (`secprobe scan` and `secprobe serve`)."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime
from pathlib import Path
import sys

import uvicorn

from secprobe import __version__
from secprobe.engine import run_scan
from secprobe.models import Severity
from secprobe.sarif import export_html, export_sarif_json
from secprobe.storage import ScanStorage

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
VIOLET = "\033[38;5;135m"
CYAN = "\033[38;5;39m"
WHITE = "\033[97m"
MUTED = "\033[38;5;245m"

SEV_BADGE = {
    Severity.CRITICAL: "\033[48;5;160;97;1m CRITICAL \033[0m",
    Severity.HIGH: "\033[48;5;166;97;1m   HIGH   \033[0m",
    Severity.MEDIUM: "\033[48;5;178;30;1m  MEDIUM  \033[0m",
    Severity.LOW: "\033[48;5;27;97;1m   LOW    \033[0m",
    Severity.INFO: "\033[48;5;240;97;1m   INFO   \033[0m",
}


def _trunc(text: str, width: int) -> str:
    if len(text) <= width:
        return text.ljust(width)
    return text[: max(1, width - 1)] + "…"


def _print_cli_report(report) -> None:
    """Render an executive ANSI-styled OWASP table & summary box to stdout."""
    score_color = "\033[38;5;196;1m" if report.score < 40 else ("\033[38;5;220;1m" if report.score < 75 else "\033[38;5;46;1m")
    risk_label = "Critical Risk" if report.score < 40 else ("Moderate Risk" if report.score < 75 else "Strong Posture")

    print()
    print(f"  {VIOLET}{BOLD}┃ SecProbe{RESET}  {DIM}v{__version__}{RESET}")
    print(f"  {VIOLET}┃{RESET} {MUTED}Automated Web Security & OWASP Top-10 Scanner{RESET}")
    print()
    print(f"  {CYAN}◎ Target   :{RESET} {WHITE}{report.target_url}{RESET}")
    print(f"  {CYAN}# Scan ID  :{RESET} {report.scan_id}")
    print(f"  {CYAN}▮ Score    :{RESET} {score_color}{report.score}/100 ({risk_label}){RESET}")
    print(f"  {CYAN}◷ Duration :{RESET} {report.duration_ms} ms")
    print(
        f"  {CYAN}▤ Findings :{RESET} {BOLD}{len(report.findings)}{RESET} "
        f"(critical={report.counts.critical}, high={report.counts.high}, "
        f"medium={report.counts.medium}, low={report.counts.low}, info={report.counts.info})"
    )
    print()

    w_idx, w_sev, w_rule, w_title, w_owasp, w_cvss, w_url = 3, 10, 13, 38, 28, 5, 34
    top = f"  {VIOLET}┌{'─'*(w_idx+2)}┬{'─'*(w_sev+2)}┬{'─'*(w_rule+2)}┬{'─'*(w_title+2)}┬{'─'*(w_owasp+2)}┬{'─'*(w_cvss+2)}┬{'─'*(w_url+2)}┐{RESET}"
    mid = f"  {VIOLET}├{'─'*(w_idx+2)}┼{'─'*(w_sev+2)}┼{'─'*(w_rule+2)}┼{'─'*(w_title+2)}┼{'─'*(w_owasp+2)}┼{'─'*(w_cvss+2)}┼{'─'*(w_url+2)}┤{RESET}"
    bot = f"  {VIOLET}└{'─'*(w_idx+2)}┴{'─'*(w_sev+2)}┴{'─'*(w_rule+2)}┴{'─'*(w_title+2)}┴{'─'*(w_owasp+2)}┴{'─'*(w_cvss+2)}┴{'─'*(w_url+2)}┘{RESET}"

    print(top)
    print(
        f"  {VIOLET}│{RESET} {BOLD}{'#':<{w_idx}}{RESET} {VIOLET}│{RESET} "
        f"{BOLD}{'Severity':<{w_sev}}{RESET} {VIOLET}│{RESET} "
        f"{BOLD}{'Rule ID':<{w_rule}}{RESET} {VIOLET}│{RESET} "
        f"{BOLD}{'Finding':<{w_title}}{RESET} {VIOLET}│{RESET} "
        f"{BOLD}{'OWASP Category':<{w_owasp}}{RESET} {VIOLET}│{RESET} "
        f"{BOLD}{'CVSS':<{w_cvss}}{RESET} {VIOLET}│{RESET} "
        f"{BOLD}{'URL':<{w_url}}{RESET} {VIOLET}│{RESET}"
    )
    print(mid)

    ordered = sorted(report.findings, key=lambda x: (-(x.cvss_score or 0.0), x.rule_id))
    for i, f in enumerate(ordered, start=1):
        badge = SEV_BADGE[f.severity]
        cvss_str = f"{(f.cvss_score or 0.0):.1f}".ljust(w_cvss)
        print(
            f"  {VIOLET}│{RESET} {str(i):<{w_idx}} {VIOLET}│{RESET} "
            f"{badge} {VIOLET}│{RESET} "
            f"{CYAN}{_trunc(f.rule_id, w_rule)}{RESET} {VIOLET}│{RESET} "
            f"{_trunc(f.title, w_title)} {VIOLET}│{RESET} "
            f"{MUTED}{_trunc(f.owasp_category, w_owasp)}{RESET} {VIOLET}│{RESET} "
            f"{BOLD}{cvss_str}{RESET} {VIOLET}│{RESET} "
            f"{DIM}{_trunc(f.url, w_url)}{RESET} {VIOLET}│{RESET}"
        )
    print(bot)
    print()

    ts = datetime.now().strftime("%d %b, %H:%M:%S")
    box_w = 148
    print(f"  {VIOLET}[+] Scan Summary{RESET}")
    print(f"  {VIOLET}┌{'─'*box_w}┐{RESET}")
    line1 = (
        f"   Total Findings : {len(report.findings):<8} │  Medium : {report.counts.medium:<8} │  "
        f"Security Score : {report.score} / 100 ({risk_label})"
    )
    line2 = (
        f"   Critical / High: {report.counts.critical} / {report.counts.high:<5} │  "
        f"Low/Info: {report.counts.low} / {report.counts.info:<5} │  "
        f"Scan Completed : {ts}"
    )
    print(f"  {VIOLET}│{RESET} {line1.ljust(box_w-1)}{VIOLET}│{RESET}")
    print(f"  {VIOLET}│{RESET} {line2.ljust(box_w-1)}{VIOLET}│{RESET}")
    print(f"  {VIOLET}└{'─'*box_w}┘{RESET}")
    print()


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

    _print_cli_report(report)

    if args.sarif:
        sarif_path = Path(args.sarif)
        sarif_path.write_text(export_sarif_json(report), encoding="utf-8")
        print(f"  SARIF 2.1.0 written to {sarif_path}")

    if args.html:
        html_path = Path(args.html)
        html_path.write_text(export_html(report), encoding="utf-8")
        print(f"  HTML report written to {html_path}")

    if args.json:
        json_path = Path(args.json)
        json_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        print(f"  JSON report written to {json_path}")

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

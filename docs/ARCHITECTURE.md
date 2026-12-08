# `secprobe` Architecture

`secprobe` is an async OWASP Web AppSec and API vulnerability scanner built on Python 3.11+, FastAPI, HTTPX, and Pydantic v2. It shares one core scanning engine across both the CLI (`secprobe scan`) and the Web GUI / REST API (`secprobe serve`).

## System Overview

```mermaid
flowchart LR
    CLI["CLI (secprobe scan)"] --> Engine["Orchestrator (secprobe/engine.py)"]
    GUI["Web GUI (secprobe/static/index.html)"] --> API["FastAPI Server (secprobe/app.py)"]
    API --> Engine
    API --> Demo["Built-in Sandbox (/demo-target)"]

    Engine --> H["headers.py"]
    Engine --> C["cors.py"]
    Engine --> K["cookies_csrf.py"]
    Engine --> I["injection.py"]
    Engine --> A["access_control.py"]

    Engine --> Models["ScanReport & Score (models.py)"]
    Models --> Storage["SQLite (storage.py)"]
    Models --> SARIF["SARIF 2.1.0 & HTML (sarif.py)"]
```

## Module Responsibilities

| Module | Responsibility |
| --- | --- |
| `secprobe/cli.py` | Parses `scan` and `serve` subcommands, runs `run_scan()` via `asyncio.run`, prints terminal findings, and writes `--sarif`, `--html`, and `--json` artifacts. |
| `secprobe/app.py` | FastAPI server exposing `/`, `/healthz`, `/api/scan`, `/api/scans`, `/api/scans/{scan_id}`, `/api/scans/{scan_id}/sarif`, `/api/scans/{scan_id}/report.html`, and the `/demo-target` sandbox. |
| `secprobe/engine.py` | Validates HTTP(S) target URLs (`validate_target_url`), executes all 5 scanner coroutines concurrently with `asyncio.gather(..., return_exceptions=True)`, deduplicates findings by `(rule_id, url)`, and sorts by severity. |
| `secprobe/models.py` | Defines `Severity`, `Finding`, `SeverityCounts`, `ScanReport`, `ScanSummary`, `ScanRequest`, and `compute_counts_and_score()`. |
| `secprobe/scanners/` | Five independent async probe modules (`headers.py`, `cors.py`, `cookies_csrf.py`, `injection.py`, `access_control.py`) returning `list[Finding]`. |
| `secprobe/storage.py` | Thread-safe SQLite persistence (`ScanStorage`) storing `scans` and `findings` with `ON DELETE CASCADE` foreign keys and `threading.Lock` synchronization. |
| `secprobe/sarif.py` | Converts `ScanReport` to SARIF 2.1.0 JSON (`export_sarif`, `export_sarif_json`) with `security-severity` metadata, and generates self-contained HTML reports (`export_html`). |
| `secprobe/static/index.html` | Single-file dark/light executive Web GUI with KPI score ring, OWASP Top-10 filters, expandable evidence/remediation rows, scan history sidebar, and export triggers. |

## Concurrency & Scoring Model

1. **Concurrent Scanner Execution**: `run_scan()` creates a single `httpx.AsyncClient` (with configurable `timeout` and optional `ASGITransport` for in-process testing) and dispatches all 5 scanners concurrently.
2. **Fault Isolation**: `return_exceptions=True` ensures a single failing probe does not abort the remaining scanners unless all scanners fail.
3. **Deterministic Scoring**: `compute_counts_and_score()` starts at `100` and subtracts per-finding severity weights (`critical: 25`, `high: 15`, `medium: 7`, `low: 3`, `info: 0`), clamped to `[0, 100]`.

## Data & Persistence

`ScanStorage` reads `SECPROBE_DB_PATH` (defaulting to `secprobe_history.db` in the working directory):

- `scans`: `scan_id` (PK), `target_url`, `started_at`, `completed_at`, `duration_ms`, `status`, `score`, `counts_json`, `scanners_json`.
- `findings`: `id` (PK), `scan_id` (FK -> `scans.scan_id`), `rule_id`, `owasp_category`, `severity`, `title`, `description`, `evidence`, `remediation`, `url`.

## API Endpoints

- `GET /` — Serves `secprobe/static/index.html`.
- `GET /healthz` — Returns `{"status": "ok", "service": "secprobe", "version": "0.1.0"}`.
- `POST /api/scan` — Accepts `{"url": "<target>"}`, runs `run_scan()`, persists to SQLite, and returns `ScanReport`.
- `GET /api/scans?limit=50` — Lists recent `ScanSummary` records ordered newest first.
- `GET /api/scans/{scan_id}` — Returns the full `ScanReport` (`404` if missing).
- `GET /api/scans/{scan_id}/sarif` — Returns SARIF 2.1.0 JSON (`application/sarif+json`).
- `GET /api/scans/{scan_id}/report.html` — Returns standalone HTML executive report (`text/html`).
- `GET /demo-target` (+ `/demo-target/login`, `/demo-target/search`, `/demo-target/.env`) — Intentional local vulnerable sandbox for safe testing.

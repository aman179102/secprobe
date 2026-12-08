# Building an Async OWASP Web AppSec & API Scanner in Python (`secprobe`)

Full-featured DAST suites are great for scheduled deep crawls, but during day-to-day backend and API development you often want a fast, deterministic sanity check you can run in CI or locally in under a second.

That is why I built **`secprobe`** — an async OWASP Top 10 (2021) scanner in Python 3.11+ with a CLI, FastAPI Web GUI, SQLite scan history, SARIF 2.1.0 export, and a built-in `/demo-target` sandbox.

## Architecture at a Glance

`secprobe` keeps one shared scanning core (`secprobe/engine.py`) behind both interfaces:

- **CLI (`secprobe/cli.py`)**: `secprobe scan <url> --sarif out.sarif --html out.html --json out.json`
- **Web GUI & REST API (`secprobe/app.py`)**: `secprobe serve --host 127.0.0.1 --port 8770`
- **5 Concurrent Scanners (`secprobe/scanners/`)**:
  - `headers.py` (`SEC-HDR-001`..`007`)
  - `cors.py` (`SEC-CORS-001`..`004`)
  - `cookies_csrf.py` (`SEC-COOKIE-001`..`003`, `SEC-CSRF-001`)
  - `injection.py` (`SEC-INJ-001`..`003`)
  - `access_control.py` (`SEC-AC-001`..`006`)
- **Storage & Reporting**: Thread-safe SQLite (`secprobe/storage.py`) and SARIF 2.1.0 / HTML exporters (`secprobe/sarif.py`).

## Non-Destructive by Design

Every probe in `secprobe` uses read-only HTTP `GET` requests with deterministic canaries (like benign HTML reflection strings and `Origin: https://evil.example`) rather than destructive payloads. It also computes a 0–100 posture score (`compute_counts_and_score` in `secprobe/models.py`) weighted by severity (`critical: 25`, `high: 15`, `medium: 7`, `low: 3`, `info: 0`).

## Trying It Out in 30 Seconds

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
secprobe serve --host 127.0.0.1 --port 8770
```

Open `http://127.0.0.1:8770` and click **Scan Built-in Demo Target**. You will immediately see 17 findings across `/demo-target`, `/demo-target/login`, `/demo-target/search`, and `/demo-target/.env`, with expandable evidence, remediation steps, and 1-click SARIF 2.1.0 / HTML export.

## Author

Aman Kumar (`@aman179102`) — [Portfolio](https://aman179102.netlify.app/) · [GitHub](https://github.com/aman179102)

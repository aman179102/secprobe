# secprobe

Async OWASP Web AppSec & API vulnerability scanner with a CLI, executive Web GUI, SQLite scan history, SARIF 2.1.0 export, and a built-in safe `/demo-target` sandbox.

![secprobe live scan demo](assets/demo.gif)

## What It Checks

`secprobe` runs 5 concurrent, non-destructive HTTP `GET` probe modules against any target URL:

| Scanner | Rules | OWASP Top 10 (2021) Coverage |
| --- | --- | --- |
| `headers` | `SEC-HDR-001`..`007` | Missing `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`; server banner leaks (`Server`, `X-Powered-By`) |
| `cors` | `SEC-CORS-001`..`004` | Arbitrary origin reflection, credentialed wildcard/reflected CORS, `null` origin trust |
| `cookies_csrf` | `SEC-COOKIE-001`..`003`, `SEC-CSRF-001` | Cookies missing `HttpOnly`, `Secure`, or `SameSite`; HTML `POST` forms missing anti-CSRF tokens |
| `injection` | `SEC-INJ-001`..`003` | Unescaped HTML canary reflection (Reflected XSS), DB error signature disclosure, open redirect parameters |
| `access_control` | `SEC-AC-001`..`006` | Exposed `/.env`, `/.git/HEAD`, `/actuator`, `/swagger.json`, `/debug`, and unauthenticated `/admin` |

See [COMPLIANCE.md](COMPLIANCE.md) for the full OWASP Top 10 / SOC 2 / GDPR mapping and [SECURITY.md](SECURITY.md) for authorized-use boundaries.

## Architecture

```mermaid
flowchart LR
    CLI["CLI (secprobe scan)"] --> Engine["Async Orchestrator (engine.py)"]
    GUI["Web GUI (index.html)"] --> API["FastAPI (app.py)"]
    API --> Engine
    API --> Demo["/demo-target Sandbox"]

    Engine --> Scanners["5 Concurrent Scanners (headers, cors, cookies_csrf, injection, access_control)"]
    Scanners --> Report["ScanReport + 0-100 Score"]
    Report --> DB["SQLite History (storage.py)"]
    Report --> Export["SARIF 2.1.0 & HTML (sarif.py)"]
```

Full module details are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Screenshots

### Executive Web GUI
![secprobe Web GUI Dashboard](assets/gui-dashboard.png)

### CLI Output
![secprobe CLI Scan Output](assets/cli-scan.png)

## Quickstart

### 1. Local Python (`.venv`)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

Start the Web GUI + API server (includes `/demo-target`):

```bash
secprobe serve --host 127.0.0.1 --port 8770
```

Open `http://127.0.0.1:8770` and click **Scan Built-in Demo Target**, or run a CLI scan against it from another terminal:

```bash
secprobe scan http://127.0.0.1:8770/demo-target \
  --sarif report.sarif \
  --html report.html \
  --json report.json
```

### 2. Docker

```bash
docker build -t secprobe .
docker run --rm -p 8770:8770 -e SECPROBE_DB_PATH=/app/data/secprobe_history.db secprobe
```

### 3. Render

This repository includes [render.yaml](render.yaml) configured with `runtime: docker`, `healthCheckPath: /healthz`, and `SECPROBE_DB_PATH=/tmp/secprobe_history.db`. Connect the repo in Render to deploy the Web GUI and `/demo-target` sandbox with zero extra config.

## CLI Reference

```text
secprobe scan <url> [--sarif FILE] [--html FILE] [--json FILE] [--timeout SEC] [--no-save]
secprobe serve [--host 127.0.0.1] [--port 8770]
```

## REST API

| Endpoint | Method | Description |
| --- | --- | --- |
| `/` | `GET` | Executive Web GUI dashboard |
| `/healthz` | `GET` | Liveness probe (`{"status": "ok", "service": "secprobe", "version": "0.1.0"}`) |
| `/api/scan` | `POST` | Run live scan (`{"url": "https://example.com"}`) and persist to SQLite |
| `/api/scans` | `GET` | List recent scan summaries (`?limit=50`) |
| `/api/scans/{scan_id}` | `GET` | Fetch full `ScanReport` JSON |
| `/api/scans/{scan_id}/sarif` | `GET` | Export SARIF 2.1.0 (`application/sarif+json`) |
| `/api/scans/{scan_id}/report.html` | `GET` | Export standalone HTML executive report |
| `/demo-target` | `GET` | Built-in intentional vulnerable sandbox |

## Testing

```bash
pip install -e . pytest pytest-asyncio
pytest -v
```

## Author

Built by **Aman Kumar** (`@aman179102`) — [Portfolio](https://aman179102.netlify.app/) · [GitHub](https://github.com/aman179102)

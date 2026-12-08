# Show HN: secprobe – Async OWASP Web AppSec & API Scanner with CLI, Web GUI, and SARIF 2.1.0

**Title:** Show HN: secprobe – Lightweight async OWASP scanner with CLI, Web GUI, and SARIF 2.1.0

**Body:**

Hi HN,

I built `secprobe` (`secprobe==0.1.0`), a lightweight Python 3.11+ OWASP Web AppSec and API scanner that runs both as a CLI (`secprobe scan`) and as a FastAPI Web GUI (`secprobe serve`).

When testing web services and APIs locally or in CI, I wanted something faster to spin up than heavy DAST suites, with machine-readable SARIF 2.1.0 output for GitHub Code Scanning and a clean dashboard for quick triage.

**How it works:**
- **5 concurrent async scanners** (`httpx.AsyncClient` + `asyncio.gather`):
  1. `headers`: checks `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Server`/`X-Powered-By` banner leaks.
  2. `cors`: tests arbitrary origin reflection, credentialed wildcard/reflected CORS, and `null` origin trust.
  3. `cookies_csrf`: checks `HttpOnly`, `Secure`, `SameSite`, and HTML `POST` forms missing anti-CSRF tokens.
  4. `injection`: sends non-destructive canary payloads for unescaped HTML reflection (XSS), database error signature disclosure, and open-redirect parameters.
  5. `access_control`: probes common exposed paths (`/.env`, `/.git/HEAD`, `/actuator`, `/swagger.json`, `/debug`, `/admin`) with SPA catch-all filtering.
- **Built-in safe `/demo-target` sandbox**: lets you test the scanner immediately in 1 click without pointing at external infrastructure.
- **Persistence & Exports**: SQLite scan history (`SECPROBE_DB_PATH`), SARIF 2.1.0 (`--sarif` / `/api/scans/{id}/sarif`), and standalone HTML executive reports (`--html` / `/api/scans/{id}/report.html`).

**Quickstart:**
```bash
pip install -e .
secprobe serve --host 127.0.0.1 --port 8770
# or CLI:
secprobe scan http://127.0.0.1:8770/demo-target --sarif report.sarif
```

Repo & docs: `README.md`, `docs/ARCHITECTURE.md`, `SECURITY.md`, `COMPLIANCE.md`.
Built by Aman Kumar (`@aman179102`) — https://aman179102.netlify.app/

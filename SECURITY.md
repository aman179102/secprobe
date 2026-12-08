# Security Policy & Safe Probe Boundaries (`secprobe`)

## 1. Authorized-Use Policy

`secprobe` is an automated OWASP Web Application & API Security Scanner built for **authorized security testing, pre-release QA gates, and educational sandbox demonstrations**.

- **Explicit Authorization Required**: Only run `secprobe` against targets you own or have explicit written authorization to test. Unauthorized scanning of third-party infrastructure may violate applicable laws (such as the CFAA, Computer Misuse Act, or local cybercrime statutes) and hosting Terms of Service.
- **Built-in Safe Sandbox**: For local testing, CI verification, and live demonstrations, `secprobe` includes a self-contained intentionally misconfigured sandbox at `/demo-target` (`/demo-target/login`, `/demo-target/search`, `/demo-target/.env`) with zero real secrets or external side effects.

## 2. Safe, Non-Destructive Probe Boundaries

All 5 scanner modules in `secprobe/scanners/` are strictly **read-only (`GET`)** and **non-destructive**:

| Scanner Module | Techniques Used | Explicit Safety Boundaries |
| --- | --- | --- |
| `headers` | Single `GET` response header inspection | Passive header analysis only (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Server`/`X-Powered-By`). |
| `cors` | `GET` with `Origin: https://evil-secprobe.example.com` and `Origin: null` | Evaluates `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials` without submitting state-changing requests. |
| `cookies_csrf` | `GET` `Set-Cookie` flag parsing & HTML `<form method="post">` inspection | Follows at most 3 same-origin auth-related links (`/login`, `/signin`, `/auth`, `/register`, `/account`) via `GET`; **never submits forms or credentials**. |
| `injection` | Benign canary reflection (`secprobeCanary<tag>9482`), single-quote syntax probe (`secprobe'`), and open-redirect probe (`https://example.org/secprobe-redirect`) | **No exploit payloads**, no `<script>` execution, no `UNION`/`SLEEP`/stacked SQL payloads, and no state mutation. |
| `access_control` | `GET` checks for `/.env`, `/.git/HEAD`, `/actuator`, `/swagger.json`, `/debug`, `/admin` | Uses a baseline 404 fingerprint (`/secprobe-nonexistent-404-check`) to suppress SPA catch-all false positives; **never brute-forces directories or credentials**. |

### Trust & Data-Handling Guarantees
- **No Remote Telemetry**: `secprobe` operates locally and does not phone home or upload scan results to external services.
- **Local SQLite Persistence**: Scan metadata and findings are stored locally in `secprobe_history.db` (or the path configured via `SECPROBE_DB_PATH`).
- **HTML Output Escaping**: The standalone HTML executive report exporter (`secprobe/sarif.py:export_html`) escapes all target URLs, scan IDs, titles, and probe evidence with `html.escape()` to prevent stored XSS when viewing reports.

## 3. Reporting a Vulnerability

If you discover a security vulnerability in `secprobe` itself (such as SSRF, report-export XSS, path traversal, or dependency exposure):

1. **Do not** open a public GitHub issue with exploit details for an unpatched vulnerability.
2. Report privately to the maintainer (**Aman Kumar**, `@aman179102`) with:
   - Affected component/file and version (`secprobe==0.1.0` or commit SHA)
   - Reproduction steps or minimal proof-of-concept
   - Potential impact assessment
3. We aim to acknowledge reports within 48 hours and release a coordinated fix promptly.

# Compliance & Audit Trail Mapping (`secprobe`)

This document maps `secprobe` scanner rules, report artifacts, and SQLite persistence to **OWASP Top 10 (2021)** categories and **SOC 2 / GDPR** audit and security-monitoring controls.

## 1. OWASP Top 10 (2021) Rule Coverage

Every finding emitted by `secprobe` carries a deterministic `rule_id`, normalized `severity`, `owasp_category`, `evidence`, and actionable `remediation`:

| OWASP Top 10 (2021) Category | Rule IDs | Scanner Module | What `secprobe` Verifies |
| --- | --- | --- | --- |
| **A01:2021 – Broken Access Control** | `SEC-AC-006`, `SEC-CSRF-001`, `SEC-COOKIE-003`, `SEC-INJ-003` | `access_control`, `cookies_csrf`, `injection` | Unauthenticated `/admin` exposure (`200 OK`), HTML `POST` forms missing anti-CSRF tokens, cookies missing `SameSite`, and open-redirect parameters (`next`, `redirect`, `url`). |
| **A02:2021 – Cryptographic Failures** | `SEC-COOKIE-001`, `SEC-COOKIE-002` | `cookies_csrf` | Session/application cookies missing `HttpOnly` (script access risk) or `Secure` (cleartext HTTP transmission risk). |
| **A03:2021 – Injection** | `SEC-INJ-001`, `SEC-INJ-002` | `injection` | Unescaped HTML canary reflection (potential Reflected XSS) and database error signature disclosure (`sqlite3`, MySQL, PostgreSQL, Oracle `ORA-`, SQL Server, `SQLSTATE`). |
| **A05:2021 – Security Misconfiguration** | `SEC-HDR-001`..`SEC-HDR-007`, `SEC-CORS-001`..`SEC-CORS-004`, `SEC-AC-001`..`SEC-AC-005` | `headers`, `cors`, `access_control` | Missing `HSTS`, `CSP`, `X-Frame-Options` / `frame-ancestors`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`; `Server`/`X-Powered-By` banner leaks; arbitrary/null/credentialed CORS; exposed `/.env`, `/.git/HEAD`, `/actuator`, `/swagger.json`, and `/debug`. |

## 2. CI/CD & SARIF 2.1.0 Evidence Export

`secprobe` supports machine-readable and executive-readable compliance artifacts:

- **SARIF 2.1.0 (`secprobe/sarif.py:export_sarif`, `GET /api/scans/{scan_id}/sarif`, `secprobe scan <url> --sarif out.sarif`)**:
  - Conforms to `https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json`.
  - Maps `critical`/`high` to `error`, `medium` to `warning`, and `low`/`info` to `note`, with `security-severity` scores (`9.5`, `7.5`, `5.0`, `3.0`, `1.0`) for GitHub Code Scanning / CI policy gates.
- **Standalone HTML Executive Report (`GET /api/scans/{scan_id}/report.html`, `secprobe scan <url> --html out.html`)**:
  - Self-contained report with 0-100 Security Score, severity KPI breakdown, evidence, and remediation guidance for audit sign-off.

## 3. SOC 2 & GDPR Audit Trail Mapping

`secprobe` persists scan records locally in SQLite (`secprobe/storage.py:ScanStorage`) across two normalized tables:
- `scans`: `scan_id`, `target_url`, `started_at` (ISO-8601 UTC), `completed_at` (ISO-8601 UTC), `duration_ms`, `status`, `score`, `counts_json`, `scanners_json`.
- `findings`: `scan_id` (foreign key with `ON DELETE CASCADE`), `rule_id`, `owasp_category`, `severity`, `title`, `description`, `evidence`, `remediation`, `url`.

| Framework Control | Objective | How `secprobe` Supports Evidence Collection |
| --- | --- | --- |
| **SOC 2 CC7.1** | Detect and monitor configuration changes & system vulnerabilities | Scheduled or CI-triggered `secprobe scan` runs produce timestamped `scans` and `findings` records plus SARIF 2.1.0 artifacts. |
| **SOC 2 CC6.1 / CC6.6** | Logical access controls & boundary protection | `access_control`, `cors`, and `cookies_csrf` verify `/admin`, `.env`, `.git/HEAD`, CORS origin policies, and session cookie flags. |
| **SOC 2 CC8.1** | Change management verification before production release | `GET /api/scans/{scan_id}/sarif` and `secprobe scan` exit codes/reports gate pull requests and staging deployments. |
| **GDPR Art. 32** | Security of processing (technical & organizational measures) | Regular automated verification of transport hardening (`HSTS`), XSS/injection defenses, and secret/config exposure prevention (`.env`, `/debug`, `/actuator`). |
| **GDPR Data Minimization** | Avoid collecting unnecessary personal data during security testing | `secprobe` performs non-destructive HTTP `GET` probes against endpoints and headers; it does not harvest, store, or transmit end-user PII. |

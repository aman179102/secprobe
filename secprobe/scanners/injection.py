"""Safe, non-destructive reflection, SQL error-signature, and open-redirect probes."""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

import httpx

from secprobe.models import Finding, Severity

OWASP_INJECTION = "A03:2021 - Injection"
OWASP_ACCESS = "A01:2021 - Broken Access Control"

# Strictly benign, non-executable canary string for unescaped HTML reflection detection
XSS_CANARY = "secprobeCanary<tag>9482"
SQL_PROBE = "secprobe'"
REDIRECT_PROBE = "https://example.org/secprobe-redirect"

SQL_ERROR_PATTERNS = [
    re.compile(r"sqlite3\.OperationalError", re.IGNORECASE),
    re.compile(r"SQL syntax.*MySQL|Warning.*mysql_", re.IGNORECASE),
    re.compile(r"PostgreSQL.*ERROR|PSQLException", re.IGNORECASE),
    re.compile(r"ORA-\d{4,5}", re.IGNORECASE),
    re.compile(r"Unclosed quotation mark after the character string", re.IGNORECASE),
    re.compile(r"near\s+[\"'].*[\"']:\s*syntax error", re.IGNORECASE),
    re.compile(r"SQLSTATE\[", re.IGNORECASE),
]

HREF_RE = re.compile(r"<a\b[^>]*\bhref\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)


def _with_query_param(url: str, key: str, value: str) -> str:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[key] = [value]
    new_query = urlencode(qs, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


async def _collect_probe_targets(client: httpx.AsyncClient, target_url: str) -> list[str]:
    targets = [target_url]
    try:
        resp = await client.get(target_url, follow_redirects=True)
        base_url = str(resp.url)
        base_host = urlparse(base_url).netloc
        for href in HREF_RE.findall(resp.text):
            resolved = urljoin(base_url, href)
            parsed = urlparse(resolved)
            if parsed.netloc == base_host and resolved not in targets:
                if any(k in parsed.path.lower() for k in ("search", "query", "find", "redirect")) or parsed.query:
                    targets.append(resolved)
    except httpx.HTTPError:
        pass
    return targets[:4]


async def scan_injection(client: httpx.AsyncClient, target_url: str) -> list[Finding]:
    """Run non-destructive canary reflection, SQL error-signature, and open-redirect checks."""
    findings: list[Finding] = []
    probe_urls = await _collect_probe_targets(client, target_url)

    found_xss = False
    found_sqli = False
    found_redirect = False

    for url in probe_urls:
        parsed = urlparse(url)
        existing_params = list(parse_qs(parsed.query).keys())
        test_params = existing_params[:2] if existing_params else ["q"]

        for param in test_params:
            if not found_xss:
                xss_url = _with_query_param(url, param, XSS_CANARY)
                try:
                    resp = await client.get(xss_url, follow_redirects=True)
                    ctype = resp.headers.get("content-type", "").lower()
                    if "html" in ctype and XSS_CANARY in resp.text:
                        findings.append(
                            Finding(
                                rule_id="SEC-INJ-001",
                                owasp_category=OWASP_INJECTION,
                                severity=Severity.HIGH,
                                title=f"Unescaped HTML Reflection (Potential Reflected XSS) on '{param}'",
                                description="A benign angle-bracket canary parameter was reflected verbatim in an HTML response without output encoding.",
                                evidence=f"GET {xss_url} reflected '{XSS_CANARY}' unescaped in text/html body.",
                                remediation="Contextually HTML-encode all untrusted input before rendering and enforce a strict Content-Security-Policy.",
                                url=xss_url,
                            )
                        )
                        found_xss = True
                except httpx.HTTPError:
                    pass

            if not found_sqli:
                sqli_url = _with_query_param(url, param, SQL_PROBE)
                try:
                    resp = await client.get(sqli_url, follow_redirects=True)
                    for pat in SQL_ERROR_PATTERNS:
                        match = pat.search(resp.text)
                        if match:
                            findings.append(
                                Finding(
                                    rule_id="SEC-INJ-002",
                                    owasp_category=OWASP_INJECTION,
                                    severity=Severity.CRITICAL,
                                    title=f"SQL Error Signature Disclosure on Parameter '{param}'",
                                    description="Sending a single-quote syntax probe triggered a database error signature in the HTTP response, indicating potential SQL injection.",
                                    evidence=f"GET {sqli_url} matched error signature: '{match.group(0)}'",
                                    remediation="Use parameterized queries / prepared statements exclusively and suppress detailed database errors in responses.",
                                    url=sqli_url,
                                )
                            )
                            found_sqli = True
                            break
                except httpx.HTTPError:
                    pass

        if not found_redirect:
            for redir_param in ("next", "redirect", "url"):
                redir_url = _with_query_param(url, redir_param, REDIRECT_PROBE)
                try:
                    resp = await client.get(redir_url, follow_redirects=False)
                    if resp.status_code in (301, 302, 303, 307, 308):
                        location = resp.headers.get("location", "")
                        if location.startswith(REDIRECT_PROBE):
                            findings.append(
                                Finding(
                                    rule_id="SEC-INJ-003",
                                    owasp_category=OWASP_ACCESS,
                                    severity=Severity.MEDIUM,
                                    title=f"Open Redirect via '{redir_param}' Query Parameter",
                                    description="The endpoint redirects to an arbitrary external URL supplied in a query parameter without allowlist validation.",
                                    evidence=f"GET {redir_url} -> HTTP {resp.status_code} Location: {location}",
                                    remediation="Restrict redirect targets to relative paths or an explicit allowlist of trusted hostnames.",
                                    url=redir_url,
                                )
                            )
                            found_redirect = True
                            break
                except httpx.HTTPError:
                    pass

    return findings

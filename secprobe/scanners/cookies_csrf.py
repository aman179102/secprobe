"""Cookie security flags and HTML POST form CSRF token scanner."""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

import httpx

from secprobe.models import Finding, Severity

OWASP_CRYPTO = "A02:2021 - Cryptographic Failures"
OWASP_ACCESS = "A01:2021 - Broken Access Control"

FORM_POST_RE = re.compile(
    r"<form\b([^>]*)>(.*?)</form>",
    re.IGNORECASE | re.DOTALL,
)
METHOD_POST_RE = re.compile(r"\bmethod\s*=\s*[\"']?post[\"']?", re.IGNORECASE)
CSRF_INPUT_RE = re.compile(
    r"<input\b[^>]*\bname\s*=\s*[\"'][^\"']*(?:csrf|xsrf|_token|authenticity_token)[^\"']*[\"']",
    re.IGNORECASE,
)
HREF_RE = re.compile(r"<a\b[^>]*\bhref\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)


def _check_cookies(set_cookies: list[str], url: str) -> list[Finding]:
    findings: list[Finding] = []
    for raw_cookie in set_cookies:
        name = raw_cookie.split("=", 1)[0].strip() or "<unnamed>"
        lower = raw_cookie.lower()
        attrs = [part.strip().lower() for part in lower.split(";")[1:]]

        if "httponly" not in attrs:
            findings.append(
                Finding(
                    rule_id="SEC-COOKIE-001",
                    owasp_category=OWASP_CRYPTO,
                    severity=Severity.MEDIUM,
                    title=f"Cookie '{name}' Missing HttpOnly Flag",
                    description="Cookies without the HttpOnly attribute can be accessed by client-side JavaScript via document.cookie.",
                    evidence=f"Set-Cookie: {raw_cookie}",
                    remediation="Add the 'HttpOnly' attribute to all session and sensitive cookies.",
                    url=url,
                )
            )

        if "secure" not in attrs:
            findings.append(
                Finding(
                    rule_id="SEC-COOKIE-002",
                    owasp_category=OWASP_CRYPTO,
                    severity=Severity.MEDIUM,
                    title=f"Cookie '{name}' Missing Secure Flag",
                    description="Cookies without the Secure attribute may be transmitted over unencrypted HTTP connections.",
                    evidence=f"Set-Cookie: {raw_cookie}",
                    remediation="Add the 'Secure' attribute so the cookie is only sent over HTTPS.",
                    url=url,
                )
            )

        has_samesite = any(a.startswith("samesite=") for a in attrs)
        if not has_samesite:
            findings.append(
                Finding(
                    rule_id="SEC-COOKIE-003",
                    owasp_category=OWASP_ACCESS,
                    severity=Severity.LOW,
                    title=f"Cookie '{name}' Missing SameSite Attribute",
                    description="Cookies without an explicit SameSite policy rely on browser defaults and may be exposed to CSRF.",
                    evidence=f"Set-Cookie: {raw_cookie}",
                    remediation="Set 'SameSite=Lax' or 'SameSite=Strict' on session cookies.",
                    url=url,
                )
            )
    return findings


def _check_post_forms(html_body: str, url: str) -> list[Finding]:
    findings: list[Finding] = []
    for attrs, inner in FORM_POST_RE.findall(html_body):
        if not METHOD_POST_RE.search(attrs):
            continue
        if not CSRF_INPUT_RE.search(inner):
            findings.append(
                Finding(
                    rule_id="SEC-CSRF-001",
                    owasp_category=OWASP_ACCESS,
                    severity=Severity.HIGH,
                    title="HTML POST Form Missing Anti-CSRF Token",
                    description="A state-changing <form method=\"post\"> was detected without a hidden CSRF/XSRF token input.",
                    evidence=f"<form {attrs.strip()}> contains no csrf/xsrf/_token input.",
                    remediation="Include a cryptographically random, per-session anti-CSRF token in every POST form and validate it server-side.",
                    url=url,
                )
            )
    return findings


async def scan_cookies_csrf(client: httpx.AsyncClient, target_url: str) -> list[Finding]:
    """Inspect Set-Cookie attributes and HTML POST forms for CSRF protections."""
    findings: list[Finding] = []
    resp = await client.get(target_url, follow_redirects=True)
    final_url = str(resp.url)
    target_host = urlparse(final_url).netloc

    findings.extend(_check_cookies(resp.headers.get_list("set-cookie"), final_url))

    content_type = resp.headers.get("content-type", "").lower()
    if "html" in content_type or "<form" in resp.text.lower():
        findings.extend(_check_post_forms(resp.text, final_url))

        # Follow up to 3 same-origin links (e.g., /login) to catch auth forms
        seen_urls = {final_url}
        candidate_links: list[str] = []
        for href in HREF_RE.findall(resp.text):
            resolved = urljoin(final_url, href)
            parsed = urlparse(resolved)
            if parsed.netloc == target_host and resolved not in seen_urls:
                if any(k in parsed.path.lower() for k in ("login", "signin", "auth", "register", "account")):
                    seen_urls.add(resolved)
                    candidate_links.append(resolved)

        for link in candidate_links[:3]:
            try:
                sub = await client.get(link, follow_redirects=True)
                sub_url = str(sub.url)
                findings.extend(_check_cookies(sub.headers.get_list("set-cookie"), sub_url))
                if "html" in sub.headers.get("content-type", "").lower() or "<form" in sub.text.lower():
                    findings.extend(_check_post_forms(sub.text, sub_url))
            except httpx.HTTPError:
                continue

    return findings

"""Security headers and information disclosure scanner."""

from __future__ import annotations

import httpx

from secprobe.models import Finding, Severity

OWASP_MISCONFIG = "A05:2021 - Security Misconfiguration"


async def scan_headers(client: httpx.AsyncClient, target_url: str) -> list[Finding]:
    """Check HTTP response headers for missing security controls and info leaks."""
    findings: list[Finding] = []
    resp = await client.get(target_url, follow_redirects=True)
    headers = {k.lower(): v for k, v in resp.headers.items()}
    final_url = str(resp.url)

    if "strict-transport-security" not in headers:
        findings.append(
            Finding(
                rule_id="SEC-HDR-001",
                owasp_category=OWASP_MISCONFIG,
                severity=Severity.MEDIUM,
                title="Missing Strict-Transport-Security (HSTS) Header",
                description="The response does not include an HSTS header, leaving users vulnerable to protocol downgrade attacks on first visit.",
                evidence="Header 'Strict-Transport-Security' absent in HTTP response.",
                remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' over HTTPS.",
                url=final_url,
            )
        )

    csp = headers.get("content-security-policy", "")
    if not csp:
        findings.append(
            Finding(
                rule_id="SEC-HDR-002",
                owasp_category=OWASP_MISCONFIG,
                severity=Severity.MEDIUM,
                title="Missing Content-Security-Policy (CSP) Header",
                description="No Content-Security-Policy header is configured to restrict script, style, and resource origins.",
                evidence="Header 'Content-Security-Policy' absent in HTTP response.",
                remediation="Define a restrictive CSP such as \"default-src 'self'; object-src 'none'; frame-ancestors 'none'\".",
                url=final_url,
            )
        )

    xfo = headers.get("x-frame-options", "")
    has_frame_ancestors = "frame-ancestors" in csp.lower()
    if not xfo and not has_frame_ancestors:
        findings.append(
            Finding(
                rule_id="SEC-HDR-003",
                owasp_category=OWASP_MISCONFIG,
                severity=Severity.MEDIUM,
                title="Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                description="Neither X-Frame-Options nor CSP frame-ancestors is set, allowing the page to be embedded in third-party iframes.",
                evidence="Both 'X-Frame-Options' and CSP 'frame-ancestors' are missing.",
                remediation="Set 'X-Frame-Options: DENY' (or 'SAMEORIGIN') and CSP 'frame-ancestors \\'none\\''.",
                url=final_url,
            )
        )

    xcto = headers.get("x-content-type-options", "").lower()
    if xcto != "nosniff":
        findings.append(
            Finding(
                rule_id="SEC-HDR-004",
                owasp_category=OWASP_MISCONFIG,
                severity=Severity.LOW,
                title="Missing or Invalid X-Content-Type-Options Header",
                description="Without 'X-Content-Type-Options: nosniff', browsers may MIME-sniff responses away from declared Content-Type.",
                evidence=f"X-Content-Type-Options={headers.get('x-content-type-options', '<missing>')}",
                remediation="Set 'X-Content-Type-Options: nosniff' on all responses.",
                url=final_url,
            )
        )

    if "referrer-policy" not in headers:
        findings.append(
            Finding(
                rule_id="SEC-HDR-005",
                owasp_category=OWASP_MISCONFIG,
                severity=Severity.LOW,
                title="Missing Referrer-Policy Header",
                description="No Referrer-Policy header is present, which may leak full URLs or query parameters in Referer headers.",
                evidence="Header 'Referrer-Policy' absent in HTTP response.",
                remediation="Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
                url=final_url,
            )
        )

    if "permissions-policy" not in headers:
        findings.append(
            Finding(
                rule_id="SEC-HDR-006",
                owasp_category=OWASP_MISCONFIG,
                severity=Severity.INFO,
                title="Missing Permissions-Policy Header",
                description="No Permissions-Policy header restricts powerful browser features such as camera, microphone, or geolocation.",
                evidence="Header 'Permissions-Policy' absent in HTTP response.",
                remediation="Set 'Permissions-Policy: geolocation=(), microphone=(), camera=()'.",
                url=final_url,
            )
        )

    leaked = []
    for h in ("server", "x-powered-by"):
        if h in headers and headers[h].strip():
            leaked.append(f"{h}: {headers[h]}")
    if leaked:
        findings.append(
            Finding(
                rule_id="SEC-HDR-007",
                owasp_category=OWASP_MISCONFIG,
                severity=Severity.LOW,
                title="Server / Technology Stack Banner Disclosure",
                description="HTTP response headers disclose server software or framework details that aid attacker reconnaissance.",
                evidence="; ".join(leaked),
                remediation="Strip or genericize 'Server' and 'X-Powered-By' headers at the reverse proxy or app server.",
                url=final_url,
            )
        )

    return findings

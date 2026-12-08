"""CORS misconfiguration scanner."""

from __future__ import annotations

import httpx

from secprobe.models import Finding, Severity

OWASP_MISCONFIG = "A05:2021 - Security Misconfiguration"
PROBE_ORIGIN = "https://evil-secprobe.example.com"


async def scan_cors(client: httpx.AsyncClient, target_url: str) -> list[Finding]:
    """Probe target for arbitrary Origin reflection and credentialed wildcard CORS."""
    findings: list[Finding] = []

    resp = await client.get(
        target_url,
        headers={"Origin": PROBE_ORIGIN},
        follow_redirects=True,
    )
    headers = {k.lower(): v for k, v in resp.headers.items()}
    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    final_url = str(resp.url)

    if acao == PROBE_ORIGIN and acac == "true":
        findings.append(
            Finding(
                rule_id="SEC-CORS-001",
                owasp_category=OWASP_MISCONFIG,
                severity=Severity.HIGH,
                title="Arbitrary Origin Reflected with Credentials Allowed (CORS)",
                description="The server reflects an untrusted Origin header in Access-Control-Allow-Origin while setting Access-Control-Allow-Credentials: true, enabling cross-origin authenticated data theft.",
                evidence=f"Origin: {PROBE_ORIGIN} -> Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: {acac}",
                remediation="Validate Origin against a strict allowlist of trusted domains instead of reflecting arbitrary origins.",
                url=final_url,
            )
        )
    elif acao == PROBE_ORIGIN:
        findings.append(
            Finding(
                rule_id="SEC-CORS-002",
                owasp_category=OWASP_MISCONFIG,
                severity=Severity.MEDIUM,
                title="Arbitrary Origin Reflected in CORS Policy",
                description="The server reflects arbitrary Origin headers in Access-Control-Allow-Origin.",
                evidence=f"Origin: {PROBE_ORIGIN} -> Access-Control-Allow-Origin: {acao}",
                remediation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
                url=final_url,
            )
        )
    elif acao == "*" and acac == "true":
        findings.append(
            Finding(
                rule_id="SEC-CORS-003",
                owasp_category=OWASP_MISCONFIG,
                severity=Severity.HIGH,
                title="Wildcard CORS Origin Combined with Allow-Credentials",
                description="Access-Control-Allow-Origin: * is paired with Access-Control-Allow-Credentials: true, indicating an insecure CORS configuration.",
                evidence=f"Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: {acac}",
                remediation="Never combine wildcard origins with credentials; specify explicit trusted origins.",
                url=final_url,
            )
        )

    null_resp = await client.get(
        target_url,
        headers={"Origin": "null"},
        follow_redirects=True,
    )
    null_acao = null_resp.headers.get("access-control-allow-origin", "").strip().lower()
    if null_acao == "null":
        findings.append(
            Finding(
                rule_id="SEC-CORS-004",
                owasp_category=OWASP_MISCONFIG,
                severity=Severity.MEDIUM,
                title="Null Origin Allowed in CORS Policy",
                description="The server accepts 'Origin: null', which can be forged from sandboxed iframes or local files.",
                evidence="Origin: null -> Access-Control-Allow-Origin: null",
                remediation="Reject 'null' origins and enforce a strict HTTPS origin allowlist.",
                url=str(null_resp.url),
            )
        )

    return findings

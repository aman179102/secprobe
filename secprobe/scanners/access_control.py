"""Sensitive file/endpoint exposure and broken access control scanner."""

from __future__ import annotations

import json
from urllib.parse import urlparse, urlunparse

import httpx

from secprobe.models import Finding, Severity

OWASP_ACCESS = "A01:2021 - Broken Access Control"
OWASP_MISCONFIG = "A05:2021 - Security Misconfiguration"


def _build_candidate_bases(target_url: str) -> list[str]:
    parsed = urlparse(target_url)
    path = parsed.path.rstrip("/")
    bases: list[str] = []
    if path:
        bases.append(urlunparse(parsed._replace(path=path, query="", fragment="")))
    root = urlunparse(parsed._replace(path="", query="", fragment=""))
    if root not in bases:
        bases.append(root)
    return bases


def _looks_like_env(text: str) -> bool:
    if "<html" in text.lower() or "<!doctype" in text.lower():
        return False
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    return any("=" in ln and not ln.startswith("<") for ln in lines)


def _looks_like_git_head(text: str) -> bool:
    return text.strip().startswith("ref: refs/")


def _looks_like_json_api_doc(text: str) -> bool:
    try:
        data = json.loads(text)
    except ValueError:
        return False
    return isinstance(data, dict) and ("openapi" in data or "swagger" in data or "paths" in data)


def _looks_like_actuator(text: str) -> bool:
    try:
        data = json.loads(text)
    except ValueError:
        return False
    return isinstance(data, dict) and ("_links" in data or "status" in data or "activeProfiles" in data)


async def scan_access_control(client: httpx.AsyncClient, target_url: str) -> list[Finding]:
    """Check for exposed sensitive files, debug/actuator endpoints, and unprotected admin paths."""
    findings: list[Finding] = []
    seen_rules: set[str] = set()

    for base in _build_candidate_bases(target_url):
        # Baseline 404 fingerprint to avoid SPA catch-all false positives
        baseline_status: int | None = None
        baseline_len: int | None = None
        try:
            b_resp = await client.get(f"{base}/secprobe-nonexistent-404-check", follow_redirects=False)
            baseline_status = b_resp.status_code
            baseline_len = len(b_resp.text)
        except httpx.HTTPError:
            pass

        checks = [
            (
                "/.env",
                "SEC-AC-001",
                OWASP_MISCONFIG,
                Severity.CRITICAL,
                "Exposed Environment Configuration File (.env)",
                "An environment file containing configuration or secrets is publicly accessible.",
                "Block access to dotfiles (.env, .git) at the web server / reverse proxy and remove secrets from webroot.",
                _looks_like_env,
            ),
            (
                "/.git/HEAD",
                "SEC-AC-002",
                OWASP_MISCONFIG,
                Severity.HIGH,
                "Exposed Git Repository Metadata (.git/HEAD)",
                "The .git directory is served over HTTP, potentially allowing source code and commit history disclosure.",
                "Deny HTTP access to all '.git' paths in your web server or deployment configuration.",
                _looks_like_git_head,
            ),
            (
                "/actuator",
                "SEC-AC-003",
                OWASP_MISCONFIG,
                Severity.HIGH,
                "Unauthenticated Spring Boot Actuator Endpoint Exposed",
                "Actuator operational endpoints are accessible without authentication.",
                "Restrict /actuator/** endpoints to internal networks or require admin authentication.",
                _looks_like_actuator,
            ),
            (
                "/swagger.json",
                "SEC-AC-004",
                OWASP_MISCONFIG,
                Severity.LOW,
                "Publicly Exposed API Schema (/swagger.json)",
                "An OpenAPI/Swagger specification is publicly readable, exposing internal API routes and schemas.",
                "Disable public API documentation in production or gate it behind authentication.",
                _looks_like_json_api_doc,
            ),
            (
                "/debug",
                "SEC-AC-005",
                OWASP_MISCONFIG,
                Severity.MEDIUM,
                "Exposed Debug Endpoint (/debug)",
                "A /debug endpoint returned HTTP 200 OK, potentially leaking runtime diagnostics.",
                "Disable debug endpoints in production builds and restrict access via authentication.",
                None,
            ),
            (
                "/admin",
                "SEC-AC-006",
                OWASP_ACCESS,
                Severity.HIGH,
                "Unauthenticated Admin Endpoint Accessible (/admin)",
                "The /admin path returned HTTP 200 OK without enforcing authentication or returning 401/403.",
                "Enforce strong authentication and role-based access control on all /admin routes.",
                None,
            ),
        ]

        for suffix, rule_id, owasp, sev, title, desc, rem, validator in checks:
            if rule_id in seen_rules:
                continue
            probe_url = f"{base}{suffix}"
            try:
                resp = await client.get(probe_url, follow_redirects=False)
            except httpx.HTTPError:
                continue

            if resp.status_code != 200:
                continue

            if validator is not None:
                if not validator(resp.text):
                    continue
            else:
                # For generic endpoints (/debug, /admin), ensure it isn't just an SPA 200 catch-all
                if baseline_status == 200 and baseline_len is not None and abs(len(resp.text) - baseline_len) < 32:
                    continue

            seen_rules.add(rule_id)
            findings.append(
                Finding(
                    rule_id=rule_id,
                    owasp_category=owasp,
                    severity=sev,
                    title=title,
                    description=desc,
                    evidence=f"GET {probe_url} -> HTTP {resp.status_code} ({len(resp.content)} bytes)",
                    remediation=rem,
                    url=probe_url,
                )
            )

    return findings

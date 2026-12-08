"""Tests for all 5 secprobe OWASP scanner modules and the scan orchestrator."""

from __future__ import annotations

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
import httpx
import pytest

from secprobe.app import app as secprobe_app
from secprobe.engine import run_scan, validate_target_url
from secprobe.models import Severity
from secprobe.scanners import (
    scan_access_control,
    scan_cookies_csrf,
    scan_cors,
    scan_headers,
    scan_injection,
)


def _rule_ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


# ---------------------------------------------------------------------------
# 1. Security Headers Scanner (headers.py)
# ---------------------------------------------------------------------------


async def test_headers_scanner_flags_missing_headers_and_banner() -> None:
    mock_app = FastAPI()

    @mock_app.get("/")
    async def root() -> Response:
        resp = PlainTextResponse("ok")
        resp.headers["Server"] = "MockServer/2.1"
        resp.headers["X-Powered-By"] = "MockFramework"
        return resp

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app), base_url="http://mock.local"
    ) as client:
        findings = await scan_headers(client, "http://mock.local/")

    ids = _rule_ids(findings)
    assert {
        "SEC-HDR-001",
        "SEC-HDR-002",
        "SEC-HDR-003",
        "SEC-HDR-004",
        "SEC-HDR-005",
        "SEC-HDR-006",
        "SEC-HDR-007",
    }.issubset(ids)


async def test_headers_scanner_passes_on_hardened_response() -> None:
    mock_app = FastAPI()

    @mock_app.get("/")
    async def root() -> Response:
        resp = PlainTextResponse("ok")
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Permissions-Policy"] = "geolocation=()"
        return resp

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app), base_url="http://mock.local"
    ) as client:
        findings = await scan_headers(client, "http://mock.local/")

    assert findings == []


# ---------------------------------------------------------------------------
# 2. CORS Scanner (cors.py)
# ---------------------------------------------------------------------------


async def test_cors_scanner_reflected_origin_with_credentials_and_null() -> None:
    mock_app = FastAPI()

    @mock_app.get("/")
    async def root(request: Request) -> Response:
        resp = PlainTextResponse("ok")
        origin = request.headers.get("origin")
        if origin:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
        return resp

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app), base_url="http://mock.local"
    ) as client:
        findings = await scan_cors(client, "http://mock.local/")

    ids = _rule_ids(findings)
    assert "SEC-CORS-001" in ids
    assert "SEC-CORS-004" in ids


async def test_cors_scanner_reflected_origin_without_credentials() -> None:
    mock_app = FastAPI()

    @mock_app.get("/")
    async def root(request: Request) -> Response:
        resp = PlainTextResponse("ok")
        origin = request.headers.get("origin")
        if origin and origin != "null":
            resp.headers["Access-Control-Allow-Origin"] = origin
        return resp

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app), base_url="http://mock.local"
    ) as client:
        findings = await scan_cors(client, "http://mock.local/")

    assert _rule_ids(findings) == {"SEC-CORS-002"}


async def test_cors_scanner_wildcard_with_credentials() -> None:
    mock_app = FastAPI()

    @mock_app.get("/")
    async def root() -> Response:
        resp = PlainTextResponse("ok")
        resp.headers["Access-Control-Allow-Origin"] = "*"
        resp.headers["Access-Control-Allow-Credentials"] = "true"
        return resp

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app), base_url="http://mock.local"
    ) as client:
        findings = await scan_cors(client, "http://mock.local/")

    assert _rule_ids(findings) == {"SEC-CORS-003"}


async def test_cors_scanner_strict_allowlist_passes() -> None:
    mock_app = FastAPI()

    @mock_app.get("/")
    async def root() -> Response:
        resp = PlainTextResponse("ok")
        resp.headers["Access-Control-Allow-Origin"] = "https://trusted.example.com"
        return resp

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app), base_url="http://mock.local"
    ) as client:
        findings = await scan_cors(client, "http://mock.local/")

    assert findings == []


# ---------------------------------------------------------------------------
# 3. Cookies & CSRF Scanner (cookies_csrf.py)
# ---------------------------------------------------------------------------


async def test_cookies_csrf_flags_insecure_cookie_and_missing_csrf_on_linked_login() -> None:
    mock_app = FastAPI()

    @mock_app.get("/")
    async def root() -> Response:
        resp = HTMLResponse('<a href="/login">Login</a>')
        resp.headers["Set-Cookie"] = "sid=abc123; Path=/"
        return resp

    @mock_app.get("/login")
    async def login() -> Response:
        return HTMLResponse(
            '<form method="POST" action="/login"><input name="user" /></form>'
        )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app), base_url="http://mock.local"
    ) as client:
        findings = await scan_cookies_csrf(client, "http://mock.local/")

    ids = _rule_ids(findings)
    assert {"SEC-COOKIE-001", "SEC-COOKIE-002", "SEC-COOKIE-003", "SEC-CSRF-001"}.issubset(ids)


async def test_cookies_csrf_passes_when_hardened_and_token_present() -> None:
    mock_app = FastAPI()

    @mock_app.get("/")
    async def root() -> Response:
        resp = HTMLResponse(
            '<form method="post" action="/submit">'
            '<input type="hidden" name="csrf_token" value="xyz" />'
            "</form>"
        )
        resp.headers["Set-Cookie"] = "sid=abc123; HttpOnly; Secure; SameSite=Strict; Path=/"
        return resp

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app), base_url="http://mock.local"
    ) as client:
        findings = await scan_cookies_csrf(client, "http://mock.local/")

    assert findings == []


# ---------------------------------------------------------------------------
# 4. Injection Scanner (injection.py)
# ---------------------------------------------------------------------------


async def test_injection_scanner_detects_reflection_sqli_and_open_redirect() -> None:
    mock_app = FastAPI()

    @mock_app.get("/")
    async def root() -> Response:
        return HTMLResponse('<a href="/search?q=test">Search</a>')

    @mock_app.get("/search")
    async def search(q: str = "", next: str | None = None) -> Response:
        if next:
            return RedirectResponse(url=next, status_code=302)
        if "'" in q:
            return HTMLResponse("PostgreSQL ERROR: syntax error at end of input")
        return HTMLResponse(f"<p>Results: {q}</p>")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app), base_url="http://mock.local"
    ) as client:
        findings = await scan_injection(client, "http://mock.local/")

    ids = _rule_ids(findings)
    assert {"SEC-INJ-001", "SEC-INJ-002", "SEC-INJ-003"}.issubset(ids)


async def test_injection_scanner_passes_on_escaped_safe_endpoint() -> None:
    mock_app = FastAPI()

    @mock_app.get("/")
    async def root(q: str = "") -> Response:
        safe = q.replace("<", "&lt;").replace(">", "&gt;")
        return HTMLResponse(f"<p>{safe}</p>")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app), base_url="http://mock.local"
    ) as client:
        findings = await scan_injection(client, "http://mock.local/")

    assert findings == []


# ---------------------------------------------------------------------------
# 5. Access Control Scanner (access_control.py)
# ---------------------------------------------------------------------------


async def test_access_control_detects_all_exposed_endpoints() -> None:
    mock_app = FastAPI()

    @mock_app.get("/.env")
    async def env() -> Response:
        return PlainTextResponse("DB_PASS=dummy\n")

    @mock_app.get("/.git/HEAD")
    async def git_head() -> Response:
        return PlainTextResponse("ref: refs/heads/main\n")

    @mock_app.get("/actuator")
    async def actuator() -> Response:
        return JSONResponse({"status": "UP", "_links": {}})

    @mock_app.get("/swagger.json")
    async def swagger() -> Response:
        return JSONResponse({"openapi": "3.0.0", "paths": {}})

    @mock_app.get("/debug")
    async def debug() -> Response:
        return PlainTextResponse("debug vars dump " + ("x" * 64))

    @mock_app.get("/admin")
    async def admin() -> Response:
        return HTMLResponse("<h1>Admin Panel</h1>" + ("a" * 64))

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app), base_url="http://mock.local"
    ) as client:
        findings = await scan_access_control(client, "http://mock.local/")

    ids = _rule_ids(findings)
    assert ids == {
        "SEC-AC-001",
        "SEC-AC-002",
        "SEC-AC-003",
        "SEC-AC-004",
        "SEC-AC-005",
        "SEC-AC-006",
    }


async def test_access_control_suppresses_spa_catchall_false_positives() -> None:
    mock_app = FastAPI()

    @mock_app.get("/{full_path:path}")
    async def spa_catchall(full_path: str) -> Response:
        return HTMLResponse("<!doctype html><html><body>SPA Shell</body></html>")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app), base_url="http://mock.local"
    ) as client:
        findings = await scan_access_control(client, "http://mock.local/")

    assert findings == []


# ---------------------------------------------------------------------------
# 6. Orchestrator & Built-in /demo-target Integration
# ---------------------------------------------------------------------------


def test_validate_target_url() -> None:
    assert validate_target_url("  https://example.com/app  ") == "https://example.com/app"
    with pytest.raises(ValueError):
        validate_target_url("")
    with pytest.raises(ValueError):
        validate_target_url("ftp://example.com")
    with pytest.raises(ValueError):
        validate_target_url("not-a-url")


async def test_run_scan_against_demo_target() -> None:
    report = await run_scan(
        "http://testserver/demo-target",
        transport=httpx.ASGITransport(app=secprobe_app),
    )

    assert report.status == "completed"
    assert report.target_url == "http://testserver/demo-target"
    assert set(report.scanners_run) == {
        "headers",
        "cors",
        "cookies_csrf",
        "injection",
        "access_control",
    }
    assert len(report.findings) >= 10
    assert report.counts.critical >= 1
    assert report.counts.high >= 1
    assert 0 <= report.score <= 100

    # Verify findings are sorted with critical before medium/low/info
    order = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    ranks = [order[f.severity] for f in report.findings]
    assert ranks == sorted(ranks)

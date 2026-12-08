"""FastAPI web server, REST API, and built-in safe /demo-target sandbox."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
import httpx

from secprobe import __version__
from secprobe.engine import run_scan, validate_target_url
from secprobe.models import ScanReport, ScanRequest
from secprobe.sarif import export_html, export_sarif
from secprobe.storage import ScanStorage

STATIC_DIR = Path(__file__).resolve().parent / "static"
INDEX_HTML = STATIC_DIR / "index.html"

app = FastAPI(
    title="secprobe",
    description="OWASP Web AppSec & API Vulnerability Scanner",
    version=__version__,
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def get_storage() -> ScanStorage:
    """Return or lazily initialize the app's ScanStorage instance."""
    if not hasattr(app.state, "storage") or app.state.storage is None:
        app.state.storage = ScanStorage()
    return app.state.storage


@app.get("/", response_class=HTMLResponse)
async def serve_index() -> Response:
    """Serve the Web GUI dashboard."""
    if INDEX_HTML.exists():
        return FileResponse(INDEX_HTML, media_type="text/html")
    return HTMLResponse(
        "<h1>secprobe</h1><p>Dashboard frontend (<code>secprobe/static/index.html</code>) not yet built.</p>",
        status_code=200,
    )


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    """Liveness/readiness healthcheck endpoint."""
    return {"status": "ok", "service": "secprobe", "version": __version__}


@app.post("/api/scan", response_model=ScanReport)
async def api_scan(payload: ScanRequest) -> ScanReport:
    """Run a live OWASP scan against the requested target URL and persist to SQLite."""
    try:
        normalized = validate_target_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    parsed = urlparse(normalized)
    transport = httpx.ASGITransport(app=app) if parsed.netloc == "testserver" else None

    try:
        report = await run_scan(normalized, transport=transport)
    except ConnectionError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Scan failed: {exc}") from exc

    get_storage().save_report(report)
    return report


@app.get("/api/scans")
async def api_list_scans(limit: int = 50) -> dict:
    """List recent scans ordered newest first."""
    scans = get_storage().list_scans(limit=max(1, min(limit, 200)))
    return {"scans": [s.model_dump() for s in scans]}


@app.get("/api/scans/{scan_id}", response_model=ScanReport)
async def api_get_scan(scan_id: str) -> ScanReport:
    """Fetch a single scan report by scan_id."""
    report = get_storage().get_scan(scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    return report


@app.get("/api/scans/{scan_id}/sarif")
async def api_get_scan_sarif(scan_id: str) -> Response:
    """Export a scan report as SARIF 2.1.0 JSON."""
    report = get_storage().get_scan(scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    sarif_doc = export_sarif(report)
    return JSONResponse(
        content=sarif_doc,
        media_type="application/sarif+json",
        headers={"Content-Disposition": f'attachment; filename="secprobe-{scan_id}.sarif"'},
    )


@app.get("/api/scans/{scan_id}/report.html", response_class=HTMLResponse)
async def api_get_scan_html(scan_id: str) -> Response:
    """Export a scan report as a standalone HTML executive report."""
    report = get_storage().get_scan(scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    return HTMLResponse(
        content=export_html(report),
        headers={"Content-Disposition": f'inline; filename="secprobe-{scan_id}.html"'},
    )


# ---------------------------------------------------------------------------
# Built-in Safe Sandbox (/demo-target) for zero-risk live scanning demos
# ---------------------------------------------------------------------------


@app.get("/demo-target", response_class=HTMLResponse)
async def demo_target_root(request: Request) -> Response:
    """Intentionally misconfigured local sandbox page for safe scanner demos."""
    html_body = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Demo Target Sandbox</title></head>
<body>
  <h1>secprobe Safe Demo Target</h1>
  <p>This built-in sandbox intentionally exhibits common OWASP misconfigurations for local testing.</p>
  <ul>
    <li><a href="/demo-target/login">Login Form (missing CSRF token)</a></li>
    <li><a href="/demo-target/search?q=hello">Search Endpoint (reflection &amp; error probe)</a></li>
    <li><a href="/demo-target/.env">Mock .env Exposure</a></li>
  </ul>
</body>
</html>"""
    resp = HTMLResponse(content=html_body, status_code=200)
    resp.headers["Server"] = "DemoApp/1.0"
    resp.headers["Set-Cookie"] = "session_id=demo_session_placeholder; Path=/demo-target"
    origin = request.headers.get("origin")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.get("/demo-target/login", response_class=HTMLResponse)
async def demo_target_login() -> Response:
    """Mock login form missing an anti-CSRF hidden token."""
    return HTMLResponse(
        """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Demo Login</title></head>
<body>
  <h2>Demo Login</h2>
  <form method="post" action="/demo-target/login">
    <label>Username: <input type="text" name="username" /></label>
    <label>Password: <input type="password" name="password" /></label>
    <button type="submit">Sign In</button>
  </form>
</body>
</html>""",
        status_code=200,
    )


@app.get("/demo-target/search", response_class=HTMLResponse)
async def demo_target_search(q: str = "", next: str | None = None) -> Response:
    """Mock search endpoint for non-destructive canary reflection, SQL error signature, and redirect checks."""
    if next:
        return RedirectResponse(url=next, status_code=302)
    if "'" in q:
        return HTMLResponse(
            "<html><body><h3>Search Error</h3><pre>sqlite3.OperationalError: near \"'\": syntax error</pre></body></html>",
            status_code=200,
        )
    return HTMLResponse(
        f"<html><body><h2>Search Results</h2><p>You searched for: {q}</p></body></html>",
        status_code=200,
    )


@app.get("/demo-target/.env", response_class=PlainTextResponse)
async def demo_target_env() -> Response:
    """Mock exposed .env file with non-sensitive placeholder values."""
    return PlainTextResponse(
        "APP_ENV=demo_sandbox\nDEMO_API_KEY=placeholder_not_a_real_secret\n",
        status_code=200,
    )

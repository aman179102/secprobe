"""Tests for FastAPI Web GUI (/), REST API (/api/*), and /demo-target sandbox."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from secprobe.app import INDEX_HTML, app
from secprobe.storage import ScanStorage


@pytest.fixture()
def client(tmp_path: Path):
    """Provide a TestClient backed by an isolated temporary SQLite database."""
    prev_storage = getattr(app.state, "storage", None)
    test_store = ScanStorage(tmp_path / "api_test.db")
    app.state.storage = test_store
    try:
        with TestClient(app) as c:
            yield c
    finally:
        test_store.close()
        app.state.storage = prev_storage


def test_healthz(client: TestClient) -> None:
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "service": "secprobe", "version": "0.1.0"}


def test_gui_index_serves_dashboard_html(client: TestClient) -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert INDEX_HTML.exists(), "secprobe/static/index.html should exist"
    body = resp.text
    assert "secprobe" in body.lower()
    assert "/api/scan" in body


def test_demo_target_endpoints(client: TestClient) -> None:
    r_root = client.get("/demo-target", headers={"Origin": "https://evil.example"})
    assert r_root.status_code == 200
    assert r_root.headers.get("access-control-allow-origin") == "https://evil.example"
    assert r_root.headers.get("access-control-allow-credentials") == "true"

    r_login = client.get("/demo-target/login")
    assert r_login.status_code == 200
    assert '<form method="post"' in r_login.text.lower()

    r_search = client.get("/demo-target/search?q=hello")
    assert r_search.status_code == 200
    assert "hello" in r_search.text

    r_sqli = client.get("/demo-target/search?q=a'")
    assert r_sqli.status_code == 200
    assert "sqlite3.OperationalError" in r_sqli.text

    r_redir = client.get("/demo-target/search?next=https://example.org/out", follow_redirects=False)
    assert r_redir.status_code == 302
    assert r_redir.headers["location"] == "https://example.org/out"

    r_env = client.get("/demo-target/.env")
    assert r_env.status_code == 200
    assert "APP_ENV=demo_sandbox" in r_env.text


def test_scan_lifecycle_persistence_and_exports(client: TestClient) -> None:
    # 1. Trigger scan against built-in /demo-target
    scan_resp = client.post("/api/scan", json={"url": "http://testserver/demo-target"})
    assert scan_resp.status_code == 200
    report = scan_resp.json()
    scan_id = report["scan_id"]

    assert report["status"] == "completed"
    assert report["target_url"] == "http://testserver/demo-target"
    assert len(report["findings"]) >= 10
    assert set(report["scanners_run"]) == {
        "headers",
        "cors",
        "cookies_csrf",
        "injection",
        "access_control",
    }

    # 2. Verify scan appears in history listing
    list_resp = client.get("/api/scans?limit=10")
    assert list_resp.status_code == 200
    scans = list_resp.json()["scans"]
    assert any(s["scan_id"] == scan_id for s in scans)

    # 3. Verify GET /api/scans/{scan_id}
    get_resp = client.get(f"/api/scans/{scan_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["scan_id"] == scan_id

    # 4. Verify SARIF 2.1.0 export
    sarif_resp = client.get(f"/api/scans/{scan_id}/sarif")
    assert sarif_resp.status_code == 200
    assert "application/sarif+json" in sarif_resp.headers["content-type"]
    sarif_doc = sarif_resp.json()
    assert sarif_doc["version"] == "2.1.0"
    assert len(sarif_doc["runs"][0]["results"]) == len(report["findings"])

    # 5. Verify HTML executive report export
    html_resp = client.get(f"/api/scans/{scan_id}/report.html")
    assert html_resp.status_code == 200
    assert "text/html" in html_resp.headers["content-type"]
    assert scan_id in html_resp.text


def test_api_validation_and_404_errors(client: TestClient) -> None:
    bad_resp = client.post("/api/scan", json={"url": "not-a-valid-url"})
    assert bad_resp.status_code == 400

    assert client.get("/api/scans/does-not-exist").status_code == 404
    assert client.get("/api/scans/does-not-exist/sarif").status_code == 404
    assert client.get("/api/scans/does-not-exist/report.html").status_code == 404

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path

from suscheck.dashboard import server as dashboard_server


REPO_ROOT = Path(__file__).resolve().parents[1]
REAL_REPORT = REPO_ROOT / "tests" / "fixtures" / "android_static_dir_depcheck.json"

DASHBOARD_MODULE = dashboard_server
DASHBOARD_DIR = dashboard_server.STATIC_DIR


def _http_get(server: ThreadingHTTPServer, path: str) -> tuple[int, str]:
    url = f"http://127.0.0.1:{server.server_port}{path}"
    req = urllib.request.Request(url)

    try:
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.getcode(), response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


@contextmanager
def _running_server(report_path: Path | None):
    DASHBOARD_MODULE.DashboardRequestHandler.report_path = report_path
    handler = partial(DASHBOARD_MODULE.DashboardRequestHandler, directory=str(DASHBOARD_DIR))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_dashboard_server_serves_assets_and_report() -> None:
    assert REAL_REPORT.exists()

    with _running_server(REAL_REPORT) as server:
        index_status, _ = _http_get(server, "/index.html")
        app_status, _ = _http_get(server, "/app.js")
        css_status, _ = _http_get(server, "/styles.css")
        report_status, report_body = _http_get(server, "/report.json")
        report_qs_status, _ = _http_get(server, "/report.json?cache_bust=1")
        health_status, health_body = _http_get(server, "/healthz")

    assert index_status == 200
    assert app_status == 200
    assert css_status == 200
    assert report_status == 200
    assert report_qs_status == 200

    payload = json.loads(report_body)
    assert "target" in payload
    assert "pri_score" in payload
    assert "verdict" in payload
    assert isinstance(payload.get("findings"), list)

    assert health_status == 200
    health_payload = json.loads(health_body)
    assert health_payload["status"] == "ok"
    assert health_payload["report_configured"] is True
    assert health_payload["report_exists"] is True


def test_dashboard_server_no_report_returns_404_json() -> None:
    with _running_server(None) as server:
        status, body = _http_get(server, "/report.json")

    assert status == 404
    payload = json.loads(body)
    assert payload["error"] == "no_report_configured"


def test_dashboard_server_missing_report_returns_404_json(tmp_path: Path) -> None:
    missing = tmp_path / "missing_report.json"

    with _running_server(missing) as server:
        status, body = _http_get(server, "/report.json")

    assert status == 404
    payload = json.loads(body)
    assert payload["error"] == "report_not_found"


def test_dashboard_server_invalid_json_returns_422_and_stays_alive(tmp_path: Path) -> None:
    invalid = tmp_path / "invalid_report.json"
    invalid.write_text("{bad json", encoding="utf-8")

    with _running_server(invalid) as server:
        first_status, first_body = _http_get(server, "/report.json")
        second_status, second_body = _http_get(server, "/report.json")
        asset_status, _ = _http_get(server, "/index.html")

    assert first_status == 422
    assert second_status == 422
    assert asset_status == 200

    first_payload = json.loads(first_body)
    second_payload = json.loads(second_body)
    assert first_payload["error"] == "invalid_report_json"
    assert second_payload["error"] == "invalid_report_json"


def _http_post(server: ThreadingHTTPServer, body: dict, headers: dict[str, str]) -> int:
    req = urllib.request.Request(
        f"http://127.0.0.1:{server.server_port}/scan",
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.getcode()
    except urllib.error.HTTPError as exc:
        return exc.code


def test_scan_endpoint_refuses_cross_site_requests() -> None:
    """A web page must not be able to trigger scans/VT uploads of local files (CSRF)."""
    attack = {"target": "/home/user/.ssh/id_rsa", "flags": {"vt": True, "upload_vt": True}}
    with _running_server(None) as server:
        # "simple" cross-site request: text/plain needs no CORS preflight
        assert _http_post(server, attack, {"Content-Type": "text/plain"}) == 403
        # JSON from a foreign origin
        assert _http_post(server, attack, {"Content-Type": "application/json", "Origin": "https://evil.example"}) == 403
        # DNS rebinding: attacker hostname resolving to 127.0.0.1
        assert _http_post(server, attack, {"Content-Type": "application/json", "Host": "evil.example"}) == 403


def test_scan_command_cannot_be_given_extra_options() -> None:
    handler = DASHBOARD_MODULE.DashboardRequestHandler
    cmd = handler._build_scan_command(
        handler.__new__(handler), target="--upload-vt", profile="default", output_path=Path("o.json"), flags={}
    )
    assert cmd[-2:] == ["--", "--upload-vt"]
    import pytest

    with pytest.raises(ValueError):
        handler._build_scan_command(
            handler.__new__(handler), target="x", profile="default --upload-vt", output_path=Path("o.json"), flags={}
        )


def test_scan_command_passes_ai_deep_toggle() -> None:
    handler = DASHBOARD_MODULE.DashboardRequestHandler
    inst = handler.__new__(handler)
    on = handler._build_scan_command(inst, target="t", profile="default", output_path=Path("o.json"), flags={})
    off = handler._build_scan_command(inst, target="t", profile="default", output_path=Path("o.json"), flags={"ai_deep": False})
    assert "--ai-deep" in on and "--no-ai-deep" in off


def test_serve_refuses_non_loopback_host() -> None:
    import pytest

    with pytest.raises(SystemExit):
        DASHBOARD_MODULE.serve(host="0.0.0.0", port=0, open_browser=False)


def test_cleanup_runtime_removes_only_old_files(tmp_path, monkeypatch) -> None:
    import os
    import time

    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    uploads = DASHBOARD_MODULE.runtime_dir() / "uploads"
    uploads.mkdir(parents=True, exist_ok=True)
    old, new = uploads / "old.bin", uploads / "new.bin"
    old.write_text("x")
    new.write_text("y")
    past = time.time() - 3 * 24 * 3600
    os.utime(old, (past, past))
    assert DASHBOARD_MODULE.cleanup_runtime() == 1
    assert not old.exists() and new.exists()


def _get_with_host(server: ThreadingHTTPServer, path: str, host: str) -> int:
    req = urllib.request.Request(f"http://127.0.0.1:{server.server_port}{path}", headers={"Host": host})
    try:
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.getcode()
    except urllib.error.HTTPError as exc:
        return exc.code


def test_recent_reports_listing_and_fetch(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    saved = DASHBOARD_MODULE.runtime_dir() / "suscheck_dashboard_abc123.json"
    saved.write_text(json.dumps({"target": "requests", "pri_score": 37, "verdict": "caution", "findings": []}))
    (DASHBOARD_MODULE.runtime_dir() / "other.json").write_text("{}")  # not a dashboard report: not listed

    with _running_server(None) as server:
        list_status, list_body = _http_get(server, "/reports")
        get_status, get_body = _http_get(server, "/reports/suscheck_dashboard_abc123.json")
        traversal_status, _ = _http_get(server, "/reports/..%2F..%2Fetc%2Fpasswd")
        missing_status, _ = _http_get(server, "/reports/suscheck_dashboard_nope.json")

    reports = json.loads(list_body)["reports"]
    assert list_status == 200 and [r["id"] for r in reports] == ["suscheck_dashboard_abc123.json"]
    assert reports[0]["verdict"] == "caution"
    assert get_status == 200 and json.loads(get_body)["target"] == "requests"
    assert traversal_status == 400
    assert missing_status == 404


def test_get_requests_refuse_foreign_host_header() -> None:
    """DNS rebinding: evil.example resolving to 127.0.0.1 must not read reports."""
    with _running_server(REAL_REPORT) as server:
        assert _get_with_host(server, "/report.json", "evil.example") == 403
        assert _get_with_host(server, "/reports", f"evil.example:{server.server_port}") == 403
        assert _get_with_host(server, "/report.json", f"localhost:{server.server_port}") == 200
        assert _get_with_host(server, "/healthz", "[::1]") == 200


def test_responses_carry_security_headers() -> None:
    with _running_server(None) as server:
        with urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/index.html", timeout=3) as resp:
            headers = resp.headers
    assert headers["Cache-Control"] == "no-store"
    assert "script-src 'self'" in headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]


def test_every_element_id_used_by_app_js_exists_in_index_html() -> None:
    """A missing id makes init() throw, which leaves the form unbound (native submit, CSP-blocked)."""
    import re

    js = (DASHBOARD_DIR / "app.js").read_text(encoding="utf-8")
    html = (DASHBOARD_DIR / "index.html").read_text(encoding="utf-8")
    ids = set(re.findall(r"\$\('([\w-]+)'\)", js))
    flag_block = re.search(r"FLAG_IDS = \[(.*?)\]", js, re.S)
    assert flag_block
    ids |= {f"flag-{name}" for name in re.findall(r"'(\w+)'", flag_block.group(1))}
    present = set(re.findall(r'id="([\w-]+)"', html))
    assert ids - present == set()


def test_ui_never_uses_inner_html() -> None:
    """Report data is attacker-controlled; the UI must build DOM with textContent only."""
    js = (DASHBOARD_DIR / "app.js").read_text(encoding="utf-8")
    import re

    for sink in (r"\.innerHTML\b", r"\.outerHTML\s*=", r"\.insertAdjacentHTML\(", r"document\.write\("):
        assert not re.search(sink, js), sink

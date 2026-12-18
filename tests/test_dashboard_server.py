from __future__ import annotations

import importlib.util
import json
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
DASHBOARD_SCRIPT = REPO_ROOT / "dashboards" / "serve_dashboard.py"
DASHBOARD_DIR = DASHBOARD_SCRIPT.parent
REAL_REPORT = REPO_ROOT / "tests" / "fixtures" / "android_static_dir_depcheck.json"


def _load_dashboard_module():
    spec = importlib.util.spec_from_file_location("suscheck_dashboard_server", DASHBOARD_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to import dashboard server module")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DASHBOARD_MODULE = _load_dashboard_module()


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

"""Local SusCheck dashboard server: static UI + ``/report.json``, ``/healthz`` and ``POST /scan``.

Started by ``suscheck dashboard``. Binds to localhost only; POST requests must be same-origin JSON
(see ``_request_is_local_and_same_origin``).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import tempfile
import time
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
from urllib.parse import urlparse
import webbrowser

DEFAULT_PORT = 4173
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
UPLOAD_RETENTION_SEC = 24 * 3600
STATIC_DIR = Path(__file__).resolve().parent / "static"
RECENT_LIMIT = 30
_REPORT_ID_RE = re.compile(r"suscheck_dashboard_[A-Za-z0-9_]+\.json")


def runtime_dir() -> Path:
    """Per-user state (uploads, logs, reports) outside the install/source tree."""
    base = os.environ.get("XDG_CACHE_HOME", "").strip() or str(Path.home() / ".cache")
    path = Path(base) / "suscheck" / "dashboard"
    path.mkdir(parents=True, exist_ok=True)
    return path


def cleanup_runtime(max_age_sec: int = UPLOAD_RETENTION_SEC) -> int:
    """Delete uploads, logs and scan reports older than ``max_age_sec``; return the count."""
    removed = 0
    cutoff = time.time() - max_age_sec
    root = runtime_dir()
    for sub in (root / "uploads", root / "logs", root):
        if not sub.is_dir():
            continue
        for item in sub.iterdir():
            if item.is_file() and item.name != "latest_report.json" and item.stat().st_mtime < cutoff:
                try:
                    item.unlink()
                    removed += 1
                except OSError:
                    pass
    return removed


_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
ALLOWED_PROFILES = frozenset({"default", "deep", "fast", "mcp-hardening"})

def _environment_summary() -> dict:
    """Non-secret facts the UI shows in its header (never key values)."""
    try:
        from suscheck import __version__ as version
    except ImportError:  # pragma: no cover
        version = "unknown"
    return {
        "version": version,
        "ai_provider": os.environ.get("SUSCHECK_AI_PROVIDER", "none") or "none",
        "ai_model": os.environ.get("SUSCHECK_AI_MODEL", ""),
        "vt_configured": bool(os.environ.get("SUSCHECK_VT_KEY", "").strip()),
    }


class DashboardRequestHandler(SimpleHTTPRequestHandler):
    """Serve dashboard assets and a real report JSON payload."""

    report_path: Path | None = None
    project_root: Path | None = None

    def end_headers(self) -> None:
        # Local tool, tiny assets: never let the browser keep a stale UI or report after an upgrade.
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        super().end_headers()

    def _host_is_local(self) -> bool:
        raw = (self.headers.get("Host") or "").strip().lower()
        host = raw[1:raw.find("]")] if raw.startswith("[") else raw.split(":", 1)[0]
        return host in _LOCAL_HOSTS

    def do_GET(self):  # noqa: N802
        # DNS-rebinding guard: a hostile domain re-pointed at 127.0.0.1 would otherwise be
        # same-origin with us and could read past scan reports.
        if not self._host_is_local():
            self._send_json(403, {"error": "forbidden", "message": "Use http://localhost to open the dashboard."})
            return
        path = urlparse(self.path).path
        if path == "/reports":
            self._serve_report_list()
            return
        if path.startswith("/reports/"):
            self._serve_saved_report(path[len("/reports/"):])
            return
        if path == "/report.json":
            self._serve_report()
            return
        if path == "/healthz":
            self._serve_health()
            return
        super().do_GET()

    def _request_is_local_and_same_origin(self) -> bool:
        """Block cross-site requests (CSRF) and DNS rebinding against the local scan endpoint.

        Any web page the user visits can fire a POST at 127.0.0.1; without these checks it could
        trigger scans of arbitrary local files (and VirusTotal uploads, which are public).
        """
        if not self._host_is_local():
            return False
        origin = self.headers.get("Origin")
        if origin is not None:
            parsed = urlparse(origin)
            if (parsed.hostname or "").lower() not in _LOCAL_HOSTS:
                return False
            if parsed.port != self.server.server_address[1]:
                return False
        # application/json forces a CORS preflight, which this server never approves.
        content_type = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        return content_type == "application/json"

    def do_POST(self):  # noqa: N802
        if not self._request_is_local_and_same_origin():
            self._send_json(403, {"error": "forbidden", "message": "Cross-origin or non-JSON request refused."})
            return
        path = urlparse(self.path).path
        if path == "/scan":
            self._run_scan()
            return
        self._send_json(404, {"error": "not_found", "message": "Unknown endpoint."})

    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _serve_report_list(self) -> None:
        """Recent dashboard scans, newest first (summary fields only)."""
        items = []
        files = sorted(runtime_dir().glob("suscheck_dashboard_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        for path in files[:RECENT_LIMIT]:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(data, dict):
                continue
            items.append({
                "id": path.name,
                "target": data.get("target"),
                "artifact_type": data.get("artifact_type"),
                "pri_score": data.get("pri_score"),
                "verdict": data.get("verdict"),
                "total_findings": data.get("total_findings"),
                "coverage_complete": data.get("coverage_complete"),
                "scanned_at": int(path.stat().st_mtime),
            })
        self._send_json(200, {"reports": items})

    def _serve_saved_report(self, name: str) -> None:
        if not _REPORT_ID_RE.fullmatch(name):
            self._send_json(400, {"error": "bad_id", "message": "Invalid report id."})
            return
        path = runtime_dir() / name
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            self._send_json(404, {"error": "not_found", "message": "Report no longer exists."})
            return
        except (OSError, json.JSONDecodeError) as exc:
            self._send_json(500, {"error": "report_read_failed", "message": str(exc)})
            return
        self._send_json(200, payload)

    def _serve_health(self) -> None:
        report_configured = self.report_path is not None
        report_exists = bool(report_configured and self.report_path and self.report_path.exists())
        self._send_json(
            200,
            {
                "status": "ok",
                "report_configured": report_configured,
                "report_exists": report_exists,
                "report_path": str(self.report_path) if self.report_path else None,
                **_environment_summary(),
            },
        )

    def _serve_report(self) -> None:
        if self.report_path is None:
            self._send_json(
                404,
                {
                    "error": "no_report_configured",
                    "message": "No report configured. Start server with --report <path>.",
                },
            )
            return

        if not self.report_path.exists():
            self._send_json(
                404,
                {
                    "error": "report_not_found",
                    "message": f"Report path does not exist: {self.report_path}",
                },
            )
            return

        try:
            raw_payload = self.report_path.read_text(encoding="utf-8")
        except OSError as exc:
            self._send_json(
                500,
                {
                    "error": "report_read_failed",
                    "message": f"Unable to read report file: {exc}",
                },
            )
            return

        try:
            payload = json.loads(raw_payload)
        except json.JSONDecodeError as exc:
            self._send_json(
                422,
                {
                    "error": "invalid_report_json",
                    "message": f"Report file is not valid JSON: {exc}",
                },
            )
            return

        if not isinstance(payload, dict):
            self._send_json(
                422,
                {
                    "error": "invalid_report_shape",
                    "message": "Report root must be a JSON object.",
                },
            )
            return

        self._send_json(200, payload)

    def _read_json_body(self) -> dict:
        content_length = int(self.headers.get("Content-Length", "0") or "0")
        if content_length <= 0:
            raise ValueError("Request body is required.")

        body = self.rfile.read(content_length)
        try:
            payload = json.loads(body.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON request body: {exc}") from exc

        if not isinstance(payload, dict):
            raise ValueError("Request body must be a JSON object.")
        return payload

    def _runtime_dir(self) -> Path:
        return runtime_dir()

    def _sanitize_filename(self, value: str) -> str:
        cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")
        return cleaned or "uploaded_artifact.bin"

    def _sanitize_for_log_slug(self, value: str) -> str:
        cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")
        if len(cleaned) > 60:
            cleaned = cleaned[:60]
        return cleaned or "scan_target"

    def _write_scan_log(
        self,
        *,
        command: list[str],
        target: str,
        returncode: int,
        stdout_text: str,
        stderr_text: str,
        report_output: Path,
    ) -> Path:
        logs_dir = self._runtime_dir() / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)

        ts = time.strftime("%Y%m%d_%H%M%S", time.localtime())
        target_slug = self._sanitize_for_log_slug(Path(target).name or target)
        log_path = logs_dir / f"scan_{ts}_{target_slug}.log"

        report_text = [
            f"timestamp: {time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime())}",
            f"target: {target}",
            f"returncode: {returncode}",
            f"report_output: {report_output}",
            f"command: {' '.join(command)}",
            "",
            "--- STDOUT ---",
            stdout_text,
            "",
            "--- STDERR ---",
            stderr_text,
            "",
        ]
        log_path.write_text("\n".join(report_text), encoding="utf-8")
        return log_path

    def _materialize_uploaded_target(self, upload_payload: dict) -> Path:
        if not isinstance(upload_payload, dict):
            raise ValueError("upload must be an object with name and content_b64 fields.")

        raw_name = str(upload_payload.get("name") or "uploaded_artifact.bin")
        content_b64 = upload_payload.get("content_b64")
        if not isinstance(content_b64, str) or not content_b64:
            raise ValueError("upload.content_b64 must be a non-empty base64 string.")

        try:
            data = base64.b64decode(content_b64, validate=True)
        except Exception as exc:  # pragma: no cover - defensive branch
            raise ValueError(f"upload.content_b64 is not valid base64: {exc}") from exc

        if len(data) > MAX_UPLOAD_BYTES:
            raise ValueError(f"Uploaded file is too large (max {MAX_UPLOAD_BYTES} bytes).")

        upload_dir = self._runtime_dir() / "uploads"
        upload_dir.mkdir(parents=True, exist_ok=True)
        safe_name = self._sanitize_filename(raw_name)
        target_path = upload_dir / f"{int(time.time())}_{safe_name}"
        target_path.write_bytes(data)
        return target_path

    def _build_scan_command(self, *, target: str, profile: str, output_path: Path, flags: dict) -> list[str]:
        if profile not in ALLOWED_PROFILES:
            raise ValueError(f"Unknown profile {profile!r}")
        cmd = [
            sys.executable,
            "-m",
            "suscheck",
            "scan",
            "--fail-on",
            "never",  # a risky verdict is a result to display, not a failed run
            "--profile",
            profile,
            "--format",
            "json",
            "--output",
            str(output_path),
        ]

        if flags.get("ai", True):
            cmd.append("--ai")
        else:
            cmd.append("--no-ai")

        if flags.get("ai_deep", True):
            cmd.append("--ai-deep")
        else:
            cmd.append("--no-ai-deep")

        if flags.get("vt", True):
            cmd.append("--vt")
            if flags.get("upload_vt", False):
                cmd.append("--upload-vt")
        else:
            cmd.append("--no-vt")

        if flags.get("mcp_dynamic", False):
            cmd.append("--mcp-dynamic")
        else:
            cmd.append("--no-mcp-dynamic")

        if flags.get("mcp_only", False):
            cmd.append("--mcp-only")

        if flags.get("dependency_check", False):
            cmd.append("--dependency-check")
        else:
            cmd.append("--no-dependency-check")

        if flags.get("nuclei", False):
            cmd.append("--nuclei")
        else:
            cmd.append("--no-nuclei")

        if flags.get("trivy", False):
            cmd.append("--trivy")
        else:
            cmd.append("--no-trivy")

        if flags.get("grype", False):
            cmd.append("--grype")
        else:
            cmd.append("--no-grype")

        if flags.get("zap", False):
            cmd.append("--zap")
        else:
            cmd.append("--no-zap")

        if flags.get("openvas", False):
            cmd.append("--openvas")
        else:
            cmd.append("--no-openvas")

        if flags.get("verbose", False):
            cmd.append("--verbose")

        # "--" ends option parsing: a target such as "--upload-vt" stays a target, never a flag.
        cmd.extend(["--", target])
        return cmd

    def _run_scan(self) -> None:
        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._send_json(400, {"error": "invalid_request", "message": str(exc)})
            return

        target = str(payload.get("target") or "").strip()
        profile = str(payload.get("profile") or "default").strip() or "default"
        timeout_seconds = int(payload.get("timeout_seconds") or 300)
        if timeout_seconds <= 0:
            timeout_seconds = 300

        flags_raw = payload.get("flags")
        flags = flags_raw if isinstance(flags_raw, dict) else {}

        try:
            if payload.get("upload"):
                uploaded = self._materialize_uploaded_target(payload["upload"])
                target = str(uploaded)
        except ValueError as exc:
            self._send_json(400, {"error": "invalid_upload", "message": str(exc)})
            return

        if not target:
            self._send_json(400, {"error": "missing_target", "message": "Provide a scan target or upload a file."})
            return

        report_output = Path(tempfile.mkstemp(prefix="suscheck_dashboard_", suffix=".json", dir=self._runtime_dir())[1])
        try:
            command = self._build_scan_command(target=target, profile=profile, output_path=report_output, flags=flags)
        except ValueError as exc:
            self._send_json(400, {"error": "invalid_profile", "message": str(exc)})
            return
        project_root = self.project_root or Path.cwd()

        try:
            proc = subprocess.run(
                command,
                cwd=str(project_root),
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            self._send_json(
                504,
                {
                    "error": "scan_timeout",
                    "message": f"Scan timed out after {timeout_seconds} seconds.",
                },
            )
            return
        except OSError as exc:
            self._send_json(
                500,
                {
                    "error": "scan_exec_failed",
                    "message": f"Unable to execute scan: {exc}",
                },
            )
            return

        stdout_text = (proc.stdout or "").strip()
        stderr_text = (proc.stderr or "").strip()
        if stdout_text and stderr_text and stdout_text == stderr_text:
            combined_output = stdout_text
        else:
            combined_output = "\n".join([part for part in [stdout_text, stderr_text] if part]).strip()

        log_path = self._write_scan_log(
            command=command,
            target=target,
            returncode=proc.returncode,
            stdout_text=stdout_text,
            stderr_text=stderr_text,
            report_output=report_output,
        )

        if proc.returncode != 0:
            self._send_json(
                500,
                {
                    "error": "scan_failed",
                    "message": f"SusCheck exited with code {proc.returncode}.",
                    "stdout": combined_output[-7000:] if combined_output else "",
                    "command": command,
                    "log_path": str(log_path),
                },
            )
            return

        if not report_output.exists():
            self._send_json(
                500,
                {
                    "error": "missing_report",
                    "message": "Scan finished but no JSON report was produced.",
                    "stdout": combined_output[-7000:] if combined_output else "",
                    "log_path": str(log_path),
                },
            )
            return

        try:
            report_payload = json.loads(report_output.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            self._send_json(
                500,
                {
                    "error": "invalid_report",
                    "message": f"Generated report could not be read: {exc}",
                    "stdout": combined_output[-7000:] if combined_output else "",
                    "log_path": str(log_path),
                },
            )
            return

        # Class attribute: a handler instance lives for one request only, so GET /report.json
        # (a later request) would otherwise keep serving the previous report.
        type(self).report_path = report_output
        latest_report = self._runtime_dir() / "latest_report.json"
        try:
            latest_report.write_text(report_output.read_text(encoding="utf-8"), encoding="utf-8")
        except OSError:
            latest_report = report_output

        self._send_json(
            200,
            {
                "status": "ok",
                "message": "Scan completed successfully.",
                "report": report_payload,
                "source_label": f"scan result {report_output.name}",
                "stdout": combined_output[-7000:] if combined_output else "",
                "report_path": str(report_output),
                "latest_report_path": str(latest_report),
                "log_path": str(log_path),
            },
        )


def serve(
    *,
    host: str = "127.0.0.1",
    port: int = DEFAULT_PORT,
    report: Path | None = None,
    open_browser: bool = True,
    workdir: Path | None = None,
) -> None:
    """Run the dashboard until Ctrl+C. Only loopback hosts are allowed: the scan API runs commands."""
    if host not in _LOCAL_HOSTS:
        raise SystemExit(f"Refusing to bind {host!r}: the dashboard can run scans, so it only listens on localhost.")
    removed = cleanup_runtime()
    DashboardRequestHandler.report_path = report
    DashboardRequestHandler.project_root = (workdir or Path.cwd()).resolve()
    handler = partial(DashboardRequestHandler, directory=str(STATIC_DIR))
    try:
        server = ThreadingHTTPServer((host, port), handler)
    except OSError as exc:
        raise SystemExit(f"Failed to bind dashboard server on {host}:{port}: {exc}") from exc
    url_host = "localhost" if host in ("127.0.0.1", "::1") else host
    url = f"http://{url_host}:{server.server_port}/index.html"

    print(f"SusCheck dashboard: {url}", flush=True)
    print(f"Scans run in: {DashboardRequestHandler.project_root}")
    print(f"State (uploads, logs, reports): {runtime_dir()}" + (f"  [cleaned {removed} old file(s)]" if removed else ""))
    if report:
        print(f"Loaded report: {report}")
    print("Press Ctrl+C to stop.", flush=True)

    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopping dashboard server...")
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve the SusCheck dashboard.")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Port to bind (default: {DEFAULT_PORT})")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback host to bind (default: 127.0.0.1)")
    parser.add_argument("--report", type=Path, help="Path to a SusCheck JSON report to show on load")
    parser.add_argument("--no-browser", action="store_true", help="Do not open a browser automatically")
    args = parser.parse_args()
    serve(host=args.host, port=args.port, report=args.report, open_browser=not args.no_browser)


if __name__ == "__main__":
    main()

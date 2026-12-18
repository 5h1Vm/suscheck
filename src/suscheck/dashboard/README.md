# SusCheck dashboard

Local web UI for SusCheck. Start it with:

```bash
suscheck dashboard [--port 4173] [--report scan.json] [--no-browser]
```

## Files

- `server.py`: localhost-only HTTP server. Serves `static/`, `GET /report.json`, `GET /healthz`, `POST /scan`.
- `static/index.html`, `static/styles.css`, `static/app.js`: the UI. Plain HTML/CSS/JS, no build step.
- `static/theme.js`: applies the light/dark theme before first paint (loaded in `<head>`; inline scripts are blocked by the CSP).
- `GET /reports` and `GET /reports/<id>`: recent scans run from the dashboard (ids are validated; no path traversal).

## Security model

- Binds to loopback only (`serve()` refuses other hosts): the scan API runs `python -m suscheck scan`.
- `POST /scan` needs a local Host, a same-origin Origin and `Content-Type: application/json` (CSRF guard).
- The scan profile is allow-listed and the target is passed after `--`, so it can't inject CLI options.
- Every response sends `Cache-Control: no-store` and a CSP with `script-src 'self'` and `frame-ancestors 'none'`.
- The UI builds the DOM with `textContent` only: report data (file names, AI text) is untrusted.
- GET requests also require a local `Host` header (DNS-rebinding guard).
- `/healthz` reports which AI provider and whether a VirusTotal key is set, never key values.

## State

Uploads, scan logs and reports go to `~/.cache/suscheck/dashboard/` (or `$XDG_CACHE_HOME/suscheck/dashboard/`).
Files older than 24 hours are removed when the server starts.

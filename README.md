# SusCheck: Zero-Trust Pre-Execution Orchestrator

**SusCheck** is a modular, high-fidelity security orchestration platform designed to audit code, configurations, and supply chains *before* execution. High-performance security for modern DevOps workflows.

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=5h1Vm_suscheck&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=5h1Vm_suscheck)
[![Regression Matrix](https://github.com/5h1Vm/suscheck/actions/workflows/regression-matrix.yml/badge.svg)](https://github.com/5h1Vm/suscheck/actions/workflows/regression-matrix.yml)

> "Don't execute what you haven't audited. Zero-trust starts at the command line."

---

## 🚀 The Core Vision

SusCheck moves security to the **point of intent**. Whether you are cloning a repository, installing a package, or connecting an MCP server, SusCheck acts as an intelligent gatekeeper, calculating a real-time **Platform Risk Index (PRI)** to prevent supply chain compromise and execution of malicious code.

### Platform Key Pillars
1. **Multi-Engine Orchestration**: Unified interface for Semgrep, Bandit, Checkov, KICS, Gitleaks, and OWASP Dependency-Check.
2. **AI Code Review + Triage**: the model reads *every* source file of a package/repo/directory and explains behaviour (NVIDIA NIM by default; Groq, OpenRouter, Mistral, Anthropic, Gemini, Ollama also supported). AI can add evidence but can never silently clear high-impact findings.
3. **9-Category Supply Chain Trust**: Deep auditing of package metadata, typosquatting, and registry health.
4. **Recursive Decoding**: Intelligent unwrapping of obfuscated payloads and multi-stage droppers.
5. **Transitive Dependency Chain**: Automated tracking of the entire 'phantom' supply chain.

---

## 🛡️ The 3-Tier Pipeline

SusCheck executes a deterministic 10-step algorithm to derive the PRI:

1.  **Tier 0 (Reputation)**: VirusTotal, AbuseIPDB, and registry-level health checks.
2.  **Tier 1 (Static Analysis)**: Deep scan using Semgrep, Bandit, Checkov/KICS, and optional OWASP Dependency-Check.
3.  **Tier 2 (AI)**: per-file AI code review of the whole codebase, then triage of all findings (bounded ±15 PRI, see *AI safety rules* below).

---

## 🛠️ Usage

### Quick Scan
```bash
# Scan a local directory or file
suscheck scan ./my-project

# Scan a remote repository URL
suscheck scan https://github.com/user/repo

# Scan a package from its registry without installing it
suscheck scan pypi:requests==2.32.3
suscheck scan npm:@types/node@20.1.0
```

**npm packages** are fetched from `registry.npmjs.org` only, checked against the registry's sha512
`integrity` hash, unpacked (nothing is executed) and scanned file by file, with the LLM review if `--ai` is on.
Install-time hooks (`preinstall` / `install` / `postinstall`) are graded: routine build steps such as
`node-gyp rebuild` are LOW, unknown commands MEDIUM, inline code or decoding HIGH, and download-and-run
(`curl … | sh`, `node -e` spawning processes) CRITICAL. The same check runs on any `package.json` in a local scan.
npm packages get the typosquat name check; npm reputation scoring (maintainers, age) is not implemented yet, so npm reports still list supply-chain trust as not run (only the name check ran).

**Exit codes (for CI):** `suscheck scan` exits **1** when the verdict reaches `--fail-on` (default `hold`;
choices `caution`, `hold`, `abort`, `never`), **2** when the target is not found, and **0** otherwise.

```bash
suscheck scan ./my-project --no-ai --fail-on caution   # stricter gate
```

**Coverage is fail-closed.** A report says `coverage: partial`, and install/clone/connect are blocked, when
anything was not actually analysed: a file that was too large, unreadable or binary; an archive that would
not extract; native binaries or nested archives inside a package; a remote URL that is not a package or a
Git repository (any host: GitHub, GitLab, Codeberg, Azure DevOps, `git@…`, `*.git`); or a scanner that
failed. A PyPI download without a SHA-256 digest is refused. `.pth` files that run code at interpreter
start-up are flagged. TypeScript files use the JavaScript rules; `.d.ts` files are scanned but weighted as
non-production. The AI triage may dismiss LOW/INFO findings only; MEDIUM and above go to human review.

### Scan Profiles (Built-In)
SusCheck currently provides four built-in profiles:
1. `default`
2. `deep`
3. `fast`
4. `mcp-hardening`

See full profile defaults and toggle precedence in `PROFILE_DEFAULTS` (`src/suscheck/commands/scan_commands.py`).

Custom user-defined profiles are planned, but not yet implemented.

### Proactive Installation (Wrapper Mode)
Audit packages before they touch your system.
```bash
suscheck install pip requests
suscheck install npm lodash
```

### Safe Cloning
```bash
suscheck clone https://github.com/unsafe/exploit-poc
```

### Web Dashboard
```bash
suscheck dashboard                      # opens http://localhost:4173
suscheck dashboard --report scan.json   # open a saved JSON report
suscheck dashboard --port 8080 --no-browser
```
The dashboard runs scans from the browser (path, PyPI/npm package, repository, or file upload) and keeps a
list of recent scans. Each report shows the risk score and verdict, a per-engine checks table, a filterable
findings table, the per-file LLM source review (line-level behaviours) and the score breakdown. Colours are
consistent: green = no findings, yellow = low/caution, orange = medium/hold, red = high/abort, grey = not
run or dismissed. Light and dark themes (follows the OS, or pick one), and it works on phone-sized screens.
It only listens on localhost, only accepts same-origin JSON requests, and sends a strict
Content-Security-Policy. Scans run in the folder you start it from; uploads, logs and reports are kept
in `~/.cache/suscheck/dashboard/` and removed after 24 hours.

---

## 📊 Platform Risk Index (PRI)

| Score | Verdict | Action Required |
| :--- | :--- | :--- |
| **0 - 15** | 🟢 CLEAR | Safe to proceed. |
| **16 - 40** | 🟡 CAUTION | Minor findings. Manual review recommended. |
| **41 - 70** | 🟠 HOLD | Significant risks detected. Wrapper blocks execution. |
| **71 - 100** | 🔴 ABORT | Malicious intent or critical vulnerabilities found. |

---

## ⚙️ Setup & Requirements

### 1. Installation
```bash
git clone https://github.com/5h1Vm/suscheck
cd suscheck
bash setup.sh
```

> **Platform:** run SusCheck on Linux, macOS or **WSL** on Windows. On native Windows `python-magic` needs `libmagic`, and without it file-type detection hangs.

Run the tests:
```bash
PYTHONPATH=src .venv/bin/python -m pytest -q
```

### 1.1 KICS Local Binary (Script-Only)
`setup.sh` now attempts all of the following automatically:
1. Use `SUSCHECK_KICS_ARCHIVE` if you provide an archive path.
2. Auto-download the latest compatible KICS release binary and install it into `.venv/bin/kics`.
3. Persist `SUSCHECK_KICS_PATH` in `.env` for stable discovery.
4. Only then fall back to Docker runtime if local binary install is not possible.

Manual one-liner (still script-only):
```bash
bash setup.sh
```

Optional explicit archive mode:
```bash
SUSCHECK_KICS_ARCHIVE=/path/to/kics-linux-amd64.tar.gz bash setup.sh
```

### 1.2 OWASP Dependency-Check (Script-Only)
`setup.sh` also attempts all of the following for Dependency-Check:
1. Use `SUSCHECK_DEPCHECK_ARCHIVE` if you provide an archive path.
2. Auto-download the latest Dependency-Check release zip.
3. Install it under `.venv/tools/dependency-check/` and create a `.venv/bin/dependency-check` wrapper.

Optional explicit archive mode:
```bash
SUSCHECK_DEPCHECK_ARCHIVE=/path/to/dependency-check-release.zip bash setup.sh
```

### 2. Mandatory Engines
To reach full orchestration potential, ensure the following are installed (handled by `setup.sh`):
- **Bandit**: Python SAST
- **Checkov**: Infrastructure as Code (IaC) Security
- **OWASP Dependency-Check**: Third-party dependency CVE scanning
- **Semgrep**: General-purpose static analysis
- **Gitleaks**: Secret detection

### 2.1 Dependency CVE Scan Mode
Run repository-level dependency vulnerability checks with OWASP Dependency-Check:
```bash
suscheck scan ./my-project --dependency-check
```

Common combinations:
```bash
# Disable AI and VirusTotal noise, keep dependency CVE analysis
suscheck scan ./my-project --dependency-check --no-ai --no-vt

# MCP-only manifest scan
suscheck scan ./mcp.json --mcp-only --no-ai --no-vt

# MCP static + Docker dynamic observation
suscheck scan ./mcp.json --mcp-only --mcp-dynamic --no-ai --no-vt

# Optional web adapter (strict opt-in)
suscheck scan https://example.com --nuclei --no-ai --no-vt

# Optional dependency adapter (strict opt-in)
suscheck scan ./my-project --trivy --no-ai --no-vt

# Optional dependency adapter (strict opt-in)
suscheck scan ./my-project --grype --no-ai --no-vt

# Optional infrastructure adapter (strict opt-in)
suscheck scan example.com --openvas --no-ai --no-vt
```

### 2.2 Optional Adapter Activation (Disabled by Default)
Optional adapters are extension points and are not executed unless explicitly enabled.

Nuclei execution is now available behind strict opt-in:
```bash
# one-shot explicit enable
suscheck scan https://example.com --nuclei

# force disable even if profile defaults change later
suscheck scan https://example.com --no-nuclei

# one-shot Trivy enable for local paths
suscheck scan ./my-project --trivy

# force disable Trivy
suscheck scan ./my-project --no-trivy

# one-shot Grype enable for local paths
suscheck scan ./my-project --grype

# force disable Grype
suscheck scan ./my-project --no-grype

# one-shot OpenVAS enable for host/url targets
suscheck scan example.com --openvas

# force disable OpenVAS
suscheck scan example.com --no-openvas
```

Environment toggle is also supported:
```bash
export SUSCHECK_ENABLE_NUCLEI=1
suscheck scan https://example.com

export SUSCHECK_ENABLE_TRIVY=1
suscheck scan ./my-project

export SUSCHECK_ENABLE_GRYPE=1
suscheck scan ./my-project

export SUSCHECK_ENABLE_OPENVAS=1
export SUSCHECK_OPENVAS_SCAN_CMD='openvas-scan --target {target}'
suscheck scan example.com
```

Notes:
- `--nuclei` only runs on HTTP(S) URL targets.
- `--trivy` only runs on local file or directory targets.
- `--grype` only runs on local file or directory targets.
- `--openvas` runs on URL/host-like network targets and requires OpenVAS scan command configuration.
- When Nuclei is enabled but missing, scan continues with a partial-coverage warning and installation guidance.
- When Trivy is enabled but missing, scan continues with a partial-coverage warning and installation guidance.
- When Grype is enabled but missing, scan continues with a partial-coverage warning and installation guidance.
- When OpenVAS is enabled but not configured, scan continues with a partial-coverage warning and setup guidance.
- Default behavior remains unchanged when Nuclei is not explicitly enabled.

### 3. API Keys (optional but recommended)
Copy `.env.example` to `.env` (never commit `.env`). Keys used:

| Variable | Purpose |
| :--- | :--- |
| `SUSCHECK_AI_PROVIDER`, `SUSCHECK_AI_MODEL` | AI provider/model, e.g. `nvidia` + `qwen/qwen4-35b-a3b` |
| `SUSCHECK_AI_FALLBACK_PROVIDER`, `SUSCHECK_AI_FALLBACK_MODEL` | Second model; `nvidia-fallback` = same keys, other model |
| `NVIDIA_API_KEYS` | One or more NVIDIA NIM keys, comma-separated; rotated per request and on HTTP 429 |
| `SUSCHECK_AI_RPM`, `SUSCHECK_AI_REVIEW_MAX_FILES` | Deep-review pacing (default 40 req/min per key) and file cap (default 300) |
| `SUSCHECK_VT_KEY` | VirusTotal hash reputation (hash lookups only; uploads need `--upload-vt`) |
| `SUSCHECK_ABUSEIPDB_KEY` | IP reputation |
| `SUSCHECK_NVD_KEY` | Faster OWASP Dependency-Check NVD updates |
| `SUSCHECK_GITHUB_TOKEN` | Optional; only checked by `suscheck diagnostics` (read-only, public-repo scope is enough) |

### 4. AI deep review
```bash
suscheck scan requests --ai              # package: AI reads every file of the wheel + sdist
suscheck scan ./my-project --ai          # directory
suscheck scan ./my-project --ai --no-ai-deep   # triage only, no per-file review
```
Files with static findings and install hooks (`setup.py`, `package.json`, shell scripts) are reviewed first; identical files are reviewed once. With 3 NVIDIA keys the review runs at about 108 requests/min (the `requests` package, 43 files, takes ~100 s).

**AI safety rules** (scanned code reaches the model, so it is treated as a prompt-injection channel):
- AI review findings are `REVIEW_NEEDED`, capped at confidence 0.75, and never trigger correlation bonuses: a hallucination cannot ABORT a target by itself.
- A confident AI *malicious* verdict raises the score to at least **41 (HOLD)** for human review, so malware that only the AI noticed never scores CLEAR.
- Triage may not mark critical or malicious-intent findings (exfiltration, reverse shell, C2, persistence, typosquat …) as false positives, and may not lower the score while one stands; it can only flag them for human review.

### 5. Scoring notes
Every report has **two scores**:

- **Risk score (PRI) → verdict** (CLEAR / CAUTION / HOLD / ABORT). "Is this safe to install or run?"
  Driven by evidence of malicious behaviour: install-time droppers, credential exfiltration, obfuscation,
  network IOCs, leaked secrets, and **correlations** between them in one file (staged attack, evasion,
  credential exfiltration, MCP attack, trojan package).
- **Code Weakness score** (none / low / moderate / high / severe). CWE-class findings: weak hashes, `pickle`,
  `eval`/`exec`/`shell=True` sinks, vulnerable dependencies (CVE), misconfigurations. Reported beside the
  verdict in the CLI, JSON (`weakness_score`, `weakness_level`) and the dashboard.

How the risk score treats evidence:
- Each finding counts `severity × confidence`. Repeated hits of one rule add `max + ½·2nd + ¼·3rd …`.
  Evidence is counted once: the same file in a PyPI sdist and wheel, or two engines on one line, scores once.
- **Weak evidence shares one 20-point ceiling:** code weaknesses, LOW/heuristic signals (URLs, hex strings,
  entropy) and test/docs/example material (`tests/`, `docs_src/`, `README.md`, `.d.ts`, lock files …).
  The ×1.4 package multiplier amplifies malice evidence only. So weaknesses or noise alone stay at CAUTION
  or below; reaching HOLD needs real malice evidence or a correlation.
- Correlations need the signals in the **same file** and strong evidence: a public IP or MEDIUM+ network
  finding (not a documentation URL), MEDIUM+ obfuscation. Credential exfiltration also counts a plain URL
  within 25 lines of the environment harvesting. Well-known hosts
  (`github.com`, `pypi.org`, `docs.python.org` …, matched by host, never by substring) are not indicators;
  paste sites, dynamic DNS and C2 lists are matched by host and path. Weakness findings still join correlations.
- Folder names are judged inside the scanned target (a project under `~/examples/` is production code).
  Comment and docstring lines are not scanned by the text detectors. Python uses its own parser (`ast` /
  `tokenize`) to find them and skips nothing if the file does not parse; JavaScript-family files use a small
  lexer that knows strings, template literals and regexes, so `/*` inside a string cannot hide code.
  Files named `history.py` or `changes.js` are code, not documentation.
- **Validation** (`benchmarks/benign/RESULTS.md`, a development set, not a held-out test): 41 widely used
  PyPI/npm packages and server repos give **1 HOLD** (gunicorn: a public IP in help text + `__import__` in one file),
  26 CLEAR, 14 CAUTION. An earlier 0-HOLD result was measured while a bug kept the Python/JS rules from loading. Inert malicious samples: npm dropper 100 ABORT, malicious MCP
  config 88 ABORT, env stealer 44 HOLD, obfuscated `setup.py` 35 static / 41 HOLD with `--ai`.
- **Typosquat check** (`benchmarks/names/RESULTS.md`): names are compared with the top 1,000 PyPI/npm packages
  (all 15k/21k popular names are trusted as themselves), with a filter for legitimate siblings
  (`psycopg2`, `@types/*`, `mypy-boto3-*`). Tested on 224,000 known-malicious names from OpenSSF: catches 7.1% of
  malicious PyPI names (4× the old check) with 1.6% false hits on held-out legitimate packages. One-edit
  matches are HIGH (89% precision on PyPI); two-edit matches are MEDIUM/LOW hints. Most malicious packages
  are not lookalikes, so the content checks do the main work.

### 6. Code quality
SusCheck's own code is analysed by [SonarCloud](https://sonarcloud.io/project/overview?id=5h1Vm_suscheck) (Automatic Analysis on every push; settings in `.sonarcloud.properties`). The GitHub Actions workflow runs the full test suite plus the regression matrix.

---

## 🤝 Contributing
SusCheck is built for the security community. We prioritize accuracy, speed, and transparency.

**Note**: This project is strictly for security research and pre-execution auditing. Always use in compliance with local regulations.

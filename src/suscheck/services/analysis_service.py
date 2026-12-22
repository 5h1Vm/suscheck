"""Analysis orchestration helpers extracted from CLI."""

from __future__ import annotations

import os
import re
import shutil
import tarfile
import tempfile
import zipfile
from pathlib import Path

from rich.console import Console
from rich.panel import Panel

from suscheck.core.errors import AnalysisPhaseError, get_error_code
from suscheck.core.finding import Finding, FindingType, Severity
from suscheck.modules.reporting.terminal import render_findings

# Package artifact scanning limits
ARTIFACT_HTTP_TIMEOUT_SEC = 60
MAX_ARTIFACT_DOWNLOAD_BYTES = 50 * 1024 * 1024
MAX_ARTIFACT_FILE_BYTES = 5 * 1024 * 1024
_ARTIFACT_ECOSYSTEMS = ("pypi", "pip", "npm")
NPM_REGISTRY = "https://registry.npmjs.org/"
# npm package names: optional @scope/, lowercase, URL-safe (rules from validate-npm-package-name).
_NPM_NAME_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$")
_NPM_VERSION_RE = re.compile(r"^[0-9A-Za-z.+_~-]+$")
_CONFIG_SUFFIXES = (".yml", ".yaml", ".tf", ".json")
_CODE_SUFFIXES = (
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx",
    ".sh", ".bash", ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".go", ".php", ".pl", ".lua",
)
# Shipped content we cannot analyse statically. Recorded on the report (not blocking): compiled
# extensions are normal in popular packages (numpy, psutil, sharp, esbuild).
_NATIVE_SUFFIXES = (".so", ".pyd", ".dll", ".dylib", ".node", ".exe", ".pyc", ".pyo", ".wasm", ".jar")
_NESTED_ARCHIVE_SUFFIXES = (".zip", ".whl", ".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".gz", ".7z", ".rar")


def execute_package_trust_phase(
    *,
    target: str,
    artifact_type: str,
    modules_ran: list[str],
    console: Console,
    ai_deep: bool = False,
) -> tuple[float | None, list[Finding], list[str]]:
    """Run package trust checks and return score/findings/module updates."""
    modules_updated = list(modules_ran)
    if "package" not in artifact_type.lower():
        return None, [], modules_updated

    from suscheck.modules.supply_chain.trust_engine import TrustEngine

    trust_engine = TrustEngine()
    if ":" in target:
        full_target = target
    else:
        full_target = f"pypi:{target}"

    trust_score: float | None = None
    trust_findings: list[Finding] = []
    with console.status(
        f"Querying supply chain trust for {full_target}...",
        spinner="dots",
    ):
        try:
            trust_res = trust_engine.scan(full_target)
        except (OSError, RuntimeError, ValueError, TypeError) as e:
            err = AnalysisPhaseError(
                f"Supply chain trust lookup failed for {full_target}: {e}",
                code="ANALYSIS_PACKAGE_TRUST_FAILED",
            )
            console.print(f"[yellow]Supply chain trust scan skipped [{err.code}]:[/yellow] {err}")
            trust_res = None

    # Trust scoring may be unavailable (e.g. npm); the package's own code is still scanned below,
    # and coverage reports supply_chain as skipped so the result is not mistaken for complete.
    if trust_res is not None and trust_res.error:
        console.print(f"[yellow]Supply chain trust scan skipped:[/yellow] {trust_res.error}")
        trust_findings = trust_res.findings or []  # partial checks (npm name check) still count
    elif trust_res is not None:
        trust_score = trust_res.trust_score
        trust_findings = trust_res.findings or []
        if "supply_chain" not in modules_updated:
            modules_updated.append("supply_chain")

    artifact_findings = scan_package_artifact(
        ai_deep=ai_deep,
        full_target=full_target,
        console=console,
        modules_updated=modules_updated,
    )

    return trust_score, trust_findings + artifact_findings, modules_updated


def _safe_extract_tar(archive: tarfile.TarFile, dest: str) -> None:
    """Extract regular files and directories only, never outside ``dest``.

    Package archives are untrusted input: reject absolute paths, ``..``
    traversal, links and device files.
    """
    dest_root = Path(dest).resolve()
    for member in archive.getmembers():
        if not (member.isfile() or member.isdir()):
            continue
        target = (dest_root / member.name).resolve()
        if dest_root != target and dest_root not in target.parents:
            continue
        archive.extract(member, dest_root)


def _extract_artifact(src: str, fname: str, ext_dir: str, console: Console) -> str | None:
    """Extract one artifact; return an error message if it could not be extracted completely."""
    try:
        if fname.endswith((".whl", ".zip")):
            # zipfile.extractall strips absolute paths and ".." components.
            with zipfile.ZipFile(src, "r") as zf:
                zf.extractall(ext_dir)
        elif fname.endswith((".tar.gz", ".tgz", ".tar", ".tar.bz2", ".tar.xz")):
            with tarfile.open(src, "r:*") as tf:
                _safe_extract_tar(tf, ext_dir)
        else:
            shutil.copy(src, ext_dir)
    except (OSError, zipfile.BadZipFile, tarfile.TarError, EOFError) as e:
        console.print(f"  [yellow]Warning: failed to extract {fname}: {e}[/yellow]")
        return f"{fname}: {e}"
    return None


def _artifact_coverage_findings(
    extract_errors: list[str], too_large: list[str], not_analysable: list[str]
) -> list[Finding]:
    """Say what was NOT analysed. Blocking gaps mark coverage partial so a gate cannot pass them."""
    out: list[Finding] = []
    blocking = [("archive could not be fully extracted", e) for e in extract_errors]
    blocking += [(f"file over {MAX_ARTIFACT_FILE_BYTES // (1024 * 1024)} MB not scanned", p) for p in too_large]
    if blocking:
        out.append(Finding(
            module="pipeline",
            finding_id="PIPELINE-PACKAGE-CONTENT-UNSCANNED",
            title=f"{len(blocking)} part(s) of the package were not scanned",
            description="; ".join(f"{why}: {what}" for why, what in blocking[:10]),
            severity=Severity.INFO,
            finding_type=FindingType.REVIEW_NEEDED,
            confidence=1.0,
            needs_human_review=True,
            review_reason="Package content could not be analysed; coverage is partial",
            evidence={"unscanned": [what for _, what in blocking[:50]], "count": len(blocking)},
        ))
    if not_analysable:
        out.append(Finding(
            module="pipeline",
            finding_id="PIPELINE-PACKAGE-BINARIES",
            title=f"{len(not_analysable)} compiled or archived file(s) not analysed",
            description=(
                "Native extensions, bytecode and nested archives are outside static source analysis: "
                + ", ".join(not_analysable[:8])
            ),
            severity=Severity.INFO,
            finding_type=FindingType.REVIEW_NEEDED,
            confidence=1.0,
            evidence={"files": not_analysable[:50], "count": len(not_analysable)},
        ))
    return out


def _pth_findings(path: str, rel: str) -> list[Finding]:
    """A .pth line starting with ``import`` runs on EVERY Python start-up, not just on import."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read(200_000).splitlines()
    except OSError:
        return []
    out = []
    for n, line in enumerate(lines, 1):
        if line.lstrip().startswith(("import ", "import\t")):
            out.append(Finding(
                module="package_artifact",
                finding_id=f"PKG-PTH-EXEC-{n:04d}",
                title="Startup hook in .pth file",
                description=(
                    f"{rel} line {n} runs Python code every time the interpreter starts, in every "
                    "program, whether or not this package is imported. Legitimate uses exist "
                    "(coverage, editable installs); check what it executes."
                ),
                severity=Severity.MEDIUM,
                finding_type=FindingType.SUSPICIOUS_BEHAVIOR,
                confidence=0.7,
                file_path=path,
                line_number=n,
                code_snippet=line.strip()[:200],
                mitre_ids=["T1546"],
            ))
    return out


class ArtifactDownloadError(Exception):
    """Package artifact could not be fetched or failed verification."""


def _split_package_spec(spec: str) -> tuple[str, str | None]:
    """Split ``name``, ``name@1.2`` or ``name==1.2`` into (name, version)."""
    for sep in ("==", "@"):
        if sep in spec:
            name, _, version = spec.partition(sep)
            return name.strip(), (version.strip() or None)
    return spec.strip(), None


def download_pypi_artifacts(name: str, version: str | None, dest: str) -> list[str]:
    """Fetch release files straight from PyPI's JSON API and verify their SHA-256.

    Deliberately avoids ``pip download``: for sdists pip runs the package's build
    backend (``setup.py``), i.e. executes the code we are about to audit.
    Downloads at most one sdist and one wheel, each up to ``MAX_ARTIFACT_DOWNLOAD_BYTES``.
    """
    import hashlib

    import requests

    meta_url = f"https://pypi.org/pypi/{name}/{version}/json" if version else f"https://pypi.org/pypi/{name}/json"
    try:
        resp = requests.get(meta_url, timeout=ARTIFACT_HTTP_TIMEOUT_SEC)
    except requests.RequestException as e:
        raise ArtifactDownloadError(f"PyPI metadata request failed: {e}") from e
    if resp.status_code != 200:
        raise ArtifactDownloadError(f"PyPI returned HTTP {resp.status_code} for {name}")

    release_files = resp.json().get("urls") or []
    picked: list[dict] = []
    for package_type in ("sdist", "bdist_wheel"):
        candidate = next((f for f in release_files if f.get("packagetype") == package_type), None)
        if candidate and int(candidate.get("size") or 0) <= MAX_ARTIFACT_DOWNLOAD_BYTES:
            picked.append(candidate)
    if not picked:
        raise ArtifactDownloadError("no sdist or wheel within size limit for this release")

    saved: list[str] = []
    for file_info in picked:
        filename = os.path.basename(file_info["filename"])
        expected = (file_info.get("digests") or {}).get("sha256")
        try:
            file_resp = requests.get(file_info["url"], timeout=ARTIFACT_HTTP_TIMEOUT_SEC)
        except requests.RequestException as e:
            raise ArtifactDownloadError(f"download failed for {filename}: {e}") from e
        if file_resp.status_code != 200:
            raise ArtifactDownloadError(f"HTTP {file_resp.status_code} downloading {filename}")
        data = file_resp.content
        if not expected:
            raise ArtifactDownloadError(f"PyPI listed no SHA-256 for {filename}; refusing an unverifiable file")
        if hashlib.sha256(data).hexdigest() != expected:
            raise ArtifactDownloadError(f"SHA-256 mismatch for {filename}")
        path = os.path.join(dest, filename)
        with open(path, "wb") as fh:
            fh.write(data)
        saved.append(path)
    return saved


def _split_npm_spec(spec: str) -> tuple[str, str | None]:
    """Split ``name``, ``name@1.2.3``, ``@scope/name`` or ``@scope/name@1.2.3``."""
    at = spec.find("@", 1)  # skip a leading scope "@"
    if at == -1:
        return spec.strip(), None
    return spec[:at].strip(), (spec[at + 1:].strip() or None)


def _check_npm_integrity(data: bytes, dist: dict) -> None:
    """Verify the tarball against the registry's SRI ``integrity`` (sha512) or legacy ``shasum``."""
    import base64
    import hashlib

    integrity = str(dist.get("integrity") or "")
    if integrity.startswith("sha512-"):
        expected = base64.b64decode(integrity[len("sha512-"):])
        if hashlib.sha512(data).digest() != expected:
            raise ArtifactDownloadError("sha512 integrity mismatch for npm tarball")
        return
    shasum = str(dist.get("shasum") or "")
    if shasum:
        if hashlib.sha1(data, usedforsecurity=False).hexdigest() != shasum.lower():
            raise ArtifactDownloadError("shasum mismatch for npm tarball")
        return
    raise ArtifactDownloadError("registry gave no integrity hash for this tarball; refusing to scan unverified code")


def download_npm_artifact(name: str, version: str | None, dest: str) -> list[str]:
    """Fetch one npm tarball straight from the registry and verify its integrity hash.

    Never runs ``npm pack``/``npm install`` (those execute lifecycle scripts). The tarball URL must
    stay on the official registry, so a tampered manifest cannot point the download elsewhere.
    """
    import requests

    if not _NPM_NAME_RE.fullmatch(name) or len(name) > 214:
        raise ArtifactDownloadError(f"not a valid npm package name: {name!r}")
    tag = version or "latest"
    if not _NPM_VERSION_RE.fullmatch(tag):
        raise ArtifactDownloadError(f"not a valid npm version or tag: {tag!r}")
    try:
        resp = requests.get(f"{NPM_REGISTRY}{name}/{tag}", timeout=ARTIFACT_HTTP_TIMEOUT_SEC)
    except requests.RequestException as e:
        raise ArtifactDownloadError(f"npm registry request failed: {e}") from e
    if resp.status_code != 200:
        raise ArtifactDownloadError(f"npm registry returned HTTP {resp.status_code} for {name}@{tag}")

    dist = (resp.json() or {}).get("dist") or {}
    tarball = str(dist.get("tarball") or "")
    if not tarball.startswith(NPM_REGISTRY):
        raise ArtifactDownloadError(f"tarball URL is not on the npm registry: {tarball!r}")
    if int(dist.get("unpackedSize") or 0) > MAX_ARTIFACT_DOWNLOAD_BYTES * 4:
        raise ArtifactDownloadError("package is too large to scan")

    try:
        with requests.get(tarball, timeout=ARTIFACT_HTTP_TIMEOUT_SEC, stream=True) as file_resp:
            if file_resp.status_code != 200:
                raise ArtifactDownloadError(f"HTTP {file_resp.status_code} downloading {tarball}")
            chunks, total = [], 0
            for chunk in file_resp.iter_content(64 * 1024):
                total += len(chunk)
                if total > MAX_ARTIFACT_DOWNLOAD_BYTES:
                    raise ArtifactDownloadError("tarball exceeds download size limit")
                chunks.append(chunk)
    except requests.RequestException as e:
        raise ArtifactDownloadError(f"download failed for {tarball}: {e}") from e
    data = b"".join(chunks)
    _check_npm_integrity(data, dist)

    path = os.path.join(dest, os.path.basename(tarball))
    with open(path, "wb") as fh:
        fh.write(data)
    return [path]


from suscheck.modules.supply_chain.npm_scripts import (  # noqa: E402  (re-exported)
    NPM_INSTALL_HOOKS,
    classify_install_scripts,
    npm_install_script_findings,
)

__all__ = ["NPM_INSTALL_HOOKS", "classify_install_scripts", "npm_install_script_findings"]


def _mark(modules_updated: list[str], module: str) -> None:
    if module not in modules_updated:
        modules_updated.append(module)


def scan_package_artifact(
    *,
    full_target: str,
    console: Console,
    modules_updated: list[str],
    ai_deep: bool = False,
) -> list[Finding]:
    """Download a PyPI (wheel/sdist) or npm (tarball) package and run Tier-1 scanners on its contents.

    Mutates ``modules_updated`` with the modules that produced findings.
    """
    ecosystem, _, package_name = full_target.partition(":")
    if ecosystem.lower() not in _ARTIFACT_ECOSYSTEMS or not package_name:
        console.print(
            f"  [dim]Package artifact scan not supported for ecosystem '{ecosystem}'; skipping.[/dim]"
        )
        return []

    is_npm = ecosystem.lower() == "npm"
    name, version = _split_npm_spec(package_name) if is_npm else _split_package_spec(package_name)
    findings: list[Finding] = []

    try:
        with tempfile.TemporaryDirectory() as dl_dir:
            console.print(
                f"  [dim]Downloading {ecosystem.lower()} package {name}{'@' + version if version else ''} "
                "(no build, no install)...[/dim]"
            )
            try:
                if is_npm:
                    download_npm_artifact(name, version, dl_dir)
                else:
                    download_pypi_artifacts(name, version, dl_dir)
            except ArtifactDownloadError as e:
                console.print(f"  [yellow]Could not download package artifact: {e}[/yellow]")
                return []

            downloaded = os.listdir(dl_dir)
            if not downloaded:
                console.print("  [yellow]No package artifacts found (wheel/sdist). Skipping package static scans.[/yellow]")
                return []

            with tempfile.TemporaryDirectory() as ext_dir:
                extract_errors: list[str] = []
                for fname in downloaded:
                    # One folder per artifact: a wheel must not overwrite sdist files (or vice versa).
                    own_dir = os.path.join(ext_dir, re.sub(r"[^A-Za-z0-9._-]", "_", fname))
                    os.makedirs(own_dir, exist_ok=True)
                    err = _extract_artifact(os.path.join(dl_dir, fname), fname, own_dir, console)
                    if err:
                        extract_errors.append(err)

                from suscheck.modules.code.scanner import CodeScanner
                from suscheck.modules.config.scanner import ConfigScanner
                from suscheck.modules.repo.scanner import RepoScanner

                code_scanner = CodeScanner(batch_bandit=True)
                config_scanner = ConfigScanner()
                repo_scanner = RepoScanner()
                _mark(modules_updated, "package_artifact")
                # These scanners run over every extracted file: a module that finds nothing has
                # still covered the package (marking only on findings made clean packages "partial").
                for module_name in ("code", "config"):
                    _mark(modules_updated, module_name)
                if is_npm:
                    findings.extend(npm_install_script_findings(ext_dir))

                too_large: list[str] = []
                not_analysable: list[str] = []
                for root, _dirs, files in os.walk(ext_dir):
                    for f in files:
                        path = os.path.join(root, f)
                        rel = os.path.relpath(path, ext_dir)
                        lower = f.lower()
                        if os.path.islink(path):
                            continue  # extraction already refuses links; never follow one
                        try:
                            if os.path.getsize(path) > MAX_ARTIFACT_FILE_BYTES:
                                too_large.append(rel)
                                continue
                        except OSError:
                            too_large.append(rel)
                            continue
                        if lower.endswith(".pth"):
                            findings.extend(_pth_findings(path, rel))
                            continue
                        if lower.endswith(_NATIVE_SUFFIXES) or lower.endswith(_NESTED_ARCHIVE_SUFFIXES):
                            not_analysable.append(rel)
                            continue

                        try:
                            if lower.endswith(_CONFIG_SUFFIXES):
                                c_res = config_scanner.scan(path)
                                if c_res.findings:
                                    findings.extend(c_res.findings)
                                    _mark(modules_updated, "config")
                            elif lower.endswith(_CODE_SUFFIXES):
                                c_res = code_scanner.scan_file(path)
                                if c_res.findings:
                                    findings.extend(c_res.findings)
                                    _mark(modules_updated, "code")
                        except (OSError, RuntimeError, ValueError, TypeError) as e:
                            console.print(f"  [dim]Artifact file scan skipped for {f}: {e}[/dim]")

                findings.extend(code_scanner.flush_bandit())
                findings.extend(_artifact_coverage_findings(extract_errors, too_large, not_analysable))

                try:
                    secret_findings = repo_scanner.scan_file_secrets(ext_dir)
                    _mark(modules_updated, "repo")
                    if secret_findings:
                        findings.extend(secret_findings)
                except (OSError, RuntimeError, ValueError, TypeError) as e:
                    console.print(f"  [dim]Artifact secret scan skipped: {e}[/dim]")

                if ai_deep:
                    findings.extend(execute_ai_code_review_phase(
                        root=ext_dir, findings=findings, modules_ran=modules_updated, console=console,
                    ))
    except OSError as e:
        console.print(f"  [yellow]Package artifact handling error: {e}[/yellow]")

    return findings


def execute_ai_code_review_phase(
    *,
    root: str,
    findings: list[Finding],
    modules_ran: list[str],
    console: Console,
) -> list[Finding]:
    """AI reads every source file under ``root`` (must run while ``root`` still exists)."""
    from suscheck.ai.codebase_review import review_codebase

    console.print("\n[bold]Tier 2: AI Code Review[/bold] [dim](every source file)[/dim]")
    flagged = {f.file_path for f in findings if f.file_path}
    try:
        review_findings, stats = review_codebase(root, console=console, flagged_paths=flagged)
    except (OSError, RuntimeError, ValueError) as e:
        console.print(f"  [yellow]AI code review skipped: {e}[/yellow]")
        return []
    if stats.reviewed:
        _mark(modules_ran, "ai_review")
    elif not stats.total_files:
        console.print("  [dim]AI code review: no source files found.[/dim]")
    else:
        console.print("  [yellow]AI code review unavailable (no configured AI provider or all requests failed).[/yellow]")
    if review_findings:
        render_findings([f for f in review_findings if f.severity != Severity.INFO])
    return review_findings


def execute_ai_triage_phase(
    *,
    no_ai: bool,
    findings: list[Finding],
    target: str,
    artifact_type: str,
    modules_ran: list[str],
    console: Console,
    ai_weight: float = 1.0,
) -> tuple[float, list[str]]:
    """Run AI triage phase and return PRI adjustment (scaled by ``ai_weight``) plus module updates."""
    modules_updated = list(modules_ran)
    if no_ai or not findings:
        return 0.0, modules_updated

    from suscheck.ai.triage_engine import run_ai_triage

    try:
        with console.status("[bold]Running AI triage on findings...[/bold]", spinner="dots"):
            tres = run_ai_triage(
                findings,
                target=target,
                artifact_type=artifact_type,
                console=console,
            )
    except (OSError, RuntimeError, ValueError, TypeError) as e:
        err = AnalysisPhaseError(
            f"AI triage execution failed for {target}: {e}",
            code="ANALYSIS_AI_TRIAGE_FAILED",
        )
        console.print(f"[yellow]AI triage skipped [{err.code}]:[/yellow] {err}")
        return 0.0, modules_updated

    if not tres.ran:
        return 0.0, modules_updated

    if "ai_triage" not in modules_updated:
        modules_updated.append("ai_triage")

    note_lines = [
        f"[bold]{finding.finding_id}[/bold]: {finding.ai_explanation}"
        for finding in findings
        if finding.ai_explanation
    ]
    if note_lines:
        console.print(
            Panel(
                "\n\n".join(note_lines[:24]),
                title="[bold cyan]AI Triage Assessment[/bold cyan]",
                border_style="cyan",
            )
        )

    adjustment = float(tres.pri_adjustment) * ai_weight
    if ai_weight != 1.0:
        console.print(
            f"  [dim]AI Triage: adjustment={tres.pri_adjustment} (weighted={adjustment:.1f} at {ai_weight}x)[/dim]"
        )
    return adjustment, modules_updated


def execute_explain_indicator_phase(*, file: str, detection, console: Console) -> list[Finding]:
    """Collect static indicators for `explain` command using the same baseline scan flow."""
    findings: list[Finding] = []

    with console.status("[bold blue]Gathering scan indicators...[/bold blue]"):
        if detection.type_mismatch:
            findings.append(
                Finding(
                    module="auto_detector",
                    finding_id="DETECT-MISMATCH",
                    title="File type mismatch",
                    description=f"File extension mismatch: {detection.mismatch_detail}",
                    severity=Severity.HIGH,
                    finding_type=FindingType.FILE_MISMATCH,
                    confidence=0.9,
                    file_path=file,
                )
            )

        from suscheck.modules.external.engine import Tier0Engine

        tier0 = Tier0Engine()
        t0_res = tier0.check_file(file)
        findings.extend(t0_res.findings)

        if detection.artifact_type.value == "code":
            from suscheck.modules.code.scanner import CodeScanner

            code_scanner = CodeScanner()
            c_res = code_scanner.scan_file(file)
            findings.extend(c_res.findings)

        if detection.is_polyglot:
            findings.append(
                Finding(
                    module="auto_detector",
                    finding_id="DETECT-POLYGLOT",
                    title="Polyglot file",
                    description="File is valid in multiple formats.",
                    severity=Severity.MEDIUM,
                    finding_type=FindingType.FILE_MISMATCH,
                    confidence=0.8,
                    file_path=file,
                )
            )

        try:
            from suscheck.modules.semgrep_runner import SemgrepRunner

            semgrep = SemgrepRunner()
            if semgrep.is_installed:
                s_res = semgrep.scan_file(file)
                findings.extend(s_res.findings)
        except (ImportError, OSError, RuntimeError, ValueError, TypeError) as e:
            code = get_error_code(e, "ANALYSIS_SEMGREP_ORCHESTRATION_FAILED")
            console.print(f"[dim]Semgrep indicator phase skipped [{code}]: {e}[/dim]")

    if findings:
        console.print(
            "[bold cyan]🔍 Investigative Brain: Gathered Security Indicators (Tier 0/1 Static Analysis):[/bold cyan]"
        )
        render_findings(findings)
    else:
        console.print("[dim]No static indicators (Tier 0/1) found in baseline scan.[/dim]")

    return findings


def describe_indicator_coverage(*, target: str, artifact_type: str, console: Console) -> None:
    """Print which indicator families are checked for this target/artifact."""
    console.print(f"\n[bold cyan]Indicators for {artifact_type}: {target}[/bold cyan]")
    console.print("[dim]─ supply_chain: reputation, provenance, vulnerability data[/dim]")
    console.print("[dim]─ code: SAST via gitleaks, semgrep, bandit[/dim]")
    console.print("[dim]─ config: config file validation (YAML, Terraform, JSON)[/dim]")
    console.print("[dim]─ repo: repository structure & secrets[/dim]")
    if "package" in artifact_type.lower():
        console.print("[dim]─ package_artifact: local package contents (wheel/sdist)[/dim]")
    console.print("[dim]─ ai_triage: AI-driven risk assessment & explanation[/dim]")

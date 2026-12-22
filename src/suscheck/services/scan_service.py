"""Scan phase orchestration helpers extracted from CLI."""

from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
import time
from dataclasses import dataclass, field

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from suscheck.core.errors import (
    RepositoryCloneError,
    ScannerExecutionError,
    ToolNotFoundError,
    build_error_evidence,
    get_error_code,
)
from suscheck.core.finding import Finding, ScanSummary, Severity, FindingType
from suscheck.core.risk_aggregator import RiskAggregator
from suscheck.core.tool_registry import ToolType, get_tool_registry
from suscheck.modules.optional.grype_runner import GrypeRunner
from suscheck.modules.optional.nuclei_runner import NucleiRunner
from suscheck.modules.optional.openvas_runner import OpenVASRunner
from suscheck.modules.optional.trivy_runner import TrivyRunner
from suscheck.modules.optional.zap_runner import ZapRunner
from suscheck.modules.code.scanner import CodeScanner
from suscheck.modules.config.scanner import ConfigScanner
from suscheck.modules.mcp.scanner import MCPScanner
from suscheck.modules.repo.scanner import RepoScanner
from suscheck.modules.repo.dependency_check_runner import DependencyCheckRunner
from suscheck.modules.reporting.terminal import (
    render_findings,
    render_scan_footer,
    render_verdict,
    render_vt_result,
)
from suscheck.services.summary_service import build_scan_summary


@dataclass
class Tier0PhaseResult:
    findings: list[Finding] = field(default_factory=list)
    vt_dict: dict | None = None
    modules_ran: list[str] = field(default_factory=list)
    modules_failed: list[str] = field(default_factory=list)
    short_circuit_summary: ScanSummary | None = None


def execute_tier0_phase(
    *,
    target: str,
    detection,
    no_vt: bool = False,
    upload_vt: bool = False,
    scan_start: float,
    console: Console,
) -> Tier0PhaseResult:
    """Execute Tier 0 hash and reputation flow for local files."""
    console.print("\n[bold]Tier 0: Hash & Reputation[/bold]")

    vt_key = os.environ.get("SUSCHECK_VT_KEY", "")
    if no_vt:
        console.print("  [yellow]○[/yellow] VirusTotal: disabled via [dim]--no-vt[/dim]")
    elif vt_key:
        console.print("  [green]✓[/green] VirusTotal API key configured")
    else:
        console.print("  [yellow]○[/yellow] VirusTotal: no API key — [dim]set SUSCHECK_VT_KEY or add to .env[/dim]")

    file_path = detection.file_path
    if not (file_path and os.path.isfile(str(file_path))):
        console.print("[dim]Tier 0 skipped: target is not a local file[/dim]")
        return Tier0PhaseResult(findings=[], vt_dict=None, modules_ran=[])

    from suscheck.modules.external.engine import Tier0Engine

    tier0 = Tier0Engine()
    if upload_vt:
        console.print("  [yellow]⚠️  --upload-vt: file will be uploaded to VT (becomes PUBLIC)[/yellow]")

    tier0_result = tier0.check_file(str(file_path), upload_vt=upload_vt)

    if tier0_result.hash_result:
        hash_table = Table(border_style="dim", show_header=False, padding=(0, 1))
        hash_table.add_column("Hash", style="dim bold", width=8)
        hash_table.add_column("Value", style="dim")
        hash_table.add_row("SHA-256", tier0_result.hash_result.sha256)
        hash_table.add_row("MD5", tier0_result.hash_result.md5)
        hash_table.add_row("SHA-1", tier0_result.hash_result.sha1)
        hash_table.add_row("Size", f"{tier0_result.hash_result.file_size:,} bytes")
        console.print(hash_table)
        if tier0_result.cache_hit:
            console.print("  [dim]Tier 0 fingerprint cache hit: reused hash result for unchanged file.[/dim]")

    render_vt_result(tier0_result.vt_dict)
    if tier0_result.findings:
        render_findings(tier0_result.findings)

    if tier0_result.short_circuit:
        console.print(
            Panel(
                "[bold red]⚡ SHORT-CIRCUIT: Known malicious file detected.\n"
                "Scan terminated at Tier 0. No further analysis needed.[/bold red]",
                border_style="red",
                title="⚡ Short-Circuit",
            )
        )

        aggregator = RiskAggregator(detection.artifact_type.value)
        pri_result = aggregator.calculate(tier0_result.findings, tier0_result.vt_dict)

        final_score = max(prior_score := pri_result.score, 100)
        if prior_score < 100:
            total_idx = next(
                (i for i, line in enumerate(pri_result.breakdown) if "Total Score:" in line),
                len(pri_result.breakdown),
            )
            pri_result.breakdown.insert(
                total_idx,
                "  [red]⚡ Tier 0 Short-Circuit[/red] (Known Malicious Hash) -> bumped score to [bold]100/100[/bold]",
            )
            pri_result.breakdown[total_idx + 1:total_idx + 2] = ["  [bold]Total Score: 100/100[/bold]"]

        summary = build_scan_summary(
            target=target,
            artifact_type=detection.artifact_type.value,
            findings=tier0_result.findings,
            pri_score=final_score,
            modules_ran=["tier0"],
            scan_duration=time.time() - scan_start,
            vt_result=tier0_result.vt_dict,
            pri_breakdown=pri_result.breakdown,
            weakness_score=pri_result.weakness_score,
            weakness_level=pri_result.weakness_level,
        )

        console.print(
            Panel(
                "\n".join(pri_result.breakdown),
                title="Score Explanation",
                border_style="dim",
                padding=(0, 2),
            )
        )
        render_verdict(summary)
        render_scan_footer(summary)
        return Tier0PhaseResult(
            findings=tier0_result.findings,
            vt_dict=tier0_result.vt_dict,
            modules_ran=["tier0"],
            modules_failed=["tier0"] if (tier0_result.errors or []) else [],
            short_circuit_summary=summary,
        )

    console.print(f"[dim]Tier 0 completed in {tier0_result.scan_duration:.2f}s[/dim]")
    for error in tier0_result.errors or []:
        console.print(f"[yellow]⚠️ {error}[/yellow]")

    return Tier0PhaseResult(
        findings=tier0_result.findings,
        vt_dict=tier0_result.vt_dict,
        modules_ran=["tier0"],
        modules_failed=["tier0"] if (tier0_result.errors or []) else [],
        short_circuit_summary=None,
    )


def execute_local_file_tier1_phase(
    *,
    file_path: str,
    detection,
    modules_ran: list[str],
    no_vt: bool = False,
    mcp_only: bool = False,
    console: Console,
) -> tuple[list[Finding], list[str], list[str]]:
    """Execute local-file Tier 1 static fan-out orchestration."""
    console.print("\n[bold]Tier 1: Static Analysis[/bold]")

    modules_updated = list(modules_ran)
    modules_failed: list[str] = []
    try:
        config_scanner = ConfigScanner()
        repo_scanner = RepoScanner()
        mcp_scanner = MCPScanner()

        tier1_findings: list[Finding] = []
        tier1_errors: list[str] = []
        module_results: list[tuple[str, object]] = []

        mcp_can_handle = mcp_scanner.can_handle(detection.artifact_type.value, file_path)
        if mcp_can_handle:
            module_results.append(("mcp", mcp_scanner.scan(file_path)))

        if not mcp_only:
            if config_scanner.can_handle(detection.artifact_type.value, file_path):
                module_results.append(("config", config_scanner.scan(file_path)))

            run_code = (
                detection.artifact_type.value in {"code", "unknown"}
                or detection.type_mismatch
                or detection.is_polyglot
                or not module_results
            )
            if run_code:
                code_scanner = CodeScanner()
                module_results.append(("code", code_scanner.scan_file(file_path, language=detection.language.value)))
        elif not mcp_can_handle:
            console.print("  [yellow]MCP-only mode requested, but target does not look like an MCP manifest.[/yellow]")

        if not mcp_only:
            try:
                repo_secret_findings = repo_scanner.scan_file_secrets(file_path)
                if repo_secret_findings:
                    tier1_findings.extend(repo_secret_findings)
                    if "repo" not in modules_updated:
                        modules_updated.append("repo")
            except (OSError, RuntimeError, ValueError, TypeError) as e:
                code = get_error_code(e, "TIER1_REPO_SECRETS_FAILED")
                tier1_errors.append(f"[{code}] repo secrets pass failed: {e}")
                modules_failed.append("repo")

        for module_name, result_obj in module_results:
            if module_name not in modules_updated:
                modules_updated.append(module_name)

            findings = getattr(result_obj, "findings", None) or []
            if findings:
                tier1_findings.extend(findings)

            skipped_reason = getattr(result_obj, "skipped_reason", None)
            if skipped_reason == "binary_file":
                console.print("  [dim]Skipped Scanner: Binary file[/dim]")
            elif skipped_reason == "file_too_large":
                console.print("  [dim]Skipped Scanner: File too large (>5MB)[/dim]")

            error_field = getattr(result_obj, "error", None)
            if error_field:
                tier1_errors.append(str(error_field))
                modules_failed.append(module_name)

            errors_field = getattr(result_obj, "errors", None)
            if errors_field:
                tier1_errors.extend([str(err) for err in errors_field if err])
                modules_failed.append(module_name)

            if module_name == "config":
                metadata = getattr(result_obj, "metadata", {}) or {}
                checkov_backend = metadata.get("checkov_backend")
                kics_backend = metadata.get("kics_backend")
                if checkov_backend:
                    console.print(f"  [dim]Checkov backend: {checkov_backend}[/dim]")
                if kics_backend:
                    console.print(f"  [dim]KICS backend: {kics_backend}[/dim]")

        if tier1_findings and (not mcp_only):
            from suscheck.modules.external.virustotal import VirusTotalClient
            from suscheck.modules.external.abuseipdb import AbuseIPDBClient

            vt_client = VirusTotalClient()
            abuse_client = AbuseIPDBClient()

            unique_urls = set()
            unique_ips = set()

            for finding in tier1_findings:
                if finding.evidence.get("type") == "url":
                    unique_urls.add(finding.evidence.get("value"))
                elif finding.evidence.get("type") == "ipv4":
                    unique_ips.add(finding.evidence.get("value"))

            if (not no_vt) and unique_urls and vt_client.available:
                console.print(f"  [dim]Querying VirusTotal for {min(3, len(unique_urls))} URLs...[/dim]")
                for url in list(unique_urls)[:3]:
                    vt_res = vt_client.lookup_url(url)
                    detections = (vt_res.detection_count or 0) if vt_res else 0
                    if vt_res and detections > 0:
                        # Stable across runs (built-in hash() is randomised per process), so
                        # suppressions and trend history keep matching the same URL.
                        url_id = int(hashlib.sha256(url.encode("utf-8")).hexdigest()[:8], 16) % 10000
                        tier1_findings.append(
                            Finding(
                                module="virustotal",
                                finding_id=f"VT-URL-{url_id:04d}",
                                title=f"Malicious URL detected: {url[:30]}...",
                                description=f"URL flagged by {vt_res.detection_count}/{vt_res.total_engines} VirusTotal engines.",
                                severity=Severity.CRITICAL if detections > 3 else Severity.HIGH,
                                finding_type=FindingType.C2_INDICATOR,
                                confidence=0.9,
                                mitre_ids=["T1071"],
                                evidence={"url": url, "detections": vt_res.detection_count},
                            )
                        )

            if unique_ips and abuse_client.is_configured:
                console.print(f"  [dim]Querying AbuseIPDB for {min(3, len(unique_ips))} IP addresses...[/dim]")
                for ip in list(unique_ips)[:3]:
                    abuse_res = abuse_client.lookup_ip(ip)
                    if abuse_res and abuse_res.abuse_confidence_score > 0:
                        abuse_finding = abuse_client.create_finding(abuse_res)
                        if abuse_finding:
                            tier1_findings.append(abuse_finding)

        if tier1_findings:
            render_findings(tier1_findings)
        for err in tier1_errors:
            console.print(f"  [dim]Scanner error/skipped: {err}[/dim]")

        return tier1_findings, modules_updated, sorted(set(modules_failed))
    except (OSError, RuntimeError, ValueError, TypeError) as e:
        code = get_error_code(e, "TIER1_STATIC_SCAN_FAILED")
        console.print(f"  [red]Tier 1 static scan failed [{code}]: {e}[/red]")
        return [], modules_updated, ["tier1"]


def execute_semgrep_phase(*, file_path: str, console: Console) -> tuple[list[Finding], bool]:
    """Execute Tier 2 Semgrep phase for a single local file."""
    console.print("\n[bold]Tier 2: Advanced SAST (Semgrep)[/bold]")
    semgrep_findings: list[Finding] = []
    semgrep_failed = False
    try:
        from suscheck.modules.semgrep_runner import SemgrepRunner

        semgrep_runner = SemgrepRunner()
        if semgrep_runner.is_installed:
            console.print("  [dim]Running Semgrep rules...[/dim]")
            semgrep_result = semgrep_runner.scan_file(file_path)

            if semgrep_result.findings:
                semgrep_findings.extend(semgrep_result.findings)
                render_findings(semgrep_result.findings)
            elif not semgrep_result.errors:
                console.print("  [dim]No Semgrep vulnerabilities found.[/dim]")

            for err in semgrep_result.errors or []:
                console.print(f"  [yellow]⚠️ Semgrep Warning: {err}[/yellow]")
                semgrep_failed = True
        else:
            console.print("  [yellow]⚠️ Semgrep not installed. Skipping Layer 2 SAST.[/yellow]")
    except (ImportError, OSError, RuntimeError, ValueError, TypeError) as e:
        code = get_error_code(e, "TIER2_SEMGREP_ORCHESTRATION_FAILED")
        console.print(f"  [red]Semgrep orchestration failed [{code}]: {e}[/red]")
        semgrep_failed = True

    return semgrep_findings, semgrep_failed


def execute_remote_repository_tier1_phase(
    *,
    target: str,
    pipeline,
    modules_ran: list[str],
    console: Console,
    ai_deep: bool = False,
) -> tuple[list[Finding], list[str], list[str]]:
    """Execute repository URL clone + directory scan phase."""
    modules_updated = list(modules_ran)
    modules_failed: list[str] = []
    console.print("\n[bold]Tier 1: Repository Static Analysis[/bold]")
    console.print("  [dim]Remote repository detected. Cloning to a temporary workspace for scanning...[/dim]")
    try:
        registry = get_tool_registry()
        git_status = registry.register_tool(ToolType.GIT)
        if not git_status.available:
            raise ToolNotFoundError("git", git_status.suggestion or "https://git-scm.com/download")

        with tempfile.TemporaryDirectory(prefix="suscheck-repo-") as tmpdir:
            clone_cmd = ["git", "clone", "--depth", "1", target, tmpdir]
            clone_proc = subprocess.run(clone_cmd, capture_output=True, text=True, timeout=180)
            if clone_proc.returncode != 0:
                stderr = (clone_proc.stderr or "").strip()
                raise RepositoryCloneError(stderr or "git clone failed")

            dir_result = pipeline.scan_directory_with_status(tmpdir)
            repo_findings = dir_result.findings

            inferred_modules = dir_result.modules_ran or pipeline.get_modules_ran(repo_findings)
            for module_name in inferred_modules:
                if module_name not in modules_updated:
                    modules_updated.append(module_name)
            modules_failed.extend(dir_result.modules_failed)

            if repo_findings:
                render_findings(repo_findings)
            else:
                console.print("  [dim]No static findings from remote repository scan.[/dim]")

            if ai_deep:
                from suscheck.services.analysis_service import execute_ai_code_review_phase

                repo_findings = repo_findings + execute_ai_code_review_phase(
                    root=tmpdir, findings=repo_findings, modules_ran=modules_updated, console=console,
                )

            return repo_findings, modules_updated, modules_failed
    except subprocess.TimeoutExpired as e:
        timeout_error = ScannerExecutionError(
            f"git clone timeout after {getattr(e, 'timeout', 'unknown')}s",
            code="TIER1_REPO_CLONE_TIMEOUT",
        )
        console.print(
            f"  [yellow]Tier 1 repository scan skipped [{timeout_error.code}]: {timeout_error}[/yellow]"
        )
        modules_failed.append("repo")
        return (
            [
                Finding(
                    module="pipeline",
                    finding_id="PIPELINE-REPO-SCAN-SKIPPED",
                    title="Repository static scan could not be completed",
                    description=(
                        "Remote repository analysis failed before static scanners ran. "
                        "Treat this result as partial and require manual review before trusting the target."
                    ),
                    severity=Severity.MEDIUM,
                    finding_type=FindingType.REVIEW_NEEDED,
                    confidence=0.95,
                    file_path=target,
                    evidence=build_error_evidence(timeout_error, timeout_error.code),
                    needs_human_review=True,
                    review_reason="Tier 1 repository scan failed",
                )
            ],
            modules_updated,
            modules_failed,
        )
    except (RepositoryCloneError, ToolNotFoundError, OSError, RuntimeError, ValueError, TypeError) as e:
        code = get_error_code(e, "TIER1_REPOSITORY_SCAN_FAILED")
        console.print(f"  [yellow]Tier 1 repository scan skipped [{code}]: {e}[/yellow]")
        modules_failed.append("repo")
        return (
            [
                Finding(
                    module="pipeline",
                    finding_id="PIPELINE-REPO-SCAN-SKIPPED",
                    title="Repository static scan could not be completed",
                    description=(
                        "Remote repository analysis failed before static scanners ran. "
                        "Treat this result as partial and require manual review before trusting the target."
                    ),
                    severity=Severity.MEDIUM,
                    finding_type=FindingType.REVIEW_NEEDED,
                    confidence=0.95,
                    file_path=target,
                    evidence=build_error_evidence(e, code),
                    needs_human_review=True,
                    review_reason="Tier 1 repository scan failed",
                )
            ],
            modules_updated,
            modules_failed,
        )


def build_static_tier1_skip_findings(*, target: str, artifact_type: str) -> list[Finding]:
    """Return explicit static-scan skip findings for unsupported Tier 1 target forms."""
    if artifact_type != "package":
        # A remote URL that is not a git repository: nothing was downloaded or read, so the
        # result must say "not analysed", never look like a clean scan.
        return [
            Finding(
                module="pipeline",
                finding_id="PIPELINE-REMOTE-NOT-ANALYSED",
                title="Remote target was not analysed",
                description=(
                    f"No content of {target} was fetched or scanned ({artifact_type}). "
                    "Download it and scan the files, or scan its configuration locally."
                ),
                severity=Severity.LOW,
                finding_type=FindingType.REVIEW_NEEDED,
                confidence=1.0,
                file_path=target,
                evidence={"artifact_type": artifact_type},
                needs_human_review=True,
                review_reason="Remote target content not analysed",
            )
        ]
    return [
        Finding(
            module="pipeline",
            finding_id="PIPELINE-PACKAGE-STATIC-SKIPPED",
            title="Package static Tier 1 scanners were not executed",
            description=(
                "Package trust checks ran, but static Tier 1 scanners did not run for this target type. "
                "Treat this as a partial scan and review manually before approval."
            ),
            severity=Severity.LOW,
            finding_type=FindingType.REVIEW_NEEDED,
            confidence=0.95,
            file_path=target,
            evidence={"artifact_type": artifact_type},
            needs_human_review=True,
            review_reason="Package target missing static Tier 1 execution",
        )
    ]


def execute_dependency_check_phase(*, target_dir: str, console: Console) -> tuple[list[Finding], bool]:
    """Run OWASP Dependency-Check for a local directory."""
    console.print("\n[bold]Dependency Check: OWASP Dependency-Check[/bold]")
    findings: list[Finding] = []
    failed = False

    def _classify_db_state(errors: list[str]) -> str:
        if not errors:
            # We run with --noupdate, so this typically reflects cached DB usage.
            return "stale"
        text = " ".join(errors).lower()
        if any(token in text for token in ("timed out", "network", "connection", "execution failed")):
            return "offline"
        return "unknown"

    runner = DependencyCheckRunner()
    if not runner.is_installed:
        console.print(f"  [yellow]⚠️ {runner.missing_tool_message}[/yellow]")
        findings.append(
            Finding(
                module="dependency_check",
                finding_id="DEPCHK-DB-STATE",
                title="Dependency intelligence DB state: unknown",
                description="Dependency-Check tool is not installed, so DB freshness could not be evaluated.",
                severity=Severity.INFO,
                finding_type=FindingType.REVIEW_NEEDED,
                confidence=0.95,
                file_path=target_dir,
                evidence={"dependency_db_state": "unknown"},
            )
        )
        return findings, True

    console.print("  [dim]Running dependency-check scan...[/dim]")
    res = runner.scan_directory(target_dir)
    if res.findings:
        findings.extend(res.findings)
        render_findings(res.findings)
    else:
        console.print("  [dim]No dependency vulnerabilities found by Dependency-Check.[/dim]")

    if res.errors:
        failed = True
        for err in res.errors:
            console.print(f"  [yellow]⚠️ Dependency-Check Warning: {err}[/yellow]")

    dep_db_state = _classify_db_state(res.errors)
    findings.append(
        Finding(
            module="dependency_check",
            finding_id="DEPCHK-DB-STATE",
            title=f"Dependency intelligence DB state: {dep_db_state}",
            description="Derived status of dependency vulnerability intelligence availability for this run.",
            severity=Severity.INFO,
            finding_type=FindingType.REVIEW_NEEDED,
            confidence=0.9,
            file_path=target_dir,
            evidence={"dependency_db_state": dep_db_state},
        )
    )

    return findings, failed


def execute_nuclei_phase(*, target: str, enabled: bool, console: Console) -> tuple[list[Finding], bool]:
    """Run Nuclei optional adapter for URL targets when explicitly enabled."""
    if not enabled:
        return [], False

    if not target.startswith(("http://", "https://")):
        console.print("  [dim]Nuclei skipped: target is not an HTTP(S) URL.[/dim]")
        return [], False

    console.print("\n[bold]Optional Adapter: Nuclei[/bold]")
    findings: list[Finding] = []
    failed = False

    runner = NucleiRunner()
    if not runner.is_installed:
        console.print(f"  [yellow]⚠️ {runner.missing_tool_message}[/yellow]")
        findings.append(
            Finding(
                module="nuclei",
                finding_id="NUCLEI-TOOL-MISSING",
                title="Nuclei adapter enabled but binary not installed",
                description="Optional Nuclei phase was requested but the Nuclei executable was not found.",
                severity=Severity.INFO,
                finding_type=FindingType.REVIEW_NEEDED,
                confidence=0.95,
                file_path=target,
                evidence={"phase": "nuclei", "status": "missing_tool"},
            )
        )
        return findings, True

    console.print("  [dim]Running Nuclei templates...[/dim]")
    res = runner.scan_target(target)
    if res.findings:
        findings.extend(res.findings)
        render_findings(res.findings)
    else:
        console.print("  [dim]No Nuclei findings for target.[/dim]")

    if res.errors:
        failed = True
        for err in res.errors:
            console.print(f"  [yellow]⚠️ Nuclei Warning: {err}[/yellow]")

    return findings, failed


def execute_trivy_phase(*, target: str, enabled: bool, console: Console) -> tuple[list[Finding], bool]:
    """Run Trivy optional adapter for local file/directory targets when enabled."""
    if not enabled:
        return [], False

    if not os.path.exists(target):
        console.print("  [dim]Trivy skipped: target must be a local file or directory.[/dim]")
        return [], False

    console.print("\n[bold]Optional Adapter: Trivy[/bold]")
    findings: list[Finding] = []
    failed = False

    runner = TrivyRunner()
    if not runner.is_installed:
        console.print(f"  [yellow]⚠️ {runner.missing_tool_message}[/yellow]")
        findings.append(
            Finding(
                module="trivy",
                finding_id="TRIVY-TOOL-MISSING",
                title="Trivy adapter enabled but binary not installed",
                description="Optional Trivy phase was requested but the Trivy executable was not found.",
                severity=Severity.INFO,
                finding_type=FindingType.REVIEW_NEEDED,
                confidence=0.95,
                file_path=target,
                evidence={"phase": "trivy", "status": "missing_tool"},
            )
        )
        return findings, True

    console.print("  [dim]Running Trivy filesystem scan...[/dim]")
    res = runner.scan_target(target)
    if res.findings:
        findings.extend(res.findings)
        render_findings(res.findings)
    else:
        console.print("  [dim]No Trivy findings for target.[/dim]")

    if res.errors:
        failed = True
        for err in res.errors:
            console.print(f"  [yellow]⚠️ Trivy Warning: {err}[/yellow]")

    return findings, failed


def execute_grype_phase(*, target: str, enabled: bool, console: Console) -> tuple[list[Finding], bool]:
    """Run Grype optional adapter for local file/directory targets when enabled."""
    if not enabled:
        return [], False

    if not os.path.exists(target):
        console.print("  [dim]Grype skipped: target must be a local file or directory.[/dim]")
        return [], False

    console.print("\n[bold]Optional Adapter: Grype[/bold]")
    findings: list[Finding] = []
    failed = False

    runner = GrypeRunner()
    if not runner.is_installed:
        console.print(f"  [yellow]⚠️ {runner.missing_tool_message}[/yellow]")
        findings.append(
            Finding(
                module="grype",
                finding_id="GRYPE-TOOL-MISSING",
                title="Grype adapter enabled but binary not installed",
                description="Optional Grype phase was requested but the Grype executable was not found.",
                severity=Severity.INFO,
                finding_type=FindingType.REVIEW_NEEDED,
                confidence=0.95,
                file_path=target,
                evidence={"phase": "grype", "status": "missing_tool"},
            )
        )
        return findings, True

    console.print("  [dim]Running Grype dependency scan...[/dim]")
    res = runner.scan_target(target)
    if res.findings:
        findings.extend(res.findings)
        render_findings(res.findings)
    else:
        console.print("  [dim]No Grype findings for target.[/dim]")

    if res.errors:
        failed = True
        for err in res.errors:
            console.print(f"  [yellow]⚠️ Grype Warning: {err}[/yellow]")

    return findings, failed


def execute_zap_phase(*, target: str, enabled: bool, console: Console) -> tuple[list[Finding], bool]:
    """Run ZAP optional adapter for HTTP(S) URL targets when enabled."""
    if not enabled:
        return [], False

    if not target.startswith(("http://", "https://")):
        console.print("  [dim]ZAP skipped: target is not an HTTP(S) URL.[/dim]")
        return [], False

    console.print("\n[bold]Optional Adapter: ZAP[/bold]")
    findings: list[Finding] = []
    failed = False

    runner = ZapRunner()
    if not runner.is_installed:
        console.print(f"  [yellow]⚠️ {runner.missing_tool_message}[/yellow]")
        findings.append(
            Finding(
                module="zap",
                finding_id="ZAP-TOOL-MISSING",
                title="ZAP adapter enabled but binary not installed",
                description="Optional ZAP phase was requested but the ZAP executable was not found.",
                severity=Severity.INFO,
                finding_type=FindingType.REVIEW_NEEDED,
                confidence=0.95,
                file_path=target,
                evidence={"phase": "zap", "status": "missing_tool"},
            )
        )
        return findings, True

    console.print("  [dim]Running ZAP quick web scan...[/dim]")
    res = runner.scan_target(target)
    if res.findings:
        findings.extend(res.findings)
        render_findings(res.findings)
    else:
        console.print("  [dim]No ZAP findings for target.[/dim]")

    if res.errors:
        failed = True
        for err in res.errors:
            console.print(f"  [yellow]⚠️ ZAP Warning: {err}[/yellow]")

    return findings, failed


def execute_openvas_phase(*, target: str, enabled: bool, console: Console) -> tuple[list[Finding], bool]:
    """Run OpenVAS optional adapter when explicitly enabled."""
    if not enabled:
        return [], False

    # OpenVAS is generally for host/network targets; accept URL-like or host-like input.
    is_url = target.startswith(("http://", "https://"))
    is_host_like = "/" not in target and "\\" not in target and "." in target
    if not (is_url or is_host_like):
        console.print("  [dim]OpenVAS skipped: target must be a URL/host-like network target.[/dim]")
        return [], False

    console.print("\n[bold]Optional Adapter: OpenVAS[/bold]")
    findings: list[Finding] = []
    failed = False

    runner = OpenVASRunner()
    if not runner.is_installed:
        console.print(f"  [yellow]⚠️ {runner.missing_tool_message}[/yellow]")
        findings.append(
            Finding(
                module="openvas",
                finding_id="OPENVAS-TOOL-MISSING",
                title="OpenVAS adapter enabled but binary not installed",
                description="Optional OpenVAS phase was requested but the OpenVAS executable was not found.",
                severity=Severity.INFO,
                finding_type=FindingType.REVIEW_NEEDED,
                confidence=0.95,
                file_path=target,
                evidence={"phase": "openvas", "status": "missing_tool"},
            )
        )
        return findings, True

    console.print("  [dim]Running OpenVAS configured scan command...[/dim]")
    res = runner.scan_target(target)
    if res.findings:
        findings.extend(res.findings)
        render_findings(res.findings)
    else:
        console.print("  [dim]No OpenVAS findings for target.[/dim]")

    if res.errors:
        failed = True
        for err in res.errors:
            console.print(f"  [yellow]⚠️ OpenVAS Warning: {err}[/yellow]")

    return findings, failed

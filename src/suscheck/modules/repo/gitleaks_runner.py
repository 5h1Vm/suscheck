"""Gitleaks Orchestrator for detecting committed secrets."""

import json
import logging
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from suscheck.core.finding import Finding, FindingType, Severity
from suscheck.core.tool_registry import ToolType, get_tool_registry

logger = logging.getLogger(__name__)


@dataclass
class GitleaksResult:
    """Findings extracted from Gitleaks."""
    findings: list[Finding]
    errors: list[str]


class GitleaksRunner:
    """Wraps the Gitleaks binary if available."""

    def __init__(self):
        status = get_tool_registry().register_tool(ToolType.GITLEAKS)
        self.gitleaks_path = status.path
        self.is_installed = status.available
        self.missing_tool_message = status.suggestion or "Install from: https://github.com/gitleaks/gitleaks#installation"

    def scan_directory(self, target_dir: str) -> GitleaksResult:
        """Scan a repository or directory using Gitleaks."""
        if not self.is_installed:
            return GitleaksResult(
                findings=[], 
                errors=[f"Gitleaks is not installed on the system. Secret scanning skipped. {self.missing_tool_message}"]
            )

        findings = []
        errors = []
        
        target_path = Path(target_dir)

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            report_path = temp_path / "gitleaks_report.json"
            
            # Check if directory is actually a Git repo
            is_git = (target_path / ".git").exists()
            
            cmd = [
                self.gitleaks_path,
                "detect",
                "--source", str(target_path),
                "--report-path", str(report_path),
                "--report-format", "json",
                "--redact"  # Don't leak the full secret perfectly into our output trace
            ]
            
            if not is_git:
                cmd.append("--no-git")

            try:
                # Gitleaks returns exit code 1 if it finds secrets, 0 if clean.
                result = subprocess.run(
                    cmd, 
                    capture_output=True, 
                    text=True, 
                    timeout=60
                )
                
                # Check for critical crash vs "found vulnerabilities"
                if result.returncode not in (0, 1) and not report_path.exists():
                    errors.append(f"Gitleaks crashed: {result.stderr}")
                    return GitleaksResult(findings=findings, errors=errors)

                if report_path.exists():
                    try:
                        with open(report_path, "r", encoding="utf-8") as f:
                            data = json.load(f)
                    except json.JSONDecodeError as e:
                        logger.error(f"Gitleaks report JSON parsing failed: {e}", exc_info=True)
                        errors.append(f"Failed to parse Gitleaks report: {e}")
                        return GitleaksResult(findings=findings, errors=errors)
                    except OSError as e:
                        logger.error(f"Failed to read Gitleaks report: {e}", exc_info=True)
                        errors.append(f"Failed to read Gitleaks report: {e}")
                        return GitleaksResult(findings=findings, errors=errors)
                    
                    for leak in data:
                        description = leak.get("Description", "Exposed Secret Detected")
                        file_match = leak.get("File", "Unknown")
                        commit = leak.get("Commit", "Uncommitted")
                        rule_id = leak.get("RuleID", "generic-secret")
                        secret_redacted = leak.get("Secret", "REDACTED")
                        
                        finding_desc = f"{description}"
                        if commit and commit != "Uncommitted":
                            finding_desc += f" (Found in commit {commit[:8]})"
                        
                        findings.append(
                            Finding(
                                module="gitleaks",
                                finding_id=f"LEAK-{rule_id.upper()}",
                                title=description,
                                description=finding_desc,
                                # Provider-specific rules (AWS, GitHub, Stripe, private keys) are
                                # precise. "generic-api-key" is keyword + entropy and fires on
                                # hashes and identifiers in minified/library code.
                                severity=Severity.HIGH if rule_id.startswith("generic") else Severity.CRITICAL,
                                finding_type=FindingType.SECRET_EXPOSURE,
                                confidence=0.5 if rule_id.startswith("generic") else 1.0,
                                file_path=file_match,
                                line_number=leak.get("StartLine", None),
                                mitre_ids=["T1552.001", "T1552.005"],
                                evidence={
                                    "redacted_secret": secret_redacted,
                                    "commit": commit,
                                    "author": leak.get("Author", "")
                                }
                            )
                        )

            except subprocess.TimeoutExpired:
                errors.append("Gitleaks scan timed out.")
            except Exception as e:
                errors.append(f"Gitleaks orchestration failed: {str(e)}")

        return GitleaksResult(findings=findings, errors=errors)

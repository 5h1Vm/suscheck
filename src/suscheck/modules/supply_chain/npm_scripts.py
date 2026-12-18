"""npm install-time lifecycle scripts: the main way malicious npm packages run code."""

from __future__ import annotations

import json
import re
from pathlib import Path

from suscheck.core.finding import Finding, FindingType, Severity

# Lifecycle scripts npm runs automatically when this package is installed as a dependency.
NPM_INSTALL_HOOKS = ("preinstall", "install", "postinstall")


def classify_install_scripts(scripts: dict) -> list[tuple[str, str, Severity]]:
    """Return ``(hook, command, severity)`` for each lifecycle script that runs on ``npm install``.

    ``scripts`` is the ``"scripts"`` object from the package's own package.json (untrusted input).

    Risky patterns are checked first, so a benign-looking prefix cannot hide a payload
    (``node-gyp rebuild && curl x | sh`` is HIGH). A command counts as a routine build step only
    if the *whole* command matches one, so nothing can be appended to an allow-listed command.
    """
    results: list[tuple[str, str, Severity]] = []
    for hook in NPM_INSTALL_HOOKS:
        command = scripts.get(hook)
        if not isinstance(command, str) or not command.strip():
            continue
        cmd = " ".join(command.split())
        if _NPM_DROPPER_SCRIPT_RE.search(cmd):
            severity = Severity.CRITICAL  # fetches code and runs it at install time
        elif _NPM_RISKY_SCRIPT_RE.search(cmd):
            severity = Severity.HIGH
        elif _NPM_ROUTINE_SCRIPT_RE.fullmatch(cmd):
            severity = Severity.LOW
        else:
            severity = Severity.MEDIUM
        results.append((hook, cmd, severity))
    return results


# Network fetch piped/chained into execution, inline code, decoding, env/credential access, shells.
_NPM_RISKY_SCRIPT_RE = re.compile(
    r"(?i)"
    r"\b(?:curl|wget|iwr|invoke-webrequest|certutil)\b"   # downloads during install
    r"|\b(?:node|python3?|perl|ruby|php)\s+(?:-e|-c|--eval|-p)\b"  # inline code
    r"|\beval\b|\bbase64\b|\batob\b|fromcharcode|\\x[0-9a-f]{2}"  # decoding / obfuscation
    r"|\b(?:bash|sh|zsh|powershell|pwsh|cmd)\s+-(?:c|enc|encodedcommand|command)\b"
    r"|\|\s*(?:ba|z)?sh\b"                                  # ... | sh
    r"|\.npmrc|\.ssh\b|\.aws\b|\.env\b|\$\{?(?:npm_config_)?_?auth|process\.env"
    r"|/dev/tcp/|\bnc\s+-"                                  # reverse shells
)

# Download piped into a shell, or inline code that spawns processes: the dropper signature.
_NPM_DROPPER_SCRIPT_RE = re.compile(
    r"(?i)"
    r"\b(?:curl|wget|iwr|invoke-webrequest)\b[^|;&]*\|\s*(?:ba|z)?sh\b"
    r"|\b(?:curl|wget)\b.*(?:&&|;)\s*(?:ba|z)?sh\s"
    r"|\b(?:node|python3?)\s+(?:-e|-c|--eval)\b.*(?:child_process|subprocess|os\.system|exec|spawn)"
    r"|\b(?:powershell|pwsh)\b.*(?:-enc|iex|invoke-expression)"
)

# Common, expected install steps (native builds, prebuilt binaries, git hooks).
_NPM_ROUTINE_SCRIPT_RE = re.compile(
    r"(?i)"
    r"node-gyp(?:-build)? rebuild"
    r"|node-gyp-build(?:-optional)?"
    r"|prebuild-install(?: \|\| node-gyp rebuild)?(?: --[\w-]+)*"
    r"|node (?:\./)?(?:scripts/)?(?:install|postinstall)\.(?:c|m)?js"
    r"|husky(?: install)?"
    r"|opencollective(?:-postinstall)?(?: postinstall)?(?: \|\| (?:exit 0|true))?"
    r"|patch-package"
)


def npm_install_script_findings(ext_dir: str) -> list[Finding]:
    """Flag install-time lifecycle scripts in an extracted npm tarball (``<dir>/package/package.json``)."""
    return manifest_install_script_findings(str(Path(ext_dir) / "package" / "package.json"), module="package_artifact")


def manifest_install_script_findings(manifest_path: str, module: str = "code_scanner.npm_manifest") -> list[Finding]:
    """Flag install-time lifecycle scripts declared in one package.json."""
    manifest = Path(manifest_path)
    try:
        scripts = json.loads(manifest.read_text(encoding="utf-8")).get("scripts") or {}
    except (OSError, ValueError, AttributeError):
        return []
    if not isinstance(scripts, dict):
        return []
    findings = []
    for hook, command, severity in classify_install_scripts(scripts):
        findings.append(Finding(
            module=module,
            finding_id=f"NPM-INSTALL-{hook.upper()}",
            title=f"Runs code on install: \"{hook}\" script",
            description=(
                f"npm runs this automatically during `npm install`, before you use the package: "
                f"{command[:300]}"
            ),
            severity=severity,
            finding_type=FindingType.INSTALL_SCRIPT_RISK,
            confidence=0.9,
            file_path=str(manifest),
            code_snippet=f'"{hook}": {json.dumps(command)[:500]}',
            mitre_ids=["T1195.002"],
            needs_human_review=severity in (Severity.HIGH, Severity.CRITICAL),
            review_reason="Install-time code runs with the installing user's permissions.",
        ))
    return findings

"""Platform Risk Index (PRI) Scoring Engine.

Implements the 10-step algorithm for aggregating security findings
from all modules, applying correlation bonuses, context multipliers,
and generating a final 0-100 score and verdict.
"""

import os
import re
from dataclasses import dataclass, field

from suscheck.core.finding import Finding, FindingType, Severity, Verdict
from suscheck.core.finding_normalizer import normalize_findings


_LINE_SUFFIX = re.compile(r"-\d{4,}$")
REPEAT_DECAY = 0.5

# Findings in test fixtures, examples and docs are real but rarely reach production at runtime.
NON_PRODUCTION_WEIGHT = 0.3
# Ceilings on what weak or non-shipped evidence can add, so many small signals cannot add up
# to a verdict on their own. HIGH/CRITICAL findings in shipped code are never capped.
NON_PRODUCTION_CAP = 10.0   # all test/docs/example/type-declaration findings together
LOW_SIGNAL_CAP = 8.0        # all rules whose strongest hit is LOW/INFO (URLs, hex strings, asserts)
_NON_PRODUCTION_DIRS = frozenset({
    "test", "tests", "testing", "__tests__", "spec", "specs", "fixtures", "testdata",
    "example", "examples", "docs", "doc", "samples",
    ".devcontainer", "benchmarks", "bench",
})


# Generated dependency manifests: full of hashes and registry URLs by design.
_LOCK_FILES = frozenset({
    "uv.lock", "poetry.lock", "pipfile.lock", "pdm.lock", "package-lock.json", "yarn.lock",
    "pnpm-lock.yaml", "npm-shrinkwrap.json", "cargo.lock", "go.sum", "composer.lock", "gemfile.lock",
})


# TypeScript declaration files: types only, erased at compile time, never executed.
TYPE_DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")


def is_type_declaration(file_path: str | None) -> bool:
    return bool(file_path) and str(file_path).lower().endswith(TYPE_DECLARATION_SUFFIXES)


def is_non_production_path(file_path: str | None) -> bool:
    """True for test/example/docs material, type declarations and generated lock files."""
    if not file_path:
        return False
    if is_type_declaration(file_path):
        return True
    parts = re.split(r"[\\/]+", file_path.lower())
    return parts[-1] in _LOCK_FILES or any(part in _NON_PRODUCTION_DIRS for part in parts[:-1])


_NETWORK_TYPES = frozenset({FindingType.NETWORK_INDICATOR, FindingType.C2_INDICATOR, FindingType.C2_COMMUNICATION})
_OBFUSCATION_TYPES = frozenset({
    FindingType.ENCODED_PAYLOAD, FindingType.OBFUSCATION, FindingType.EVASION,
    FindingType.POLYGLOT, FindingType.FILE_MISMATCH,
})
_EXECUTION_TYPES = frozenset({FindingType.SUSPICIOUS_BEHAVIOR, FindingType.DANGEROUS_FUNCTION, FindingType.REVERSE_SHELL})

# name -> (bonus points, breakdown label)
CORRELATIONS: dict[str, tuple[float, str]] = {
    "EVASION_ATTEMPT": (15.0, "Evasion Attempt (Obfuscation + Network/Execution)"),
    "STAGED_ATTACK": (30.0, "Staged Attack (Network download + Execution)"),
    "TROJAN_PACKAGE": (25.0, "Trojan Package (Typosquat + Malicious Behavior)"),
    "MALICIOUS_RELEASE": (30.0, "Malicious Release (Low Trust + Critical findings)"),
    "SUPPLY_CHAIN_COMPROMISE": (20.0, "Supply Chain Compromise (Typosquat + Obfuscation)"),
    "COMPROMISED_REPO": (15.0, "Compromised Repository (Secret + Suspect Activity)"),
    "MCP_ATTACK": (25.0, "MCP Attack Pattern (MCP Risk + Network/Evasion)"),
    "CREDENTIAL_EXFILTRATION": (35.0, "Credential Exfiltration (Env/Secret Harvesting + Network)"),
}


def _drop_same_line_network(group: list[Finding]) -> list[Finding]:
    """A URL on the same line as an execution hit (``curl URL | sh``) is that hit's own evidence,
    already scored by its rule; it must not also count as an independent network signal."""
    exec_lines = {f.line_number for f in group if _is_execution(f) and f.line_number}
    return [
        f for f in group
        if not (f.finding_type in _NETWORK_TYPES and f.line_number in exec_lines)
    ]


_SEVERITY_RANK = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}


def _is_strong_network(f: Finding) -> bool:
    """Network evidence specific enough to build an attack correlation on.

    A plain URL (docs link, homepage, API endpoint) is in nearly every project, so a LOW URL
    alone is weak. A public IP literal, a C2 indicator or any MEDIUM+ network finding is strong.
    """
    if f.finding_type not in _NETWORK_TYPES:
        return False
    if f.finding_type != FindingType.NETWORK_INDICATOR:
        return True
    return _SEVERITY_RANK.get(f.severity, 0) >= 2 or rule_key(f.finding_id) == "NET-IPV4"


def _is_execution(f: Finding) -> bool:
    if f.finding_type in _EXECUTION_TYPES:
        return True
    # An install hook that downloads/executes is execution; "node install.js" is not evidence.
    return f.finding_type == FindingType.INSTALL_SCRIPT_RISK and _SEVERITY_RANK.get(f.severity, 0) >= 3


def matched_correlations(findings: list[Finding], has_low_trust: bool) -> set[str]:
    """Return the correlation patterns satisfied by one co-located group of findings."""
    types = {f.finding_type for f in findings}
    has_any_network = bool(types & _NETWORK_TYPES)
    has_network = any(_is_strong_network(f) for f in findings)
    has_obfuscation = bool(types & _OBFUSCATION_TYPES)
    has_execution = any(_is_execution(f) for f in findings)
    has_typosquat = FindingType.TYPOSQUATTING in types
    has_secret = FindingType.SECRET_EXPOSURE in types
    has_critical = any(f.severity == Severity.CRITICAL for f in findings)

    matched: set[str] = set()
    if has_obfuscation and (has_network or has_execution):
        matched.add("EVASION_ATTEMPT")
    if has_network and has_execution:
        matched.add("STAGED_ATTACK")
    if has_typosquat and (has_execution or has_network):
        matched.add("TROJAN_PACKAGE")
    if has_low_trust and has_critical:
        matched.add("MALICIOUS_RELEASE")
    if has_typosquat and has_obfuscation:
        matched.add("SUPPLY_CHAIN_COMPROMISE")
    if has_secret and (has_execution or has_network):
        matched.add("COMPROMISED_REPO")
    if FindingType.MCP_OVERPRIVILEGE in types and (has_network or has_obfuscation):
        matched.add("MCP_ATTACK")
    # Harvesting env/secrets is specific on its own, so any outbound URL completes the pattern.
    if FindingType.DATA_EXFILTRATION in types and has_any_network:
        matched.add("CREDENTIAL_EXFILTRATION")
    return matched


def rule_key(finding_id: str) -> str:
    """Group repeated hits of one rule: 'FUNC-SYSTEM-0073' -> 'FUNC-SYSTEM'."""
    return _LINE_SUFFIX.sub("", finding_id or "UNKNOWN")


def aggregate_rule_points(points: list[float]) -> float:
    """Combine the point values of every hit of ONE rule into that rule's contribution.

    ``points`` holds severity_points × confidence for each hit (e.g. 591 Bandit
    'assert_used' hits of 2.7 each). The result is added to the base score once per rule.
    """
    # Strongest hit counts in full; each further hit counts half as much as the previous one
    # (max + ½·2nd + ¼·3rd …). Bounded by 2 × max, so 591 assert statements can never outweigh
    # a single critical finding, while a second independent hit still raises the score.
    ordered = sorted(points, reverse=True)
    return sum(p * (REPEAT_DECAY ** i) for i, p in enumerate(ordered))


@dataclass
class PRIScore:
    """The final calculated Platform Risk Index score and explanation."""
    score: int
    verdict: Verdict
    breakdown: list[str] = field(default_factory=list)


class RiskAggregator:
    """Aggregates findings into a single Platform Risk Index score."""

    # Severity base points definition
    _SEVERITY_POINTS = {
        Severity.CRITICAL: 25,
        Severity.HIGH: 15,
        Severity.MEDIUM: 8,
        Severity.LOW: 3,
        Severity.INFO: 1,  # Aligned with Checkpoint 1a §10 Step 2
    }

    # Internal finding IDs that do not contribute to score
    _NEUTRAL_FINDING_IDS = {
        "VT-CLEAN-001",
        "VT-NOTFOUND-001",
        "PERF-REGRESSION",
    }

    def __init__(self, artifact_type: str = "CODE", scan_root: str | None = None):
        self.artifact_type = artifact_type.upper()
        self.scan_root = scan_root

    def _relative_paths(self, findings: list[Finding]) -> dict[str, str]:
        """Map each finding path to its path *inside the scanned target*.

        Test/docs/examples detection must only look at folders within the target: a project
        checked out under ``~/examples/`` or ``/srv/test/`` is still production code.
        """
        paths = {f.file_path for f in findings if f.file_path}
        if not paths:
            return {}
        root = self.scan_root or None
        if root is None:
            try:
                root = os.path.commonpath([os.path.abspath(p) for p in paths])
            except ValueError:  # mixed drives / relative+absolute
                return {p: os.path.basename(p) for p in paths}
            if len(paths) == 1 or not os.path.isdir(root):
                root = os.path.dirname(root) if not os.path.isdir(root) else root
        out = {}
        for p in paths:
            try:
                rel = os.path.relpath(os.path.abspath(p), os.path.abspath(root))
            except ValueError:
                rel = os.path.basename(p)
            out[p] = os.path.basename(p) if rel.startswith("..") else rel
        return out

    def calculate(
        self,
        findings: list[Finding],
        vt_result: dict | None = None,
        ai_pri_delta: float = 0.0,
        trust_score: float | None = None,
    ) -> PRIScore:
        """Calculate the 10-step PRI score from findings."""
        score = 0.0
        breakdown = []
        breakdown.append("[bold]Score Breakdown:[/bold]")

        normalized = normalize_findings(findings)
        findings = normalized.findings
        if normalized.deduplicated_count > 0:
            breakdown.append(
                f"  [dim]• Normalization:[/dim] deduplicated [bold]{normalized.deduplicated_count}[/bold] repeated finding(s)"
            )
        if normalized.correlated_indicators:
            breakdown.append(
                f"  [dim]• Normalization:[/dim] correlated [bold]{len(normalized.correlated_indicators)}[/bold] multi-module indicator cluster(s)"
            )

        rel_paths = self._relative_paths(findings)

        def non_production(f: Finding) -> bool:
            return bool(f.file_path) and is_non_production_path(rel_paths.get(f.file_path, f.file_path))

        contributions: dict[str, list[float]] = {}
        nonprod_contributions: dict[str, list[float]] = {}
        rule_severity: dict[str, int] = {}
        contributing_findings = []
        for f in findings:
            if f.ai_false_positive or f.finding_id in self._NEUTRAL_FINDING_IDS:
                continue

            base = self._SEVERITY_POINTS.get(f.severity, 0)
            points = base * f.confidence
            key = rule_key(f.finding_id)
            if non_production(f):
                nonprod_contributions.setdefault(key, []).append(points * NON_PRODUCTION_WEIGHT)
            else:
                contributions.setdefault(key, []).append(points)
                rule_severity[key] = max(rule_severity.get(key, 0), _SEVERITY_RANK.get(f.severity, 0))
            contributing_findings.append(f)

        base_score = 0.0
        low_total = 0.0
        low_rules = 0
        for key, points_list in sorted(contributions.items(), key=lambda kv: -max(kv[1])):
            rule_points = aggregate_rule_points(points_list)
            if rule_severity.get(key, 0) <= 1:
                low_total += rule_points
                low_rules += 1
                continue
            base_score += rule_points
            breakdown.append(
                f"  [dim]•[/dim] {key} ×{len(points_list)} → [bold]{rule_points:.1f}[/bold] pts"
            )
        if low_rules:
            low_points = min(low_total, LOW_SIGNAL_CAP)
            base_score += low_points
            capped = f" (capped from {low_total:.1f})" if low_total > LOW_SIGNAL_CAP else ""
            breakdown.append(
                f"  [dim]•[/dim] Low-severity context signals ({low_rules} rules) → [bold]{low_points:.1f}[/bold] pts{capped}"
            )
        if nonprod_contributions:
            np_total = sum(aggregate_rule_points(v) for v in nonprod_contributions.values())
            np_points = min(np_total, NON_PRODUCTION_CAP)
            base_score += np_points
            capped = f" (capped from {np_total:.1f})" if np_total > NON_PRODUCTION_CAP else ""
            n_hits = sum(len(v) for v in nonprod_contributions.values())
            breakdown.append(
                f"  [dim]•[/dim] Tests/docs/examples/type declarations ({n_hits} findings) → [bold]{np_points:.1f}[/bold] pts{capped}"
            )

        if not contributing_findings:
            breakdown.append("  [dim]•[/dim] No risk-contributing base findings.")

        score += base_score

        # ── Step 3: Context Multiplier ────────────────────────────────────────
        context_multiplier = 1.0
        ctx_reason = "general code"
        
        # Determine context multiplier (Checkpoint 1a §10 Step 3)
        if "script" in self.artifact_type.lower() or "sh" in self.artifact_type.lower():
            context_multiplier = 1.5
            ctx_reason = "install/execution script"
        elif "package" in self.artifact_type.lower():
            context_multiplier = 1.4
            ctx_reason = "dependency package"
        elif "mcp" in self.artifact_type.lower():
            context_multiplier = 1.4
            ctx_reason = "MCP server / agent tool surface"
        elif "test" in self.artifact_type.lower():
            context_multiplier = 0.5
            ctx_reason = "test file (lower risk)"
        elif "doc" in self.artifact_type.lower() or "readme" in self.artifact_type.lower():
            context_multiplier = 0.3
            ctx_reason = "documentation (minimal risk)"

        if abs(context_multiplier - 1.0) > 1e-9:
            adjustment = score * context_multiplier - score
            score *= context_multiplier
            breakdown.append(f"  [yellow]⚡ Context Multiplier ({ctx_reason})[/yellow] → x{context_multiplier} (added [bold]{adjustment:.1f}[/bold] pts)")

        # ── Step 4: Correlation Bonuses ───────────────────────────────────────
        # Correlations require the signals to co-occur in ONE file (a dropper downloads and
        # executes in the same place). Package-level findings without a file (typosquat, trust)
        # join every file's check. Test/example/docs files never trigger correlations.
        correlation_score = 0.0
        has_low_trust = trust_score is not None and trust_score < 4.0
        package_level = [f for f in findings if not f.file_path]
        per_file: dict[str, list[Finding]] = {}
        for f in findings:
            if f.file_path and not non_production(f):
                per_file.setdefault(f.file_path, []).append(f)
        groups = [
            _drop_same_line_network(group) + package_level for group in per_file.values()
        ] or [package_level]

        fired: dict[str, str] = {}
        for group in groups:
            for name in matched_correlations(group, has_low_trust):
                fired.setdefault(name, "")

        for name, (points, label) in CORRELATIONS.items():
            if name in fired:
                correlation_score += points
                breakdown.append(f"  [red]🔥 Correlation: {label}[/red] → +[bold]{points:.1f}[/bold] pts")

        score += correlation_score

        # ── Step 5: Supply Chain Trust Score Multiplier ───────────────────────
        # Map TrustEngine's 0–10 score into a gentle PRI multiplier.
        # - Medium trust (~5/10) ≈ 1.0x (neutral)
        # - High trust (8–10) gives a modest discount (~0.90–0.95x)
        # - Low trust (0–3) increases score more aggressively (up to ~1.30x)
        if trust_score is not None:
            try:
                t = float(trust_score)
            except (TypeError, ValueError):
                t = 0.0
            # Clamp input to expected TrustEngine range
            t = max(0.0, min(10.0, t))

            # Discrete Mapping §10 Step 5:
            # 9-10→0.7x, 7-8→0.85x, 5-6→1.0x, 3-4→1.2x, 1-2→1.5x, 0→1.1x
            if t >= 9.0:
                trust_multiplier = 0.7
            elif t >= 7.0:
                trust_multiplier = 0.85
            elif t >= 5.0:
                trust_multiplier = 1.0
            elif t >= 3.0:
                trust_multiplier = 1.2
            elif t >= 1.0:
                trust_multiplier = 1.5
            else:
                # 0-0.9 range
                trust_multiplier = 1.1

            pre_trust_score = score
            score *= trust_multiplier
            trust_delta = score - pre_trust_score

            # Choose color based on whether trust lowered or raised risk.
            if trust_delta < 0:
                color = "green"
            elif t <= 3.0:
                color = "red"
            else:
                color = "yellow"

            verb = "subtracted" if trust_delta < 0 else "added"
            breakdown.append(
                f"  [{color}]🧩 Trust Score [/]{t:.1f}/10 → x{trust_multiplier:.2f} "
                f"({verb} [bold]{abs(trust_delta):.1f}[/bold] pts)"
            )

        # ── Step 6: VirusTotal Adjustments ────────────────────────────────────
        vt_adjustment = 0.0
        if vt_result and vt_result.get("status") == "found":
            stats = vt_result["data"]["attributes"]["last_analysis_stats"]
            malicious = stats.get("malicious", 0) + stats.get("suspicious", 0)
            
            if malicious == 0:
                vt_adjustment = -5.0
                breakdown.append("  [green]🛡️ VirusTotal Clean[/green] (0 detections) → [bold]-5.0[/bold] pts")
            elif 1 <= malicious <= 3:
                vt_adjustment = 10.0
                breakdown.append(f"  [red]⚠️ VirusTotal Suspicious[/red] ({malicious} detections) → +[bold]10.0[/bold] pts")
            elif 4 <= malicious <= 10:
                vt_adjustment = 25.0
                breakdown.append(f"  [red]🚨 VirusTotal Malicious[/red] ({malicious} detections) → +[bold]25.0[/bold] pts")
            elif 11 <= malicious <= 25:
                vt_adjustment = 40.0
                breakdown.append(f"  [red]🚨 VirusTotal Critical[/red] ({malicious} detections) → +[bold]40.0[/bold] pts")
            else:
                vt_adjustment = 60.0
                breakdown.append(f"  [red]🚨 VirusTotal Extreme[/red] ({malicious} detections) → +[bold]60.0[/bold] pts")
                
        score += vt_adjustment

        # ── Step 7: AI Adjustment (max ±15 per Checkpoint 1a) ─────────────────
        ai_adj = max(-15.0, min(15.0, float(ai_pri_delta)))
        if abs(ai_adj) > 1e-9:
            score += ai_adj
            breakdown.append(
                f"  [magenta]🤖 AI Triage Adjustment[/magenta] → [bold]{ai_adj:+.1f}[/bold] pts"
            )

        # ── Step 8: Normalize (Clamp to 0-100) ────────────────────────────────
        score_int = int(score)
        final_score = max(0, min(100, score_int))
        
        raw_score_str = f" (raw: {score_int})" if score_int > 100 or score_int < 0 else ""
        breakdown.append(f"  [bold]Total Score: {final_score}/100{raw_score_str}[/bold]")

        # Add informational items at the end
        info_findings = [f for f in findings if f.severity == Severity.INFO or f.finding_id in self._NEUTRAL_FINDING_IDS]
        if info_findings:
            breakdown.append("")
            breakdown.append("[dim]Informational (not scored):[/dim]")
            for f in info_findings:
                breakdown.append(f"  [dim]• {f.title}[/dim]")

        # ── Step 9: Verdict ───────────────────────────────────────────────────
        if final_score <= 15:
            verdict = Verdict.CLEAR
        elif final_score <= 40:
            verdict = Verdict.CAUTION
        elif final_score <= 70:
            verdict = Verdict.HOLD
        else:
            verdict = Verdict.ABORT

        return PRIScore(score=final_score, verdict=verdict, breakdown=breakdown)

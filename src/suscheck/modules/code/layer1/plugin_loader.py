"""TOML Language Plugin Loader (Layer 2).

Dynamically loads language-specific threat patterns from TOML files
in the `rules/` directory and executes them against the provided content.
Replaces the hardcoded regex dictionaries from earlier increments.
"""

import functools
import logging
import re
import sys
from pathlib import Path
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from suscheck.core.finding import Finding, FindingType, Severity

logger = logging.getLogger(__name__)

def load_rules(language: str) -> list[dict[str, Any]]:
    """Rules for ``language`` plus universal rules, parsed and compiled once per process.

    Returns a shared list: callers must not modify it.
    """
    return _load_rules_cached((language or "unknown").lower())


@functools.lru_cache(maxsize=None)
def _load_rules_cached(language: str) -> list[dict[str, Any]]:
    """Load TOML rules for the given language, plus universal rules.
    
    Args:
        language: The detected language of the file.
        
    Returns:
        List of parsed rule dictionaries.
    """
    # Find the rules directory inside the module structure
    # Path: src/suscheck/modules/code/layer1/plugin_loader.py -> layer2
    current_dir = Path(__file__).resolve().parent
    rules_dir = current_dir.parent / "layer2"
    
    if not rules_dir.exists() or not rules_dir.is_dir():
        # Fallback for manual tests or legacy setups
        rules_dir = Path("rules")
        
    if not rules_dir.exists() or not rules_dir.is_dir():
        logger.debug(f"Rules directory not found at {rules_dir}")
        return []

    rules = []
    # Always attempt to load universal rules
    target_files = ["universal.toml"]
    
    if language and language.lower() != "unknown":
        target_files.append(f"{language.lower()}.toml")
        
        # Add special aliases
        if language.lower() in ("bash", "shell", "sh"):
            target_files.append("bash.toml")
        elif language.lower() in ("bat", "batch", "cmd"):
            target_files.append("batch.toml")

    # Deduplicate preserving order
    target_files = list(dict.fromkeys(target_files))

    for filename in target_files:
        rule_path = rules_dir / filename
        if not rule_path.exists():
            continue
            
        try:
            with open(rule_path, "rb") as f:
                data = tomllib.load(f)
                if "rules" in data:
                    for rule in data["rules"]:
                        # Pre-compile the regex
                        try:
                            rule["_compiled"] = re.compile(rule["regex"])
                            rules.append(rule)
                        except re.error as e:
                            logger.error(f"Failed to compile regex in {filename} rule {rule.get('id')}: {e}")
        except Exception as e:
            logger.error(f"Failed to load TOML rule file {rule_path}: {e}")

    return rules


_C_STYLE_EXT = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".java", ".go", ".c", ".h", ".cpp",
                ".cs", ".php", ".rs", ".swift", ".kt", ".scala")
_HASH_EXT = (".py", ".pyw", ".sh", ".bash", ".zsh", ".rb", ".ps1", ".pl", ".yaml", ".yml", ".toml", ".r")


def comment_only_lines(lines: list[str], file_path: str = "") -> set[int]:
    """1-based numbers of lines that are entirely comments (never executed).

    Block comments are tracked with real state, so a line merely *starting* with ``*`` outside a
    ``/* */`` block (valid JS: a multiplication continuation) is still scanned. Lines that mix
    code and a comment are scanned. Unknown file types: nothing is skipped.
    """
    lower = file_path.lower()
    skip: set[int] = set()
    if lower.endswith(_HASH_EXT):
        is_python = lower.endswith((".py", ".pyw"))
        doc_quote = None  # open docstring delimiter
        for n, line in enumerate(lines, start=1):
            text = line.strip()
            if doc_quote:
                if doc_quote in text:
                    after = text.split(doc_quote, 1)[1].strip()
                    doc_quote = None
                    if after:
                        continue  # code follows the closing quotes on this line: scan it
                skip.add(n)
                continue
            if text.startswith("#"):
                skip.add(n)
            elif is_python:
                # A bare string statement (docstring) is never executed. Assigned strings
                # (payload = """...""") are not skipped: their contents may be exec'd later.
                m = re.match(r'^[rRuU]?("""|\'\'\')', text)
                if m:
                    q = m.group(1)
                    rest = text[m.end():]
                    if q in rest:
                        if not rest.split(q, 1)[1].strip():
                            skip.add(n)  # one-line docstring
                    else:
                        doc_quote = q
                        skip.add(n)
        return skip
    if not lower.endswith(_C_STYLE_EXT):
        return skip
    in_block = False
    for n, line in enumerate(lines, start=1):
        text = line.strip()
        if in_block:
            if "*/" in text:
                in_block = False
                if text.split("*/", 1)[1].strip():
                    continue  # code after the block closes on this line: scan it
            skip.add(n)
        elif text.startswith("//"):
            skip.add(n)
        elif text.startswith("/*"):
            rest = text[2:]
            if "*/" in rest:
                if not rest.split("*/", 1)[1].strip():
                    skip.add(n)  # single-line /* ... */
            else:
                in_block = True
                skip.add(n)
    return skip


def detect_plugins(
    content: str, file_path: str = "", language: str = "unknown"
) -> list[Finding]:
    """Scan file content using dynamically loaded TOML plugins.

    Args:
        content: File content as string.
        file_path: Path to file (for finding metadata).
        language: Detected language (used to filter language-specific patterns).

    Returns:
        List of Finding objects.
    """
    findings = []
    lines = content.split("\n")
    
    rules = load_rules(language)
    if not rules:
        return findings

    comments = comment_only_lines(lines, file_path)

    for line_num, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or line_num in comments:
            continue

        for rule in rules:
            if rule["_compiled"].search(line):
                
                # Parse finding type securely
                try:
                    finding_type = FindingType(rule.get("finding_type", "suspicious_behavior"))
                except ValueError:
                    finding_type = FindingType.SUSPICIOUS_BEHAVIOR

                # Parse severity securely
                try:
                    severity = Severity(rule.get("severity", "high").lower())
                except ValueError:
                    severity = Severity.HIGH

                findings.append(Finding(
                    module="code_scanner.plugin_loader",
                    finding_id=f"{rule.get('id', 'PLUGIN-UNKNOWN')}-{line_num:04d}",
                    title=rule.get("name", "Dangerous Pattern"),
                    description=rule.get("description", "A dangerous pattern was detected by a dynamic plugin."),
                    severity=severity,
                    finding_type=finding_type,
                    confidence=float(rule.get("confidence", 0.5)),
                    file_path=file_path,
                    line_number=line_num,
                    code_snippet=stripped[:200],
                    mitre_ids=rule.get("mitre_ids", []),
                    evidence={
                        "pattern_id": rule.get("id"),
                        "detected_language": language,
                    },
                ))

    return findings

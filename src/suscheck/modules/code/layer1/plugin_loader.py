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
        if language.lower() == "typescript":
            target_files.append("javascript.toml")  # TS compiles to JS: same sinks and APIs
        elif language.lower() in ("bash", "shell", "sh"):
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


def _python_noncode_lines(lines: list[str]) -> set[int]:
    """Lines holding only comments or docstrings, found by Python's own parser.

    Unparseable source skips NOTHING: a syntax trick must not be able to hide code.
    """
    import ast
    import io
    import tokenize

    src = "\n".join(lines) + "\n"
    try:
        tree = ast.parse(src)
        tokens = list(tokenize.generate_tokens(io.StringIO(src).readline))
    except (SyntaxError, ValueError, tokenize.TokenError, RecursionError, MemoryError):
        return set()

    doc_starts: set[tuple[int, int]] = set()
    doc_lines: set[int] = set()
    for node in ast.walk(tree):
        if (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)):
            doc_starts.add((node.value.lineno, node.value.col_offset))
            doc_lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))

    ignorable = {tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT,
                 tokenize.ENCODING, tokenize.ENDMARKER, tokenize.COMMENT}
    code_lines: set[int] = set()
    comment_lines: set[int] = set()
    for tok in tokens:
        if tok.type == tokenize.COMMENT:
            comment_lines.add(tok.start[0])
        elif tok.type in ignorable or (tok.type == tokenize.OP and tok.string == ";"):
            continue
        elif tok.type == tokenize.STRING and tok.start in doc_starts:
            continue
        else:
            code_lines.update(range(tok.start[0], tok.end[0] + 1))
    return (comment_lines | doc_lines) - code_lines


_JS_REGEX_PRECEDERS = set("(,=:[!&|?{};+-*%<>~^") | {""}


def _c_style_noncode_lines(text: str) -> set[int]:
    """Comment-only lines in C-style source, tracking strings, template literals and regexes.

    A '/*' inside a string or template literal is text, not a comment, so it cannot blank the
    rest of the file (the old line-based check could be steered that way).
    """
    has_code: set[int] = set()
    has_comment: set[int] = set()
    i, n, line = 0, len(text), 1
    state = "code"  # code | line_comment | block_comment | ' | " | ` | regex
    prev = ""  # last non-space code character, to tell a regex literal from division
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "\n":
            line += 1
            if state in ("line_comment", "'", '"', "regex"):
                state = "code"  # these cannot span lines in JS
            i += 1
            continue
        if state == "line_comment" or state == "block_comment":
            has_comment.add(line)
            if state == "block_comment" and c == "*" and nxt == "/":
                state = "code"
                i += 2
                continue
            i += 1
            continue
        if state in ("'", '"', "`", "regex"):
            has_code.add(line)
            if c == "\\":
                i += 2
                continue
            if (state == "regex" and c == "/") or c == state:
                state = "code"
                prev = "a"
            i += 1
            continue
        # code
        if c == "/" and nxt == "/":
            state = "line_comment"
            has_comment.add(line)
            i += 2
            continue
        if c == "/" and nxt == "*":
            state = "block_comment"
            has_comment.add(line)
            i += 2
            continue
        if c in ("'", '"', "`"):
            state = c
            has_code.add(line)
        elif c == "/" and prev in _JS_REGEX_PRECEDERS:
            state = "regex"
            has_code.add(line)
        elif not c.isspace():
            has_code.add(line)
        if not c.isspace():
            prev = c
        i += 1
    return has_comment - has_code


def comment_only_lines(lines: list[str], file_path: str = "") -> set[int]:
    """1-based numbers of lines that are entirely comments or docstrings (never executed).

    Python uses ast/tokenize; C-style languages a small lexer that knows strings, template
    literals and regex literals. Mixed code+comment lines are scanned. Unknown types: nothing is
    skipped. When in doubt, a line is scanned.
    """
    lower = file_path.lower()
    if lower.endswith((".py", ".pyw")):
        return _python_noncode_lines(lines)
    if lower.endswith(_HASH_EXT):
        # Shell/Ruby/YAML: '#' lines. Heredocs and multi-line strings are not modelled, so a '#'
        # line inside one is still blanked here (known limitation for these languages).
        return {n for n, line in enumerate(lines, 1) if line.lstrip().startswith("#") and not line.lstrip().startswith("#!")}
    if lower.endswith(_C_STYLE_EXT):
        return _c_style_noncode_lines("\n".join(lines))
    return set()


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

"""Supply Chain Auditor.

Detects dependency manifest files (requirements.txt, pyproject.toml)
and runs a full supply chain trust audit on all entries.
"""

import ast
import logging
import os
import re
import sys
from typing import List

from suscheck.core.finding import Finding
from suscheck.modules.supply_chain.trust_engine import TrustEngine

logger = logging.getLogger(__name__)

# Process-wide (one CLI run = one scan): the code scanner builds a new auditor for every file,
# so per-instance caching would look the same import up again in each of hundreds of files.
SHADOW_LOOKUP_BUDGET = 40          # distinct third-party imports checked against the registry per scan
_SHADOW_REPORTED: set[tuple[str, str]] = set()
_SHADOW_BUDGET_WARNED: list[bool] = []


def reset_shadow_dependency_state() -> None:
    """Forget which imports were already looked up (for long-lived processes and tests)."""
    _SHADOW_REPORTED.clear()
    _SHADOW_BUDGET_WARNED.clear()

# Python 3.10+ ships the authoritative stdlib module list.
# Modules removed from the stdlib or renamed since Python 2. Libraries still import them inside
# try/except fallbacks (e.g. requests: `import dummy_threading`), so they are not PyPI deps.
_PYTHON_LEGACY_STDLIB = frozenset({
    "dummy_threading", "cookielib", "urlparse", "urllib2", "httplib", "StringIO", "cStringIO",
    "cPickle", "Queue", "ConfigParser", "HTMLParser", "htmlentitydefs", "Cookie", "thread",
    "commands", "__builtin__", "imp", "asynchat", "asyncore", "distutils", "smtpd",
})
_PYTHON_STDLIB = frozenset(sys.stdlib_module_names) | {"__future__"} | _PYTHON_LEGACY_STDLIB

_NODE_BUILTINS = frozenset({
    "assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants",
    "crypto", "dgram", "diagnostics_channel", "dns", "domain", "events", "fs", "http", "http2",
    "https", "inspector", "module", "net", "os", "path", "perf_hooks", "process", "punycode",
    "querystring", "readline", "repl", "stream", "string_decoder", "sys", "timers", "tls",
    "trace_events", "tty", "url", "util", "v8", "vm", "wasi", "worker_threads", "zlib",
})


def _python_ast_imports(content: str) -> set[str] | None:
    """Top-level module names of real import statements, or None when the source does not parse.

    Unlike line regexes this ignores docstrings/comments ("from the response …") and skips
    relative imports (``from . import x``), which are always project-local.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return None
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


def _is_local_module(name: str, file_path: str, ecosystem: str) -> bool:
    """True if ``name`` resolves to a module inside the scanned project, not a registry package.

    Walks up from the importing file's directory (bounded) looking for ``name.py`` or a
    ``name/`` package directory, which covers flat layouts, ``src/`` layouts and sibling modules.
    """
    if ecosystem != "pypi":
        return False
    directory = os.path.dirname(os.path.abspath(file_path))
    for _ in range(4):
        for base in (directory, os.path.join(directory, "src")):
            if os.path.isfile(os.path.join(base, f"{name}.py")) or os.path.isdir(os.path.join(base, name)):
                return True
        parent = os.path.dirname(directory)
        if parent == directory:
            break
        directory = parent
    return False

class SupplyChainAuditor:
    """Orchestrates bulk dependency auditing for repositories."""

    def __init__(self):
        self.trust_engine = TrustEngine()

    def scan_manifest(self, file_path: str) -> List[Finding]:
        """Parse a dependency file and scan each package."""
        findings = []
        
        filename = os.path.basename(file_path).lower()
        
        packages = []
        if filename == "requirements.txt":
            packages = self._parse_requirements(file_path)
        elif filename == "pyproject.toml":
            packages = self._parse_pyproject(file_path)
            
        if not packages:
            return []

        logger.info(f"Auditing {len(packages)} dependencies from {filename}")
        
        for pkg in packages:
            try:
                # Format: ecosystem:pkg_name@version (used by TrustEngine)
                target = f"pypi:{pkg}"
                result = self.trust_engine.scan(target)
                findings.extend(result.findings)
            except Exception as e:
                logger.debug(f"Failed to audit package {pkg}: {e}")
                
        return findings

    def scan_source_imports(self, file_path: str) -> List[Finding]:
        """Audit dependencies extracted directly from source code imports."""
        findings = []
        ext = os.path.splitext(file_path)[1].lower()
        
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except Exception:
            return []

        raw_candidates = set()
        python_imports = _python_ast_imports(content) if ext == ".py" else None
        if python_imports is not None:
            raw_candidates.update(python_imports)
        elif ext == ".py":
            # Fallback for files ast cannot parse (Python 2, templates): line regexes.
            # 1. 'from x ...' -> x
            matches = re.finditer(r'^\s*from\s+([a-zA-Z0-9_\-]+)', content, re.MULTILINE)
            for m in matches:
                pkg = m.group(1).strip()
                raw_candidates.add(pkg)
            # 2. 'import x' -> x
            # Stop at end of line or comment
            matches = re.finditer(r'^\s*import\s+([^#\n\r]+)', content, re.MULTILINE)
            for m in matches:
                # Handle comma-separated imports: import os, sys, requests
                pkg_line = m.group(1).strip()
                parts = pkg_line.split(",")
                for p in parts:
                    # pkg as alias: import requests as r
                    p_clean = p.strip()
                    if " as " in p_clean:
                        p_clean = p_clean.split(" as ")[0].strip()
                    clean = p_clean.split(".")[0].strip()
                    if clean:
                        raw_candidates.add(clean)

        elif ext in (".js", ".ts", ".jsx", ".tsx"):
            # require('x')
            # import x from 'y'
            matches = re.finditer(r'require\s*\(\s*["\']([^"\']+)["\']\s*\)', content)
            for m in matches:
                raw_candidates.add(m.group(1).strip())
            matches = re.finditer(r'from\s+["\']([^"\']+)["\']', content)
            for m in matches:
                raw_candidates.add(m.group(1).strip())

        logger.debug(f"Source Auditor raw candidates in {file_path}: {raw_candidates}")

        ecosystem = "pypi" if ext == ".py" else "npm"
        packages = set()
        for raw in raw_candidates:
            normalized = self._normalize_import_candidate(raw, ecosystem)
            if normalized:
                packages.add(normalized)
            else:
                logger.debug("Rejected malformed package candidate from source import: %r", raw)

        logger.debug(f"Source Auditor normalized candidates in {file_path}: {packages}")

        # Filter out the language's own standard library and the project's local modules:
        # neither is a registry dependency, and looking them up on PyPI/npm matches
        # unrelated squatted names (e.g. 'copy', 'urllib') and yields false positives.
        builtins = _PYTHON_STDLIB if ecosystem == "pypi" else _NODE_BUILTINS
        packages = [
            p for p in packages
            if p and p not in builtins and not _is_local_module(p, file_path, ecosystem)
        ]

        for pkg in packages:
            key = (ecosystem, pkg)
            if key in _SHADOW_REPORTED:
                continue  # one lookup and one finding per dependency per scan, not per importing file
            if len(_SHADOW_REPORTED) >= SHADOW_LOOKUP_BUDGET:
                if not _SHADOW_BUDGET_WARNED:
                    _SHADOW_BUDGET_WARNED.append(True)
                    logger.warning(
                        "Shadow-dependency lookups capped at %d distinct imports for this scan", SHADOW_LOOKUP_BUDGET
                    )
                break
            _SHADOW_REPORTED.add(key)
            try:
                # Check for typosquatting and trust on the extracted name
                result = self.trust_engine.scan(f"{ecosystem}:{pkg}")
                
                # Tag these as Shadow Dependencies
                for f in result.findings:
                    if f.finding_id == "TRUST-TYPOSQUAT" and ecosystem == "pypi":
                        # A Python import name is not a package name (OpenSSL -> pyopenssl, yaml ->
                        # pyyaml), so name similarity says nothing. npm require() names are package names.
                        continue
                    f.description = f"[SHADOW DEP] '{pkg}' found in code imports: {f.description}"
                    f.file_path = file_path # Contextualize for Aggregator
                    findings.append(f)
            except Exception:
                continue
        
        return findings

    def _normalize_import_candidate(self, raw: str, ecosystem: str) -> str | None:
        """Normalize source import token into a safe package candidate."""
        token = (raw or "").strip().strip("\"'")
        if not token:
            return None

        if ecosystem == "npm":
            token = token.split("?", 1)[0].split("#", 1)[0].strip()
            if token.startswith("@"):
                parts = [p for p in token.split("/") if p]
                if len(parts) < 2:
                    return None
                token = f"@{parts[0].lstrip('@')}/{parts[1]}"
                npm_pattern = r"^@[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$"
            else:
                token = token.split("/", 1)[0]
                npm_pattern = r"^[a-z0-9][a-z0-9._-]*$"
            return token if re.match(npm_pattern, token, re.IGNORECASE) else None

        # pypi/python import candidates should be simple top-level names.
        token = token.split(".", 1)[0]
        if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$", token):
            return None
        return token

    def _parse_requirements(self, file_path: str) -> List[str]:
        """Extract packages from a requirements.txt file."""
        packages = []
        try:
            with open(file_path, "r") as f:
                for line in f:
                    line = line.strip()
                    # Skip comments and empty lines
                    if not line or line.startswith("#"):
                        continue
                    # Simplify: extract name before ==, >=, etc.
                    # Example: requests==2.31.0 -> requests@2.31.0
                    match = re.match(r'^([a-zA-Z0-9_\-\[\]]+)([=><!~]+[0-9.a-zA-Z*\-\+]+)?', line)
                    if match:
                        name = match.group(1)
                        version_part = match.group(2)
                        if version_part:
                            # Strip symbols like ==, >= to get just the version
                            version = re.sub(r'^[=><!~]+', '', version_part)
                            packages.append(f"{name}@{version}")
                        else:
                            packages.append(name)
        except Exception as e:
            logger.error(f"Failed to parse requirements.txt: {e}")
            
        return packages

    def _parse_pyproject(self, file_path: str) -> List[str]:
        """Extract packages from pyproject.toml."""
        # Simple regex-based extraction for v1 to avoid adding toml dependencies
        packages = []
        try:
            with open(file_path, "r") as f:
                content = f.read()
                # Find the dependencies section
                deps_match = re.search(r'dependencies\s*=\s*\[(.*?)\]', content, re.DOTALL)
                if deps_match:
                    deps_block = deps_match.group(1)
                    # Extract strings inside the list
                    items = re.findall(r'"([^"]+)"', deps_block)
                    for item in items:
                        # item format: "requests>=2.31.0"
                        match = re.match(r'^([a-zA-Z0-9_\-\[\]]+)([=><!~]+[0-9.a-zA-Z*\-\+]+)?', item)
                        if match:
                            name = match.group(1)
                            version_part = match.group(2)
                            if version_part:
                                version = re.sub(r'^[=><!~]+', '', version_part)
                                packages.append(f"{name}@{version}")
                            else:
                                packages.append(name)
        except Exception as e:
            logger.error(f"Failed to parse pyproject.toml: {e}")
            
        return packages

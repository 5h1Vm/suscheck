"""Code Scanner — Layer 1 orchestrator.

Runs all language-agnostic detectors on a file and returns
consolidated findings. This is the main entry point for
Tier 1 static analysis.
"""

import logging
import os
import time
from dataclasses import dataclass, field

from suscheck.core.finding import Finding

from .layer1.credentials import detect_credentials
from .layer1.plugin_loader import detect_plugins
from .layer1.encoded_strings import detect_encoded_strings
from .layer1.entropy import detect_high_entropy
from .layer1.network_indicators import detect_network_indicators
from .layer1.decoder import RecursiveDecoderEngine
from .bandit_runner import BanditRunner

logger = logging.getLogger(__name__)

# Maximum file size we'll analyze (5 MB)
MAX_FILE_SIZE = 5 * 1024 * 1024

# Binary file detection — if more than 10% of first 8KB is non-text
BINARY_CHECK_SIZE = 8192
BINARY_THRESHOLD = 0.10


@dataclass
class CodeScanResult:
    """Result of a Layer 1 code scan."""
    findings: list[Finding] = field(default_factory=list)
    scan_duration: float = 0.0
    detectors_ran: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    skipped_reason: str = ""


def _is_binary_file(file_path: str) -> bool:
    """Check if a file appears to be binary (not text).

    Reads the first 8KB and checks for non-text bytes.
    """
    try:
        with open(file_path, "rb") as f:
            chunk = f.read(BINARY_CHECK_SIZE)
        if not chunk:
            return False

        # Count bytes that are clearly non-text
        # Text = printable ASCII (32-126), tabs, newlines, carriage returns
        non_text = sum(
            1 for b in chunk
            if b < 8 or (13 < b < 32) or b == 127
        )
        return (non_text / len(chunk)) > BINARY_THRESHOLD
    except OSError:
        return False


_SUFFIX_LANGUAGE = {
    ".py": "python", ".pyw": "python", ".pyi": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".sh": "bash", ".bash": "bash", ".zsh": "bash",
    ".bat": "batch", ".cmd": "batch",
    ".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell",
    ".php": "php", ".java": "java", ".html": "html", ".htm": "html",
}


def language_for_path(file_path: str) -> str:
    """Language from the file suffix ("unknown" if none applies)."""
    return _SUFFIX_LANGUAGE.get(os.path.splitext(file_path)[1].lower(), "unknown")


class CodeScanner:
    """Layer 1 — Language-agnostic code scanner.

    Runs all detectors on a file and returns consolidated findings.

    Usage:
        scanner = CodeScanner()
        result = scanner.scan_file("/path/to/file.py", language="python")
        for finding in result.findings:
            print(finding.title)
    """

    def __init__(self, max_file_size: int = MAX_FILE_SIZE, batch_bandit: bool = False):
        self.max_file_size = max_file_size
        # batch_bandit: queue Python files and run Bandit once per chunk via flush_bandit()
        # (directory / package scans) instead of one Bandit process per file.
        self.batch_bandit = batch_bandit
        self._bandit_queue: list[str] = []

    def scan_file(
        self, file_path: str, language: str = "unknown"
    ) -> CodeScanResult:
        """Scan a file with all Layer 1 detectors.

        Args:
            file_path: Absolute path to the file.
            language: Detected language (e.g., "python", "javascript", "batch").

        Returns:
            CodeScanResult with all findings and metadata.
        """
        start_time = time.time()
        result = CodeScanResult()
        if not language or language == "unknown":
            # Callers that only know a path (package and archive scans) still get the language's
            # rule pack; without this only the universal rules ran on downloaded packages.
            language = language_for_path(file_path)

        # ── Validate input ────────────────────────────────
        if not os.path.isfile(file_path):
            result.errors.append(f"File not found: {file_path}")
            result.skipped_reason = "file_not_found"
            return result

        # .d.ts files ARE scanned: Node will run one that is required by its explicit name, so a
        # "types" file can carry code. Their hits are weighted as non-production in the score
        # (risk_aggregator.is_type_declaration), which keeps JSDoc API examples from dominating.

        file_size = os.path.getsize(file_path)
        if file_size > self.max_file_size:
            result.errors.append(
                f"File too large for code scan: {file_size:,} bytes "
                f"(max: {self.max_file_size:,})"
            )
            result.skipped_reason = "file_too_large"
            result.scan_duration = time.time() - start_time
            return result

        if file_size == 0:
            result.skipped_reason = "empty_file"
            result.scan_duration = time.time() - start_time
            return result

        # ── Check for binary files ────────────────────────
        if _is_binary_file(file_path):
            result.skipped_reason = "binary_file"
            result.scan_duration = time.time() - start_time
            logger.info(f"Skipped binary file: {file_path}")
            return result

        # ── Read file content ─────────────────────────────
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except OSError as e:
            result.errors.append(f"Cannot read file: {e}")
            result.skipped_reason = "read_error"
            result.scan_duration = time.time() - start_time
            return result

        # ── Run all detectors ─────────────────────────────
        result = self.scan_content(content, file_path=file_path, language=language)

        if os.path.basename(file_path).lower() == "package.json":
            from suscheck.modules.supply_chain.npm_scripts import manifest_install_script_findings

            result.findings.extend(manifest_install_script_findings(file_path))
            result.detectors_ran.append("npm_install_scripts")
        
        # --- Tier 2: Precision SAST (Bandit for Python) ---
        if (language == "python" or file_path.lower().endswith(".py")) and self.batch_bandit:
            self._bandit_queue.append(file_path)
            result.detectors_ran.append("bandit")
        elif language == "python" or file_path.lower().endswith(".py"):
            bandit = BanditRunner()
            if bandit.is_installed:
                b_res = bandit.scan_file(file_path)
                result.findings.extend(b_res.findings)
                result.detectors_ran.append("bandit")
                if b_res.errors:
                    result.errors.extend(b_res.errors)

        result.scan_duration = time.time() - start_time
        return result

    def flush_bandit(self) -> list[Finding]:
        """Run Bandit over every Python file queued by scan_file() (batch_bandit=True)."""
        queued, self._bandit_queue = self._bandit_queue, []
        if not queued:
            return []
        b_res = BanditRunner().scan_files(queued)
        for err in b_res.errors:
            logger.warning("Bandit: %s", err)
        return b_res.findings

    def scan_content(
        self,
        content: str,
        file_path: str = "",
        language: str = "unknown",
    ) -> CodeScanResult:
        """Scan raw content with all Layer 1 detectors.

        Use this for scanning content that's not from a file (e.g.,
        downloaded package content, inline scripts).

        Args:
            content: Text content to scan.
            file_path: Optional path for finding metadata.
            language: Language hint.

        Returns:
            CodeScanResult with all findings.
        """
        result = CodeScanResult()

        # Unpack deeply obfuscated payloads via Recursive Decoder (on the original text).
        decoder = RecursiveDecoderEngine()
        deep_layers = decoder.extract_deep_payloads(content, file_path)

        # Comments and docstrings never execute, but they are full of example passwords,
        # "user:pass@host" URIs, sample keys and prose ("a XOR b"). Blank those lines for every
        # text detector, keeping line numbers. Assigned strings (payload = """...""") stay.
        from suscheck.modules.code.layer1.plugin_loader import comment_only_lines

        lines = content.split("\n")
        skip = comment_only_lines(lines, file_path)
        if skip:
            content = "\n".join("" if i in skip else line for i, line in enumerate(lines, start=1))

        # Append cleartext layers safely to the end of the content buffer
        # This allows regex detectors to seamlessly flag deep IOCs
        if deep_layers:
            content += deep_layers

        # Run each detector and collect findings
        detectors = [
            ("encoded_strings", lambda: detect_encoded_strings(content, file_path)),
            ("network_indicators", lambda: detect_network_indicators(content, file_path)),
            ("entropy", lambda: detect_high_entropy(content, file_path)),
            ("credentials", lambda: detect_credentials(content, file_path)),
            ("plugin_loader", lambda: detect_plugins(content, file_path, language)),
        ]

        for detector_name, detector_fn in detectors:
            try:
                detector_findings = detector_fn()
                result.findings.extend(detector_findings)
                result.detectors_ran.append(detector_name)
                logger.debug(
                    f"Detector {detector_name}: {len(detector_findings)} findings"
                )
            except Exception as e:
                logger.error(
                    f"Detector {detector_name} failed: {e}",
                    exc_info=True,
                )
        
        # --- New: Shadow Dependency Extraction (Step 9 Expansion) ---
        # Identifies packages in code but missing from requirements.txt
        if file_path and file_path.lower().endswith((".py", ".js", ".ts", ".jsx", ".tsx")):
            try:
                from suscheck.modules.supply_chain.auditor import SupplyChainAuditor
                auditor = SupplyChainAuditor()
                shadow_findings = auditor.scan_source_imports(file_path)
                if shadow_findings:
                    result.findings.extend(shadow_findings)
                    result.detectors_ran.append("shadow_dependency_auditor")
            except Exception as e:
                logger.error(
                    f"Shadow dependency audit failed: {e}",
                    exc_info=True,
                )

        # Deduplicate findings on the same line with the same module
        result.findings = self._deduplicate(result.findings)

        return result

    @staticmethod
    def _deduplicate(findings: list[Finding]) -> list[Finding]:
        """Remove duplicate findings (same line, same module, same title)."""
        seen: set[tuple] = set()
        unique: list[Finding] = []

        for f in findings:
            key = (f.module, f.line_number, f.title)
            if key not in seen:
                seen.add(key)
                unique.append(f)

        return unique

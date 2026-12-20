from __future__ import annotations

from pathlib import Path

from suscheck.modules.supply_chain.auditor import SupplyChainAuditor


def test_scan_source_imports_rejects_malformed_npm_candidates(monkeypatch, tmp_path: Path) -> None:
    sample = tmp_path / "sample.js"
    sample.write_text(
        "const a = require('base64; exec(base64)');\n"
        "const b = require('lodash/map');\n"
        "import scoped from '@scope/pkg/subpath';\n"
        "import leftPad from 'left-pad';\n",
        encoding="utf-8",
    )

    called_targets: list[str] = []

    class _TrustResult:
        findings = []

    class _TrustEngine:
        def scan(self, target: str):
            called_targets.append(target)
            return _TrustResult()

    monkeypatch.setattr("suscheck.modules.supply_chain.auditor.TrustEngine", _TrustEngine)

    auditor = SupplyChainAuditor()
    findings = auditor.scan_source_imports(str(sample))

    assert findings == []
    assert "npm:lodash" in called_targets
    assert "npm:@scope/pkg" in called_targets
    assert "npm:left-pad" in called_targets
    assert all("base64; exec(base64)" not in target for target in called_targets)


def test_scan_source_imports_skips_all_invalid_candidates(monkeypatch, tmp_path: Path) -> None:
    sample = tmp_path / "invalid.js"
    sample.write_text("const x = require('base64; exec(base64)');\n", encoding="utf-8")

    called_targets: list[str] = []

    class _TrustResult:
        findings = []

    class _TrustEngine:
        def scan(self, target: str):
            called_targets.append(target)
            return _TrustResult()

    monkeypatch.setattr("suscheck.modules.supply_chain.auditor.TrustEngine", _TrustEngine)

    auditor = SupplyChainAuditor()
    findings = auditor.scan_source_imports(str(sample))

    assert findings == []
    assert called_targets == []


def test_scan_source_imports_ignores_stdlib_and_local_modules(monkeypatch, tmp_path: Path) -> None:
    pkg = tmp_path / "mypkg"
    pkg.mkdir()
    (pkg / "compat.py").write_text("", encoding="utf-8")
    sample = pkg / "core.py"
    sample.write_text(
        "import copy, urllib.parse\n"
        "from collections import OrderedDict\n"
        "from mypkg import compat\n"
        "import compat\n"
        "import requests\n",
        encoding="utf-8",
    )

    called_targets: list[str] = []

    class _TrustResult:
        findings = []

    class _TrustEngine:
        def scan(self, target: str):
            called_targets.append(target)
            return _TrustResult()

    monkeypatch.setattr("suscheck.modules.supply_chain.auditor.TrustEngine", _TrustEngine)

    SupplyChainAuditor().scan_source_imports(str(sample))

    assert called_targets == ["pypi:requests"]


def test_scan_source_imports_ignores_node_builtins(monkeypatch, tmp_path: Path) -> None:
    sample = tmp_path / "app.js"
    sample.write_text("const fs = require('fs');\nconst cp = require('child_process');\n", encoding="utf-8")
    called_targets: list[str] = []

    class _TrustResult:
        findings = []

    class _TrustEngine:
        def scan(self, target: str):
            called_targets.append(target)
            return _TrustResult()

    monkeypatch.setattr("suscheck.modules.supply_chain.auditor.TrustEngine", _TrustEngine)

    SupplyChainAuditor().scan_source_imports(str(sample))

    assert called_targets == []


def test_is_local_module_finds_src_layout(tmp_path):
    from suscheck.modules.supply_chain.auditor import _is_local_module

    (tmp_path / "src" / "mypkg").mkdir(parents=True)
    (tmp_path / "tests").mkdir()
    test_file = tmp_path / "tests" / "test_x.py"
    test_file.write_text("import mypkg\n")
    assert _is_local_module("mypkg", str(test_file), "pypi")
    assert not _is_local_module("requests", str(test_file), "pypi")


def test_python_ast_imports_ignore_docstrings_and_relative_imports():
    from suscheck.modules.supply_chain.auditor import _python_ast_imports

    src = '"""Docs.\n\nfrom the response we import the cookie jar.\n"""\nimport os.path, requests as r\nfrom . import utils\nfrom urllib3.util import Retry\n'
    assert _python_ast_imports(src) == {"os", "requests", "urllib3"}
    assert _python_ast_imports("print 'py2'") is None


def test_each_import_is_looked_up_once_per_scan_across_files(monkeypatch, tmp_path: Path) -> None:
    """The code scanner creates a new auditor per file; lookups must still not repeat."""
    from types import SimpleNamespace

    from suscheck.modules.supply_chain import auditor as aud

    calls: list[str] = []

    class _Engine:
        def scan(self, target):
            calls.append(target)
            return SimpleNamespace(findings=[])

    monkeypatch.setattr(aud, "TrustEngine", lambda *a, **k: _Engine(), raising=False)
    for i in range(5):
        f = tmp_path / f"m{i}.py"
        f.write_text("import starlette\nimport pydantic\n")
        a = aud.SupplyChainAuditor()
        a.trust_engine = _Engine()
        a.scan_source_imports(str(f))
    assert sorted(calls) == ["pypi:pydantic", "pypi:starlette"]


def test_shadow_lookups_respect_budget(monkeypatch, tmp_path: Path) -> None:
    from types import SimpleNamespace

    from suscheck.modules.supply_chain import auditor as aud

    calls: list[str] = []
    monkeypatch.setattr(aud, "SHADOW_LOOKUP_BUDGET", 3)
    f = tmp_path / "m.py"
    f.write_text("\n".join(f"import pkg{i}" for i in range(10)) + "\n")
    a = aud.SupplyChainAuditor()
    a.trust_engine = SimpleNamespace(scan=lambda t: calls.append(t) or SimpleNamespace(findings=[]))
    a.scan_source_imports(str(f))
    assert len(calls) == 3


def test_python_import_names_are_not_typosquat_checked(tmp_path: Path) -> None:
    """`import OpenSSL` is the pyopenssl package: an import name is not a package name."""
    sample = tmp_path / "tls.py"
    sample.write_text("import OpenSSL\n", encoding="utf-8")
    findings = SupplyChainAuditor().scan_source_imports(str(sample))
    assert not [f for f in findings if f.finding_id == "TRUST-TYPOSQUAT"]

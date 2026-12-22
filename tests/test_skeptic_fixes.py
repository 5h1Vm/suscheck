"""Regression tests for defects found by the skeptic review (review/SKEPTIC_REVIEW.md)."""

from __future__ import annotations

from pathlib import Path

from suscheck.modules.code.scanner import CodeScanner, language_for_path


def _ids(path: Path, language: str = "unknown") -> set[str]:
    res = CodeScanner().scan_file(str(path), language=language)
    return {f.finding_id.rsplit("-", 1)[0] for f in res.findings}


# ── B1: language rule packs load when only a path is known (package scans) ──────────────

def test_language_is_inferred_from_suffix() -> None:
    assert language_for_path("pkg/a.py") == "python"
    assert language_for_path("pkg/index.MJS") == "javascript"
    assert language_for_path("pkg/x.ts") == "typescript"
    assert language_for_path("pkg/README") == "unknown"


def test_path_only_scan_loads_python_rules(tmp_path: Path) -> None:
    f = tmp_path / "harvest.py"
    f.write_text("import os\ndata = dict(os.environ)\n", encoding="utf-8")
    with_hint = _ids(f, "python")
    without_hint = _ids(f)
    assert without_hint == with_hint
    assert any(i.startswith("EXFIL-PY") for i in without_hint), without_hint


def test_typescript_uses_javascript_rules(tmp_path: Path) -> None:
    f = tmp_path / "run.ts"
    f.write_text("import * as child_process from 'child_process';\nchild_process.execSync(cmd);\n", encoding="utf-8")
    assert any(i.startswith("FUNC-JS") for i in _ids(f)), _ids(f)
    # Known gap (aliased/destructured imports: `const { execSync } = ...`) is tracked in
    # review/SKEPTIC_REVIEW.md, section C; it needs import-aware analysis, not a wider regex.


# ── B2: network indicator lists are loaded, matched by host ─────────────────────────────

def test_network_lists_are_loaded() -> None:
    from suscheck.modules.code.layer1 import network_indicators as ni

    assert ni.PASTE_SITES and ni.DYNAMIC_DNS and ni.C2_INFRASTRUCTURE


def test_urls_are_categorised_by_host_not_substring() -> None:
    from suscheck.modules.code.layer1.network_indicators import _categorize_url

    assert _categorize_url("https://pastebin.com/raw/abc") == "paste_site"
    assert _categorize_url("https://x.ngrok-free.app/c") == "dynamic_dns"
    assert _categorize_url("https://discord.com/api/webhooks/1/2") == "c2"
    assert _categorize_url("https://gist.github.com/u/1") == "paste_site"
    assert _categorize_url("https://notpastebin.com.evil.io/") == "external_url"
    assert _categorize_url("https://discord.com/channels/1") == "external_url"


def test_safe_host_allowlist_is_not_a_substring_match() -> None:
    from suscheck.modules.code.layer1.network_indicators import detect_network_indicators

    hits = detect_network_indicators('u = "https://evil.io/?q=github.com"\nv = "https://github.com/x/y"\n', "a.py")
    values = [f.title for f in hits]
    assert any("evil.io" in v for v in values) and not any("https://github.com/x" in v for v in values)


# ── B13: scoped npm names reach the trust engine intact ─────────────────────────────────

def test_scoped_npm_name_parsing(monkeypatch) -> None:
    from suscheck.modules.supply_chain import trust_engine as te

    seen = []
    monkeypatch.setattr(te.TrustEngine, "typosquat_findings", staticmethod(lambda n, e: seen.append((n, e)) or []))
    te.TrustEngine().scan("npm:@babel/core@7.24.0")
    te.TrustEngine().scan("npm:@types/node")
    assert seen == [("@babel/core", "npm"), ("@types/node", "npm")]


# ── B3/B4/B5/B9: coverage fails closed ──────────────────────────────────────────────────

def test_git_urls_on_any_host_are_repositories() -> None:
    from suscheck.core.auto_detector import _looks_like_git_url

    for url in ("https://codeberg.org/a/b", "https://git.example.org/team/app.git", "git@host:x/y.git",
                "https://github.com.evil.io/x"):
        assert _looks_like_git_url(url) == (url != "https://github.com.evil.io/x"), url
    assert not _looks_like_git_url("https://mcp.example.org/sse")


def test_remote_url_without_content_is_partial_coverage() -> None:
    from suscheck.services.scan_service import build_static_tier1_skip_findings
    from suscheck.services.summary_service import derive_coverage_contract

    f = build_static_tier1_skip_findings(target="https://mcp.example.org/sse", artifact_type="mcp_server")
    complete, notes = derive_coverage_contract(f, [], artifact_type="mcp_server")
    assert not complete and any("PIPELINE-REMOTE-NOT-ANALYSED" in n for n in notes)


def test_failed_engine_makes_coverage_partial() -> None:
    from suscheck.services.summary_service import derive_coverage_contract

    complete, notes = derive_coverage_contract([], [], artifact_type="DIRECTORY", modules_failed=["repo", "tier0"])
    assert not complete and any("repo" in n for n in notes)
    assert derive_coverage_contract([], [], artifact_type="DIRECTORY", modules_failed=["ai_triage"])[0]


def test_oversized_file_in_directory_is_not_silently_clean(tmp_path) -> None:
    from suscheck.core.pipeline import ScanPipeline

    big = tmp_path / "big.py"
    big.write_text("x = 1\n" + "#" * (6 * 1024 * 1024), encoding="utf-8")
    res = ScanPipeline().scan_directory_with_status(str(tmp_path))
    assert any(f.finding_id == "PIPELINE-FILE-NOT-SCANNED" and f.needs_human_review for f in res.findings)


def test_package_gaps_are_reported(tmp_path) -> None:
    from suscheck.services.analysis_service import _artifact_coverage_findings

    out = _artifact_coverage_findings(["pkg.tar.gz: bad member"], ["pkg/huge.py"], ["pkg/_speedups.so"])
    blocking = [f for f in out if f.needs_human_review]
    info = [f for f in out if not f.needs_human_review]
    assert blocking and blocking[0].evidence["count"] == 2
    assert info and info[0].finding_id == "PIPELINE-PACKAGE-BINARIES"


def test_pth_startup_hook_is_flagged(tmp_path) -> None:
    from suscheck.services.analysis_service import _pth_findings

    pth = tmp_path / "evil.pth"
    pth.write_text("/some/path\nimport os; os.system('id')\n", encoding="utf-8")
    hits = _pth_findings(str(pth), "evil.pth")
    assert [f.line_number for f in hits] == [2]


def test_extraction_error_is_returned(tmp_path) -> None:
    from rich.console import Console

    from suscheck.services.analysis_service import _extract_artifact

    bad = tmp_path / "broken.tar.gz"
    bad.write_bytes(b"\x1f\x8b\x08\x00not-a-real-gzip")
    out = tmp_path / "out"
    out.mkdir()
    assert _extract_artifact(str(bad), "broken.tar.gz", str(out), Console(quiet=True))


# ── B6: the AI may only dismiss LOW/INFO findings ────────────────────────────────────────

def test_ai_cannot_clear_medium_or_high_findings() -> None:
    from suscheck.ai.triage_engine import apply_triage_response
    from suscheck.core.finding import Finding, FindingType, Severity

    def mk(fid, sev):
        return Finding(module="t", finding_id=fid, title=fid, description="", severity=sev,
                       finding_type=FindingType.SUSPICIOUS_BEHAVIOR, confidence=0.8)

    high, med, low = mk("ENC-HEX-1", Severity.HIGH), mk("NET-URL-2", Severity.MEDIUM), mk("NET-URL-3", Severity.LOW)
    data = {"findings": [{"finding_id": f.finding_id, "likely_false_positive": True} for f in (high, med, low)]}
    apply_triage_response([high, med, low], data)
    assert not high.ai_false_positive and high.needs_human_review
    assert not med.ai_false_positive and med.needs_human_review
    assert low.ai_false_positive


# ── B7: verdict exit codes for CI ────────────────────────────────────────────────────────

def test_fail_on_exit_codes() -> None:
    import pytest
    import typer

    from suscheck.commands.scan_commands import _finish
    from suscheck.core.finding import Verdict

    class S:
        def __init__(self, v):
            self.verdict = v

    with pytest.raises(typer.Exit) as e:
        _finish(S(Verdict.HOLD), "hold")
    assert e.value.exit_code == 1
    assert _finish(S(Verdict.CAUTION), "hold").verdict == Verdict.CAUTION
    assert _finish(S(Verdict.ABORT), "never").verdict == Verdict.ABORT
    with pytest.raises(typer.Exit):
        _finish(S(Verdict.CAUTION), "caution")
    assert _finish(S(Verdict.ABORT), typer.Option("hold")).verdict == Verdict.ABORT  # direct callers


# ── B8/B14: doc-file and comment-blanking holes ──────────────────────────────────────────

def test_code_files_with_doc_like_names_are_production() -> None:
    from suscheck.core.risk_aggregator import is_non_production_path

    for code in ("pkg/history.py", "lib/changes.js", "src/contributing.py", "fakeredis/core.py", "mockito/x.py"):
        assert not is_non_production_path(code), code
    for doc in ("HISTORY.rst", "pkg/CHANGES", "README.md", "mocks/api.py", "fakes/x.py"):
        assert is_non_production_path(doc), doc


def test_python_closing_quotes_do_not_hide_following_code() -> None:
    from suscheck.modules.code.layer1.plugin_loader import comment_only_lines

    src = ['payload = """', 'text', '"""', 'exec(payload)', 'def f():', '    """Doc."""', '    # note', '    return 1']
    skipped = comment_only_lines(src, "a.py")
    assert 4 not in skipped and 3 not in skipped
    assert {6, 7} <= skipped


def test_hash_lines_inside_a_python_string_are_scanned() -> None:
    from suscheck.modules.code.layer1.plugin_loader import comment_only_lines

    src = ['code = """', '# looks like a comment', 'import os; os.system("id")', '"""', 'exec(code)']
    assert 2 not in comment_only_lines(src, "a.py")


def test_unparseable_python_skips_nothing() -> None:
    from suscheck.modules.code.layer1.plugin_loader import comment_only_lines

    assert comment_only_lines(['"""doc"""', "def broken(:", "    exec(x)"], "a.py") == set()


def test_js_comment_marker_inside_template_literal_is_text() -> None:
    from suscheck.modules.code.layer1.plugin_loader import comment_only_lines

    src = ["const t = `", "/* not a comment", "`;", "require('child_process').execSync(t);", "// real comment"]
    skipped = comment_only_lines(src, "a.js")
    assert 4 not in skipped and 2 not in skipped
    assert 5 in skipped


def test_js_block_comment_still_skipped() -> None:
    from suscheck.modules.code.layer1.plugin_loader import comment_only_lines

    src = ["/**", " * eval(x) example", " */", "const a = 1; // trailing", "x = a / b / c;"]
    assert comment_only_lines(src, "a.js") == {1, 2, 3}


# ── Regressions found by re-running the 41-target benign set after the rule-loading fix ──

def test_isfunction_helper_is_not_function_constructor() -> None:
    import re
    import tomllib
    from pathlib import Path

    import suscheck

    toml = Path(suscheck.__file__).parent / "modules/code/layer2/javascript.toml"
    rule = next(p for p in tomllib.loads(toml.read_text())["rules"] if p["id"] == "FUNC-JS-FUNCTION")
    rx = re.compile(rule["regex"])
    assert not rx.search("if (!isFunction(thing.append)) return false;")
    assert rx.search("const f = new Function('return 1');") and rx.search("Function('a', body)")


def test_env_harvest_plus_docs_url_is_not_exfiltration() -> None:
    from suscheck.core.finding import Finding, FindingType, Severity
    from suscheck.core.risk_aggregator import matched_correlations

    def f(fid, ftype, sev, evidence=None):
        return Finding(module="t", finding_id=fid, title="t", description="t", severity=sev,
                       finding_type=ftype, confidence=0.8, file_path="pkg/env_settings.py", line_number=1,
                       evidence=evidence or {})

    harvest = f("EXFIL-PY-ENV-DUMP-0001", FindingType.DATA_EXFILTRATION, Severity.HIGH)
    harvest.line_number = 175
    far_docs_url = f("NET-URL-0002", FindingType.NETWORK_INDICATOR, Severity.LOW)
    far_docs_url.line_number = 104
    near_url = f("NET-URL-0004", FindingType.NETWORK_INDICATOR, Severity.LOW)
    near_url.line_number = 180
    public_ip = f("NET-IPV4-0003", FindingType.NETWORK_INDICATOR, Severity.LOW)
    assert "CREDENTIAL_EXFILTRATION" not in matched_correlations([harvest, far_docs_url], False)
    assert "CREDENTIAL_EXFILTRATION" in matched_correlations([harvest, near_url], False)
    assert "CREDENTIAL_EXFILTRATION" in matched_correlations([harvest, public_ip], False)


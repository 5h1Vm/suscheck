"""False-positive controls must not open evasion gaps."""

from __future__ import annotations

from suscheck.modules.code.layer1.encoded_strings import XOR_PATTERN
from suscheck.modules.code.layer1.plugin_loader import comment_only_lines, detect_plugins
from suscheck.modules.code.scanner import CodeScanner


def _ids(content: str, path: str, language: str) -> set[str]:
    return {f.finding_id.rsplit("-", 1)[0] for f in detect_plugins(content, path, language)}


def test_rules_ignore_js_comments_and_jsdoc() -> None:
    js = "/**\n * Wraps the JavaScript eval() function.\n * exec(cmd) runs it\n */\n// eval(x)\nconst a = 1;\n"
    assert not _ids(js, "a.js", "javascript") & {"FUNC-EVAL", "FUNC-EXEC"}


def test_star_line_outside_block_is_still_scanned() -> None:
    # Valid JS: `2\n * eval(payload)` is a multiplication; the eval runs.
    js = "const x = 2\n * eval(payload);\n"
    assert "FUNC-EVAL" in _ids(js, "a.js", "javascript")


def test_code_after_block_close_is_scanned() -> None:
    js = "/* harmless\n note */ eval(payload);\n"
    assert "FUNC-EVAL" in _ids(js, "a.js", "javascript")


def test_python_hash_comments_skipped_but_code_scanned() -> None:
    py = "# exec(open('x').read())\nexec(payload)  # run it\n"
    assert comment_only_lines(py.split("\n"), "a.py") == {1}
    assert "FUNC-EXEC" in _ids(py, "a.py", "python")


def test_regexp_exec_is_not_code_execution() -> None:
    js = "var m = reFlags.exec(regexp);\nconst r = /a/.exec(s);\n"
    assert "FUNC-EXEC" not in _ids(js, "a.js", "javascript")


def test_child_process_execution_is_detected() -> None:
    for js in (
        "require('child_process').exec('curl x | sh')",
        "const cp = require('node:child_process'); cp.spawn('sh', ['-c', cmd]);",
        "child_process.execSync(cmd)",
        "const { exec } = require('child_process'); exec(cmd);",
    ):
        ids = _ids(js, "a.js", "javascript")
        assert ids & {"FUNC-JS-CHILD-PROCESS", "FUNC-EXEC"}, js


def test_xor_pattern_needs_a_real_xor_operation() -> None:
    assert not XOR_PATTERN.search("This method is like `_.xor` except that")
    assert not XOR_PATTERN.search("module.exports = require('./xorBy');")
    for code in ("c ^ 0x5A", "chr(ord(c) ^ key)", "$b -bxor 0x41", "s.charCodeAt(i) ^ k", "Chr(Asc(c) Xor &H5A)"):
        assert XOR_PATTERN.search(code), code


def test_type_declarations_are_not_code_scanned(tmp_path) -> None:
    dts = tmp_path / "repl.d.ts"
    dts.write_text("/** eval() wrapper */\nexport function exec(cmd: string): void;\n")
    res = CodeScanner().scan_file(str(dts))
    assert res.skipped_reason == "type_declaration" and res.findings == []


def test_type_declarations_count_as_non_production() -> None:
    from suscheck.core.risk_aggregator import is_non_production_path

    assert is_non_production_path("/tmp/x/package/https.d.ts")
    assert not is_non_production_path("/tmp/x/package/index.ts")

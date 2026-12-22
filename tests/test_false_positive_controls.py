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


def test_type_declarations_are_scanned_but_weighted_low(tmp_path) -> None:
    """Skeptic fix: .d.ts is scanned (Node runs one required by name), at non-production weight."""
    from suscheck.core.risk_aggregator import NON_PRODUCTION_CAP, RiskAggregator

    dts = tmp_path / "repl.d.ts"
    dts.write_text("/** eval() wrapper */\nexport function exec(cmd: string): void;\n")
    res = CodeScanner().scan_file(str(dts))
    assert res.skipped_reason == ""
    assert RiskAggregator(scan_root=str(tmp_path)).calculate(res.findings).score <= NON_PRODUCTION_CAP

    payload = tmp_path / "index.d.ts"
    payload.write_text("require('child_process').execSync('id');\n")
    assert CodeScanner().scan_file(str(payload)).findings


def test_type_declarations_count_as_non_production() -> None:
    from suscheck.core.risk_aggregator import is_non_production_path

    assert is_non_production_path("/tmp/x/package/https.d.ts")
    assert not is_non_production_path("/tmp/x/package/index.ts")


def test_python_docstrings_skipped_but_assigned_strings_scanned() -> None:
    py = (
        'def f():\n'
        '    """Uses the system (sys.prefix) and eval() wording."""\n'
        '    """\n'
        '    exec(this is prose)\n'
        '    """\n'
        'payload = """\n'
        'eval(decoded)\n'
        '"""\n'
        '""" doc """; eval(x)\n'
    )
    lines = py.split("\n")
    skipped = comment_only_lines(lines, "m.py")
    assert {2, 3, 4, 5} <= skipped
    assert 7 not in skipped and 9 not in skipped


def test_batched_bandit_matches_per_file_bandit(tmp_path) -> None:
    import pytest as _pytest

    from suscheck.modules.code.bandit_runner import BanditRunner

    if not BanditRunner().is_installed:
        _pytest.skip("bandit not installed")
    files = []
    for i in range(3):
        f = tmp_path / f"m{i}.py"
        f.write_text("import subprocess\nsubprocess.call('ls ' + x, shell=True)\n" if i != 1 else "x = 1\n")
        files.append(str(f))

    def key(fs):
        return sorted((f.finding_id, f.file_path, f.line_number) for f in fs)

    single = [fd for f in files for fd in CodeScanner().scan_file(f).findings if fd.module.startswith("bandit")]
    batched_scanner = CodeScanner(batch_bandit=True)
    for f in files:
        batched_scanner.scan_file(f)
    batched = batched_scanner.flush_bandit()
    assert key(batched) == key(single) and batched
    assert batched_scanner.flush_bandit() == []  # queue emptied


def test_rules_are_compiled_once() -> None:
    from suscheck.modules.code.layer1.plugin_loader import load_rules

    assert load_rules("python") is load_rules("python")


def test_identifiers_and_paths_are_not_base64() -> None:
    from suscheck.modules.code.layer1.encoded_strings import _try_decode_base64

    for v in ("OAuth2PasswordBearer", "DataclassWithComputedField", "/level1/level2/override5",
              "CookieModelRequiredAliasAndValidationAlias"):
        assert _try_decode_base64(v) is None, v
    assert _try_decode_base64("aW1wb3J0IG9zOyBvcy5zeXN0ZW0oJ2lkJyk=") == "import os; os.system('id')"


def test_docs_like_folder_variants_are_non_production() -> None:
    from suscheck.core.risk_aggregator import is_non_production_path

    for p in ("docs_src/security/tutorial004.py", "test_data/x.py", "examples-old/a.js", "tutorial_01/app.py"):
        assert is_non_production_path(p), p
    for p in ("docker/entry.py", "testimony/app.py", "src/documentation_api.py"):
        assert not is_non_production_path(p), p


def _scan_ids(code: str, name: str) -> set[str]:
    return {f.finding_id.rsplit("-", 1)[0] for f in CodeScanner().scan_content(code, file_path=name, language="python").findings}


def test_docstring_examples_do_not_produce_credentials() -> None:
    code = (
        'def connect():\n'
        '    """Example::\n'
        '\n'
        '        engine = create("mysql+pymysql://user:pass@some_host/dbname")\n'
        '        User(username="scolvin", password="password1")\n'
        '    """\n'
    )
    assert not _scan_ids(code, "m.py") & {"CRED-DB-URI", "CRED-PASSWORD"}


def test_real_looking_credentials_in_code_are_still_found() -> None:
    code = 'DB = "postgres://admin:Xk93hfQ2zLp0@10.1.2.3/prod"\napi_key = "a8F3kL0pQ9zX7mN2bV5cR1tY"\n'
    ids = _scan_ids(code, "settings.py")
    assert "CRED-DB-URI" in ids and "CRED-API-KEY" in ids


def test_token_labels_are_not_api_keys() -> None:
    assert "CRED-API-KEY" not in _scan_ids('MSG = {"api_token": "userauth-gssapi-token-name"}\n', "common.py")


def test_xor_in_prose_comment_is_not_obfuscation() -> None:
    code = '# sqlite has no xor. Use "a XOR b" = "(a | b) - (a & b)".\nx = 1\n'
    assert "ENC-XOR_OBFUSCATION" not in _scan_ids(code, "base.py")
    assert XOR_PATTERN.search("Chr(Asc(c) Xor &H5A)") and not XOR_PATTERN.search('"a XOR b XOR c"')


def test_short_popular_names_are_not_typosquats() -> None:
    from suscheck.modules.supply_chain.typosquat import find_typosquat

    for legit in ("black", "flask", "httpx", "h11", "psycopg2", "mypy-boto3-sqs"):
        assert find_typosquat(legit, "pypi") is None, legit
    for squat, target in (("reqeusts", "requests"), ("flaks", "flask"), ("djanog", "django"),
                          ("nunpy", "numpy"), ("requets", "requests"), ("boto4", "boto3"),
                          ("aiohtpp", "aiohttp")):
        m = find_typosquat(squat, "pypi")
        assert m and m.target == target, (squat, m)


def test_npm_typosquats_and_family_names() -> None:
    from suscheck.modules.supply_chain.typosquat import find_typosquat

    assert find_typosquat("expresss", "npm").target == "express"
    assert find_typosquat("loadsh", "npm").target == "lodash"
    for legit in ("express", "@types/qs", "react", "is-regexp", "@babel/core"):
        assert find_typosquat(legit, "npm") is None, legit


def test_pypi_names_are_normalised() -> None:
    from suscheck.modules.supply_chain.typosquat import find_typosquat

    assert find_typosquat("Typing_Extensions", "pypi") is None  # same project, PEP 503


def test_typosquat_severity_tiers() -> None:
    from suscheck.core.finding import Severity
    from suscheck.modules.supply_chain.typosquat import TyposquatMatch, match_severity

    assert match_severity(TyposquatMatch("reqeusts", "requests", 1, 3))[0] == Severity.HIGH
    assert match_severity(TyposquatMatch("x", "y", 2, 900))[0] == Severity.LOW
    assert match_severity(TyposquatMatch("expresss", "express", 1, 264)) == (Severity.HIGH, 0.85)
    assert match_severity(TyposquatMatch("x", "y", 2, 10)) == (Severity.MEDIUM, 0.5)


def test_trust_engine_flags_npm_typosquat_offline() -> None:
    from suscheck.modules.supply_chain.trust_engine import TrustEngine

    res = TrustEngine().scan("npm:expresss")
    assert [f.finding_id for f in res.findings] == ["TRUST-TYPOSQUAT"] and "name check only" in res.error

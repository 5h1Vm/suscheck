from __future__ import annotations

from types import SimpleNamespace

from rich.console import Console

from suscheck.core.finding import Finding, FindingType, Severity
from suscheck.services.analysis_service import (
	execute_ai_triage_phase,
	execute_explain_indicator_phase,
	execute_package_trust_phase,
	ArtifactDownloadError,
	download_pypi_artifacts,
	scan_package_artifact,
	_safe_extract_tar,
)


def test_execute_package_trust_phase_for_package_target(monkeypatch) -> None:
	finding = Finding(
		module="trust_engine",
		finding_id="TRUST-1",
		title="trust finding",
		description="desc",
		severity=Severity.LOW,
		finding_type=FindingType.REVIEW_NEEDED,
		confidence=0.9,
	)

	class _Engine:
		def scan(self, _target):
			return SimpleNamespace(error=None, trust_score=8.5, findings=[finding])

	monkeypatch.setattr("suscheck.modules.supply_chain.trust_engine.TrustEngine", _Engine)
	artifact_calls = []

	def _fake_artifact_scan(*, full_target, console, modules_updated, ai_deep=False):
		artifact_calls.append(full_target)
		return []

	monkeypatch.setattr("suscheck.services.analysis_service.scan_package_artifact", _fake_artifact_scan)

	trust_score, findings, modules = execute_package_trust_phase(
		target="requests",
		artifact_type="package",
		modules_ran=["tier0"],
		console=Console(record=True),
	)

	assert trust_score == 8.5
	assert findings == [finding]
	assert "supply_chain" in modules
	assert artifact_calls == ["pypi:requests"]


def test_scan_package_artifact_skips_unsupported_ecosystems(monkeypatch) -> None:
	def _no_download(*_args, **_kwargs):
		raise AssertionError("no download may run for an unsupported ecosystem")

	monkeypatch.setattr("suscheck.services.analysis_service.download_pypi_artifacts", _no_download)
	monkeypatch.setattr("suscheck.services.analysis_service.download_npm_artifact", _no_download)
	modules: list[str] = []

	findings = scan_package_artifact(full_target="cargo:serde", console=Console(record=True), modules_updated=modules)

	assert findings == []
	assert modules == []


def test_scan_package_artifact_routes_npm_to_npm_registry(monkeypatch) -> None:
	calls: list[tuple] = []

	def _no_pypi(*_args, **_kwargs):
		raise AssertionError("PyPI download must not run for npm targets")

	def _fake_npm(name, version, _dest):
		calls.append((name, version))
		return []  # nothing downloaded -> scan stops cleanly

	monkeypatch.setattr("suscheck.services.analysis_service.download_pypi_artifacts", _no_pypi)
	monkeypatch.setattr("suscheck.services.analysis_service.download_npm_artifact", _fake_npm)

	scan_package_artifact(full_target="npm:@types/node@20.1.0", console=Console(record=True), modules_updated=[])

	assert calls == [("@types/node", "20.1.0")]


class _FakeResponse:
	def __init__(self, status_code=200, payload=None, content=b""):
		self.status_code = status_code
		self._payload = payload or {}
		self.content = content

	def json(self):
		return self._payload


def _fake_pypi(monkeypatch, files: dict[str, bytes], digest_override: str | None = None):
	import hashlib

	urls = [
		{
			"filename": name,
			"url": f"https://files.example/{name}",
			"packagetype": "sdist" if name.endswith(".tar.gz") else "bdist_wheel",
			"size": len(data),
			"digests": {"sha256": digest_override or hashlib.sha256(data).hexdigest()},
		}
		for name, data in files.items()
	]
	requested: list[str] = []

	def _get(url, timeout):
		requested.append(url)
		if url.endswith("/json"):
			return _FakeResponse(payload={"urls": urls})
		return _FakeResponse(content=files[url.rsplit("/", 1)[1]])

	monkeypatch.setattr("requests.get", _get)
	return requested


def test_download_pypi_artifacts_fetches_sdist_and_wheel_without_running_code(monkeypatch, tmp_path) -> None:
	import subprocess

	def _no_subprocess(*_args, **_kwargs):
		raise AssertionError("artifact download must never spawn a process")

	monkeypatch.setattr(subprocess, "run", _no_subprocess)
	monkeypatch.setattr(subprocess, "Popen", _no_subprocess)
	requested = _fake_pypi(monkeypatch, {"demo-1.0.tar.gz": b"sdist", "demo-1.0-py3-none-any.whl": b"wheel"})

	saved = download_pypi_artifacts("demo", "1.0", str(tmp_path))

	assert requested[0] == "https://pypi.org/pypi/demo/1.0/json"
	assert sorted(p.rsplit("/", 1)[-1].rsplit("\\", 1)[-1] for p in saved) == ["demo-1.0-py3-none-any.whl", "demo-1.0.tar.gz"]


def test_download_pypi_artifacts_rejects_hash_mismatch(monkeypatch, tmp_path) -> None:
	import pytest

	_fake_pypi(monkeypatch, {"demo-1.0.tar.gz": b"tampered"}, digest_override="0" * 64)

	with pytest.raises(ArtifactDownloadError, match="SHA-256 mismatch"):
		download_pypi_artifacts("demo", None, str(tmp_path))


def test_safe_extract_tar_blocks_path_traversal(tmp_path) -> None:
	import io
	import tarfile

	archive_path = tmp_path / "evil.tar.gz"
	with tarfile.open(archive_path, "w:gz") as tf:
		for name in ("pkg/ok.py", "../escape.py"):
			data = b"print('x')"
			info = tarfile.TarInfo(name)
			info.size = len(data)
			tf.addfile(info, io.BytesIO(data))

	dest = tmp_path / "out"
	dest.mkdir()
	with tarfile.open(archive_path, "r:*") as tf:
		_safe_extract_tar(tf, str(dest))

	assert (dest / "pkg" / "ok.py").exists()
	assert not (tmp_path / "escape.py").exists()


def test_execute_package_trust_phase_non_package_target() -> None:
	trust_score, findings, modules = execute_package_trust_phase(
		target="/tmp/demo.py",
		artifact_type="code",
		modules_ran=["tier0"],
		console=Console(record=True),
	)

	assert trust_score is None
	assert findings == []
	assert modules == ["tier0"]


def test_execute_package_trust_phase_handles_trust_exception(monkeypatch) -> None:
	class _Engine:
		def scan(self, _target):
			raise RuntimeError("trust backend down")

	monkeypatch.setattr("suscheck.modules.supply_chain.trust_engine.TrustEngine", _Engine)
	artifact_calls: list[str] = []
	monkeypatch.setattr(
		"suscheck.services.analysis_service.scan_package_artifact",
		lambda **kw: artifact_calls.append(kw["full_target"]) or [],
	)
	console = Console(record=True)

	trust_score, findings, modules = execute_package_trust_phase(
		target="requests",
		artifact_type="package",
		modules_ran=["tier0"],
		console=console,
	)

	assert trust_score is None
	assert findings == []
	assert modules == ["tier0"]  # supply_chain not marked as covered
	assert "ANALYSIS_PACKAGE_TRUST_FAILED" in console.export_text()
	assert artifact_calls == ["pypi:requests"]  # the package's code is still scanned


def test_execute_ai_triage_phase_updates_modules(monkeypatch) -> None:
	finding = Finding(
		module="code",
		finding_id="F-1",
		title="finding",
		description="desc",
		severity=Severity.HIGH,
		finding_type=FindingType.SUSPICIOUS_BEHAVIOR,
		confidence=0.9,
	)

	class _Triage:
		def __init__(self):
			self.pri_adjustment = 5.0
			self.ran = True

	def _fake_run_ai_triage(*_args, **_kwargs):
		finding.ai_explanation = "triaged"
		return _Triage()

	monkeypatch.setattr("suscheck.ai.triage_engine.run_ai_triage", _fake_run_ai_triage)

	delta, modules = execute_ai_triage_phase(
		no_ai=False,
		findings=[finding],
		target="sample.py",
		artifact_type="code",
		modules_ran=["tier0", "code"],
		console=Console(record=True),
	)

	assert delta == 5.0
	assert "ai_triage" in modules


def test_execute_ai_triage_phase_skips_when_disabled() -> None:
	delta, modules = execute_ai_triage_phase(
		no_ai=True,
		findings=[],
		target="sample.py",
		artifact_type="code",
		modules_ran=["tier0", "code"],
		console=Console(record=True),
	)

	assert delta == 0.0
	assert modules == ["tier0", "code"]


def test_execute_ai_triage_phase_handles_exception(monkeypatch) -> None:
	finding = Finding(
		module="code",
		finding_id="F-2",
		title="finding",
		description="desc",
		severity=Severity.HIGH,
		finding_type=FindingType.SUSPICIOUS_BEHAVIOR,
		confidence=0.9,
	)

	def _raise(*_args, **_kwargs):
		raise RuntimeError("triage unavailable")

	monkeypatch.setattr("suscheck.ai.triage_engine.run_ai_triage", _raise)
	console = Console(record=True)

	delta, modules = execute_ai_triage_phase(
		no_ai=False,
		findings=[finding],
		target="sample.py",
		artifact_type="code",
		modules_ran=["tier0", "code"],
		console=console,
	)

	assert delta == 0.0
	assert modules == ["tier0", "code"]
	assert "ANALYSIS_AI_TRIAGE_FAILED" in console.export_text()


def test_execute_explain_indicator_phase_collects_findings(monkeypatch) -> None:
	def _finding(module: str, fid: str) -> Finding:
		return Finding(
			module=module,
			finding_id=fid,
			title="finding",
			description="desc",
			severity=Severity.LOW,
			finding_type=FindingType.SUSPICIOUS_BEHAVIOR,
			confidence=0.9,
		)

	class _Tier0:
		def check_file(self, _file):
			return SimpleNamespace(findings=[_finding("tier0", "T0-1")])

	class _CodeScanner:
		def scan_file(self, _file):
			return SimpleNamespace(findings=[_finding("code", "C-1")])

	class _Semgrep:
		is_installed = True

		def scan_file(self, _file):
			return SimpleNamespace(findings=[_finding("semgrep", "S-1")])

	monkeypatch.setattr("suscheck.modules.external.engine.Tier0Engine", _Tier0)
	monkeypatch.setattr("suscheck.modules.code.scanner.CodeScanner", _CodeScanner)
	monkeypatch.setattr("suscheck.modules.semgrep_runner.SemgrepRunner", _Semgrep)
	monkeypatch.setattr("suscheck.services.analysis_service.render_findings", lambda _findings: None)

	detection = SimpleNamespace(
		type_mismatch=True,
		mismatch_detail=".txt has script content",
		artifact_type=SimpleNamespace(value="code"),
		is_polyglot=True,
	)

	findings = execute_explain_indicator_phase(
		file="demo.txt",
		detection=detection,
		console=Console(record=True),
	)

	finding_ids = {f.finding_id for f in findings}
	assert "DETECT-MISMATCH" in finding_ids
	assert "DETECT-POLYGLOT" in finding_ids
	assert "T0-1" in finding_ids
	assert "C-1" in finding_ids
	assert "S-1" in finding_ids

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_virustotal_state(tmp_path, monkeypatch):
    """Keep tests off the real VT cache/quota marker and reset per-process VT counters."""
    from suscheck.modules.external import virustotal as vt

    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setattr(vt.VirusTotalClient, "_runtime_rate_limited", False)
    monkeypatch.setattr(vt.VirusTotalClient, "_network_lookups", 0)
    monkeypatch.setattr(vt.VirusTotalClient, "skip_reason", None)
    yield


@pytest.fixture(autouse=True)
def _reset_shadow_dependency_cache():
    """The shadow-dependency lookup cache is process-wide; start every test empty."""
    from suscheck.modules.supply_chain.auditor import reset_shadow_dependency_state

    reset_shadow_dependency_state()
    yield
    reset_shadow_dependency_state()

"""VirusTotal quota protection: answer cache, per-scan budget, daily-quota marker."""

from __future__ import annotations

from suscheck.modules.external import virustotal as vt


class _Resp:
    def __init__(self, status: int, payload: dict | None = None) -> None:
        self.status_code = status
        self._payload = payload or {}
        self.headers: dict = {}

    def json(self) -> dict:
        return self._payload

    def raise_for_status(self) -> None:
        pass


class _Session:
    def __init__(self, responses: list[_Resp]) -> None:
        self.responses = responses
        self.calls = 0
        self.headers: dict = {}

    def get(self, url, timeout):
        self.calls += 1
        return self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]


def _client(monkeypatch, session: _Session) -> vt.VirusTotalClient:
    monkeypatch.setenv("SUSCHECK_VT_KEY", "test-key")
    client = vt.VirusTotalClient()
    client._session = session
    return client


def test_answers_are_cached_including_not_found(monkeypatch):
    session = _Session([_Resp(404)])
    client = _client(monkeypatch, session)
    assert client._make_request("https://vt/files/abc") is None
    assert client._make_request("https://vt/files/abc") is None
    assert session.calls == 1  # second answer came from the cache

    ok = _Session([_Resp(200, {"data": {"id": "x"}})])
    client2 = _client(monkeypatch, ok)
    assert client2._make_request("https://vt/files/def") == {"id": "x"}
    assert vt.VirusTotalClient()._make_request("https://vt/files/def") == {"id": "x"}
    assert ok.calls == 1


def test_per_scan_budget_stops_network_calls(monkeypatch):
    monkeypatch.setenv("SUSCHECK_VT_MAX_LOOKUPS", "2")
    session = _Session([_Resp(404)])
    client = _client(monkeypatch, session)
    for i in range(5):
        client._make_request(f"https://vt/files/{i}")
    assert session.calls == 2
    assert "budget" in (vt.VirusTotalClient.skip_reason or "")


def test_daily_quota_error_is_remembered_across_processes(monkeypatch):
    quota = _Resp(429, {"error": {"code": "QuotaExceededError", "message": "Quota exceeded"}})
    session = _Session([quota])
    client = _client(monkeypatch, session)
    monkeypatch.setattr(vt.time, "sleep", lambda s: (_ for _ in ()).throw(AssertionError("no wait on quota")))
    assert client._make_request("https://vt/files/q1") is None
    assert session.calls == 1

    # "new process": reset in-memory state; the on-disk marker must still stop the call
    vt.VirusTotalClient._runtime_rate_limited = False
    fresh = _Session([_Resp(200, {"data": {}})])
    client2 = _client(monkeypatch, fresh)
    assert client2._make_request("https://vt/files/q2") is None
    assert fresh.calls == 0
    assert "quota" in (vt.VirusTotalClient.skip_reason or "")

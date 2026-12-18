"""AI triage may annotate, but never silently clear high-impact findings (prompt-injection guard)."""

from __future__ import annotations

from suscheck.ai.triage_engine import apply_triage_response
from suscheck.core.finding import Finding, FindingType, Severity


def _finding(fid: str, ftype: FindingType, severity: Severity) -> Finding:
    return Finding(module="code", finding_id=fid, title=fid, description="d",
                   severity=severity, finding_type=ftype, confidence=0.6)


def test_ai_cannot_clear_exfiltration_or_lower_score():
    exfil = _finding("EXFIL-PY-ENV-DUMP-0005", FindingType.DATA_EXFILTRATION, Severity.HIGH)
    url = _finding("NET-URL-0008", FindingType.NETWORK_INDICATOR, Severity.LOW)
    adj = apply_triage_response([exfil, url], {
        "pri_adjustment": -12,
        "findings": [
            {"finding_id": exfil.finding_id, "likely_false_positive": True, "explanation": "test fixture"},
            {"finding_id": url.finding_id, "likely_false_positive": True},
        ],
    })
    assert exfil.ai_false_positive is False
    assert exfil.needs_human_review is True
    assert url.ai_false_positive is True  # low-impact findings can still be cleared
    assert adj == 0.0


def test_ai_can_lower_score_when_only_low_impact_findings():
    b101 = _finding("PYTHON-B101-0003", FindingType.DANGEROUS_FUNCTION, Severity.LOW)
    adj = apply_triage_response([b101], {
        "pri_adjustment": -8,
        "findings": [{"finding_id": b101.finding_id, "likely_false_positive": True}],
    })
    assert b101.ai_false_positive is True
    assert adj == -8.0


def test_ai_can_raise_score():
    exfil = _finding("EXFIL-PY-ENV-DUMP-0005", FindingType.DATA_EXFILTRATION, Severity.HIGH)
    assert apply_triage_response([exfil], {"pri_adjustment": 40, "findings": []}) == 15.0

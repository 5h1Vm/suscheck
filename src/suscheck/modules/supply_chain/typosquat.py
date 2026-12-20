"""Typosquat detection against ranked popularity lists (PyPI and npm).

A name is checked against the REFERENCE_SIZE most-downloaded packages of its ecosystem; any name
on the full popularity list (15k PyPI / 21k npm) is trusted as itself. Lookup uses a
symmetric-delete index, so a check costs a few dictionary lookups, not 1,000 distance computations.

Measured on the OpenSSF malicious-packages names (benchmarks/names/RESULTS.md).
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path

from suscheck.core.finding import Severity

_DATA = Path(__file__).resolve().parents[2] / "data"
REFERENCE_SIZE = 1000
_SPLIT = re.compile(r"[-_./@]+")


def osa_distance(a: str, b: str) -> int:
    """Edit distance where swapping two adjacent letters costs 1 (``reqeusts`` is one typo)."""
    a, b = a.lower(), b.lower()
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def typosquat_distance_ok(name: str, popular: str) -> bool:
    """True if ``name`` is within typo distance of ``popular``: 1 edit for short names, else 2."""
    if name.lower() == popular.lower():
        return False
    limit = 1 if min(len(name), len(popular)) <= 6 else 2
    return osa_distance(name, popular) <= limit


def normalize(name: str, ecosystem: str) -> str:
    name = name.strip().lower()
    return re.sub(r"[-_.]+", "-", name) if ecosystem == "pypi" else name  # PEP 503 for PyPI


def is_family_variant(name: str, ref: str) -> bool:
    """Legitimate siblings, not squats: too short to judge, version digits, one short token, same scope."""
    if min(len(name), len(ref)) < 5:
        return True  # h3/h2, mz/ms, pox/tox: edits on very short names are mostly coincidence
    a = [t for t in _SPLIT.split(name) if t]
    b = [t for t in _SPLIT.split(ref) if t]
    if [t.rstrip("0123456789") for t in a] == [t.rstrip("0123456789") for t in b]:
        # psycopg/psycopg2 and nvidia-...-cu11/-cu12 are families; boto4 vs boto3 is a squat.
        if len(a) > 1 or not (any(c.isdigit() for c in name) and any(c.isdigit() for c in ref)):
            return True
    if len(a) == len(b) > 1:
        diff = [(x, y) for x, y in zip(a, b) if x != y]
        if len(diff) == 1 and max(len(diff[0][0]), len(diff[0][1])) <= 4:
            return True  # mypy-boto3-sqs vs -s3, @types/qs vs @types/ms, httpx-ws vs httpx-sse
    if name.startswith("@") and ref.startswith("@") and name.split("/")[0] == ref.split("/")[0]:
        return True  # one npm scope = one owner publishing siblings
    return False


def _deletes(word: str, depth: int = 2) -> set[str]:
    out = {word}
    for k in range(1, depth + 1):
        if len(word) - k < 1:
            break
        for idx in combinations(range(len(word)), k):
            out.add("".join(c for i, c in enumerate(word) if i not in idx))
    return out


@functools.lru_cache(maxsize=None)
def popular_names(ecosystem: str) -> tuple[str, ...]:
    path = _DATA / f"popular_{ecosystem}.txt"
    if not path.is_file():
        return ()
    lines = path.read_text(encoding="utf-8").splitlines()
    return tuple(dict.fromkeys(normalize(n, ecosystem) for n in lines if n and not n.startswith("#")))


@functools.lru_cache(maxsize=None)
def _index(ecosystem: str) -> tuple[frozenset[str], dict[str, tuple[str, ...]]]:
    names = popular_names(ecosystem)
    index: dict[str, list[str]] = {}
    for ref in names[:REFERENCE_SIZE]:
        for v in _deletes(ref):
            index.setdefault(v, []).append(ref)
    return frozenset(names), {k: tuple(v) for k, v in index.items()}


@dataclass(frozen=True)
class TyposquatMatch:
    name: str
    target: str      # the popular package it imitates
    distance: int    # OSA edit distance (1 or 2)
    rank: int        # target's download rank, 1 = most downloaded


def find_typosquat(name: str, ecosystem: str) -> TyposquatMatch | None:
    """Return the popular package ``name`` imitates, or None. Popular names are never flagged."""
    ecosystem = ecosystem.lower()
    norm = normalize(name, ecosystem)
    known, index = _index(ecosystem)
    if not known or norm in known:
        return None
    candidates: set[str] = set()
    for v in _deletes(norm):
        candidates.update(index.get(v, ()))
    ranks = {n: i for i, n in enumerate(popular_names(ecosystem)[:REFERENCE_SIZE], 1)}
    for ref in sorted(candidates, key=lambda r: ranks[r]):  # most popular target first
        if typosquat_distance_ok(norm, ref) and not is_family_variant(norm, ref):
            return TyposquatMatch(norm, ref, osa_distance(norm, ref), ranks[ref])
    return None


def match_severity(match: TyposquatMatch) -> tuple[Severity, float]:
    """Severity and confidence for a typosquat match.

    Measured on OpenSSF malicious-packages vs popular packages outside the reference set
    (benchmarks/names/RESULTS.md):
      PyPI  distance 1: 716 malicious caught, 84 popular legit names hit (0.60%)
      PyPI  distance 2: 141 malicious caught, 131 popular legit names hit (0.94%)
      npm   distance 1: 118 caught, 57 legit hit (0.28%);  distance 2: 158 caught, 63 legit (0.31%)
    The risk score counts severity points x confidence (HIGH 15, MEDIUM 8, LOW 3), x1.4 for a
    package, so this choice decides how far a lookalike name alone moves the verdict.
    """
    top_target = match.rank <= 500  # squatters aim at the names people type most (express is npm #264)
    if match.distance == 1:
        # ~89% of PyPI distance-1 hits were malicious: real evidence, CAUTION on its own.
        return Severity.HIGH, 0.85 if top_target else 0.7
    # Distance 2 is near a coin flip on PyPI: a hint that adds a few points or completes a
    # correlation with malicious code, never a verdict by itself.
    return (Severity.MEDIUM, 0.5) if top_target else (Severity.LOW, 0.6)

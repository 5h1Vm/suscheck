"""Name-only evaluation of suscheck's typosquat check against OpenSSF malicious-packages.

Uses package NAMES only (directory listing of ossf/malicious-packages); no package code is fetched.
  malicious : every name listed under osv/malicious/{pypi,npm}
  benign    : popular packages ranked below the reference set (hugovk top-pypi, npm-high-impact)
Run:  bash fetch.sh && python eval_names.py [reference-size]   (from benchmarks/names/, suscheck installed)
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from suscheck.modules.supply_chain.typosquat import _deletes as deletes
from suscheck.modules.supply_chain.typosquat import (
    TyposquatMatch,
    is_family_variant,
    match_severity,
    osa_distance,
    typosquat_distance_ok,
)

HERE = Path(__file__).parent / "data"
REF_N = int(sys.argv[1]) if len(sys.argv) > 1 else 1000


def norm(name: str, eco: str) -> str:
    name = name.strip().lower()
    return re.sub(r"[-_.]+", "-", name) if eco == "pypi" else name  # PEP 503



class Matcher:
    """Symmetric-delete index so 200k names x 1000 references stays fast; verified with the real check."""

    def __init__(self, refs: list[str], family_filter: bool = False):
        self.family_filter = family_filter
        self.refs = set(refs)
        self.index: dict[str, set[str]] = {}
        for r in refs:
            for v in deletes(r):
                self.index.setdefault(v, set()).add(r)

    def match(self, name: str) -> str | None:
        if name in self.refs:
            return None
        cands = set()
        for v in deletes(name):
            cands |= self.index.get(v, set())
        for r in sorted(cands):
            if typosquat_distance_ok(name, r) and not (self.family_filter and is_family_variant(name, r)):
                return r
        return None


def load() -> dict[str, dict[str, list[str]]]:
    pypi_top = [norm(r["project"], "pypi") for r in json.load(open(HERE / "top_pypi.json"))["rows"]]
    npm_src = (HERE / "npmhi/package/lib/top-download.js").read_text(encoding="utf-8")
    npm_top = list(dict.fromkeys(re.findall(r"'([^']+)'", npm_src)))
    data = {}
    for eco, top in (("pypi", pypi_top), ("npm", npm_top)):
        mal = {norm(n, eco) for n in (HERE / f"mal_{eco}.txt").read_text(encoding="utf-8").split() if n}
        top_set = set(top)
        data[eco] = {
            "ref": top[:REF_N],
            "benign": top[REF_N:],
            "malicious": sorted(mal - top_set),  # a few names were reclaimed by legitimate owners
        }
    return data


def rate(names: list[str], m: Matcher) -> tuple[int, list[tuple[str, str]]]:
    hits = [(n, r) for n in names if (r := m.match(n))]
    return len(hits), hits


def main() -> None:
    data = load()
    current = Matcher(["requests", "urllib3", "numpy", "pandas", "flask", "django", "fastapi", "pytest",
                       "boto3", "botocore", "matplotlib", "scipy", "scikit-learn", "tensorflow", "pytorch"])  # pre-change list
    report = {"ref_n": REF_N}
    for eco, d in data.items():
        proposed = Matcher(d["ref"], family_filter=True)
        naive = Matcher(d["ref"])
        row = {"malicious": len(d["malicious"]), "benign": len(d["benign"])}
        for label, m in (("current", current if eco == "pypi" else None), ("naive", naive), ("proposed", proposed)):
            if m is None:
                row[label] = None  # suscheck has no npm typosquat check today
                continue
            tp, tp_hits = rate(d["malicious"], m)
            fp, fp_hits = rate(d["benign"], m)
            tiers = {}
            if label == "proposed":
                ranks = {r: i for i, r in enumerate(d["ref"], 1)}
                for kind, hits in (("malicious", tp_hits), ("benign", fp_hits)):
                    for n, r in hits:
                        sev = match_severity(TyposquatMatch(n, r, osa_distance(n, r), ranks[r]))[0].value
                        tiers.setdefault(sev, {"malicious": 0, "benign": 0})[kind] += 1
            row[label] = {"tiers": tiers, "detected": tp, "false_pos": fp, "examples_tp": tp_hits[:12], "examples_fp": fp_hits[:25]}
        report[eco] = row
        p = row["proposed"]
        print(f"{eco}: malicious={row['malicious']} benign={row['benign']}")
        if row["current"]:
            c = row["current"]
            print(f"  current  (15 names): detected {c['detected']} ({c['detected']/row['malicious']:.2%}), "
                  f"false pos {c['false_pos']} ({c['false_pos']/row['benign']:.2%})")
        nv = row["naive"]
        print(f"  naive    (top {REF_N}): detected {nv['detected']} ({nv['detected']/row['malicious']:.2%}), "
              f"false pos {nv['false_pos']} ({nv['false_pos']/row['benign']:.2%})")
        print(f"  filtered (top {REF_N}): detected {p['detected']} ({p['detected']/row['malicious']:.2%}), "
              f"false pos {p['false_pos']} ({p['false_pos']/row['benign']:.2%})")
        for sev, c in sorted(p["tiers"].items()):
            print(f"    {sev:6}: malicious {c['malicious']:5}  benign {c['benign']:4}  "
                  f"(precision {c['malicious'] / max(c['malicious'] + c['benign'], 1):.0%})")
        print("    e.g. caught:", ", ".join(f"{a}->{b}" for a, b in p["examples_tp"][:8]))
        print("    e.g. FP    :", ", ".join(f"{a}->{b}" for a, b in p["examples_fp"][:15]))
    (HERE.parent / f"name_eval_{REF_N}.json").write_text(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()

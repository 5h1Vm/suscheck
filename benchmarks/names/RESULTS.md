# Typosquat check: tested against 224,000 known-malicious package names

Run on 2026-12-20. Reproduce with `bash fetch.sh && python eval_names.py` (needs suscheck installed).

## Data

Package **names** only; no package code was downloaded or run.

| Set | Source | PyPI | npm |
|---|---|---:|---:|
| Malicious | [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages): directory listing only, contents never fetched | 12,223 | 211,969 |
| Reference (what squatters imitate) | Top 1,000 by downloads ([top-pypi-packages](https://hugovk.github.io/top-pypi-packages/), [npm-high-impact](https://github.com/wooorm/npm-high-impact)) | 1,000 | 1,000 |
| Legitimate, held out | Popular packages ranked 1,001+ (14,000 PyPI, 20,637 npm), **not** allow-listed during the test | 14,000 | 20,637 |

The held-out set measures what a user actually meets: a legitimate package that isn't famous. In the shipped tool, all 15,000 PyPI and 21,637 npm popular names are allow-listed and never flagged, so the real false-positive rate on those is 0. The held-out rate below is the honest figure for everything else.

## Results

| Check | PyPI malicious caught | PyPI legit flagged | npm caught | npm legit flagged |
|---|---:|---:|---:|---:|
| Before: 15 hard-coded names, PyPI only | 219 (1.8%) | 13 (0.09%) | no check | – |
| Top-1,000 reference, plain edit distance | 886 (7.3%) | 370 (2.6%) | 365 (0.17%) | 286 (1.4%) |
| **Shipped: top-1,000 + sibling filter** | **862 (7.1%)** | **219 (1.6%)** | **277 (0.13%)** | **122 (0.59%)** |

The sibling filter removes names that are similar for legitimate reasons. It reduced false positives by 41% (PyPI) and 57% (npm), while losing 3% and 24% of detections respectively. It skips:
- very short names (`h3`/`h2`)
- version siblings (`psycopg`/`psycopg2`, `…-cu11`/`-cu12`)
- one short differing part (`mypy-boto3-sqs`/`-s3`, `@types/qs`/`@types/ms`)
- names in the same npm scope (one owner)

### Severity follows the evidence

| Severity | Rule | PyPI precision | npm precision |
|---|---|---:|---:|
| HIGH (0.85 / 0.7) | 1 edit from a top package | **89%** (721 / 87) | 67% (119 / 59) |
| MEDIUM (0.5) | 2 edits from a top-500 package | 62% (125 / 76) | 72% (110 / 42) |
| LOW (0.6) | 2 edits from a top-500 to top-1,000 package | 22% (16 / 56) | 70% (48 / 21) |

Precision here is within these sample sets, not the real-world rate: far more legitimate packages exist than malicious ones. That's why a name alone never goes past CAUTION:
- A HIGH match adds about 18 points (`reqeusts` → 20, `expresss` → 17).
- A MEDIUM or LOW match adds under 6 points unless it combines with malicious code (the *Trojan Package* correlation).

On npm the tiers separate less clearly, because npm squats spread evenly across distances 1 and 2.

## What this shows

- **Most malicious packages aren't typosquats.** Only about 7% of malicious PyPI names and 0.13% of npm names are lookalikes of a top-1,000 package. The rest are dependency-confusion names, random names, or names of their own. A name check is one weak signal. The content analysis (install hooks, exfiltration, obfuscation, correlations) has to catch the rest.
- **This test can't measure content detection.** Malicious packages are removed from the registries once reported, and downloading their archived code safely needs an isolated lab. That's planned as a separate evaluation (see `benchmarks/benign/RESULTS.md`, Limits).
- **Python import names aren't package names** (`import OpenSSL` is `pyopenssl`), so the check runs on package names only, never on PyPI import names found in code. npm `require()` names are package names, so those are checked.

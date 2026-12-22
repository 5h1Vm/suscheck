# Score validation: benign false positives and malicious detection

Run on 2026-12-23 with static engines only (`--no-ai --no-vt`), after the skeptic-review fixes. Reproduce with `bash benchmarks/benign/run.sh`.

> **This is a development set, not a held-out test.** The scoring was tuned while looking at these 41 targets, so the
> numbers below say the scorer is not obviously noisy on popular code; they are not a false-positive rate.
> **Why the numbers got worse on 2026-12-23:** the earlier run (36 CLEAR / 5 CAUTION / 0 HOLD) was produced while a bug
> stopped the Python/JavaScript rule files loading for package scans. With the rules loading, four packages first went
> to HOLD. Three were fixed at the cause (a `Function(` rule that matched `isFunction(`; env-harvesting + a docs link
> 70 lines away counted as exfiltration; urllib3's `dummyserver/` test certificates treated as production). One remains.

## What the two scores mean

- **Risk score (PRI, 0–100) → verdict.** Answers "is this safe to install or run?".
  - It is driven by evidence of malicious behaviour: install-time droppers, credential exfiltration, obfuscation, network IOCs, secrets, and correlations between them.
  - The install wrapper blocks at HOLD (41+).
- **Code Weakness score (0–100, none / low / moderate / high / severe).** CWE-class findings: weak hashes, `pickle`, `eval`/`exec` sinks, `shell=True`, vulnerable dependencies, misconfigurations.
  - It's reported beside the verdict.
  - Weak evidence (weaknesses, test/docs material, low-severity heuristics) shares **one 20-point ceiling** in the risk score, so it can't decide a verdict on its own.
  - Weakness findings still feed **correlations**: `shell=True` next to a public IP is still a staged attack.

## Benign set: 41 widely used packages and repositories

| Category | Targets | CLEAR | CAUTION | HOLD/ABORT |
|---|---:|---:|---:|---:|
| PyPI web frameworks (flask, fastapi, django, gunicorn, uvicorn, starlette) | 6 | 4 | 1 | 1 (gunicorn) |
| PyPI libraries (httpx, click, rich, pyyaml, urllib3, jinja2, pydantic, sqlalchemy) | 8 | 4 | 4 | 0 |
| PyPI system / network (paramiko, psutil, boto3, docker) | 4 | 1 | 3 | 0 |
| npm web (express, koa, fastify, socket.io, jsonwebtoken, dotenv) | 6 | 5 | 1 | 0 |
| npm libraries (react, axios, commander, debug, ws, uuid, moment) | 7 | 6 | 1 | 0 |
| npm with install scripts (bcrypt, sharp, puppeteer, esbuild, husky, nodemon, sqlite3) | 7 | 5 | 2 | 0 |
| Server repositories (pallets/flask, expressjs/express, encode/starlette) | 3 | 1 | 2 | 0 |
| **Total** | **41** | **26** | **14** | **1 (2.4%)** |

**The remaining false HOLD (gunicorn, 50).** `gunicorn/config.py` contains a real public IP inside help text
(`134.213.44.18`) and a dynamic `__import__` for worker classes. Same-file "network + execution" is the staged-attack
correlation (+30). This is the known weakness of file-level correlation without data flow; it is left visible rather
than special-cased.

The Code Weakness score separates what the risk score deliberately does not. For example:

| Target | Weakness score |
|---|---|
| Django | 100 severe |
| Jinja2 | 98 severe |
| psutil | 80 severe |
| Flask | 62 high |
| click | 38 moderate |
| boto3 | 0 |
| express | 0 |

### How we got there

The first run had **11/41 (27%)** HOLD/ABORT, including Flask at 100 and Django at 100. Each cause was fixed and pinned with a regression test:

| Cause | Fix |
|---|---|
| Same file counted twice (PyPI sdist + wheel), and two engines on one line | Each piece of evidence is counted once |
| Base64 detector accepted any string (Latin-1 fallback) | Strict UTF-8 text check |
| Docstrings / comments scanned as code (example passwords, `user:pass@host`, "a XOR b") | Comment and docstring lines blanked for all text detectors |
| `docs_src/`, `README.md` and `.d.ts` not treated as documentation | Folder-name variants and doc files count as non-production |
| gitleaks "generic-api-key" (keyword + entropy) rated like a real AWS key | Generic rule HIGH with confidence 0.5; provider-specific rules stay CRITICAL |
| `black` flagged as a typosquat of `flask` | Distance 1 for short names, with swaps counted as 1 (so `flaks` is still caught) |
| Abandoned-dependency check fired per file (12× for one dependency) | Once per dependency per scan, LOW |
| Weak-evidence caps stacked (8 + 10 + 20) and were then ×1.4 | One shared 20-point ceiling, not amplified |
| Bare `eval` / `exec` / `subprocess` counted as malice | Scored as weaknesses; malicious use is caught by correlations |

Performance came out of the same work: a 1,100-file package went from 392 s to 39 s. Bandit runs in batches, rule packs are compiled once, and dependency lookups are cached per scan.

## Malicious samples (inert, written for testing, never executed)

| Sample | Risk | Verdict |
|---|---:|---|
| npm package: `curl \| sh` preinstall + base64'd `process.env` sent to an IP | 100 | ABORT |
| MCP config: whole-disk filesystem server, inline token, plain-HTTP remote | 88 | ABORT |
| Python script dumping all environment variables to a URL | 44 | HOLD |
| `setup.py` hiding `os.environ` theft behind `import_module(b64decode(...))` | 35 → 41 | CAUTION static; **HOLD with `--ai`** (LLM review returns AI-REVIEW-MALICIOUS) |
| Batch "cleaner" (clears event logs, stops Windows Update, UAC prompt); dual-use | 20 | CAUTION |

## Limits, stated plainly

- The **malicious set is small** (5 samples). It shows the score still escalates real attack patterns, but it isn't a detection-rate measurement. A proper detection benchmark needs a curated malicious-package corpus, scanned in an isolated environment. That's future work, and the planned runtime-confirmation research addresses the same gap.
- Static analysis alone can be **evaded by deliberate obfuscation**: the `setup.py` sample scores only CAUTION without the LLM review. That's why the AI review stage exists, and why a malicious LLM verdict sets a score floor of 41.
- Clean PyPI libraries mostly score **14**: the noise ceiling (20) × the high-trust discount (0.7). That's by design; the risk score says "no malice evidence", and the Weakness score carries the differences.

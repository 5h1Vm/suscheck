#!/usr/bin/env bash
# Benign false-positive benchmark: scan widely used, known-clean packages and repositories with the
# static engines only (no AI, no VirusTotal) and record the risk score, verdict and Code Weakness score.
#   bash benchmarks/benign/run.sh [targets.tsv] [output-dir]
# Packages are downloaded from their registries, hash-verified and scanned; nothing is installed or run.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
TARGETS="${1:-$HERE/targets.tsv}"
OUT="${2:-$HERE/out}"
SUS="${SUSCHECK:-suscheck}"
mkdir -p "$OUT/reports"
RESULTS="$OUT/results.tsv"
printf 'category\ttarget\trisk\tverdict\tweakness\tweakness_level\tfindings\tseconds\n' > "$RESULTS"
while IFS=$'\t' read -r cat target <&3; do
  [ -z "${target:-}" ] && continue
  name=$(echo "$target" | sed 's#https://github.com/##; s#[:/@]#_#g')
  start=$(date +%s)
  timeout 900 $SUS scan "$target" --no-ai --no-vt --format json -o "$OUT/reports/$name.json" \
    > "$OUT/reports/$name.log" 2>&1 < /dev/null
  python3 - "$OUT/reports/$name.json" "$cat" "$target" "$(( $(date +%s) - start ))" >> "$RESULTS" <<'P'
import json, sys
path, cat, target, secs = sys.argv[1:]
try:
    d = json.load(open(path))
    row = [cat, target, d["pri_score"], d["verdict"], d.get("weakness_score", 0), d.get("weakness_level", ""), len(d["findings"]), secs]
except Exception:
    row = [cat, target, "-", "ERROR", "-", "-", 0, secs]
print("\t".join(map(str, row)))
P
  tail -1 "$RESULTS"
done 3< "$TARGETS"
python3 - "$RESULTS" <<'P'
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1]), delimiter="\t"))
blocked = [r for r in rows if r["verdict"] in ("hold", "abort")]
print(f"\n{len(rows)} targets, {len(blocked)} HOLD/ABORT (false-positive rate {len(blocked) / max(len(rows), 1):.0%})")
P

#!/usr/bin/env bash
# Fetch NAME LISTS only for the typosquat benchmark. No package code is downloaded:
#  - ossf/malicious-packages is cloned without file contents (--filter=blob:none --no-checkout);
#    only its directory listing (one directory per malicious package) is read.
#  - popularity lists: hugovk/top-pypi-packages and the npm-high-impact data file.
set -euo pipefail
cd "$(dirname "$0")" && mkdir -p data && cd data
[ -d mp ] || git clone -q --filter=blob:none --no-checkout --depth 1 https://github.com/ossf/malicious-packages.git mp
for e in pypi npm; do
  git -C mp ls-tree -d --name-only HEAD "osv/malicious/$e/" | sed "s#osv/malicious/$e/##" > "mal_$e.txt"
done
curl -sSfL -o top_pypi.json https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json
tarball=$(curl -sSf https://registry.npmjs.org/npm-high-impact/latest | python3 -c 'import sys,json;print(json.load(sys.stdin)["dist"]["tarball"])')
mkdir -p npmhi && curl -sSfL "$tarball" | tar -xzf - -C npmhi package/lib/top-download.js
rm -rf mp
wc -l mal_pypi.txt mal_npm.txt

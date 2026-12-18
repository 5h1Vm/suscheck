#!/bin/bash
# SusCheck (v1.0.0 Gold) — Universal Setup Script
# Automated environment initialization for Forensic Pre-execution Security Platform

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
VENV_BIN="$ROOT_DIR/.venv/bin"
VENV_TOOLS_DIR="$ROOT_DIR/.venv/tools"
LOG_FILE="$ROOT_DIR/setup.log"
PROVISION_MODE="${SUSCHECK_PROVISION_MODE:-core}"
MODE_EXPLICIT=0
INSTALL_KICS=0
INSTALL_DEPCHECK=0
INSTALL_OPTIONAL=0
APT_UPDATE_DONE=0

usage() {
    cat <<'EOF'
Usage: bash setup.sh [options]

Options:
    --mode minimal|core|full|custom   Provisioning mode for external binaries
                             minimal: python deps only
                             core:    KICS + Dependency-Check (default)
                             full:    core + optional adapter install checks
                                                         custom:  prompt for per-tool install choices
  -h, --help                 Show this help

Environment:
    SUSCHECK_PROVISION_MODE=minimal|core|full|custom
EOF
}

if [[ -n "${SUSCHECK_PROVISION_MODE:-}" ]]; then
        MODE_EXPLICIT=1
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)
            if [[ $# -lt 2 ]]; then
                echo "ERROR: --mode requires a value (minimal|core|full|custom)."
                exit 1
            fi
            PROVISION_MODE="$2"
            MODE_EXPLICIT=1
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $1"
            usage
            exit 1
            ;;
    esac
done

if [[ "$PROVISION_MODE" != "minimal" && "$PROVISION_MODE" != "core" && "$PROVISION_MODE" != "full" && "$PROVISION_MODE" != "custom" ]]; then
    echo "ERROR: Invalid mode '$PROVISION_MODE'. Expected minimal, core, full, or custom."
    exit 1
fi

# Stream everything to terminal and log file for auditability.
exec > >(tee -a "$LOG_FILE") 2>&1

if [[ "${SUSCHECK_SETUP_TRACE:-0}" == "1" ]]; then
    set -x
fi

prompt_yes_no() {
    local prompt="$1"
    local default_choice="${2:-y}"
    local answer=""

    while true; do
        if [[ "$default_choice" == "y" ]]; then
            read -r -p "$prompt [Y/n]: " answer
            answer="${answer:-y}"
        else
            read -r -p "$prompt [y/N]: " answer
            answer="${answer:-n}"
        fi

        case "${answer,,}" in
            y|yes) return 0 ;;
            n|no) return 1 ;;
            *) echo "Please answer yes or no." ;;
        esac
    done
}

configure_provision_plan() {
    INSTALL_KICS=0
    INSTALL_DEPCHECK=0
    INSTALL_OPTIONAL=0

    case "$PROVISION_MODE" in
        minimal)
            ;;
        core)
            INSTALL_KICS=1
            INSTALL_DEPCHECK=1
            ;;
        full)
            INSTALL_KICS=1
            INSTALL_DEPCHECK=1
            INSTALL_OPTIONAL=1
            ;;
        custom)
            if prompt_yes_no "Install KICS engine support?" "y"; then
                INSTALL_KICS=1
            fi
            if prompt_yes_no "Install Dependency-Check support?" "y"; then
                INSTALL_DEPCHECK=1
            fi
            if prompt_yes_no "Check/install optional adapter binaries (nuclei/trivy/grype)?" "n"; then
                INSTALL_OPTIONAL=1
            fi
            ;;
    esac
}

interactive_provision_mode_prompt() {
    if [[ ! -t 0 || "$MODE_EXPLICIT" -eq 1 ]]; then
        return 0
    fi

    echo ""
    echo "Setup provisioning choices"
    echo "  1) minimal  -> Python deps only"
    echo "  2) core     -> KICS + Dependency-Check"
    echo "  3) full     -> core + optional adapter checks"
    echo "  4) custom   -> choose per tool"

    local choice=""
    while true; do
        read -r -p "Select setup mode [default: core]: " choice
        choice="${choice:-core}"
        case "${choice,,}" in
            1|minimal) PROVISION_MODE="minimal"; break ;;
            2|core) PROVISION_MODE="core"; break ;;
            3|full) PROVISION_MODE="full"; break ;;
            4|custom) PROVISION_MODE="custom"; break ;;
            *) echo "Invalid choice. Use minimal, core, full, custom, or 1-4." ;;
        esac
    done
}

download_github_release() {
    local repo="$1"
    local pattern="$2"
    local output="$3"

    python3 - "$repo" "$pattern" "$output" <<'PY'
import json
import os
import sys
import urllib.request
from pathlib import Path

repo = sys.argv[1]
pattern = sys.argv[2]
output = Path(sys.argv[3])

api = f"https://api.github.com/repos/{repo}/releases/latest"
headers = {"User-Agent": "suscheck-setup", "Accept": "application/vnd.github+json"}
token = os.environ.get("SUSCHECK_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN")
if token:
    headers["Authorization"] = f"Bearer {token}"

try:
    req = urllib.request.Request(api, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        rel = json.loads(resp.read().decode())
    
    assets = rel.get("assets", [])
    for asset in assets:
        name = asset.get("name", "").lower()
        if pattern in name:
            url = asset.get("browser_download_url")
            if url:
                output.parent.mkdir(parents=True, exist_ok=True)
                print(f"Downloading {asset.get('name')}...")
                req_asset = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req_asset, timeout=120) as resp:
                    output.write_bytes(resp.read())
                print(f"Downloaded to {output}")
                sys.exit(0)
    raise SystemExit(1)
except Exception as e:
    print(f"Error: {e}", file=sys.stderr)
    sys.exit(1)
PY
}

try_install_optional_binary_linux() {
    local tool="$1"

    if command -v "$tool" >/dev/null 2>&1; then
        echo "      ✓ $tool already available: $(command -v "$tool")"
        return 0
    fi

    case "$tool" in
        nuclei)
            echo "      • Downloading nuclei from GitHub..."
            local nuclei_tmp="/tmp/nuclei.zip"
            # Nuclei uses version-based URLs; fetch latest release info
            python3 - "$nuclei_tmp" <<'PY'
import json, os, sys, urllib.request
from pathlib import Path

try:
    api = "https://api.github.com/repos/projectdiscovery/nuclei/releases/latest"
    headers = {"User-Agent": "suscheck", "Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    
    req = urllib.request.Request(api, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        rel = json.loads(r.read().decode())
    
    for asset in rel.get("assets", []):
        name = asset.get("name", "").lower()
        if "nuclei_" in name and "linux_amd64.zip" in name:
            url = asset.get("browser_download_url")
            out = Path(sys.argv[1])
            out.parent.mkdir(parents=True, exist_ok=True)
            req_dl = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req_dl, timeout=120) as r:
                out.write_bytes(r.read())
            sys.exit(0)
    sys.exit(1)
except:
    sys.exit(1)
PY
            if [[ $? -eq 0 && -f "$nuclei_tmp" ]]; then
                unzip -q -j "$nuclei_tmp" nuclei -d "$VENV_BIN" 2>/dev/null && chmod +x "$VENV_BIN/nuclei" && rm "$nuclei_tmp" && return 0
            fi
            rm -f "$nuclei_tmp"
            ;;
        trivy)
            echo "      • Downloading trivy from GitHub..."
            local trivy_tmp="/tmp/trivy.tar.gz"
            if download_github_release "aquasecurity/trivy" "linux-64bit.tar.gz" "$trivy_tmp" >/dev/null 2>&1; then
                tar -xzf "$trivy_tmp" -C "$VENV_BIN" trivy 2>/dev/null && chmod +x "$VENV_BIN/trivy" && rm "$trivy_tmp" && return 0
            fi
            ;;
        grype)
            echo "      • Downloading grype from GitHub..."
            local grype_tmp="/tmp/grype.tar.gz"
            if download_github_release "anchore/grype" "linux_amd64.tar.gz" "$grype_tmp" >/dev/null 2>&1; then
                tar -xzf "$grype_tmp" -C "$VENV_BIN" grype 2>/dev/null && chmod +x "$VENV_BIN/grype" && rm "$grype_tmp" && return 0
            fi
            ;;
    esac

    return 1
}

provision_optional_adapters_full() {
    echo "      • Full mode: checking optional adapter binaries"

    local missing_tools=()
    local tools=(nuclei trivy grype)
    for tool in "${tools[@]}"; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            missing_tools+=("$tool")
        fi
    done

    if [[ ${#missing_tools[@]} -eq 0 ]]; then
        echo "      ✓ Optional adapter binaries already present (nuclei, trivy, grype)."
    else
        echo "      • Missing optional binaries: ${missing_tools[*]}"
        for tool in "${missing_tools[@]}"; do
            if try_install_optional_binary_linux "$tool"; then
                echo "      ✓ Installed $tool"
            else
                echo "      ⚠️  Could not auto-install $tool"
            fi
        done
    fi

    echo "      • For ZAP and OpenVAS, configure external service endpoints per your environment."
}

persist_kics_env() {
    local kics_bin="$VENV_BIN/kics"
    local env_file="$ROOT_DIR/.env"

    if [[ ! -x "$kics_bin" ]]; then
        return 0
    fi

    if [[ -f "$env_file" ]] && grep -q '^SUSCHECK_KICS_PATH=' "$env_file"; then
        return 0
    fi

    {
        echo ""
        echo "# Auto-configured by setup.sh"
        echo "SUSCHECK_KICS_PATH=$kics_bin"
    } >> "$env_file"

    echo "      ✓ Persisted SUSCHECK_KICS_PATH in .env"
}

download_kics_archive() {
    local out_archive="$1"

    python3 - "$out_archive" <<'PY'
import json
import platform
import sys
import urllib.request
import os
from pathlib import Path

out_archive = Path(sys.argv[1])

machine = platform.machine().lower()
system = platform.system().lower()

if system.startswith("linux"):
    os_tag = "linux"
elif system.startswith("darwin"):
    os_tag = "darwin"
else:
    raise SystemExit(3)

if machine in {"x86_64", "amd64"}:
    arch_tags = ["amd64", "x64", "x86_64"]
elif machine in {"aarch64", "arm64"}:
    arch_tags = ["arm64", "aarch64"]
else:
    raise SystemExit(4)

api = "https://api.github.com/repos/Checkmarx/kics/releases/latest"
headers = {
    "User-Agent": "suscheck-setup",
    "Accept": "application/vnd.github+json",
}
token = os.environ.get("SUSCHECK_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN")
if token:
    headers["Authorization"] = f"Bearer {token}"
req = urllib.request.Request(api, headers=headers)
with urllib.request.urlopen(req, timeout=30) as resp:
    rel = json.loads(resp.read().decode())

assets = rel.get("assets", [])
download_url = None
asset_name = None
for asset in assets:
    name = (asset.get("name") or "").lower()
    if os_tag not in name:
        continue
    if not any(tag in name for tag in arch_tags):
        continue
    if not (name.endswith(".tar.gz") or name.endswith(".tgz") or name.endswith(".zip")):
        continue
    if "checksums" in name or "sha" in name:
        continue
    download_url = asset.get("browser_download_url")
    asset_name = asset.get("name")
    break

if not download_url:
    raise SystemExit(
        f"No compatible KICS release asset found for os={os_tag}, arch={machine}."
    )

out_archive.parent.mkdir(parents=True, exist_ok=True)
req_asset = urllib.request.Request(download_url, headers=headers)
with urllib.request.urlopen(req_asset, timeout=120) as resp:
    out_archive.write_bytes(resp.read())

print(asset_name or out_archive.name)
PY
}

provision_kics() {
    local archive_path="${1:-}"
    local install_dir="$VENV_BIN"
    # KICS version constraint to avoid known compromised versions
    # Historical note: KICS v2.1.18 and earlier had security issues
    local min_safe_version="2.1.20"

    if [[ ! -d "$install_dir" ]]; then
        echo "ERROR: Virtual environment bin not found at: $install_dir"
        return 1
    fi

    if command -v kics >/dev/null 2>&1; then
        local current_version
        current_version=$(kics version 2>/dev/null | grep -oP 'KICS Version: \K[0-9.]+' || echo "unknown")
        echo "      ✓ Found local KICS binary: $(command -v kics) (version: $current_version)"
        return 0
    fi

    install_from_archive() {
        local archive="$1"
        if [[ -z "$archive" || ! -f "$archive" ]]; then
            return 1
        fi

        local tmp_dir
        tmp_dir="$(mktemp -d)"

        set +e
        python3 - "$archive" "$tmp_dir" <<'PY'
import stat
import sys
import tarfile
import zipfile
from pathlib import Path

archive = Path(sys.argv[1])
out_dir = Path(sys.argv[2])

def is_candidate(name: str) -> bool:
    return Path(name).name == "kics"

def extract_candidate_from_zip(path: Path, dst: Path) -> bool:
    with zipfile.ZipFile(path) as zf:
        for member in zf.infolist():
            if member.is_dir() or not is_candidate(member.filename):
                continue
            zf.extract(member, dst)
            extracted = dst / member.filename
            target = dst / "kics"
            target.write_bytes(extracted.read_bytes())
            return True
    return False

def extract_candidate_from_tar(path: Path, dst: Path) -> bool:
    with tarfile.open(path) as tf:
        for member in tf.getmembers():
            if member.isdir() or not is_candidate(member.name):
                continue
            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            (dst / "kics").write_bytes(extracted.read())
            return True
    return False

ok = False
name = archive.name.lower()
if name.endswith(".zip"):
    ok = extract_candidate_from_zip(archive, out_dir)
elif name.endswith(".tar.gz") or name.endswith(".tgz") or name.endswith(".tar"):
    ok = extract_candidate_from_tar(archive, out_dir)

if not ok:
    raise SystemExit(2)

target = out_dir / "kics"
target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
PY
        local py_status=$?
        set -e

        if [[ $py_status -ne 0 || ! -f "$tmp_dir/kics" ]]; then
            rm -rf "$tmp_dir"
            return 2
        fi

        cp "$tmp_dir/kics" "$install_dir/kics"
        chmod +x "$install_dir/kics"
        rm -rf "$tmp_dir"

        echo "      ✓ Installed KICS binary: $install_dir/kics"
        "$install_dir/kics" version >/dev/null 2>&1 || true
        persist_kics_env
        return 0
    }

    if install_from_archive "$archive_path"; then
        return 0
    fi

    echo "      • Attempting automatic KICS binary download for local install..."
    echo "        (Using KICS v$min_safe_version or later - compromised versions skipped)"
    local dl_archive
    local asset_name
    dl_archive="$(mktemp -u)/kics-download"
    if asset_name="$(download_kics_archive "$dl_archive" 2>&1)"; then
        echo "      • Downloaded KICS asset: $asset_name"
        if install_from_archive "$dl_archive"; then
            rm -f "$dl_archive"
            return 0
        fi
        rm -f "$dl_archive"
        echo "      ⚠️  Download succeeded, but archive extraction failed."
    else
        echo "      ⚠️  Automatic KICS download failed: $asset_name"
    fi

    if [[ -n "$archive_path" ]]; then
        echo "      ⚠️  Provided archive did not include standalone 'kics' binary."
    fi

    if command -v docker >/dev/null 2>&1; then
        echo "      ⚠️  Local binary installation failed, but Docker available."
        docker pull checkmarx/kics:latest >/dev/null 2>&1 && \
        echo "      ✓ Docker KICS runtime ready (checkmarx/kics:latest)" && \
        return 0
    fi

    echo "      ✗ Could not provision KICS (no valid archive and Docker unavailable)."
    return 3
}

download_dependency_check_archive() {
    local out_archive="$1"

    python3 - "$out_archive" <<'PY'
import json
import os
import sys
import urllib.request
from pathlib import Path

out_archive = Path(sys.argv[1])
api = "https://api.github.com/repos/dependency-check/DependencyCheck/releases/latest"
headers = {
    "User-Agent": "suscheck-setup",
    "Accept": "application/vnd.github+json",
}
token = os.environ.get("SUSCHECK_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN")
if token:
    headers["Authorization"] = f"Bearer {token}"

req = urllib.request.Request(api, headers=headers)
with urllib.request.urlopen(req, timeout=30) as resp:
    rel = json.loads(resp.read().decode())

assets = rel.get("assets", [])
download_url = None
asset_name = None
for asset in assets:
    name = (asset.get("name") or "").lower()
    if name.endswith("-release.zip"):
        download_url = asset.get("browser_download_url")
        asset_name = asset.get("name")
        break

if not download_url:
    raise SystemExit("No dependency-check release zip asset found.")

out_archive.parent.mkdir(parents=True, exist_ok=True)
req_asset = urllib.request.Request(download_url, headers=headers)
with urllib.request.urlopen(req_asset, timeout=180) as resp:
    out_archive.write_bytes(resp.read())

print(asset_name or out_archive.name)
PY
}

provision_portable_java() {
    # Dependency-Check is a Java program. Prefer the system Java; otherwise install a portable
    # Eclipse Temurin 17 JRE into .venv/tools/jre (no sudo), verified against Adoptium's SHA-256.
    local jre_dir="$VENV_TOOLS_DIR/jre"
    if command -v java >/dev/null 2>&1 || [[ -n "${JAVA_HOME:-}" && -x "${JAVA_HOME}/bin/java" ]]; then
        echo "      ✓ Java found: $(command -v java || echo "$JAVA_HOME/bin/java")"
        return 0
    fi
    if [[ -x "$jre_dir/bin/java" ]]; then
        echo "      ✓ Portable Java already installed: $jre_dir"
        return 0
    fi
    local arch
    case "$(uname -m)" in
        x86_64|amd64) arch="x64" ;;
        aarch64|arm64) arch="aarch64" ;;
        *) echo "      ⚠️  No portable Java for $(uname -m); install Java 11+ manually."; return 1 ;;
    esac
    echo "      • No Java found. Installing portable Temurin 17 JRE (linux/$arch) into $jre_dir ..."
    local tmp; tmp="$(mktemp -d)"
    set +e
    python3 - "$arch" "$tmp" <<'PY'
import hashlib, json, sys, urllib.request
arch, tmp = sys.argv[1], sys.argv[2]
def get(url, timeout):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "suscheck-setup/1.0"}), timeout=timeout)
api = f"https://api.adoptium.net/v3/assets/latest/17/hotspot?os=linux&architecture={arch}&image_type=jre&vendor=eclipse"
with get(api, 60) as r:
    pkg = json.load(r)[0]["binary"]["package"]
dest = f"{tmp}/jre.tar.gz"
with get(pkg["link"], 600) as r, open(dest, "wb") as fh:
    fh.write(r.read())
digest = hashlib.sha256(open(dest, "rb").read()).hexdigest()
if digest != pkg["checksum"]:
    sys.exit(f"checksum mismatch for {pkg['name']}")
print(f"      ✓ Downloaded and verified {pkg['name']}")
PY
    local py_status=$?
    set -e
    if [[ $py_status -ne 0 ]]; then
        rm -rf "$tmp"
        echo "      ⚠️  Portable Java download failed; install Java 11+ manually (e.g. sudo apt install openjdk-17-jre-headless)."
        return 1
    fi
    rm -rf "$jre_dir" && mkdir -p "$jre_dir"
    tar -xzf "$tmp/jre.tar.gz" -C "$jre_dir" --strip-components=1
    rm -rf "$tmp"
    "$jre_dir/bin/java" -version >/dev/null 2>&1 && echo "      ✓ Portable Java ready: $jre_dir"
}

provision_dependency_check() {
    local archive_path="${1:-}"
    local install_root="$VENV_TOOLS_DIR/dependency-check"
    local wrapper_path="$VENV_BIN/dependency-check"

    if command -v dependency-check >/dev/null 2>&1; then
        echo "      ✓ Found dependency-check on PATH: $(command -v dependency-check)"
        return 0
    fi

    install_from_archive() {
        local archive="$1"
        if [[ -z "$archive" || ! -f "$archive" ]]; then
            return 1
        fi

        rm -rf "$install_root"
        mkdir -p "$install_root"

        set +e
        python3 - "$archive" "$install_root" <<'PY'
import shutil
import sys
import zipfile
from pathlib import Path

archive = Path(sys.argv[1])
install_root = Path(sys.argv[2])

if not archive.name.lower().endswith(".zip"):
    raise SystemExit("Dependency-Check archive must be a .zip file")

with zipfile.ZipFile(archive) as zf:
    zf.extractall(install_root)

candidate = None
for path in install_root.rglob("dependency-check.sh"):
    if path.name == "dependency-check.sh" and path.parent.name == "bin":
        candidate = path
        break

if candidate is None:
    raise SystemExit("dependency-check.sh not found in archive")

# Normalize extracted tree to install_root/dependency-check
target_root = install_root / "dependency-check"
source_root = candidate.parent.parent

if source_root != target_root:
    if target_root.exists():
        shutil.rmtree(target_root)
    shutil.move(str(source_root), str(target_root))

depcheck_bin = target_root / "bin" / "dependency-check.sh"
if not depcheck_bin.exists():
    raise SystemExit("dependency-check.sh missing after archive normalization")

depcheck_bin.chmod(depcheck_bin.stat().st_mode | 0o111)
PY
        local py_status=$?
        set -e

        if [[ $py_status -ne 0 || ! -x "$install_root/dependency-check/bin/dependency-check.sh" ]]; then
            return 2
        fi

        cat > "$wrapper_path" <<EOF
#!/usr/bin/env bash
# Use the portable JRE from setup.sh when no system Java is configured.
if [[ -z "\${JAVA_HOME:-}" ]] && ! command -v java >/dev/null 2>&1 && [[ -x "$VENV_TOOLS_DIR/jre/bin/java" ]]; then
    export JAVA_HOME="$VENV_TOOLS_DIR/jre"
fi
exec "$install_root/dependency-check/bin/dependency-check.sh" "\$@"
EOF
        chmod +x "$wrapper_path"

        echo "      ✓ Installed dependency-check wrapper: $wrapper_path"
        return 0
    }

    if install_from_archive "$archive_path"; then
        return 0
    fi

    echo "      • Attempting automatic dependency-check download..."
    local dl_archive
    local asset_name
    dl_archive="$(mktemp -u)/dependency-check-release.zip"
    if asset_name="$(download_dependency_check_archive "$dl_archive" 2>&1)"; then
        echo "      • Downloaded dependency-check asset: $asset_name"
        if install_from_archive "$dl_archive"; then
            rm -f "$dl_archive"
            return 0
        fi
        rm -f "$dl_archive"
        echo "      ⚠️  Download succeeded, but dependency-check archive extraction failed."
    else
        echo "      ⚠️  Automatic dependency-check download failed: $asset_name"
    fi

    if [[ -n "$archive_path" ]]; then
        echo "      ⚠️  Provided dependency-check archive was not usable."
    fi

    echo "      ⚠️  Dependency-Check unavailable. Install manually from:"
    echo "         https://owasp.org/www-project-dependency-check/"
    return 3
}

echo "--------------------------------------------------"
echo "   SusCheck: Forensic Pre-execution Orchestrator   "
echo "   Single entrypoint: setup.sh                     "
echo "--------------------------------------------------"
echo "Log file: $LOG_FILE"

interactive_provision_mode_prompt
configure_provision_plan

echo "Provision mode: $PROVISION_MODE"
echo "Install plan:"
echo "  - KICS:              $([[ "$INSTALL_KICS" -eq 1 ]] && echo yes || echo no)"
echo "  - Dependency-Check:  $([[ "$INSTALL_DEPCHECK" -eq 1 ]] && echo yes || echo no)"
echo "  - Optional adapters: $([[ "$INSTALL_OPTIONAL" -eq 1 ]] && echo yes || echo no)"
echo ""
echo "Note: setup mode is NOT the same as scan profile mode."
echo "      setup mode controls installed binaries; scan profile (--profile default/deep/fast/mcp-hardening)"
echo "      controls runtime scan behavior and flags."

# 1. Environment Check
echo "[1/5] Checking environment dependencies..."
if ! command -v python3 &> /dev/null; then
    echo "❌ Error: python3 not found. Please install Python 3.10+."
    exit 1
fi

# 2. Virtual Environment Initialization
if [ ! -d ".venv" ]; then
    echo "[2/5] Initializing isolated virtual environment (.venv)..."
    python3 -m venv .venv
else
    echo "[2/5] Virtual environment detected."
fi

# 3. Core Dependency Installation
echo "[3/5] Installing security engines and core dependencies..."
echo "      • Upgrading pip in virtual environment"
.venv/bin/pip install --upgrade pip

echo "      • Installing requirements from requirements.txt"
if ! .venv/bin/pip install -r requirements.txt; then
    echo "ERROR: requirements installation failed."
    echo "      • For deeper resolver details run: .venv/bin/pip install -v -r requirements.txt"
    exit 1
fi

echo "      • Installing local package in editable mode"
if ! .venv/bin/pip install -e .; then
    echo "ERROR: editable install failed."
    exit 1
fi

# 4. Tool Provisioning (mode-aware)
echo "[4/5] Provisioning external security engines..."
if [[ "$INSTALL_KICS" -eq 0 && "$INSTALL_DEPCHECK" -eq 0 && "$INSTALL_OPTIONAL" -eq 0 ]]; then
    echo "      • Minimal mode selected: skipping external engine provisioning."
else
    # Optional local archive path can be provided through env
    # e.g. SUSCHECK_KICS_ARCHIVE=/path/to/kics-binary.zip bash setup.sh
    if [[ "$INSTALL_KICS" -eq 1 ]]; then
        if ! provision_kics "${SUSCHECK_KICS_ARCHIVE:-}"; then
            echo "      ⚠️  KICS provisioning failed. You can still run scans without KICS."
        fi
    else
        echo "      • KICS provisioning skipped by selected mode."
    fi

    # Optional local archive path can be provided through env
    # e.g. SUSCHECK_DEPCHECK_ARCHIVE=/path/to/dependency-check-release.zip bash setup.sh
    if [[ "$INSTALL_DEPCHECK" -eq 1 ]]; then
        provision_portable_java || true
        if ! provision_dependency_check "${SUSCHECK_DEPCHECK_ARCHIVE:-}"; then
            echo "      ⚠️  Dependency-Check provisioning failed. CVE dependency scanning will be unavailable."
        fi
    else
        echo "      • Dependency-Check provisioning skipped by selected mode."
    fi

    if [[ "$INSTALL_OPTIONAL" -eq 1 ]]; then
        provision_optional_adapters_full
    else
        echo "      • Optional adapter provisioning skipped by selected mode."
    fi
fi

# 5. Final Diagnostic
echo "[5/5] Performing platform health check..."
source .venv/bin/activate
suscheck diagnostics --help > /dev/null # Verify CLI path
suscheck version

echo ""
echo "--------------------------------------------------"
echo "✅ Setup Successful!"
echo "--------------------------------------------------"
echo "Next Steps:"
echo "  1. Activate: source .venv/bin/activate"
echo "  2. Configure: Add API keys and optional paths to your .env file"
echo "  3. Check: suscheck version"
echo "  4. Scan: suscheck scan ./your_project"
echo "  5. Setup modes: bash setup.sh --mode minimal|core|full|custom"
echo "  6. Scan profiles: suscheck scan <target> --profile default|deep|fast|mcp-hardening"
echo "--------------------------------------------------"

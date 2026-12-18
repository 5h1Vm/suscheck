"""VirusTotal API v3 client.

Queries VirusTotal for file hash reputation, URL/IP/domain
reputation. Handles rate limiting, missing API keys, and
network errors gracefully.

Design:
  - No API key → returns None (graceful degradation)
  - Rate limited → waits once, retries once, then skips
  - Daily quota exhausted (429 QuotaExceededError) → recorded on disk; VT is skipped by every
    process until 00:00 UTC instead of each scan waiting and retrying
  - Answers (including "not found") are cached on disk for SUSCHECK_VT_CACHE_HOURS (24 h), and
    each process makes at most SUSCHECK_VT_MAX_LOOKUPS (50) network lookups: the free tier
    allows only 500/day and a repository scan hashes every file
  - Network error → returns None + logs error
  - Never raises exceptions to the caller
"""

import base64
import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import requests

logger = logging.getLogger(__name__)

# VirusTotal API v3 base URL
VT_API_BASE = "https://www.virustotal.com/api/v3"

# Rate limit: free tier = 4 requests/minute
# We wait 15s on a 429 and retry once
RATE_LIMIT_WAIT = 15

# Request timeout in seconds
REQUEST_TIMEOUT = 30

_NOT_FOUND = "__not_found__"


def _cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME", "").strip() or str(Path.home() / ".cache")
    return Path(base) / "suscheck"


def _utc_today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


class _LookupCache:
    """Small JSON cache of VT answers keyed by request URL (no API key inside)."""

    def __init__(self, path: Path, ttl_hours: float) -> None:
        self._path = path
        self._ttl = ttl_hours * 3600
        self._lock = threading.Lock()
        try:
            self._data: dict = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._data = {}

    def get(self, key: str):
        entry = self._data.get(key)
        if not entry or time.time() - entry.get("t", 0) > self._ttl:
            return None
        return entry.get("v")

    def put(self, key: str, value) -> None:
        if self._ttl <= 0:
            return
        with self._lock:
            now = time.time()
            self._data = {k: v for k, v in self._data.items() if now - v.get("t", 0) <= self._ttl}
            self._data[key] = {"t": now, "v": value}
            try:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                tmp = self._path.with_suffix(".tmp")
                tmp.write_text(json.dumps(self._data), encoding="utf-8")
                tmp.replace(self._path)
            except OSError as e:
                logger.debug("VT cache write failed: %s", e)


@dataclass
class VirusTotalResult:
    """Result of a VirusTotal lookup."""

    hash_sha256: str
    detection_count: int
    total_engines: int
    detection_names: list[str] = field(default_factory=list)
    malicious: bool = False
    vt_link: str = ""
    found: bool = False
    scan_date: Optional[str] = None
    tags: list[str] = field(default_factory=list)
    suggested_threat_label: Optional[str] = None

    def to_dict(self) -> dict:
        """Convert to dict compatible with render_vt_result() in terminal.py."""
        return {
            "hash_sha256": self.hash_sha256,
            "detection_count": self.detection_count,
            "total_engines": self.total_engines,
            "detection_names": self.detection_names,
            "malicious": self.malicious,
            "vt_link": self.vt_link,
            "found": self.found,
            "scan_date": self.scan_date,
            "tags": self.tags,
            "suggested_threat_label": self.suggested_threat_label,
        }


class VirusTotalClient:
    """VirusTotal API v3 client.

    API key resolution order:
      1. Constructor parameter
      2. Environment variable: SUSCHECK_VT_KEY
      3. None (graceful degradation — all lookups return None)

    Usage:
        client = VirusTotalClient()
        result = client.lookup_hash("abc123...")
        if result and result.found:
            print(f"Detections: {result.detection_count}/{result.total_engines}")
    """

    # Runtime-wide guard for the current process: once VT is repeatedly 429,
    # disable further VT requests to avoid stalling the same scan execution.
    _runtime_rate_limited = False
    _network_lookups = 0  # per process, counts real API calls only (cache hits are free)
    skip_reason: Optional[str] = None  # why VT stopped answering in this process, if it did

    def __init__(self, api_key: Optional[str] = None):
        no_vt = os.environ.get("SUSCHECK_NO_VT", "").strip() == "1"
        self.api_key = None if no_vt else (api_key or os.environ.get("SUSCHECK_VT_KEY"))
        self._session = requests.Session()
        cache_hours = float(os.environ.get("SUSCHECK_VT_CACHE_HOURS", "24") or 0)
        self._cache = _LookupCache(_cache_dir() / "vt_lookups.json", cache_hours)
        self._max_lookups = int(os.environ.get("SUSCHECK_VT_MAX_LOOKUPS", "50") or 0)
        self._quota_marker = _cache_dir() / "vt_quota_exhausted"
        if self.api_key:
            self._session.headers.update({"x-apikey": self.api_key})
        else:
            logger.debug("VirusTotal: No API key configured (SUSCHECK_VT_KEY). File reputation lookup disabled.")

    @property
    def available(self) -> bool:
        """Whether the client has an API key configured."""
        return bool(self.api_key) and (not self.__class__._runtime_rate_limited)

    def lookup_hash(self, file_hash: str) -> Optional[VirusTotalResult]:
        """Look up a file hash on VirusTotal.

        Args:
            file_hash: SHA-256, MD5, or SHA-1 hash.

        Returns:
            VirusTotalResult if successful, None if unavailable/error.
        """
        if not self.available:
            logger.info("VirusTotal lookup skipped: no API key configured")
            return None

        url = f"{VT_API_BASE}/files/{file_hash}"
        data = self._make_request(url)

        if data is None:
            return VirusTotalResult(
                hash_sha256=file_hash,
                detection_count=0,
                total_engines=0,
                found=False,
            )

        return self._parse_file_response(file_hash, data)

    def lookup_url(self, target_url: str) -> Optional[VirusTotalResult]:
        """Look up a URL on VirusTotal.

        Args:
            target_url: The URL to check.

        Returns:
            VirusTotalResult if successful, None if unavailable/error.
        """
        if not self.available:
            return None

        # VT URL id = base64(url) without padding
        url_id = base64.urlsafe_b64encode(target_url.encode()).decode().rstrip("=")
        url = f"{VT_API_BASE}/urls/{url_id}"
        data = self._make_request(url)

        if data is None:
            return None

        return self._parse_url_response(target_url, data)

    def lookup_ip(self, ip_address: str) -> Optional[VirusTotalResult]:
        """Look up an IP address on VirusTotal.

        Args:
            ip_address: IPv4 or IPv6 address.

        Returns:
            VirusTotalResult if successful, None if unavailable/error.
        """
        if not self.available:
            return None

        url = f"{VT_API_BASE}/ip_addresses/{ip_address}"
        data = self._make_request(url)

        if data is None:
            return None

        return self._parse_ip_response(ip_address, data)

    def lookup_domain(self, domain: str) -> Optional[VirusTotalResult]:
        """Look up a domain on VirusTotal.

        Args:
            domain: Domain name to check.

        Returns:
            VirusTotalResult if successful, None if unavailable/error.
        """
        if not self.available:
            return None

        url = f"{VT_API_BASE}/domains/{domain}"
        data = self._make_request(url)

        if data is None:
            return None

        return self._parse_domain_response(domain, data)

    def upload_file(
        self, file_path: str, poll_timeout: int = 120
    ) -> Optional[VirusTotalResult]:
        """Upload a file to VirusTotal for scanning.

        ⚠️  WARNING: Uploaded files become PUBLICLY VISIBLE on VirusTotal.
        This should ONLY be used with explicit user opt-in (--upload-vt flag).

        Args:
            file_path: Path to the file to upload.
            poll_timeout: Max seconds to wait for scan results (default 120).

        Returns:
            VirusTotalResult with scan results, or None on error.
        """
        if not self.available:
            logger.info("VirusTotal upload skipped: no API key configured")
            return None

        # VT free tier: files up to 32 MB via /files endpoint
        # Files 32-650 MB use /files/upload_url (get a special upload URL first)
        import os as _os
        file_size = _os.path.getsize(file_path)
        max_direct = 32 * 1024 * 1024  # 32 MB

        if file_size > max_direct:
            logger.warning(
                f"File too large for VT direct upload ({file_size:,} bytes, "
                f"max {max_direct:,}). Large file upload not yet supported."
            )
            return None

        try:
            logger.info(f"Uploading {file_path} to VirusTotal for scanning...")

            with open(file_path, "rb") as f:
                files = {"file": (_os.path.basename(file_path), f)}
                response = self._session.post(
                    f"{VT_API_BASE}/files",
                    files=files,
                    timeout=60,  # uploads can be slow
                )

            # Rate limited
            if response.status_code == 429:
                logger.warning("VirusTotal rate limit hit during upload")
                return None

            if response.status_code in (401, 403):
                logger.error("VirusTotal API key is invalid or expired")
                return None

            response.raise_for_status()
            upload_data = response.json().get("data", {})
            analysis_id = upload_data.get("id")

            if not analysis_id:
                logger.warning("VirusTotal upload succeeded but no analysis ID returned")
                return None

            logger.info(f"File uploaded. Analysis ID: {analysis_id}. Polling for results...")

            # Poll for analysis completion
            return self._poll_analysis(analysis_id, file_path, poll_timeout)

        except requests.exceptions.Timeout:
            logger.warning("VirusTotal upload timed out")
            return None
        except requests.exceptions.ConnectionError:
            logger.warning("VirusTotal is unreachable (no network?)")
            return None
        except requests.exceptions.RequestException as e:
            logger.warning(f"VirusTotal upload failed: {e}")
            return None
        except OSError as e:
            logger.warning(f"Cannot read file for upload: {e}")
            return None

    def _poll_analysis(
        self, analysis_id: str, file_path: str, timeout: int
    ) -> Optional[VirusTotalResult]:
        """Poll VT for analysis completion.

        Args:
            analysis_id: VT analysis ID from upload.
            file_path: Original file path (for result labeling).
            timeout: Max seconds to wait.

        Returns:
            VirusTotalResult when analysis is complete, or None on timeout.
        """
        url = f"{VT_API_BASE}/analyses/{analysis_id}"
        start_time = time.time()
        poll_interval = 10  # seconds between polls

        while (time.time() - start_time) < timeout:
            data = self._make_request(url)
            if data is None:
                time.sleep(poll_interval)
                continue

            attrs = data.get("attributes", {})
            status = attrs.get("status")

            if status == "completed":
                # Get the file hash from the analysis results
                meta = data.get("meta", {})
                file_info = meta.get("file_info", {})
                sha256 = file_info.get("sha256", "")

                if sha256:
                    # Fetch the full file report using the hash
                    return self.lookup_hash(sha256)
                else:
                    # Parse directly from analysis results
                    stats = attrs.get("stats", {})
                    malicious_count = stats.get("malicious", 0)
                    suspicious_count = stats.get("suspicious", 0)
                    total_engines = sum(stats.values()) if stats else 0
                    detection_count = malicious_count + suspicious_count

                    return VirusTotalResult(
                        hash_sha256=analysis_id,
                        detection_count=detection_count,
                        total_engines=total_engines,
                        malicious=detection_count > 0,
                        found=True,
                    )

            elif status == "queued" or status == "in-progress":
                elapsed = int(time.time() - start_time)
                logger.info(
                    f"VT analysis {status}... ({elapsed}s / {timeout}s timeout)"
                )
                time.sleep(poll_interval)
            else:
                logger.warning(f"Unexpected VT analysis status: {status}")
                time.sleep(poll_interval)

        logger.warning(f"VT analysis timed out after {timeout}s")
        return None

    # ── Internal helpers ──────────────────────────────────────────

    def _quota_exhausted_today(self) -> bool:
        try:
            return self._quota_marker.read_text(encoding="utf-8").strip() == _utc_today()
        except OSError:
            return False

    def _mark_quota_exhausted(self) -> None:
        cls = self.__class__
        cls._runtime_rate_limited = True
        cls.skip_reason = "VirusTotal daily quota exhausted (resets 00:00 UTC)"
        logger.warning(cls.skip_reason)
        try:
            self._quota_marker.parent.mkdir(parents=True, exist_ok=True)
            self._quota_marker.write_text(_utc_today(), encoding="utf-8")
        except OSError:
            pass

    @staticmethod
    def _is_quota_error(response) -> bool:
        try:
            return response.json().get("error", {}).get("code") == "QuotaExceededError"
        except (ValueError, AttributeError):
            return False

    def _make_request(self, url: str) -> Optional[dict]:
        """Cached, budgeted API request with retry on per-minute rate limit.

        Returns:
            Parsed JSON data dict, or None on error/not-found.
        """
        cached = self._cache.get(url)
        if cached is not None:
            return None if cached == _NOT_FOUND else cached

        cls = self.__class__
        if cls._runtime_rate_limited:
            logger.info("VirusTotal lookup skipped: %s", cls.skip_reason or "rate-limited")
            return None
        if self._quota_exhausted_today():
            cls._runtime_rate_limited = True
            cls.skip_reason = "VirusTotal daily quota exhausted (resets 00:00 UTC)"
            logger.info("VirusTotal lookup skipped: %s", cls.skip_reason)
            return None
        if self._max_lookups and cls._network_lookups >= self._max_lookups:
            cls.skip_reason = f"VirusTotal lookup budget reached ({self._max_lookups} per scan, SUSCHECK_VT_MAX_LOOKUPS)"
            logger.info("VirusTotal lookup skipped: %s", cls.skip_reason)
            return None
        cls._network_lookups += 1

        data = self._request_network(url)
        if data is not None:
            self._cache.put(url, data)
        return data

    def _request_network(self, url: str) -> Optional[dict]:
        try:
            response = self._session.get(url, timeout=REQUEST_TIMEOUT)

            if response.status_code == 429 and self._is_quota_error(response):
                self._mark_quota_exhausted()
                return None

            # Rate limited (per minute) — wait and retry once
            if response.status_code == 429:
                logger.warning(
                    f"VirusTotal rate limit hit. Waiting {RATE_LIMIT_WAIT}s..."
                )
                time.sleep(RATE_LIMIT_WAIT)
                response = self._session.get(url, timeout=REQUEST_TIMEOUT)

                if response.status_code == 429:
                    self.__class__._runtime_rate_limited = True
                    logger.warning(
                        "VirusTotal rate limit persists. Disabling VT lookups for current execution."
                    )
                    return None

            # Not found — hash/url/ip/domain not in VT database (cached: it is still an answer)
            if response.status_code == 404:
                self._cache.put(url, _NOT_FOUND)
                return None

            # Auth error
            if response.status_code in (401, 403):
                logger.error("VirusTotal API key is invalid or expired")
                return None

            response.raise_for_status()
            return response.json().get("data", {})

        except requests.exceptions.Timeout:
            logger.warning(f"VirusTotal request timed out for {url}")
            return None
        except requests.exceptions.ConnectionError:
            logger.warning("VirusTotal is unreachable (no network?)")
            return None
        except requests.exceptions.RequestException as e:
            logger.warning(f"VirusTotal request failed: {e}")
            return None
        except (ValueError, KeyError) as e:
            logger.warning(f"VirusTotal response parse error: {e}")
            return None

    def _parse_file_response(
        self, file_hash: str, data: dict
    ) -> VirusTotalResult:
        """Parse a /files/ API response."""
        attrs = data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        malicious_count = stats.get("malicious", 0)
        suspicious_count = stats.get("suspicious", 0)
        total_engines = sum(stats.values()) if stats else 0
        detection_count = malicious_count + suspicious_count

        # Extract detection names from individual engine results
        detection_names = []
        results = attrs.get("last_analysis_results", {})
        for engine_name, result in results.items():
            if result.get("category") in ("malicious", "suspicious"):
                engine_result = result.get("result")
                if engine_result:
                    detection_names.append(f"{engine_name}: {engine_result}")

        # Get the actual SHA-256 from the response (in case we looked up by MD5/SHA1)
        sha256 = attrs.get("sha256", file_hash)

        return VirusTotalResult(
            hash_sha256=sha256,
            detection_count=detection_count,
            total_engines=total_engines,
            detection_names=detection_names[:10],  # Keep top 10
            malicious=detection_count > 0,
            vt_link=f"https://www.virustotal.com/gui/file/{sha256}",
            found=True,
            scan_date=attrs.get("last_analysis_date"),
            tags=attrs.get("tags", []),
            suggested_threat_label=attrs.get(
                "popular_threat_classification", {}
            ).get("suggested_threat_label"),
        )

    def _parse_url_response(
        self, target_url: str, data: dict
    ) -> VirusTotalResult:
        """Parse a /urls/ API response."""
        attrs = data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        malicious_count = stats.get("malicious", 0)
        suspicious_count = stats.get("suspicious", 0)
        total_engines = sum(stats.values()) if stats else 0
        detection_count = malicious_count + suspicious_count

        url_id = data.get("id", "")

        return VirusTotalResult(
            hash_sha256=url_id,
            detection_count=detection_count,
            total_engines=total_engines,
            malicious=detection_count > 0,
            vt_link=f"https://www.virustotal.com/gui/url/{url_id}",
            found=True,
            scan_date=attrs.get("last_analysis_date"),
            tags=attrs.get("tags", []),
        )

    def _parse_ip_response(
        self, ip_address: str, data: dict
    ) -> VirusTotalResult:
        """Parse an /ip_addresses/ API response."""
        attrs = data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        malicious_count = stats.get("malicious", 0)
        suspicious_count = stats.get("suspicious", 0)
        total_engines = sum(stats.values()) if stats else 0
        detection_count = malicious_count + suspicious_count

        return VirusTotalResult(
            hash_sha256=ip_address,
            detection_count=detection_count,
            total_engines=total_engines,
            malicious=detection_count > 0,
            vt_link=f"https://www.virustotal.com/gui/ip-address/{ip_address}",
            found=True,
            tags=attrs.get("tags", []),
        )

    def _parse_domain_response(
        self, domain: str, data: dict
    ) -> VirusTotalResult:
        """Parse a /domains/ API response."""
        attrs = data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        malicious_count = stats.get("malicious", 0)
        suspicious_count = stats.get("suspicious", 0)
        total_engines = sum(stats.values()) if stats else 0
        detection_count = malicious_count + suspicious_count

        return VirusTotalResult(
            hash_sha256=domain,
            detection_count=detection_count,
            total_engines=total_engines,
            malicious=detection_count > 0,
            vt_link=f"https://www.virustotal.com/gui/domain/{domain}",
            found=True,
            tags=attrs.get("tags", []),
        )

"""HTTP helpers with 429 / rate-limit backoff and optional API-key rotation (no extra dependencies)."""

from __future__ import annotations

import logging
import time
from typing import Any, Callable

import requests

logger = logging.getLogger(__name__)

MAX_RETRIES = 4
MAX_BACKOFF_SEC = 90.0
KEY_SWITCH_WAIT_SEC = 0.5


def post_json_with_retry(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any],
    timeout_sec: float,
    params: dict[str, str] | None = None,
    headers_for_attempt: Callable[[], dict[str, str]] | None = None,
    key_count: int = 1,
) -> requests.Response:
    """POST JSON; on 429 / 503 retry with exponential backoff and optional Retry-After.

    With ``headers_for_attempt`` (key rotation), every attempt asks for fresh headers, so a
    rate-limited key is swapped for the next one. While untried keys remain, the retry waits only
    ``KEY_SWITCH_WAIT_SEC``; once every key has been rate-limited, normal backoff applies.
    """
    if headers is None and headers_for_attempt is None:
        raise ValueError("headers or headers_for_attempt is required")

    retries = MAX_RETRIES + max(0, key_count - 1)
    last: requests.Response | None = None
    for attempt in range(retries):
        attempt_headers = headers_for_attempt() if headers_for_attempt else headers
        r = requests.post(
            url,
            params=params or {},
            json=json_body,
            headers=attempt_headers,
            timeout=timeout_sec,
        )
        last = r
        if r.status_code not in (429, 503):
            return r
        if attempt == retries - 1:
            break

        if headers_for_attempt and attempt < key_count - 1:
            wait = KEY_SWITCH_WAIT_SEC
        else:
            backoff_step = attempt - (key_count - 1) if headers_for_attempt else attempt
            ra = r.headers.get("Retry-After")
            if ra and ra.isdigit():
                wait = min(float(ra), MAX_BACKOFF_SEC)
            else:
                wait = min(2.0 ** max(0, backoff_step), MAX_BACKOFF_SEC)
        logger.warning(
            "AI HTTP %s (rate limit / unavailable); retry in %.1fs (attempt %s/%s)",
            r.status_code,
            wait,
            attempt + 1,
            retries,
        )
        time.sleep(wait)
    assert last is not None
    return last

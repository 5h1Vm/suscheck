"""OpenAI-compatible Chat Completions (OpenAI, Groq, NVIDIA NIM, OpenRouter, Mistral, Cerebras, SambaNova, …)."""

from __future__ import annotations

import itertools
import logging
import os
import threading
from typing import Any

from suscheck.ai.http_retry import post_json_with_retry
from suscheck.ai.json_extract import parse_json_response
from suscheck.ai.providers.base import AIProvider

logger = logging.getLogger(__name__)


def split_api_keys(raw: str) -> list[str]:
    """``"k1,k2 , k3"`` -> ``["k1", "k2", "k3"]`` (comma or whitespace separated, de-duplicated)."""
    keys: list[str] = []
    for part in (raw or "").replace("\n", ",").replace(" ", ",").split(","):
        part = part.strip()
        if part and part not in keys:
            keys.append(part)
    return keys


class OpenAICompatProvider(AIProvider):
    def __init__(
        self,
        *,
        name: str,
        api_key: str,
        model: str,
        base_url: str,
    ) -> None:
        self._id = name
        self._keys = split_api_keys(api_key)
        self._key_cycle = itertools.cycle(self._keys) if self._keys else None
        self._key_lock = threading.Lock()
        self._model = (model or "").strip()
        self._base = base_url.rstrip("/")

    @property
    def name(self) -> str:
        return self._id

    @property
    def key_count(self) -> int:
        return len(self._keys)

    def is_configured(self) -> bool:
        return bool(self._keys and self._model)

    def _next_key(self) -> str:
        assert self._key_cycle is not None
        with self._key_lock:
            return next(self._key_cycle)

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {
            "Authorization": f"Bearer {self._next_key()}",
            "Content-Type": "application/json",
        }
        if self._id == "openrouter":
            ref = os.environ.get("OPENROUTER_HTTP_REFERER", "").strip()
            if ref:
                headers["HTTP-Referer"] = ref
            headers["X-Title"] = (
                os.environ.get("OPENROUTER_APP_TITLE", "SusCheck").strip() or "SusCheck"
            )
        return headers

    def _post(self, body: dict[str, Any], timeout_sec: int):
        return post_json_with_retry(
            f"{self._base}/chat/completions",
            json_body=body,
            timeout_sec=float(timeout_sec),
            headers_for_attempt=self._headers,
            key_count=self.key_count,
        )

    @staticmethod
    def _content(data: dict[str, Any]) -> str:
        # Reasoning models may return content=None when only reasoning was produced.
        try:
            return (data["choices"][0]["message"].get("content") or "").strip()
        except (KeyError, IndexError, TypeError, AttributeError) as e:
            raise ValueError(f"Unexpected chat completions shape: {str(data)[:300]}") from e

    def complete_triage_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_sec: int = 90,
    ) -> dict[str, Any]:
        if not self.is_configured():
            raise RuntimeError("OpenAI-compatible provider missing API key or model")

        body: dict[str, Any] = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.2,
        }
        json_mode = os.environ.get("SUSCHECK_AI_JSON_MODE", "1").strip().lower() not in (
            "0",
            "false",
            "no",
            "off",
        )
        if json_mode:
            body["response_format"] = {"type": "json_object"}

        r = self._post(body, timeout_sec)
        if not r.ok and json_mode and r.status_code == 400:
            logger.info("Retrying chat completions without response_format (400 from provider)")
            r = self._post({k: v for k, v in body.items() if k != "response_format"}, timeout_sec)
        if not r.ok:
            logger.warning("AI HTTP %s: %s", r.status_code, r.text[:500])
            r.raise_for_status()
        return parse_json_response(self._content(r.json()))

    def complete_narrative(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_sec: int = 120,
    ) -> str:
        if not self.is_configured():
            raise RuntimeError("OpenAI-compatible provider missing API key or model")

        body: dict[str, Any] = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.4,
        }
        r = self._post(body, timeout_sec)
        if not r.ok:
            logger.warning("AI HTTP %s: %s", r.status_code, r.text[:500])
            r.raise_for_status()
        return self._content(r.json())


def default_base_for_provider(provider_id: str) -> str:
    """Resolve API base; ``SUSCHECK_AI_BASE_URL`` overrides everything when set."""
    env_url = os.environ.get("SUSCHECK_AI_BASE_URL", "").strip()
    if env_url:
        return env_url.rstrip("/")
    p = provider_id.lower()
    return {
        "groq": "https://api.groq.com/openai/v1",
        "nvidia": "https://integrate.api.nvidia.com/v1",
        "openrouter": "https://openrouter.ai/api/v1",
        "mistral": "https://api.mistral.ai/v1",
        "cerebras": "https://api.cerebras.ai/v1",
        "sambanova": "https://api.sambanova.ai/v1",
        "openai": "https://api.openai.com/v1",
    }.get(p, "https://api.openai.com/v1")

"""Instantiate AI provider from environment."""

from __future__ import annotations

import logging
import os

from suscheck.ai.key_resolution import api_key_for_provider
from suscheck.ai.providers.anthropic_provider import AnthropicProvider
from suscheck.ai.providers.base import AIProvider
from suscheck.ai.providers.gemini_provider import GeminiProvider
from suscheck.ai.providers.none_provider import NoneProvider
from suscheck.ai.providers.ollama_provider import OllamaProvider, ollama_host
from suscheck.ai.providers.openai_compat import OpenAICompatProvider, default_base_for_provider

logger = logging.getLogger(__name__)

# OpenAI-compatible provider ids (shared HTTP client + base URL table)
_OPENAI_COMPAT_IDS = frozenset(
    {
        "openai",
        "groq",
        "nvidia",
        "openrouter",
        "mistral",
        "cerebras",
        "sambanova",
    }
)


def _model_for_provider(pid: str) -> str:
    """Model ids are provider-specific: never reuse the primary model on another provider.

    Primary provider -> SUSCHECK_AI_MODEL, fallback provider -> SUSCHECK_AI_FALLBACK_MODEL,
    anything else -> "" (provider reports not configured and is skipped).
    """
    primary = os.environ.get("SUSCHECK_AI_PROVIDER", "").strip().lower()
    fallback = os.environ.get("SUSCHECK_AI_FALLBACK_PROVIDER", "").strip().lower()
    if pid == primary:
        return os.environ.get("SUSCHECK_AI_MODEL", "").strip()
    if pid == fallback:
        return os.environ.get("SUSCHECK_AI_FALLBACK_MODEL", "").strip()
    return ""


_FALLBACK_SUFFIX = "-fallback"


def create_ai_provider(name: str | None = None) -> AIProvider:
    """Build provider from name or env. Never returns None.

    ``<provider>-fallback`` (e.g. ``nvidia-fallback``) is the same provider and keys with the
    fallback model, so one provider can fall back to a second model.
    """
    requested = (name or os.environ.get("SUSCHECK_AI_PROVIDER", "none")).strip().lower()
    model = _model_for_provider(requested)
    pid = requested[: -len(_FALLBACK_SUFFIX)] if requested.endswith(_FALLBACK_SUFFIX) else requested

    if pid in ("none", "", "off"):
        return NoneProvider()

    if pid == "ollama":
        return OllamaProvider(model=model, host=ollama_host())

    key = api_key_for_provider(pid)

    if pid == "anthropic":
        return AnthropicProvider(api_key=key, model=model)

    if pid in ("google", "gemini"):
        return GeminiProvider(api_key=key, model=model)

    if pid in _OPENAI_COMPAT_IDS:
        base = default_base_for_provider(pid)
        return OpenAICompatProvider(name=requested, api_key=key, model=model, base_url=base)

    if name: # If specifically requested but not matched
         return NoneProvider()

    logger.warning("Unknown SUSCHECK_AI_PROVIDER=%r — AI triage disabled.", pid)
    return NoneProvider()

def get_available_providers() -> list[str]:
    """Return list of provider IDs that have configured API keys."""
    available = []
    # 1. Check direct suspects
    for pid in ["anthropic", "gemini", "google", "ollama"]:
        p = create_ai_provider(pid)
        if p.is_configured():
            available.append(pid)
    # 2. Check OpenAI-compat group
    for pid in sorted(_OPENAI_COMPAT_IDS):
        p = create_ai_provider(pid)
        if p.is_configured():
            available.append(pid)
    # 3. Explicit fallback (may be a "<provider>-fallback" alias with its own model)
    fallback = os.environ.get("SUSCHECK_AI_FALLBACK_PROVIDER", "").strip().lower()
    if fallback and fallback not in ("none", "off") and fallback not in available:
        if create_ai_provider(fallback).is_configured():
            available.append(fallback)
    return available

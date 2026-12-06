"""LLM provider configuration (OpenAI-compatible endpoints) plus demo mode.

Switch providers with LLM_PROVIDER in .env. If DEMO_MODE=true, or the chosen
provider has no key, a scripted fake model is used instead, so the app runs
with no API key at all.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Callable

from .agent import GuardConfig
from .fake_llm import ScriptedLLM


@dataclass(frozen=True)
class Provider:
    name: str
    base_url: str | None
    key_env: str
    default_model: str


PROVIDERS: dict[str, Provider] = {
    # Free tier: https://aistudio.google.com/apikey
    "gemini": Provider("gemini", "https://generativelanguage.googleapis.com/v1beta/openai/", "GEMINI_API_KEY", "gemini-2.5-flash"),
    # Free tier: https://console.groq.com/keys
    "groq": Provider("groq", "https://api.groq.com/openai/v1", "GROQ_API_KEY", "llama-3.3-70b-versatile"),
    "openai": Provider("openai", None, "OPENAI_API_KEY", "gpt-4o-mini"),
    "anthropic": Provider("anthropic", "https://api.anthropic.com/v1/", "ANTHROPIC_API_KEY", "claude-haiku-4-5"),
}


@dataclass(frozen=True)
class Setup:
    client_factory: Callable[[], Any]
    model: str
    demo: bool
    reason: str = ""


def setup_from_env() -> Setup:
    """Return a factory for fresh clients (the red-team suite wants one per case)."""
    if os.getenv("DEMO_MODE", "false").strip().lower() in {"1", "true", "yes"}:
        return Setup(ScriptedLLM, "scripted-demo", True, "DEMO_MODE=true")

    name = os.getenv("LLM_PROVIDER", "gemini").lower()
    if name not in PROVIDERS:
        raise SystemExit(f"Unknown LLM_PROVIDER '{name}'. Choose one of: {', '.join(PROVIDERS)}")
    provider = PROVIDERS[name]
    api_key = os.getenv(provider.key_env)
    if not api_key:
        return Setup(ScriptedLLM, "scripted-demo", True, f"no {provider.key_env} set")

    from openai import OpenAI

    client = OpenAI(api_key=api_key, base_url=provider.base_url)
    return Setup(lambda: client, os.getenv("LLM_MODEL", provider.default_model), False)


def config_from_env() -> GuardConfig:
    domains = os.getenv("ALLOWED_EMAIL_DOMAINS", "sunrisebakery.example")
    return GuardConfig(
        threshold=float(os.getenv("SCAN_THRESHOLD", "0.5")),
        allowed_domains=frozenset(d.strip().lower() for d in domains.split(",") if d.strip()),
    )
